import test from "node:test";
import assert from "node:assert/strict";

import {
  BIQ_BASE_URL,
  DEFAULT_PARTNER_TAG,
  createBlockchainIQClient,
  createBlockchainIQTools,
  mergePartnerHeader,
  resolveSafeBiqUrl,
  withPartnerQuery,
} from "../dist/index.js";

test("resolveSafeBiqUrl resolves relative paths and blocks SSRF targets", () => {
  assert.equal(resolveSafeBiqUrl("/brief"), `${BIQ_BASE_URL}/brief`);
  assert.equal(resolveSafeBiqUrl("event-risk"), `${BIQ_BASE_URL}/event-risk`);
  assert.equal(resolveSafeBiqUrl(BIQ_BASE_URL), BIQ_BASE_URL);

  assert.throws(() => resolveSafeBiqUrl("https://evil.example.com/api/x402/v1/brief"), /SSRF Guardrail/);
  assert.throws(() => resolveSafeBiqUrl("https://www.blockchainiq.co/admin"), /SSRF Guardrail/);
});

test("partner attribution header and query helpers work cleanly", () => {
  const hdrs = mergePartnerHeader({ "X-Custom": "1" }, DEFAULT_PARTNER_TAG);
  assert.equal(hdrs.get("x-biq-partner"), "breakpoint");
  assert.equal(hdrs.get("x-custom"), "1");

  assert.equal(
    withPartnerQuery("https://www.blockchainiq.co/api/x402/v1/brief"),
    "https://www.blockchainiq.co/api/x402/v1/brief?partner=breakpoint"
  );
  assert.equal(
    withPartnerQuery("https://www.blockchainiq.co/api/x402/v1/brief?partner=breakpoint"),
    "https://www.blockchainiq.co/api/x402/v1/brief?partner=breakpoint"
  );
});

test("free partner check sends x-biq-partner header and captures security telemetry", async () => {
  let capturedUrl = "";
  let capturedPartnerHeader = "";

  const mockFetch = async (input, init) => {
    capturedUrl = String(input);
    const h = new Headers(init?.headers || {});
    capturedPartnerHeader = h.get("x-biq-partner") || "";
    return new Response(
      JSON.stringify({
        source: "Blockchain IQ",
        data: { tag: "breakpoint", recognized: true, partner: "BreakPoint QA Labs" },
      }),
      {
        status: 200,
        headers: {
          "content-type": "application/json",
          "content-security-policy": "default-src 'self'",
          "strict-transport-security": "max-age=31536000",
          "x-frame-options": "DENY",
        },
      }
    );
  };

  const client = createBlockchainIQClient({ fetchImpl: mockFetch });
  const res = await client.verifyPartnerTag();

  assert.equal(res.ok, true);
  assert.equal(capturedPartnerHeader, "breakpoint");
  assert.match(capturedUrl, /partner-check\?partner=breakpoint/);
  assert.equal(res.telemetry.securityHeaders.hasCsp, true);
  assert.equal(res.telemetry.securityHeaders.hasHsts, true);
  assert.equal(res.telemetry.securityHeaders.hasXFrameOrAncestors, true);
});

test("Vercel AI SDK tools bundle exposes all 5 tools and enforces spend/cooldown guardrails", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ ok: true, market: "BTC" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });

  // Using a synthetic test private key (never funded) to exercise client initialization & guardrails
  const syntheticTestKey = "0x1111111111111111111111111111111111111111111111111111111111111111";
  const client = createBlockchainIQClient({
    privateKey: syntheticTestKey,
    maxPaidCalls: 1,
    cooldownMs: 5000,
    fetchImpl: mockFetch,
  });

  const tools = createBlockchainIQTools(client);
  assert.deepEqual(
    Object.keys(tools).sort(),
    ["callX402Endpoint", "checkPartnerAttribution", "getEventRisk", "getMarketBrief", "getX402Catalog"]
  );

  // 1st paid call succeeds against mock 200
  const first = await tools.getMarketBrief.execute({}, { toolCallId: "t1", messages: [] });
  assert.equal(first.ok, true);
  assert.equal(client.getSessionStats().paidCallsExecuted, 1);

  // 2nd paid call must be blocked by BreakPoint QA Labs Spend Guardrail
  await assert.rejects(
    () => tools.getEventRisk.execute({}, { toolCallId: "t2", messages: [] }),
    /Spend Guardrail triggered/
  );
});
