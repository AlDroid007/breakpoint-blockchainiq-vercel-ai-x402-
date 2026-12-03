import { privateKeyToAccount } from "viem/accounts";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";

export const BIQ_BASE_URL = "https://www.blockchainiq.co/api/x402/v1";
export const BIQ_PARTNER_PAGE = "https://breakpoint.blockchainiq.co";
export const DEFAULT_PARTNER_TAG = "breakpoint";
export const BASE_MAINNET_CAIP2 = "eip155:8453";

export interface BlockchainIQClientConfig {
  /** Dedicated Base EVM wallet private key (0x...) for paid x402 calls. Optional for free endpoints. */
  privateKey?: `0x${string}`;
  /** Listing Partner tag sent in `x-biq-partner` header (default: "breakpoint"). */
  partnerTag?: string;
  /** Base URL for Blockchain IQ x402 API (default: https://www.blockchainiq.co/api/x402/v1). */
  baseUrl?: string;
  /** BreakPoint QA Labs guardrail: max paid calls allowed in one session (default: 10). */
  maxPaidCalls?: number;
  /** BreakPoint QA Labs guardrail: minimum ms between identical paid endpoint calls (default: 2000). */
  cooldownMs?: number;
  /** Custom fetch implementation (useful for unit tests or custom middleware). */
  fetchImpl?: typeof fetch;
}

export interface X402CallTelemetry {
  url: string;
  status: number;
  paid: boolean;
  partnerHeaderSent: string;
  paymentReceipt: string | null;
  latencyMs: number;
  securityHeaders: {
    hasCsp: boolean;
    hasHsts: boolean;
    hasXFrameOrAncestors: boolean;
  };
}

export interface X402CallResult<T = unknown> {
  ok: boolean;
  data: T;
  telemetry: X402CallTelemetry;
}

/**
 * Validates that a relative path or full URL stays strictly inside the Blockchain IQ x402 namespace.
 * Prevents SSRF / prompt-injection redirection when exposed to autonomous AI agents.
 */
export function resolveSafeBiqUrl(pathOrUrl: string, baseUrl: string = BIQ_BASE_URL): string {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const trimmed = (pathOrUrl || "").trim();
  if (!trimmed || trimmed === "/") {
    return cleanBase;
  }

  let resolved: URL;
  if (/^https?:\/\//i.test(trimmed)) {
    resolved = new URL(trimmed);
  } else {
    const rel = trimmed.replace(/^\/+/, "");
    resolved = new URL(`${cleanBase}/${rel}`);
  }

  const allowedOrigin = new URL(cleanBase).origin;
  if (resolved.origin !== allowedOrigin || !resolved.pathname.startsWith("/api/x402/v1")) {
    throw new Error(
      `SSRF Guardrail blocked disallowed target URL "${resolved.toString()}". Only ${cleanBase}/* endpoints are permitted.`
    );
  }
  return resolved.toString();
}

export function withPartnerQuery(url: string, partnerTag: string = DEFAULT_PARTNER_TAG): string {
  const u = new URL(url);
  if (partnerTag && !u.searchParams.has("partner")) {
    u.searchParams.set("partner", partnerTag);
  }
  return u.toString();
}

export function mergePartnerHeader(
  initHeaders: HeadersInit | undefined,
  partnerTag: string
): Headers {
  const headers = new Headers(initHeaders || {});
  if (partnerTag && !headers.has("x-biq-partner")) {
    headers.set("x-biq-partner", partnerTag);
  }
  if (!headers.has("accept")) {
    headers.set("accept", "application/json");
  }
  return headers;
}

export class BlockchainIQX402Client {
  public readonly partnerTag: string;
  public readonly baseUrl: string;
  public readonly maxPaidCalls: number;
  public readonly cooldownMs: number;
  public readonly walletAddress: string | null;

  private readonly rawFetch: typeof fetch;
  private readonly paidFetch: typeof fetch | null;
  private paidCallCount = 0;
  private readonly lastPaidCallAt = new Map<string, number>();

  constructor(config: BlockchainIQClientConfig = {}) {
    this.partnerTag = (config.partnerTag ?? process.env.BIQ_PARTNER_TAG ?? DEFAULT_PARTNER_TAG).trim();
    this.baseUrl = (config.baseUrl ?? BIQ_BASE_URL).replace(/\/+$/, "");
    this.maxPaidCalls = config.maxPaidCalls ?? Number(process.env.BIQ_MAX_PAID_CALLS || 10);
    this.cooldownMs = config.cooldownMs ?? Number(process.env.BIQ_COOLDOWN_MS || 2000);
    this.rawFetch = config.fetchImpl ?? globalThis.fetch.bind(globalThis);

    const pk = config.privateKey ?? (process.env.AGENT_PRIVATE_KEY as `0x${string}` | undefined);
    const isRealKey =
      typeof pk === "string" &&
      /^0x[0-9a-fA-F]{64}$/.test(pk) &&
      pk !== "0x0000000000000000000000000000000000000000000000000000000000000000";

    if (isRealKey) {
      const account = privateKeyToAccount(pk);
      this.walletAddress = account.address;
      const client = x402Client.fromConfig({
        schemes: [{ network: BASE_MAINNET_CAIP2, client: new ExactEvmScheme(account) }],
      });
      this.paidFetch = wrapFetchWithPayment(this.rawFetch, client);
    } else {
      this.walletAddress = null;
      this.paidFetch = null;
    }
  }

  public getSessionStats() {
    return {
      walletAddress: this.walletAddress,
      partnerTag: this.partnerTag,
      paidCallsExecuted: this.paidCallCount,
      remainingPaidCalls: Math.max(0, this.maxPaidCalls - this.paidCallCount),
      maxPaidCalls: this.maxPaidCalls,
      cooldownMs: this.cooldownMs,
    };
  }

  private enforceSpendGuardrails(url: string): void {
    if (this.paidCallCount >= this.maxPaidCalls) {
      throw new Error(
        `Spend Guardrail triggered: session cap of ${this.maxPaidCalls} paid x402 calls reached. ` +
          `Increase BIQ_MAX_PAID_CALLS or start a new session.`
      );
    }
    const prev = this.lastPaidCallAt.get(url);
    const now = Date.now();
    if (prev !== undefined && now - prev < this.cooldownMs) {
      throw new Error(
        `Loop Guardrail triggered: duplicate paid call to ${url} blocked within ${this.cooldownMs}ms cooldown.`
      );
    }
  }

  private buildTelemetry(url: string, res: Response, paid: boolean, startedAt: number): X402CallTelemetry {
    const csp = res.headers.get("content-security-policy") || "";
    const hsts = res.headers.get("strict-transport-security") || "";
    const xfo = res.headers.get("x-frame-options") || "";
    const receipt = res.headers.get("payment-response") || res.headers.get("x-payment-response");
    return {
      url,
      status: res.status,
      paid,
      partnerHeaderSent: this.partnerTag,
      paymentReceipt: receipt,
      latencyMs: Math.round(performance.now() - startedAt),
      securityHeaders: {
        hasCsp: Boolean(csp),
        hasHsts: Boolean(hsts),
        hasXFrameOrAncestors: Boolean(xfo) || csp.toLowerCase().includes("frame-ancestors"),
      },
    };
  }

  /** Free GET request (catalogue, partner-check) with `x-biq-partner` header. */
  public async getFree<T = unknown>(pathOrUrl: string): Promise<X402CallResult<T>> {
    const url = resolveSafeBiqUrl(pathOrUrl, this.baseUrl);
    const headers = mergePartnerHeader(undefined, this.partnerTag);
    const t0 = performance.now();
    const res = await this.rawFetch(url, { method: "GET", headers });
    const data = (await res.json().catch(async () => ({ raw: await res.text() }))) as T;
    return {
      ok: res.ok,
      data,
      telemetry: this.buildTelemetry(url, res, false, t0),
    };
  }

  /** Paid x402 GET request (USDC on Base) protected by BreakPoint QA Labs spend & loop guardrails. */
  public async getPaid<T = unknown>(pathOrUrl: string): Promise<X402CallResult<T>> {
    const url = resolveSafeBiqUrl(pathOrUrl, this.baseUrl);
    this.enforceSpendGuardrails(url);

    const fetcher = this.paidFetch;
    if (!fetcher) {
      throw new Error(
        "Paid x402 call requires AGENT_PRIVATE_KEY (a dedicated Base wallet funded with USDC) in .env."
      );
    }

    const headers = mergePartnerHeader(undefined, this.partnerTag);
    const t0 = performance.now();
    const res = await fetcher(url, { method: "GET", headers });

    this.paidCallCount += 1;
    this.lastPaidCallAt.set(url, Date.now());

    const data = (await res.json().catch(async () => ({ raw: await res.text() }))) as T;
    if (!res.ok) {
      throw new Error(`Blockchain IQ x402 call failed (${res.status}): ${JSON.stringify(data).slice(0, 300)}`);
    }
    return {
      ok: true,
      data,
      telemetry: this.buildTelemetry(url, res, true, t0),
    };
  }

  /** Free verification of partner attribution tag (`recognized: true`). */
  public async verifyPartnerTag(): Promise<X402CallResult> {
    const checkUrl = withPartnerQuery(`${this.baseUrl}/partner-check`, this.partnerTag);
    return this.getFree(checkUrl);
  }

  /** Dynamically fetches the live Blockchain IQ x402 API catalogue without hardcoding prices. */
  public async getCatalog(): Promise<X402CallResult> {
    return this.getFree(this.baseUrl);
  }
}

export function createBlockchainIQClient(config?: BlockchainIQClientConfig): BlockchainIQX402Client {
  return new BlockchainIQX402Client(config);
}
