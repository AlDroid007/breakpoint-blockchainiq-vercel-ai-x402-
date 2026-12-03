import { tool } from "ai";
import { z } from "zod";
import { BlockchainIQX402Client, BIQ_BASE_URL, BIQ_PARTNER_PAGE } from "./x402Client.js";

/**
 * Creates a complete production suite of 7 Vercel AI SDK tools backed by Blockchain IQ's x402 API,
 * protected by the BreakPoint QA Labs Financial Firewall:
 * - Pre-sign USDC price-spike & asset-pinning firewall
 * - Free dry-run quoting (`quoteX402Endpoint`) before spending a cent
 * - Anti-Burn Semantic TTL Cache (prevents paying twice for fresh data)
 * - Tamper-evident SHA-256 Audit Ledger + BaseScan receipt links (`getSpendAuditReport`)
 * - Hardened SSRF & redirect lock + indirect prompt-injection telemetry
 */
export function createBlockchainIQTools(client: BlockchainIQX402Client) {
  return {
    getX402Catalog: tool({
      description:
        "Free call ($0.00). Fetches the live Blockchain IQ x402 API catalogue (endpoints and current pricing) from https://www.blockchainiq.co/api/x402/v1 so the agent never relies on hardcoded prices.",
      parameters: z.object({}),
      execute: async () => {
        const res = await client.getCatalog();
        return {
          catalogueUrl: BIQ_BASE_URL,
          partnerPage: BIQ_PARTNER_PAGE,
          ...res,
        };
      },
    }),

    checkPartnerAttribution: tool({
      description:
        "Free call ($0.00). Verifies that the Listing Partner tag (default: breakpoint) is recognized by Blockchain IQ without spending USDC.",
      parameters: z.object({}),
      execute: async () => client.verifyPartnerTag(),
    }),

    quoteX402Endpoint: tool({
      description:
        "Free dry-run ($0.00). Probes any Blockchain IQ x402 endpoint without signing a payment, decodes the live HTTP 402 USDC price, and checks whether it passes the wallet's Financial Firewall and remaining session budget.",
      parameters: z.object({
        endpointPath: z
          .string()
          .min(1)
          .describe("Relative path under /api/x402/v1, such as '/brief' or '/event-risk'."),
      }),
      execute: async ({ endpointPath }) => client.quote(endpointPath),
    }),

    getSpendAuditReport: tool({
      description:
        "Free call ($0.00). Returns the agent's real-time Financial Firewall & SHA-256 Audit Ledger report: total USDC spent, USDC saved by Anti-Burn Cache, remaining budget, blocked threats, BaseScan tx receipts, and cryptographic integrity proof.",
      parameters: z.object({}),
      execute: async () => client.getAuditReport(),
    }),

    getMarketBrief: tool({
      description:
        "Paid x402 call (USDC on Base, Anti-Burn cached). Fetches Blockchain IQ's parameter-free crypto market brief covering BTC, ETH, SOL, XRP moves, macro catalysts, and risk flags.",
      parameters: z.object({
        forceRefresh: z
          .boolean()
          .optional()
          .describe("Set true to bypass the Anti-Burn TTL cache and pay for a fresh response."),
      }),
      execute: async (args) => client.getPaid("/brief", { forceRefresh: args?.forceRefresh }),
    }),

    getEventRisk: tool({
      description:
        "Paid x402 call (USDC on Base, Anti-Burn cached). Fetches upcoming 7-day macro, central bank, and regulatory event risks impacting crypto markets.",
      parameters: z.object({
        forceRefresh: z
          .boolean()
          .optional()
          .describe("Set true to bypass the Anti-Burn TTL cache and pay for a fresh response."),
      }),
      execute: async (args) => client.getPaid("/event-risk", { forceRefresh: args?.forceRefresh }),
    }),

    callX402Endpoint: tool({
      description:
        "Paid x402 call (USDC on Base, Anti-Burn cached). Calls any endpoint listed in Blockchain IQ's live /api/x402/v1 catalogue. Protected by hardened SSRF, asset-pinning, price-spike, and session-budget firewalls.",
      parameters: z.object({
        endpointPath: z
          .string()
          .min(1)
          .describe("Relative path under /api/x402/v1, such as '/brief' or '/event-risk'."),
        forceRefresh: z
          .boolean()
          .optional()
          .describe("Set true to bypass the Anti-Burn TTL cache and pay for a fresh response."),
      }),
      execute: async ({ endpointPath, forceRefresh }) =>
        client.getPaid(endpointPath, { forceRefresh }),
    }),
  };
}
