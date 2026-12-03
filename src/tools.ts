import { tool } from "ai";
import { z } from "zod";
import { BlockchainIQX402Client, BIQ_BASE_URL, BIQ_PARTNER_PAGE } from "./x402Client.js";

/**
 * Creates a complete set of Vercel AI SDK tools backed by Blockchain IQ's x402 API
 * with automatic USDC-on-Base payment handling, `x-biq-partner` attribution,
 * and BreakPoint QA Labs spend-loop & SSRF guardrails.
 */
export function createBlockchainIQTools(client: BlockchainIQX402Client) {
  return {
    getX402Catalog: tool({
      description:
        "Free call. Fetches the live Blockchain IQ x402 API catalogue (endpoints and current pricing) from https://www.blockchainiq.co/api/x402/v1 so the agent never relies on hardcoded prices.",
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
        "Free call. Verifies that the Listing Partner tag (default: breakpoint) is recognized by Blockchain IQ without spending USDC.",
      parameters: z.object({}),
      execute: async () => client.verifyPartnerTag(),
    }),

    getMarketBrief: tool({
      description:
        "Paid x402 call (USDC on Base). Fetches Blockchain IQ's parameter-free crypto market brief covering BTC, ETH, SOL, XRP moves, macro catalysts, and risk flags.",
      parameters: z.object({}),
      execute: async () => client.getPaid("/brief"),
    }),

    getEventRisk: tool({
      description:
        "Paid x402 call (USDC on Base). Fetches upcoming 7-day macro, central bank, and regulatory event risks impacting crypto markets.",
      parameters: z.object({}),
      execute: async () => client.getPaid("/event-risk"),
    }),

    callX402Endpoint: tool({
      description:
        "Paid x402 call (USDC on Base). Calls any endpoint listed in Blockchain IQ's live /api/x402/v1 catalogue (e.g., '/brief', '/event-risk'). Protected by SSRF and spend-cap guardrails.",
      parameters: z.object({
        endpointPath: z
          .string()
          .min(1)
          .describe("Relative path under /api/x402/v1, such as '/brief' or '/event-risk'."),
      }),
      execute: async ({ endpointPath }) => client.getPaid(endpointPath),
    }),
  };
}
