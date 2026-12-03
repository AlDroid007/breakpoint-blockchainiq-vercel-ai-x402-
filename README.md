# BreakPoint QA Labs × Blockchain IQ — Vercel AI SDK x402 Integration

Production-ready **Vercel AI SDK** toolset for paying and querying **Blockchain IQ's x402 API** (USDC on Base) autonomously — engineered with **BreakPoint QA Labs** spend-loop, cooldown, and SSRF guardrails.

- **Partner Page:** https://breakpoint.blockchainiq.co
- **Full x402 API Catalogue (live endpoints & pricing):** https://www.blockchainiq.co/api/x402/v1
- **Built by:** [BreakPoint QA Labs](https://t.me/breakpointqalab) (`@breakpointqalab` • `breakpoint.qa.labs@gmail.com`)

---

## Why This Integration Stands Out

Autonomous AI agents paying per HTTP call over **x402** need more than a bare `fetch` wrapper. This package pairs the official `@x402/fetch` + `@x402/evm` Base payment flow with production QA guardrails:

1. **Zero Hardcoded Prices:** Includes `getX402Catalog` so agents dynamically discover endpoints from `https://www.blockchainiq.co/api/x402/v1`.
2. **Spend & Loop Guardrails:** Enforces hard per-session paid call caps (`BIQ_MAX_PAID_CALLS`) and duplicate-call cooldowns (`BIQ_COOLDOWN_MS`) to protect agent wallets from prompt-injection drain loops.
3. **SSRF Namespace Lock:** `callX402Endpoint` strictly restricts agent-supplied paths to `https://www.blockchainiq.co/api/x402/v1/*`.
4. **Live Partner Attribution:** Automatically attaches `x-biq-partner: breakpoint` (configurable via `BIQ_PARTNER_TAG`) without changing the x402 payment flow.
5. **Response & Security Telemetry:** Every tool call returns HTTP status, latency, `PAYMENT-RESPONSE` receipt header, and live CSP/HSTS/X-Frame-Options status.

---

## Quickstart (Clean-Room Verification)

### 1. Clone & Install

```bash
git clone https://github.com/AlDroid007/breakpoint-blockchainiq-vercel-ai-x402-.git
cd breakpoint-blockchainiq-vercel-ai-x402-
npm install
```

### 2. Free Pre-Flight Check (No Wallet or API Key Needed)

Verifies live connectivity to the Blockchain IQ x402 catalogue and confirms partner tag recognition (`"recognized": true`):

```bash
npm run check
```

### 3. Build & Run Automated Tests

```bash
npm run build
npm test
```

### 4. Execute a Live Paid x402 Call (USDC on Base)

Copy `.env.example` to `.env` and add a **dedicated agent wallet private key** funded with a small amount of USDC on Base (`eip155:8453`):

```bash
cp .env.example .env
# Edit .env and set AGENT_PRIVATE_KEY=0x...
# Optional: set OPENAI_API_KEY=sk-... to run the full Vercel AI SDK generateText() agent loop
npm run demo
```

- **Without `OPENAI_API_KEY`:** executes the Vercel AI SDK `getMarketBrief` tool directly against `https://www.blockchainiq.co/api/x402/v1/brief`, performs the live x402 USDC-on-Base payment, and prints the JSON response + payment receipt + security telemetry.
- **With `OPENAI_API_KEY`:** runs a full Vercel AI SDK `generateText({ model, tools, maxSteps: 4 })` agent that autonomously chooses and pays for Blockchain IQ x402 tools.

---

## Using in Your Own Vercel AI SDK Project

```ts
import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";
import {
  createBlockchainIQClient,
  createBlockchainIQTools,
} from "breakpoint-blockchainiq-vercel-ai-x402";

const client = createBlockchainIQClient({
  privateKey: process.env.AGENT_PRIVATE_KEY as `0x${string}`,
  partnerTag: "breakpoint",
  maxPaidCalls: 5,
  cooldownMs: 2000,
});

const tools = createBlockchainIQTools(client);

const { text } = await generateText({
  model: openai("gpt-4o-mini"),
  tools,
  maxSteps: 4,
  prompt: "Check today's crypto market brief and 7-day event risk.",
});

console.log(text);
```

## Included Vercel AI SDK Tools

| Tool Name | Cost | Endpoint | Purpose |
|---|---|---|---|
| `getX402Catalog` | Free | `/api/x402/v1` | Dynamically fetches live endpoints & current pricing |
| `checkPartnerAttribution` | Free | `/api/x402/v1/partner-check?partner=breakpoint` | Verifies partner tag recognition without paying |
| `getMarketBrief` | Paid (x402) | `/api/x402/v1/brief` | Parameter-free BTC/ETH/SOL/XRP brief & risk flags |
| `getEventRisk` | Paid (x402) | `/api/x402/v1/event-risk` | 7-day macro, central bank & regulatory event risks |
| `callX402Endpoint` | Paid (x402) | `/api/x402/v1/*` | Generic SSRF-protected caller for any catalogue endpoint |

---

## License

MIT — © 2026 BreakPoint QA Labs
