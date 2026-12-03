# BreakPoint QA Labs × Blockchain IQ — Vercel AI SDK x402 Financial Firewall (`v2.0`)

**Don't hand an autonomous AI agent a raw wallet.**

This is the first production **Vercel AI SDK** toolkit for **Blockchain IQ's x402 API** (USDC on Base) engineered with a **Pre-Sign Financial Firewall**, **Free Dry-Run Quoting**, **Anti-Burn Semantic Cache**, **Tamper-Evident SHA-256 Audit Ledger**, and a **Zero-Cost Local Red-Team Simulator**.

- **Partner Page:** https://breakpoint.blockchainiq.co
- **Live x402 API Catalogue (always dynamic, zero hardcoded prices):** https://www.blockchainiq.co/api/x402/v1
- **Built by:** [BreakPoint QA Labs](https://t.me/breakpointqalab) (`@breakpointqalab` • `breakpoint.qa.labs@gmail.com`)

---

## Why Developers Choose This Over a Bare `@x402/fetch` Wrapper

Giving an LLM a bare `wrapFetchWithPayment` tool in production exposes your wallet to **price-spike attacks, infinite retry loops, duplicate-call burn, SSRF redirects, rogue ERC-20 requests, and untraceable spend**.

| Capability | Bare x402 Wrapper | BreakPoint x402 Financial Firewall `v2.0` |
|---|---|---|
| **Pre-Sign Price-Spike Firewall** | Signs whatever `402` demands | Hooks `onBeforePaymentCreation` — aborts **before EIP-3009 signing** if price exceeds `maxSingleCallUsd` or `maxSessionUsd` |
| **Asset & Recipient Pinning** | Accepts arbitrary token contracts | Pins canonical **Base Mainnet USDC** (`0x833589...`) + optional `allowedPayTo` allowlist |
| **Quote Before You Pay (`$0.00`)** | Blindly pays first | Free `quoteX402Endpoint` tool decodes live HTTP `402` cost & firewall verdict before spending a cent |
| **Anti-Burn Semantic TTL Cache** | Pays twice if LLM repeats a tool call | Instant `0ms` cached hits within TTL — tracks exact **USDC saved (`totalSavedByCacheUsd`)** |
| **SHA-256 Tamper-Evident Audit Ledger** | Console logs only | Hash-chained JSONL ledger (`verifyLedgerIntegrity`) + decoded **BaseScan tx links** |
| **Hardened SSRF + Redirect + Injection** | Basic string checks | Blocks foreign hosts, sibling-prefix escapes (`/api/x402/v1-evil`), credentials, non-HTTPS, HTTP redirects, and flags indirect prompt-injection payloads |
| **Built-In Red-Team Simulator (`$0.00`)** | None | `npm run redteam` proves all 7 defenses locally in <1s with zero funds or API keys |

---

## Architecture: How Every Paid Call Is Protected

```text
LLM Tool Call (Vercel AI SDK)
  │
  ├─► 1. Hardened SSRF & Redirect Lock (HTTPS + strict /api/x402/v1/* boundary)
  ├─► 2. Anti-Burn TTL Cache ──► HIT? Return in 0ms ($0.00 spent, log USDC saved)
  ├─► 3. Session Call Cap + Cooldown Loop Guardrail
  ├─► 4. HTTP 402 Challenge ──► Pre-Sign Financial Firewall (onBeforePaymentCreation):
  │        • Asset Pinning (Base USDC only)
  │        • Recipient Pinning (optional allowlist)
  │        • Single-Call Price-Spike Cap (BIQ_MAX_SINGLE_CALL_USD)
  │        • Cumulative Session USD Cap (BIQ_MAX_SESSION_USD)
  │        └─► VIOLATION? Abort BEFORE EIP-3009 signature + record threat in SHA-256 Ledger
  ├─► 5. Live Partner Attribution (`x-biq-partner: breakpoint`) + EIP-3009 Sign & Settle
  └─► 6. Telemetry + BaseScan Receipt Decoder + Prompt-Injection Scan + SHA-256 Ledger Append
```

---

## 30-Second Verification (Zero Wallet, Zero API Key)

### 1. Clone, Install & Build

```bash
git clone https://github.com/AlDroid007/breakpoint-blockchainiq-vercel-ai-x402-.git
cd breakpoint-blockchainiq-vercel-ai-x402-
npm install
npm run build
```

### 2. Run the Built-In x402 Red-Team Self-Audit (`$0.00`)

Fires **7 live attack & defense scenarios** through the real `@x402/fetch` + `@x402/evm` EIP-3009 pipeline locally with zero real USDC:

```bash
npm run redteam
```

Expected output:

```text
=================================================================================
  BreakPoint QA Labs — x402 Financial Firewall Red-Team Self-Audit (Zero-Cost)
=================================================================================
 [PASS] #1 Free Dry-Run Quote (Quote Before You Pay)
        -> Quoted $0.0100 USDC ($0.00 spent) -> firewall=true
 [PASS] #2 Live x402 Handshake (402 -> EIP-3009 Sign -> 200)
        -> Paid $0.0100 | BaseScan: https://basescan.org/tx/0xaaaaaaaaaaaaaaaa...
 [PASS] #3 Anti-Burn TTL Cache (Duplicate Agent Query)
        -> Served in 0ms | Paid $0.00 | Saved $0.0100 USDC
 [PASS] #4 Price-Spike Attack ($5.00 demanded vs $0.10 cap)
        -> Aborted BEFORE EIP-3009 signing ($0.00 lost)
 [PASS] #5 Rogue Asset Attack (Non-USDC token requested)
        -> Blocked unrecognized ERC-20 before signing
 [PASS] #6 SSRF + Sibling-Prefix Bypass (/api/x402/v1-evil)
        -> Blocked foreign host & sibling-path escape
 [PASS] #7 Loop Cooldown + Injection Flag + SHA-256 Ledger
        -> Loop blocked | Injection flagged (2) | Ledger valid & tamper-proof
---------------------------------------------------------------------------------
  Summary: 7/7 PASSED | Spent: $0.0200 | Saved by Cache: $0.0100 | Threats Blocked: 5
=================================================================================
```

### 3. Run Automated Tests & Live Free Pre-Flight Check

```bash
npm test       # Full unit + x402 v2 handshake + tamper-detection suite
npm run check  # Live free connectivity, partner tag check & live /brief quote ($0.00)
```

### 4. Execute a Live Paid x402 Call (USDC on Base)

Copy `.env.example` to `.env` and add a **dedicated agent wallet private key** funded with a small amount of USDC on Base (`eip155:8453`):

```bash
cp .env.example .env
# Edit .env and set AGENT_PRIVATE_KEY=0x...
# Optional: set OPENAI_API_KEY=sk-... to run the full Vercel AI SDK generateText() agent loop
npm run demo
```

---

## Drop-In Usage in Your Vercel AI SDK Project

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
  maxPaidCalls: 10,
  maxSingleCallUsd: 0.1,        // Abort any single call above $0.10 BEFORE signing
  maxSessionUsd: 1.0,           // Hard cumulative session cap ($1.00 USDC)
  cooldownMs: 2000,             // Block rapid uncached duplicate loops
  cacheTtlMs: 60_000,           // Anti-Burn Cache: 60s TTL saves duplicate spend
  ledgerPath: "./.x402-audit.jsonl", // Optional persistent SHA-256 hash-chained audit log
});

const tools = createBlockchainIQTools(client);

const { text } = await generateText({
  model: openai("gpt-4o-mini"),
  tools,
  maxSteps: 5,
  prompt:
    "Quote /brief first, fetch the crypto market brief and 7-day event risk, then report total USDC spent from the audit ledger.",
});

console.log(text);
console.log("Audit integrity:", client.verifyAuditIntegrity());
```

---

## Included Vercel AI SDK Tools (7 Total)

| Tool Name | Cost | Endpoint / Scope | Purpose |
|---|---|---|---|
| `getX402Catalog` | **Free** | `/api/x402/v1` | Dynamically fetches live endpoints & current pricing (zero hardcoded prices) |
| `checkPartnerAttribution` | **Free** | `/api/x402/v1/partner-check?partner=breakpoint` | Verifies partner tag recognition without paying |
| `quoteX402Endpoint` | **Free** | Any `/api/x402/v1/*` | Dry-run probes live HTTP `402` price & checks Financial Firewall approval before spending |
| `getSpendAuditReport` | **Free** | Local SHA-256 Ledger | Returns USDC spent, USDC saved by cache, blocked threats, BaseScan tx links & chain proof |
| `getMarketBrief` | Paid (x402, cached) | `/api/x402/v1/brief` | Parameter-free BTC/ETH/SOL/XRP brief & risk flags |
| `getEventRisk` | Paid (x402, cached) | `/api/x402/v1/event-risk` | 7-day macro, central bank & regulatory event risks |
| `callX402Endpoint` | Paid (x402, cached) | `/api/x402/v1/*` | Generic SSRF-locked, Firewall-protected caller for any catalogue endpoint |

---

## License

MIT — © 2026 BreakPoint QA Labs
