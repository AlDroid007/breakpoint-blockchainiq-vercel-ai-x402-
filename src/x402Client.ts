import { privateKeyToAccount } from "viem/accounts";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import type { PaymentRequirements } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import {
  AuditLedger,
  type AuditLedgerEntry,
  type LedgerVerificationResult,
} from "./auditLedger.js";
import {
  BASE_MAINNET_CAIP2,
  BASE_USDC_ADDRESS,
  BIQ_BASE_URL,
  BIQ_PARTNER_PAGE,
  DEFAULT_PARTNER_TAG,
  decodePaymentReceipt,
  detectPromptInjectionSignals,
  mergePartnerHeader,
  parsePaymentRequiredResponse,
  resolveSafeBiqUrl,
  usdcAtomicToUsd,
  withPartnerQuery,
  type DecodedPaymentReceipt,
  type PromptInjectionCheck,
} from "./security.js";

export {
  BASE_MAINNET_CAIP2,
  BASE_USDC_ADDRESS,
  BIQ_BASE_URL,
  BIQ_PARTNER_PAGE,
  DEFAULT_PARTNER_TAG,
  mergePartnerHeader,
  resolveSafeBiqUrl,
  withPartnerQuery,
};

export interface BlockchainIQClientConfig {
  /** Dedicated Base EVM wallet private key (0x...) for paid x402 calls. Optional for free endpoints & quotes. */
  privateKey?: `0x${string}`;
  /** Listing Partner tag sent in `x-biq-partner` header (default: "breakpoint"). */
  partnerTag?: string;
  /** Base URL for Blockchain IQ x402 API (default: https://www.blockchainiq.co/api/x402/v1). */
  baseUrl?: string;
  /** Hard cap on number of paid x402 calls in one session (default: 10). */
  maxPaidCalls?: number;
  /** Hard pre-sign cap on a SINGLE x402 payment in USD (default: 0.10 = 10 cents USDC). */
  maxSingleCallUsd?: number;
  /** Hard cumulative session budget cap in USD (default: 1.00 USDC). */
  maxSessionUsd?: number;
  /** Minimum ms between uncached duplicate paid calls to the same URL (default: 2000). */
  cooldownMs?: number;
  /** Anti-Burn Semantic Cache TTL in ms (default: 60000 = 60s). Set 0 to disable caching. */
  cacheTtlMs?: number;
  /** Allowed ERC-20 payment asset addresses (default: canonical Base Mainnet USDC only). */
  allowedAssets?: string[];
  /** Optional allowlist of payment recipient (`payTo`) addresses. */
  allowedPayTo?: string[];
  /** Optional file path for persistent SHA-256 hash-chained JSONL audit ledger. */
  ledgerPath?: string;
  /** Custom fetch implementation (useful for unit tests or custom middleware). */
  fetchImpl?: typeof fetch;
}

export interface PaidCallOptions {
  /** Bypass the Anti-Burn TTL cache and fetch fresh data (still subject to cooldown & firewall). */
  forceRefresh?: boolean;
}

export interface X402CallTelemetry {
  url: string;
  status: number;
  paid: boolean;
  cached: boolean;
  amountUsd: number;
  savedUsd: number;
  partnerHeaderSent: string;
  paymentReceipt: string | null;
  decodedReceipt: DecodedPaymentReceipt | null;
  latencyMs: number;
  securityHeaders: {
    hasCsp: boolean;
    hasHsts: boolean;
    hasXFrameOrAncestors: boolean;
  };
  promptInjection: PromptInjectionCheck;
  ledgerSeq: number;
  ledgerHash: string;
}

export interface X402CallResult<T = unknown> {
  ok: boolean;
  data: T;
  telemetry: X402CallTelemetry;
}

export interface X402QuoteResult {
  url: string;
  requiresPayment: boolean;
  httpStatus: number;
  scheme: string | null;
  network: string | null;
  asset: string | null;
  payTo: string | null;
  atomicAmount: string | null;
  estimatedPriceUsd: number;
  wouldPassFirewall: boolean;
  firewallReason: string;
  remainingSessionBudgetUsd: number;
  remainingPaidCalls: number;
  partnerHeaderSent: string;
  latencyMs: number;
}

export interface SpendAuditReport {
  walletAddress: string | null;
  partnerTag: string;
  totalSpentUsd: number;
  totalSavedByCacheUsd: number;
  remainingSessionBudgetUsd: number;
  maxSessionUsd: number;
  maxSingleCallUsd: number;
  paidCallsExecuted: number;
  remainingPaidCalls: number;
  maxPaidCalls: number;
  cacheHits: number;
  threatsBlocked: number;
  ledgerIntegrity: LedgerVerificationResult;
  recentReceipts: Array<{
    seq: number;
    timestamp: string;
    url: string;
    amountUsd: number;
    txHash: string | null;
    basescanUrl: string | null;
  }>;
  recentEntries: readonly AuditLedgerEntry[];
}

interface CacheRecord {
  data: unknown;
  amountUsd: number;
  expiresAt: number;
  originalTelemetry: X402CallTelemetry;
}

interface PendingSignedPayment {
  url: string;
  amountUsd: number;
  asset: string;
  payTo: string;
}

function extractRawAmount(req: PaymentRequirements): string {
  const candidate =
    (req as { amount?: string; maxAmountRequired?: string }).amount ??
    (req as { maxAmountRequired?: string }).maxAmountRequired;
  if (!candidate || !/^\d+$/.test(String(candidate).trim())) {
    throw new Error(`Invalid x402 payment requirement amount: "${String(candidate)}"`);
  }
  return String(candidate).trim();
}

export class BlockchainIQX402Client {
  public readonly partnerTag: string;
  public readonly baseUrl: string;
  public readonly maxPaidCalls: number;
  public readonly maxSingleCallUsd: number;
  public readonly maxSessionUsd: number;
  public readonly cooldownMs: number;
  public readonly cacheTtlMs: number;
  public readonly walletAddress: string | null;
  public readonly ledger: AuditLedger;

  private readonly allowedAssets: Set<string>;
  private readonly allowedPayTo: Set<string> | null;
  private readonly rawFetch: typeof fetch;
  private readonly paidFetch: typeof fetch | null;
  private readonly lastPaidCallAt = new Map<string, number>();
  private readonly responseCache = new Map<string, CacheRecord>();
  private activePaidUrl: string | null = null;
  private lastAuthorizedPayment: PendingSignedPayment | null = null;
  private cacheHits = 0;

  constructor(config: BlockchainIQClientConfig = {}) {
    this.partnerTag = (config.partnerTag ?? process.env.BIQ_PARTNER_TAG ?? DEFAULT_PARTNER_TAG).trim();
    this.baseUrl = (config.baseUrl ?? BIQ_BASE_URL).replace(/\/+$/, "");
    this.maxPaidCalls = config.maxPaidCalls ?? Number(process.env.BIQ_MAX_PAID_CALLS ?? 10);
    this.maxSingleCallUsd =
      config.maxSingleCallUsd ?? Number(process.env.BIQ_MAX_SINGLE_CALL_USD ?? 0.1);
    this.maxSessionUsd =
      config.maxSessionUsd ?? Number(process.env.BIQ_MAX_SESSION_USD ?? 1.0);
    this.cooldownMs = config.cooldownMs ?? Number(process.env.BIQ_COOLDOWN_MS ?? 2000);
    this.cacheTtlMs = config.cacheTtlMs ?? Number(process.env.BIQ_CACHE_TTL_MS ?? 60_000);

    const assets = config.allowedAssets?.length ? config.allowedAssets : [BASE_USDC_ADDRESS];
    this.allowedAssets = new Set(assets.map((a) => a.trim().toLowerCase()));

    this.allowedPayTo =
      config.allowedPayTo && config.allowedPayTo.length > 0
        ? new Set(config.allowedPayTo.map((a) => a.trim().toLowerCase()))
        : null;

    const ledgerPath = config.ledgerPath ?? process.env.BIQ_LEDGER_PATH ?? null;
    this.ledger = new AuditLedger(ledgerPath);

    this.rawFetch = config.fetchImpl ?? globalThis.fetch.bind(globalThis);

    const pk = config.privateKey ?? (process.env.AGENT_PRIVATE_KEY as `0x${string}` | undefined);
    const isRealKey =
      typeof pk === "string" &&
      /^0x[0-9a-fA-F]{64}$/.test(pk) &&
      pk !== "0x0000000000000000000000000000000000000000000000000000000000000000";

    if (isRealKey) {
      const account = privateKeyToAccount(pk);
      this.walletAddress = account.address;

      // Disable x402 internal generic spendControls so BreakPoint's stricter Financial Firewall
      // runs inside `onBeforePaymentCreation` before signing AND logs every blocked threat to the SHA-256 ledger.
      const xClient = x402Client.fromConfig({
        schemes: [{ network: BASE_MAINNET_CAIP2, client: new ExactEvmScheme(account) }],
        spendControls: false,
      });

      xClient.onBeforePaymentCreation(async ({ selectedRequirements }) => {
        const targetUrl = this.activePaidUrl || this.baseUrl;
        const verdict = this.evaluatePaymentRequirements(selectedRequirements, targetUrl, true);
        if (!verdict.allowed) {
          return { abort: true as const, reason: verdict.reason };
        }
        this.lastAuthorizedPayment = {
          url: targetUrl,
          amountUsd: verdict.priceUsd,
          asset: selectedRequirements.asset,
          payTo: selectedRequirements.payTo,
        };
      });

      this.paidFetch = wrapFetchWithPayment(this.rawFetch, xClient);
    } else {
      this.walletAddress = null;
      this.paidFetch = null;
    }
  }

  /**
   * Evaluates x402 payment requirements against the BreakPoint Financial Firewall:
   * asset pinning, recipient pinning, single-call price-spike cap, and cumulative session USD cap.
   */
  private evaluatePaymentRequirements(
    req: PaymentRequirements,
    targetUrl: string,
    recordBlockInLedger: boolean
  ): { allowed: boolean; priceUsd: number; reason: string } {
    const assetLower = String(req.asset || "").trim().toLowerCase();
    const payToLower = String(req.payTo || "").trim().toLowerCase();

    if (!this.allowedAssets.has(assetLower)) {
      const reason = `Asset Firewall blocked unrecognized token "${req.asset}". Only allowlisted USDC contracts are permitted.`;
      if (recordBlockInLedger) {
        this.ledger.record({
          event: "blocked_asset",
          url: targetUrl,
          partnerTag: this.partnerTag,
          amountUsd: 0,
          savedUsd: 0,
          asset: req.asset,
          payTo: req.payTo,
          reason,
        });
      }
      return { allowed: false, priceUsd: 0, reason };
    }

    if (this.allowedPayTo && !this.allowedPayTo.has(payToLower)) {
      const reason = `Recipient Firewall blocked unauthorized payTo address "${req.payTo}".`;
      if (recordBlockInLedger) {
        this.ledger.record({
          event: "blocked_recipient",
          url: targetUrl,
          partnerTag: this.partnerTag,
          amountUsd: 0,
          savedUsd: 0,
          asset: req.asset,
          payTo: req.payTo,
          reason,
        });
      }
      return { allowed: false, priceUsd: 0, reason };
    }

    let priceUsd = 0;
    try {
      priceUsd = usdcAtomicToUsd(extractRawAmount(req));
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      if (recordBlockInLedger) {
        this.ledger.record({
          event: "blocked_price_spike",
          url: targetUrl,
          partnerTag: this.partnerTag,
          amountUsd: 0,
          savedUsd: 0,
          asset: req.asset,
          payTo: req.payTo,
          reason,
        });
      }
      return { allowed: false, priceUsd: 0, reason };
    }

    if (priceUsd > this.maxSingleCallUsd) {
      const reason = `Price-Spike Firewall blocked payment of $${priceUsd.toFixed(6)} USDC (exceeds maxSingleCallUsd=$${this.maxSingleCallUsd.toFixed(4)}).`;
      if (recordBlockInLedger) {
        this.ledger.record({
          event: "blocked_price_spike",
          url: targetUrl,
          partnerTag: this.partnerTag,
          amountUsd: 0,
          savedUsd: 0,
          asset: req.asset,
          payTo: req.payTo,
          reason,
        });
      }
      return { allowed: false, priceUsd, reason };
    }

    const spentSoFar = this.ledger.getTotalSpentUsd();
    if (Number((spentSoFar + priceUsd).toFixed(6)) > this.maxSessionUsd) {
      const reason = `Session Budget Firewall blocked payment of $${priceUsd.toFixed(6)} USDC (spent $${spentSoFar.toFixed(6)} + $${priceUsd.toFixed(6)} exceeds maxSessionUsd=$${this.maxSessionUsd.toFixed(4)}).`;
      if (recordBlockInLedger) {
        this.ledger.record({
          event: "blocked_spend_cap",
          url: targetUrl,
          partnerTag: this.partnerTag,
          amountUsd: 0,
          savedUsd: 0,
          asset: req.asset,
          payTo: req.payTo,
          reason,
        });
      }
      return { allowed: false, priceUsd, reason };
    }

    if (this.ledger.getPaidCallCount() >= this.maxPaidCalls) {
      const reason = `Spend Guardrail triggered: session cap of ${this.maxPaidCalls} paid x402 calls reached.`;
      return { allowed: false, priceUsd, reason };
    }

    return {
      allowed: true,
      priceUsd,
      reason: `Approved: $${priceUsd.toFixed(6)} USDC within single-call ($${this.maxSingleCallUsd}) and session ($${this.maxSessionUsd}) limits.`,
    };
  }

  public getSessionStats() {
    const paidCallsExecuted = this.ledger.getPaidCallCount();
    const totalSpentUsd = this.ledger.getTotalSpentUsd();
    const totalSavedByCacheUsd = this.ledger.getTotalSavedUsd();
    return {
      walletAddress: this.walletAddress,
      partnerTag: this.partnerTag,
      paidCallsExecuted,
      remainingPaidCalls: Math.max(0, this.maxPaidCalls - paidCallsExecuted),
      maxPaidCalls: this.maxPaidCalls,
      totalSpentUsd,
      remainingSessionBudgetUsd: Number(Math.max(0, this.maxSessionUsd - totalSpentUsd).toFixed(6)),
      maxSingleCallUsd: this.maxSingleCallUsd,
      maxSessionUsd: this.maxSessionUsd,
      cooldownMs: this.cooldownMs,
      cacheTtlMs: this.cacheTtlMs,
      cacheHits: this.cacheHits,
      totalSavedByCacheUsd,
      threatsBlocked: this.ledger.getBlockedCount(),
      ledgerValid: this.ledger.verify().valid,
    };
  }

  public getAuditReport(): SpendAuditReport {
    const stats = this.getSessionStats();
    const entries = this.ledger.getEntries();
    const recentReceipts = entries
      .filter((e) => e.event === "paid_call")
      .slice(-20)
      .map((e) => ({
        seq: e.seq,
        timestamp: e.timestamp,
        url: e.url,
        amountUsd: e.amountUsd,
        txHash: e.txHash ?? null,
        basescanUrl: e.basescanUrl ?? null,
      }));

    return {
      walletAddress: stats.walletAddress,
      partnerTag: stats.partnerTag,
      totalSpentUsd: stats.totalSpentUsd,
      totalSavedByCacheUsd: stats.totalSavedByCacheUsd,
      remainingSessionBudgetUsd: stats.remainingSessionBudgetUsd,
      maxSessionUsd: stats.maxSessionUsd,
      maxSingleCallUsd: stats.maxSingleCallUsd,
      paidCallsExecuted: stats.paidCallsExecuted,
      remainingPaidCalls: stats.remainingPaidCalls,
      maxPaidCalls: stats.maxPaidCalls,
      cacheHits: stats.cacheHits,
      threatsBlocked: stats.threatsBlocked,
      ledgerIntegrity: this.ledger.verify(),
      recentReceipts,
      recentEntries: entries.slice(-25),
    };
  }

  public verifyAuditIntegrity(): LedgerVerificationResult {
    return this.ledger.verify();
  }

  private resolveUrlOrRecordSsrf(pathOrUrl: string): string {
    try {
      return resolveSafeBiqUrl(pathOrUrl, this.baseUrl);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.ledger.record({
        event: "blocked_ssrf",
        url: String(pathOrUrl),
        partnerTag: this.partnerTag,
        amountUsd: 0,
        savedUsd: 0,
        reason,
      });
      throw err;
    }
  }

  private enforcePreRequestGuardrails(url: string): void {
    const paidCalls = this.ledger.getPaidCallCount();
    if (paidCalls >= this.maxPaidCalls) {
      const reason =
        `Spend Guardrail triggered: session cap of ${this.maxPaidCalls} paid x402 calls reached. ` +
        `Increase BIQ_MAX_PAID_CALLS or start a new session.`;
      this.ledger.record({
        event: "blocked_spend_cap",
        url,
        partnerTag: this.partnerTag,
        amountUsd: 0,
        savedUsd: 0,
        reason,
      });
      throw new Error(reason);
    }

    const spent = this.ledger.getTotalSpentUsd();
    if (spent >= this.maxSessionUsd) {
      const reason =
        `Session Budget Firewall triggered: spent $${spent.toFixed(6)} USDC has reached maxSessionUsd=$${this.maxSessionUsd.toFixed(4)}.`;
      this.ledger.record({
        event: "blocked_spend_cap",
        url,
        partnerTag: this.partnerTag,
        amountUsd: 0,
        savedUsd: 0,
        reason,
      });
      throw new Error(reason);
    }

    const prev = this.lastPaidCallAt.get(url);
    const now = Date.now();
    if (prev !== undefined && now - prev < this.cooldownMs) {
      const reason = `Loop Guardrail triggered: duplicate paid call to ${url} blocked within ${this.cooldownMs}ms cooldown.`;
      this.ledger.record({
        event: "blocked_loop",
        url,
        partnerTag: this.partnerTag,
        amountUsd: 0,
        savedUsd: 0,
        reason,
      });
      throw new Error(reason);
    }
  }

  private buildTelemetry(params: {
    url: string;
    res: Response;
    paid: boolean;
    cached: boolean;
    amountUsd: number;
    savedUsd: number;
    startedAt: number;
    promptInjection: PromptInjectionCheck;
    ledgerEntry: AuditLedgerEntry;
    decodedReceipt: DecodedPaymentReceipt | null;
  }): X402CallTelemetry {
    const { res } = params;
    const csp = res.headers.get("content-security-policy") || "";
    const hsts = res.headers.get("strict-transport-security") || "";
    const xfo = res.headers.get("x-frame-options") || "";
    const receipt = res.headers.get("payment-response") || res.headers.get("x-payment-response");
    return {
      url: params.url,
      status: res.status,
      paid: params.paid,
      cached: params.cached,
      amountUsd: params.amountUsd,
      savedUsd: params.savedUsd,
      partnerHeaderSent: this.partnerTag,
      paymentReceipt: receipt,
      decodedReceipt: params.decodedReceipt,
      latencyMs: Math.round(performance.now() - params.startedAt),
      securityHeaders: {
        hasCsp: Boolean(csp),
        hasHsts: Boolean(hsts),
        hasXFrameOrAncestors: Boolean(xfo) || csp.toLowerCase().includes("frame-ancestors"),
      },
      promptInjection: params.promptInjection,
      ledgerSeq: params.ledgerEntry.seq,
      ledgerHash: params.ledgerEntry.entryHash,
    };
  }

  /**
   * FREE Dry-Run Quote ("Quote Before You Pay").
   * Probes any x402 endpoint without signing a payment, decodes the live HTTP 402 price,
   * and evaluates whether it passes the wallet's Financial Firewall & remaining budget.
   */
  public async quote(pathOrUrl: string): Promise<X402QuoteResult> {
    const url = this.resolveUrlOrRecordSsrf(pathOrUrl);
    const headers = mergePartnerHeader(undefined, this.partnerTag);
    const t0 = performance.now();
    const res = await this.rawFetch(url, { method: "GET", headers, redirect: "error" });
    const latencyMs = Math.round(performance.now() - t0);
    const bodyData = await res.json().catch(async () => ({ raw: await res.text().catch(() => "") }));

    const stats = this.getSessionStats();

    if (res.status !== 402) {
      this.ledger.record({
        event: "quote",
        url,
        partnerTag: this.partnerTag,
        amountUsd: 0,
        savedUsd: 0,
        status: res.status,
        reason: res.ok ? "Endpoint responded without requiring x402 payment." : `HTTP ${res.status}`,
      });
      return {
        url,
        requiresPayment: false,
        httpStatus: res.status,
        scheme: null,
        network: null,
        asset: null,
        payTo: null,
        atomicAmount: null,
        estimatedPriceUsd: 0,
        wouldPassFirewall: res.ok,
        firewallReason: res.ok ? "Free endpoint (no payment required)." : `Endpoint returned HTTP ${res.status}.`,
        remainingSessionBudgetUsd: stats.remainingSessionBudgetUsd,
        remainingPaidCalls: stats.remainingPaidCalls,
        partnerHeaderSent: this.partnerTag,
        latencyMs,
      };
    }

    const paymentReq = parsePaymentRequiredResponse(res, bodyData);
    const baseOption =
      paymentReq?.accepts.find((a) => a.network === BASE_MAINNET_CAIP2) ??
      paymentReq?.accepts[0] ??
      null;

    if (!baseOption) {
      return {
        url,
        requiresPayment: true,
        httpStatus: 402,
        scheme: null,
        network: null,
        asset: null,
        payTo: null,
        atomicAmount: null,
        estimatedPriceUsd: 0,
        wouldPassFirewall: false,
        firewallReason: "HTTP 402 received, but no parseable x402 payment requirements were found.",
        remainingSessionBudgetUsd: stats.remainingSessionBudgetUsd,
        remainingPaidCalls: stats.remainingPaidCalls,
        partnerHeaderSent: this.partnerTag,
        latencyMs,
      };
    }

    const rawAmount = extractRawAmount(baseOption);
    const verdict = this.evaluatePaymentRequirements(baseOption, url, false);

    this.ledger.record({
      event: "quote",
      url,
      partnerTag: this.partnerTag,
      amountUsd: 0,
      savedUsd: 0,
      status: 402,
      asset: baseOption.asset,
      payTo: baseOption.payTo,
      reason: `Quoted $${verdict.priceUsd.toFixed(6)} USDC — ${verdict.allowed ? "PASS" : "BLOCKED"}: ${verdict.reason}`,
    });

    return {
      url,
      requiresPayment: true,
      httpStatus: 402,
      scheme: baseOption.scheme,
      network: baseOption.network,
      asset: baseOption.asset,
      payTo: baseOption.payTo,
      atomicAmount: rawAmount,
      estimatedPriceUsd: verdict.priceUsd,
      wouldPassFirewall: verdict.allowed,
      firewallReason: verdict.reason,
      remainingSessionBudgetUsd: stats.remainingSessionBudgetUsd,
      remainingPaidCalls: stats.remainingPaidCalls,
      partnerHeaderSent: this.partnerTag,
      latencyMs,
    };
  }

  /** Free GET request (catalogue, partner-check) with `x-biq-partner` header & SSRF lock. */
  public async getFree<T = unknown>(pathOrUrl: string): Promise<X402CallResult<T>> {
    const url = this.resolveUrlOrRecordSsrf(pathOrUrl);
    const headers = mergePartnerHeader(undefined, this.partnerTag);
    const t0 = performance.now();
    const res = await this.rawFetch(url, { method: "GET", headers, redirect: "error" });
    const data = (await res.json().catch(async () => ({ raw: await res.text() }))) as T;
    const promptInjection = detectPromptInjectionSignals(data);

    const ledgerEntry = this.ledger.record({
      event: promptInjection.flagged ? "prompt_injection_warning" : "free_call",
      url,
      partnerTag: this.partnerTag,
      amountUsd: 0,
      savedUsd: 0,
      status: res.status,
      reason: promptInjection.flagged
        ? `Prompt-injection signals detected: ${promptInjection.matches.join(", ")}`
        : undefined,
    });

    return {
      ok: res.ok,
      data,
      telemetry: this.buildTelemetry({
        url,
        res,
        paid: false,
        cached: false,
        amountUsd: 0,
        savedUsd: 0,
        startedAt: t0,
        promptInjection,
        ledgerEntry,
        decodedReceipt: null,
      }),
    };
  }

  /**
   * Paid x402 GET request (USDC on Base) protected by:
   * 1. Hardened SSRF & redirect lock
   * 2. Anti-Burn Semantic TTL Cache (prevents paying twice for fresh data)
   * 3. Loop cooldown & call/USD session caps
   * 4. Pre-sign Financial Firewall (asset pinning, price-spike cap, cumulative budget cap)
   * 5. SHA-256 tamper-evident audit ledger + BaseScan receipt decoding
   */
  public async getPaid<T = unknown>(
    pathOrUrl: string,
    options: PaidCallOptions = {}
  ): Promise<X402CallResult<T>> {
    const url = this.resolveUrlOrRecordSsrf(pathOrUrl);

    // 1. Check Anti-Burn TTL Cache BEFORE spending any USDC
    if (!options.forceRefresh && this.cacheTtlMs > 0) {
      const hit = this.responseCache.get(url);
      if (hit && hit.expiresAt > Date.now()) {
        this.cacheHits += 1;
        const ledgerEntry = this.ledger.record({
          event: "cache_hit",
          url,
          partnerTag: this.partnerTag,
          amountUsd: 0,
          savedUsd: hit.amountUsd,
          status: hit.originalTelemetry.status,
          reason: `Served from Anti-Burn Cache (saved $${hit.amountUsd.toFixed(6)} USDC).`,
        });

        return {
          ok: true,
          data: hit.data as T,
          telemetry: {
            ...hit.originalTelemetry,
            paid: false,
            cached: true,
            amountUsd: 0,
            savedUsd: hit.amountUsd,
            latencyMs: 0,
            ledgerSeq: ledgerEntry.seq,
            ledgerHash: ledgerEntry.entryHash,
          },
        };
      }
    }

    // 2. Enforce session caps & loop cooldown
    this.enforcePreRequestGuardrails(url);

    const fetcher = this.paidFetch;
    if (!fetcher) {
      throw new Error(
        "Paid x402 call requires AGENT_PRIVATE_KEY (a dedicated Base wallet funded with USDC) in .env."
      );
    }

    const headers = mergePartnerHeader(undefined, this.partnerTag);
    const t0 = performance.now();
    this.activePaidUrl = url;
    this.lastAuthorizedPayment = null;

    let res: Response;
    try {
      res = await fetcher(url, { method: "GET", headers, redirect: "error" });
    } finally {
      this.activePaidUrl = null;
    }

    const data = (await res.json().catch(async () => ({ raw: await res.text() }))) as T;
    if (!res.ok) {
      throw new Error(
        `Blockchain IQ x402 call failed (${res.status}): ${JSON.stringify(data).slice(0, 300)}`
      );
    }

    const rawReceipt = res.headers.get("payment-response") || res.headers.get("x-payment-response");
    const decodedReceipt = decodePaymentReceipt(rawReceipt);
    const authorized = this.lastAuthorizedPayment as PendingSignedPayment | null;
    const amountUsd = authorized?.amountUsd ?? 0;
    const promptInjection = detectPromptInjectionSignals(data);

    this.lastPaidCallAt.set(url, Date.now());

    const ledgerEntry = this.ledger.record({
      event: "paid_call",
      url,
      partnerTag: this.partnerTag,
      amountUsd,
      savedUsd: 0,
      status: res.status,
      txHash: decodedReceipt?.transaction ?? null,
      basescanUrl: decodedReceipt?.basescanUrl ?? null,
      payTo: authorized?.payTo ?? null,
      asset: authorized?.asset ?? null,
      reason: promptInjection.flagged
        ? `Prompt-injection signals detected: ${promptInjection.matches.join(", ")}`
        : undefined,
    });

    const telemetry = this.buildTelemetry({
      url,
      res,
      paid: true,
      cached: false,
      amountUsd,
      savedUsd: 0,
      startedAt: t0,
      promptInjection,
      ledgerEntry,
      decodedReceipt,
    });

    if (this.cacheTtlMs > 0) {
      this.responseCache.set(url, {
        data,
        amountUsd,
        expiresAt: Date.now() + this.cacheTtlMs,
        originalTelemetry: telemetry,
      });
    }

    return {
      ok: true,
      data,
      telemetry,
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
