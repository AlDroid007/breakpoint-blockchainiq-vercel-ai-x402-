import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

export type LedgerEventType =
  | "paid_call"
  | "cache_hit"
  | "free_call"
  | "quote"
  | "blocked_ssrf"
  | "blocked_spend_cap"
  | "blocked_price_spike"
  | "blocked_asset"
  | "blocked_recipient"
  | "blocked_loop"
  | "prompt_injection_warning";

export interface AuditLedgerEntry {
  seq: number;
  timestamp: string;
  event: LedgerEventType;
  url: string;
  partnerTag: string;
  amountUsd: number;
  savedUsd: number;
  status?: number;
  txHash?: string | null;
  basescanUrl?: string | null;
  payTo?: string | null;
  asset?: string | null;
  reason?: string;
  prevHash: string;
  entryHash: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  headHash: string;
  reason?: string;
}

export const GENESIS_HASH = "0".repeat(64);

function canonicalPayload(entry: Omit<AuditLedgerEntry, "entryHash">): string {
  return JSON.stringify({
    seq: entry.seq,
    timestamp: entry.timestamp,
    event: entry.event,
    url: entry.url,
    partnerTag: entry.partnerTag,
    amountUsd: entry.amountUsd,
    savedUsd: entry.savedUsd,
    status: entry.status ?? null,
    txHash: entry.txHash ?? null,
    basescanUrl: entry.basescanUrl ?? null,
    payTo: entry.payTo ?? null,
    asset: entry.asset ?? null,
    reason: entry.reason ?? null,
    prevHash: entry.prevHash,
  });
}

export function computeLedgerEntryHash(entry: Omit<AuditLedgerEntry, "entryHash">): string {
  return createHash("sha256").update(canonicalPayload(entry)).digest("hex");
}

/**
 * Cryptographically verifies an array of audit ledger entries.
 * Detects any edited amount, forged receipt, deleted line, or reordered record.
 */
export function verifyLedgerIntegrity(entries: readonly AuditLedgerEntry[]): LedgerVerificationResult {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const expectedSeq = i + 1;
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: entry.seq,
        headHash: expectedPrev,
        reason: `Sequence mismatch at index ${i}: expected seq ${expectedSeq}, got ${entry.seq}`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: entry.seq,
        headHash: expectedPrev,
        reason: `Broken hash chain at seq ${entry.seq}: prevHash mismatch`,
      };
    }
    const { entryHash, ...rest } = entry;
    const recomputed = computeLedgerEntryHash(rest);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: entry.seq,
        headHash: expectedPrev,
        reason: `Tampered payload detected at seq ${entry.seq}: entryHash mismatch`,
      };
    }
    expectedPrev = entryHash;
  }

  return {
    valid: true,
    totalEntries: entries.length,
    brokenAtSeq: null,
    headHash: expectedPrev,
  };
}

/**
 * Tamper-evident hash-chained audit ledger for autonomous x402 AI agent spending.
 * Optionally persists every entry to a JSONL file so spend caps & receipts survive restarts.
 */
export class AuditLedger {
  private readonly entries: AuditLedgerEntry[] = [];
  private readonly filePath: string | null;

  constructor(filePath?: string | null) {
    this.filePath = filePath && filePath.trim() ? filePath.trim() : null;
    if (this.filePath && existsSync(this.filePath)) {
      const raw = readFileSync(this.filePath, "utf8");
      const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
      for (const line of lines) {
        const parsed = JSON.parse(line) as AuditLedgerEntry;
        this.entries.push(parsed);
      }
      const check = verifyLedgerIntegrity(this.entries);
      if (!check.valid) {
        throw new Error(
          `AuditLedger integrity check failed on load (${this.filePath}): ${check.reason}`
        );
      }
    }
  }

  public record(
    data: Omit<AuditLedgerEntry, "seq" | "timestamp" | "prevHash" | "entryHash">
  ): AuditLedgerEntry {
    const prevHash =
      this.entries.length > 0 ? this.entries[this.entries.length - 1].entryHash : GENESIS_HASH;
    const base: Omit<AuditLedgerEntry, "entryHash"> = {
      seq: this.entries.length + 1,
      timestamp: new Date().toISOString(),
      ...data,
      prevHash,
    };
    const entry: AuditLedgerEntry = {
      ...base,
      entryHash: computeLedgerEntryHash(base),
    };
    this.entries.push(entry);

    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true });
      appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
    }
    return entry;
  }

  public getEntries(): readonly AuditLedgerEntry[] {
    return this.entries.map((e) => ({ ...e }));
  }

  public getTotalSpentUsd(): number {
    const sum = this.entries
      .filter((e) => e.event === "paid_call")
      .reduce((acc, e) => acc + e.amountUsd, 0);
    return Number(sum.toFixed(6));
  }

  public getTotalSavedUsd(): number {
    const sum = this.entries
      .filter((e) => e.event === "cache_hit")
      .reduce((acc, e) => acc + e.savedUsd, 0);
    return Number(sum.toFixed(6));
  }

  public getPaidCallCount(): number {
    return this.entries.filter((e) => e.event === "paid_call").length;
  }

  public getBlockedCount(): number {
    return this.entries.filter((e) => e.event.startsWith("blocked_")).length;
  }

  public verify(): LedgerVerificationResult {
    return verifyLedgerIntegrity(this.entries);
  }
}
