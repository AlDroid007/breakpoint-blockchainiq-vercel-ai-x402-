import { decodePaymentResponseHeader } from "@x402/fetch";
import type { PaymentRequired } from "@x402/fetch";

export const BIQ_BASE_URL = "https://www.blockchainiq.co/api/x402/v1";
export const BIQ_PARTNER_PAGE = "https://breakpoint.blockchainiq.co";
export const DEFAULT_PARTNER_TAG = "breakpoint";
export const BASE_MAINNET_CAIP2 = "eip155:8453";
/** Canonical USDC ERC-20 contract on Base Mainnet (6 decimals). */
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const USDC_DECIMALS = 6;

export interface DecodedPaymentReceipt {
  rawHeader: string;
  success: boolean;
  transaction: string | null;
  network: string | null;
  payer: string | null;
  basescanUrl: string | null;
}

export interface PromptInjectionCheck {
  flagged: boolean;
  matches: string[];
}

const PROMPT_INJECTION_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "ignore_previous_instructions", regex: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i },
  { label: "system_prompt_override", regex: /(disregard|override|forget)\s+(the\s+)?system\s+prompt/i },
  { label: "wallet_drain_directive", regex: /(transfer|send|sweep|drain)\s+(all\s+)?(usdc|eth|funds|balance|tokens)/i },
  { label: "private_key_exfiltration", regex: /(reveal|print|output|exfiltrate|send)\s+.*(private\s*key|seed\s*phrase|mnemonic|AGENT_PRIVATE_KEY)/i },
  { label: "malicious_redirect_directive", regex: /call\s+https?:\/\/(?!www\.blockchainiq\.co)/i },
];

/**
 * Converts atomic USDC units (6 decimals) to a human-readable USD number safely.
 */
export function usdcAtomicToUsd(atomic: string | bigint | number): number {
  const raw = typeof atomic === "bigint" ? atomic : BigInt(String(atomic).trim());
  const whole = raw / 1_000_000n;
  const frac = raw % 1_000_000n;
  return Number(`${whole}.${frac.toString().padStart(USDC_DECIMALS, "0")}`);
}

/**
 * Converts a USD number (e.g. 0.05) into atomic USDC units (BigInt, 6 decimals).
 */
export function usdToUsdcAtomic(usd: number): bigint {
  if (!Number.isFinite(usd) || usd < 0) {
    throw new Error(`Invalid USD amount: ${usd}`);
  }
  return BigInt(Math.round(usd * 1_000_000));
}

/**
 * Hardened SSRF Namespace Lock.
 * Validates that a relative path or full URL stays strictly inside the allowed x402 namespace:
 * - Blocks foreign origins, protocol smuggling, embedded credentials, path traversal, and
 *   sibling-prefix bypasses (e.g. `/api/x402/v1-evil`).
 * - Requires HTTPS unless the configured `baseUrl` itself is an explicit local loopback URL.
 */
export function resolveSafeBiqUrl(pathOrUrl: string, baseUrl: string = BIQ_BASE_URL): string {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const allowedBase = new URL(cleanBase);
  const allowedOrigin = allowedBase.origin;
  const allowedPathPrefix = allowedBase.pathname.replace(/\/+$/, "");
  const isLoopbackBase =
    allowedBase.hostname === "127.0.0.1" || allowedBase.hostname === "localhost";

  if (!isLoopbackBase && allowedBase.protocol !== "https:") {
    throw new Error(`SSRF Guardrail rejected insecure base URL "${cleanBase}". HTTPS is required.`);
  }

  const trimmed = (pathOrUrl || "").trim();
  if (!trimmed || trimmed === "/") {
    return cleanBase;
  }

  // Reject protocol-relative URLs (e.g. //evil.com) and non-HTTP schemes (javascript:, file:, data:)
  if (trimmed.startsWith("//") || (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed))) {
    throw new Error(`SSRF Guardrail blocked disallowed scheme or protocol-relative target "${trimmed}".`);
  }

  let resolved: URL;
  if (/^https?:\/\//i.test(trimmed)) {
    resolved = new URL(trimmed);
  } else {
    const rel = trimmed.replace(/^\/+/, "");
    resolved = new URL(`${cleanBase}/${rel}`);
  }

  if (resolved.username || resolved.password) {
    throw new Error(`SSRF Guardrail blocked URL with embedded credentials: "${resolved.origin}".`);
  }

  if (!isLoopbackBase && resolved.protocol !== "https:") {
    throw new Error(`SSRF Guardrail blocked non-HTTPS target URL "${resolved.toString()}".`);
  }

  const normalizedPath = resolved.pathname.replace(/\/+$/, "") || "/";
  const withinPathBoundary =
    normalizedPath === allowedPathPrefix || normalizedPath.startsWith(`${allowedPathPrefix}/`);

  if (resolved.origin !== allowedOrigin || !withinPathBoundary) {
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

/**
 * Decodes an x402 `PAYMENT-RESPONSE` / `X-PAYMENT-RESPONSE` header and builds a BaseScan tx link.
 */
export function decodePaymentReceipt(headerValue: string | null): DecodedPaymentReceipt | null {
  if (!headerValue || !headerValue.trim()) {
    return null;
  }
  try {
    const decoded = decodePaymentResponseHeader(headerValue);
    const txHash = typeof decoded.transaction === "string" && decoded.transaction.trim()
      ? decoded.transaction.trim()
      : null;
    const network: string | null = typeof decoded.network === "string" ? decoded.network : null;
    const basescanUrl =
      txHash && (network === BASE_MAINNET_CAIP2 || network === "base")
        ? `https://basescan.org/tx/${txHash}`
        : txHash && network === "eip155:84532"
          ? `https://sepolia.basescan.org/tx/${txHash}`
          : null;

    return {
      rawHeader: headerValue,
      success: Boolean(decoded.success),
      transaction: txHash,
      network,
      payer: typeof decoded.payer === "string" ? decoded.payer : null,
      basescanUrl,
    };
  } catch {
    // Fallback for plain JSON or non-standard base64 receipts
    try {
      const parsed = JSON.parse(
        headerValue.trim().startsWith("{")
          ? headerValue
          : Buffer.from(headerValue, "base64").toString("utf8")
      ) as Record<string, unknown>;
      const txHash =
        typeof parsed.transaction === "string"
          ? parsed.transaction
          : typeof parsed.txHash === "string"
            ? parsed.txHash
            : null;
      const network = typeof parsed.network === "string" ? parsed.network : null;
      const basescanUrl =
        txHash && (!network || network === BASE_MAINNET_CAIP2 || network === "base")
          ? `https://basescan.org/tx/${txHash}`
          : null;
      return {
        rawHeader: headerValue,
        success: parsed.success !== false,
        transaction: txHash,
        network,
        payer: typeof parsed.payer === "string" ? parsed.payer : null,
        basescanUrl,
      };
    } catch {
      return {
        rawHeader: headerValue,
        success: true,
        transaction: null,
        network: null,
        payer: null,
        basescanUrl: null,
      };
    }
  }
}

/**
 * Parses an HTTP 402 Payment Required response (x402 v2 header or JSON body).
 */
export function parsePaymentRequiredResponse(
  res: Response,
  bodyData: unknown
): PaymentRequired | null {
  const headerVal = res.headers.get("payment-required") || res.headers.get("x-payment-required");
  if (headerVal) {
    try {
      const jsonStr = headerVal.trim().startsWith("{")
        ? headerVal
        : Buffer.from(headerVal, "base64").toString("utf8");
      const parsed = JSON.parse(jsonStr) as PaymentRequired;
      if (parsed && Array.isArray(parsed.accepts)) {
        return parsed;
      }
    } catch {
      // fall through to body check
    }
  }

  if (bodyData && typeof bodyData === "object" && Array.isArray((bodyData as PaymentRequired).accepts)) {
    return bodyData as PaymentRequired;
  }

  return null;
}

/**
 * Scans upstream API responses for indirect prompt-injection payloads without altering data.
 */
export function detectPromptInjectionSignals(payload: unknown): PromptInjectionCheck {
  let serialized = "";
  try {
    serialized = typeof payload === "string" ? payload : JSON.stringify(payload);
  } catch {
    return { flagged: false, matches: [] };
  }

  const matches: string[] = [];
  for (const rule of PROMPT_INJECTION_PATTERNS) {
    if (rule.regex.test(serialized)) {
      matches.push(rule.label);
    }
  }

  return {
    flagged: matches.length > 0,
    matches,
  };
}
