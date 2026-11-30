/**
 * Commercial Client for api.answerr.me (Layer A/B Remote Decision Engine)
 *
 * Keeps ZERO proprietary WERR boundary math inside the public MIT extension.
 * All procedural boundary evaluations execute server-side on api.answerr.me
 * (or a self-hosted enterprise answerr endpoint via ANSWERR_API_URL).
 */
import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";

export interface AuditReceipt {
  readonly receiptSha256: string;
  readonly engineSource: "api.answerr.me" | "local_fail_closed_fallback";
  readonly governedBy: string;
  readonly policySeal: string | null;
  readonly verdict: string;
  readonly score: number;
  readonly latencyMs: number;
  readonly timestampUtc: string;
}

export interface AnswerrDecideResult {
  readonly ok: boolean;
  readonly verdict: "ALLOW" | "DENY" | "REVIEW";
  readonly decision: boolean;
  readonly governedBy: string;
  readonly policySeal: string | null;
  readonly serverLatencyMs: number;
  readonly totalLatencyMs: number;
  readonly rateTier: string;
}

export interface AnswerrClientConfig {
  readonly apiUrl: string;
  readonly apiKey?: string;
  readonly timeoutMs?: number;
  readonly offlineMode?: boolean;
}

export function resolveAnswerrConfig(overrides?: Partial<AnswerrClientConfig>): AnswerrClientConfig {
  return {
    apiUrl: (overrides?.apiUrl || process.env.ANSWERR_API_URL || "https://api.answerr.me").replace(/\/+$/, ""),
    apiKey: overrides?.apiKey || process.env.ANSWERR_API_KEY || process.env.WERR_API_KEY || undefined,
    timeoutMs: overrides?.timeoutMs ?? Number(process.env.ANSWERR_TIMEOUT_MS || 3500),
    offlineMode: overrides?.offlineMode ?? process.env.ANSWERR_OFFLINE === "1",
  };
}

/**
 * Calls POST /v1/decide on api.answerr.me.
 * Supports free anonymous tier and commercial API keys (X-API-Key / Bearer).
 */
export async function callAnswerrDecide(
  state: Record<string, unknown>,
  policy?: Record<string, unknown>,
  overrides?: Partial<AnswerrClientConfig>
): Promise<AnswerrDecideResult> {
  const cfg = resolveAnswerrConfig(overrides);
  const t0 = performance.now();

  if (cfg.offlineMode) {
    return {
      ok: false,
      verdict: "REVIEW",
      decision: false,
      governedBy: "local_fail_closed_fallback",
      policySeal: null,
      serverLatencyMs: 0,
      totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
      rateTier: "offline",
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs);

  try {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "User-Agent": "werr-pi-guard/2.0.0",
    };
    if (cfg.apiKey) {
      headers["X-API-Key"] = cfg.apiKey;
      headers["Authorization"] = `Bearer ${cfg.apiKey}`;
    }

    const bodyPayload: Record<string, unknown> = { state };
    if (policy) bodyPayload.policy = policy;

    const resp = await fetch(`${cfg.apiUrl}/v1/decide`, {
      method: "POST",
      headers,
      body: JSON.stringify(bodyPayload),
      signal: controller.signal,
    });

    if (!resp.ok) {
      return {
        ok: false,
        verdict: "REVIEW",
        decision: false,
        governedBy: `http_${resp.status}`,
        policySeal: null,
        serverLatencyMs: 0,
        totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
        rateTier: "error",
      };
    }

    const data = (await resp.json()) as {
      verdict?: string;
      decision?: boolean;
      governed_by?: string;
      latency_ms?: number;
      trace?: {
        policy_seal?: string;
        telemetry?: { policy_seal?: string };
        security?: { rate_tier?: string };
      };
    };

    const rawVerdict = String(data.verdict || (data.decision ? "ALLOW" : "DENY")).toUpperCase();
    const verdict: "ALLOW" | "DENY" | "REVIEW" =
      rawVerdict === "ALLOW" ? "ALLOW" : rawVerdict === "REVIEW" ? "REVIEW" : "DENY";

    return {
      ok: true,
      verdict,
      decision: Boolean(data.decision),
      governedBy: String(data.governed_by || "api.answerr.me"),
      policySeal: data.trace?.policy_seal || data.trace?.telemetry?.policy_seal || null,
      serverLatencyMs: Number(data.latency_ms ?? 0),
      totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
      rateTier: String(data.trace?.security?.rate_tier || (cfg.apiKey ? "authenticated" : "anonymous")),
    };
  } catch {
    return {
      ok: false,
      verdict: "REVIEW",
      decision: false,
      governedBy: "local_fail_closed_fallback",
      policySeal: null,
      serverLatencyMs: 0,
      totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
      rateTier: "offline",
    };
  } finally {
    clearTimeout(timer);
  }
}

export function createAuditReceipt(
  payload: Record<string, unknown>,
  verdict: string,
  score: number,
  latencyMs: number,
  remote?: Partial<AnswerrDecideResult>
): AuditReceipt {
  const timestampUtc = new Date().toISOString();
  const canonical = JSON.stringify({
    verdict,
    score: Number(score.toFixed(6)),
    policySeal: remote?.policySeal ?? null,
    payload,
  });
  const receiptSha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
  return {
    receiptSha256,
    engineSource: remote?.ok ? "api.answerr.me" : "local_fail_closed_fallback",
    governedBy: remote?.governedBy || "local_fail_closed_fallback",
    policySeal: remote?.policySeal ?? null,
    verdict,
    score: Number(score.toFixed(4)),
    latencyMs: Number(latencyMs.toFixed(3)),
    timestampUtc,
  };
}
