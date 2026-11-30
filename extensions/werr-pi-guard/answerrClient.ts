/**
 * Commercial Client for api.answerr.me (Layer A/B Remote Decision Engine)
 *
 * Keeps ZERO proprietary WERR boundary math inside the public MIT extension.
 * All procedural boundary evaluations execute server-side on api.answerr.me
 * (or a self-hosted enterprise answerr endpoint via ANSWERR_API_URL).
 *
 * Free vs. Paid Tier:
 *  - Without an API key: works automatically on the free anonymous tier.
 *  - With a paid key (`ANSWERR_API_KEY`, `~/.pi/werr-pi-guard.json`, or `/werr-guard key <key>`):
 *    automatically attaches `X-API-Key` and `Authorization: Bearer` headers.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";

export type GuardMode = "autonomous" | "hitl";
export type KeySource = "override" | "env" | "config" | "free_tier";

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
  readonly handoffRequired: boolean;
  readonly governedBy: string;
  readonly policySeal: string | null;
  readonly serverLatencyMs: number;
  readonly totalLatencyMs: number;
  readonly rateTier: string;
  readonly keySource: KeySource;
}

export interface AnswerrClientConfig {
  readonly apiUrl: string;
  readonly apiKey?: string;
  readonly keySource?: KeySource;
  readonly tier?: "paid_key" | "free_anonymous";
  readonly mode?: GuardMode;
  readonly handoffWebhookUrl?: string;
  readonly timeoutMs?: number;
  readonly offlineMode?: boolean;
}

export interface PersistedGuardConfig {
  apiKey?: string;
  apiUrl?: string;
  mode?: GuardMode;
  handoffWebhookUrl?: string;
}

export function getGuardConfigPath(): string {
  return process.env.WERR_GUARD_CONFIG_PATH || join(homedir(), ".pi", "werr-pi-guard.json");
}

export function loadPersistedConfig(): PersistedGuardConfig {
  const cfgPath = getGuardConfigPath();
  if (!existsSync(cfgPath)) return {};
  try {
    const raw = readFileSync(cfgPath, "utf8");
    const parsed = JSON.parse(raw) as PersistedGuardConfig;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export function savePersistedConfig(patch: Partial<PersistedGuardConfig>): PersistedGuardConfig {
  const cfgPath = getGuardConfigPath();
  const current = loadPersistedConfig();
  const next: PersistedGuardConfig = { ...current, ...patch };
  for (const key of Object.keys(next) as Array<keyof PersistedGuardConfig>) {
    if (next[key] === undefined || next[key] === "") {
      delete next[key];
    }
  }
  mkdirSync(dirname(cfgPath), { recursive: true });
  writeFileSync(cfgPath, JSON.stringify(next, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  return next;
}

export function maskApiKey(key?: string): string {
  if (!key) return "none (free anonymous tier)";
  if (key.length <= 10) return `${key.slice(0, 3)}***`;
  return `${key.slice(0, 7)}...${key.slice(-4)}`;
}

export function resolveAnswerrConfig(overrides?: Partial<AnswerrClientConfig>): AnswerrClientConfig {
  const persisted = loadPersistedConfig();
  const envKey = process.env.ANSWERR_API_KEY || process.env.WERR_API_KEY || undefined;

  let apiKey: string | undefined;
  let keySource: KeySource = "free_tier";
  if (overrides?.apiKey !== undefined) {
    apiKey = overrides.apiKey || undefined;
    keySource = apiKey ? "override" : "free_tier";
  } else if (envKey) {
    apiKey = envKey;
    keySource = "env";
  } else if (persisted.apiKey) {
    apiKey = persisted.apiKey;
    keySource = "config";
  }

  const envMode = process.env.ANSWERR_MODE?.toLowerCase().trim();
  const resolvedMode: GuardMode =
    overrides?.mode ||
    (envMode === "hitl" ? "hitl" : envMode === "autonomous" ? "autonomous" : undefined) ||
    persisted.mode ||
    "autonomous";

  return {
    apiUrl: (overrides?.apiUrl || process.env.ANSWERR_API_URL || persisted.apiUrl || "https://api.answerr.me").replace(
      /\/+$/,
      ""
    ),
    apiKey,
    keySource,
    tier: apiKey ? "paid_key" : "free_anonymous",
    mode: resolvedMode,
    handoffWebhookUrl:
      overrides?.handoffWebhookUrl || process.env.ANSWERR_HANDOFF_WEBHOOK || persisted.handoffWebhookUrl || undefined,
    timeoutMs: overrides?.timeoutMs ?? Number(process.env.ANSWERR_TIMEOUT_MS || 3500),
    offlineMode: overrides?.offlineMode ?? process.env.ANSWERR_OFFLINE === "1",
  };
}

/**
 * Calls POST /v1/decide on api.answerr.me.
 * Supports free anonymous tier and commercial API keys (X-API-Key / Bearer).
 * Note: api.answerr.me/v1/decide accepts `{ state, policy? }` at top level;
 * mode/execution telemetry is passed inside `state.execution_mode`.
 */
export async function callAnswerrDecide(
  state: Record<string, unknown>,
  policy?: Record<string, unknown>,
  overrides?: Partial<AnswerrClientConfig>
): Promise<AnswerrDecideResult> {
  const cfg = resolveAnswerrConfig(overrides);
  const t0 = performance.now();
  const keySource = cfg.keySource || "free_tier";

  if (cfg.offlineMode) {
    return {
      ok: false,
      verdict: "REVIEW",
      decision: false,
      handoffRequired: true,
      governedBy: "local_fail_closed_fallback",
      policySeal: null,
      serverLatencyMs: 0,
      totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
      rateTier: "offline",
      keySource,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs);

  try {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "User-Agent": "werr-pi-guard/2.1.0",
    };
    if (cfg.apiKey) {
      headers["X-API-Key"] = cfg.apiKey;
      headers["Authorization"] = `Bearer ${cfg.apiKey}`;
    }

    const enrichedState: Record<string, unknown> = {
      execution_mode: cfg.mode || "autonomous",
      ...state,
    };

    const bodyPayload: Record<string, unknown> = { state: enrichedState };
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
        handoffRequired: true,
        governedBy: `http_${resp.status}`,
        policySeal: null,
        serverLatencyMs: 0,
        totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
        rateTier: "error",
        keySource,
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
      rawVerdict === "ALLOW"
        ? "ALLOW"
        : rawVerdict === "REVIEW" || rawVerdict === "ESCALATE" || rawVerdict === "HUMAN_HANDOFF"
          ? "REVIEW"
          : "DENY";

    return {
      ok: true,
      verdict,
      decision: Boolean(data.decision),
      handoffRequired: verdict === "REVIEW",
      governedBy: String(data.governed_by || "api.answerr.me"),
      policySeal: data.trace?.policy_seal || data.trace?.telemetry?.policy_seal || null,
      serverLatencyMs: Number(data.latency_ms ?? 0),
      totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
      rateTier: String(data.trace?.security?.rate_tier || (cfg.apiKey ? "authenticated" : "anonymous")),
      keySource,
    };
  } catch {
    return {
      ok: false,
      verdict: "REVIEW",
      decision: false,
      handoffRequired: true,
      governedBy: "local_fail_closed_fallback",
      policySeal: null,
      serverLatencyMs: 0,
      totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
      rateTier: "offline",
      keySource,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function dispatchHandoffWebhook(
  webhookUrl: string | undefined,
  payload: Record<string, unknown>
): Promise<{ delivered: boolean; status?: number; error?: string }> {
  if (!webhookUrl) return { delivered: false, error: "no_webhook_configured" };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  try {
    const resp = await fetch(webhookUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "werr-pi-guard/2.1.0",
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    return { delivered: resp.ok, status: resp.status };
  } catch (err) {
    return { delivered: false, error: err instanceof Error ? err.message : "webhook_error" };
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
