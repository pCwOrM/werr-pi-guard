/**
 * Local-First Client & Optional Keyless api.answerr.me Cloud Bridge
 *
 * - Default (`cloudEnabled = false`): 100% local / offline execution (0 network calls).
 * - Optional (`cloudEnabled = true` or `ANSWERR_CLOUD=1`): Connects to the free,
 *   keyless `https://api.answerr.me/v1/decide` service for remote WERR boundary
 *   evaluation and cryptographic `policy_seal` receipts.
 * - Zero proprietary WERR boundary math is bundled in this MIT repository.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";

export type GuardMode = "autonomous" | "hitl";

export interface AuditReceipt {
  readonly receiptSha256: string;
  readonly engineSource: "local_offline" | "api.answerr.me" | "local_fail_closed_fallback";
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
  readonly cloudUsed: boolean;
}

export interface AnswerrClientConfig {
  readonly apiUrl: string;
  readonly cloudEnabled: boolean;
  readonly mode?: GuardMode;
  readonly handoffWebhookUrl?: string;
  readonly timeoutMs?: number;
  readonly offlineMode?: boolean;
}

export interface PersistedGuardConfig {
  cloudEnabled?: boolean;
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

export function resolveAnswerrConfig(overrides?: Partial<AnswerrClientConfig>): AnswerrClientConfig {
  const persisted = loadPersistedConfig();
  const envMode = process.env.ANSWERR_MODE?.toLowerCase().trim();
  const resolvedMode: GuardMode =
    overrides?.mode ||
    (envMode === "hitl" ? "hitl" : envMode === "autonomous" ? "autonomous" : undefined) ||
    persisted.mode ||
    "autonomous";

  const envCloud = process.env.ANSWERR_CLOUD?.toLowerCase().trim();
  const cloudFromEnv = envCloud === "1" || envCloud === "true" ? true : envCloud === "0" || envCloud === "false" ? false : undefined;
  const offlineForced = overrides?.offlineMode ?? process.env.ANSWERR_OFFLINE === "1";

  const cloudEnabled = offlineForced
    ? false
    : overrides?.cloudEnabled !== undefined
      ? overrides.cloudEnabled
      : cloudFromEnv !== undefined
        ? cloudFromEnv
        : Boolean(persisted.cloudEnabled);

  return {
    apiUrl: (overrides?.apiUrl || process.env.ANSWERR_API_URL || persisted.apiUrl || "https://api.answerr.me").replace(
      /\/+$/,
      ""
    ),
    cloudEnabled,
    mode: resolvedMode,
    handoffWebhookUrl:
      overrides?.handoffWebhookUrl || process.env.ANSWERR_HANDOFF_WEBHOOK || persisted.handoffWebhookUrl || undefined,
    timeoutMs: overrides?.timeoutMs ?? Number(process.env.ANSWERR_TIMEOUT_MS || 3500),
    offlineMode: !cloudEnabled,
  };
}

/**
 * Evaluates remotely via keyless free `https://api.answerr.me/v1/decide` ONLY when
 * `cloudEnabled === true`. By default (`cloudEnabled === false`), executes 0 network
 * calls and returns immediately for pure local evaluation.
 */
export async function callAnswerrDecide(
  state: Record<string, unknown>,
  policy?: Record<string, unknown>,
  overrides?: Partial<AnswerrClientConfig>
): Promise<AnswerrDecideResult> {
  const cfg = resolveAnswerrConfig(overrides);
  const t0 = performance.now();

  if (!cfg.cloudEnabled || cfg.offlineMode) {
    return {
      ok: false,
      verdict: "ALLOW",
      decision: true,
      handoffRequired: false,
      governedBy: "local_offline",
      policySeal: null,
      serverLatencyMs: 0,
      totalLatencyMs: Number((performance.now() - t0).toFixed(3)),
      cloudUsed: false,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs);

  try {
    const bodyPayload: Record<string, unknown> = { state };
    if (policy) bodyPayload.policy = policy;

    const resp = await fetch(`${cfg.apiUrl}/v1/decide`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "werr-pi-guard/2.3.0",
      },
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
        cloudUsed: true,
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
      cloudUsed: true,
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
      cloudUsed: true,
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
        "User-Agent": "werr-pi-guard/2.3.0",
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
  const engineSource: AuditReceipt["engineSource"] = remote?.ok
    ? "api.answerr.me"
    : remote?.cloudUsed
      ? "local_fail_closed_fallback"
      : "local_offline";

  return {
    receiptSha256,
    engineSource,
    governedBy: remote?.governedBy || "local_offline",
    policySeal: remote?.policySeal ?? null,
    verdict,
    score: Number(score.toFixed(4)),
    latencyMs: Number(latencyMs.toFixed(3)),
    timestampUtc,
  };
}
