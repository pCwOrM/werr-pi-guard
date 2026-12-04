/**
 * Soft-Loop Telemetry Monitor & 32K KV-Cache Retention Scorer (api.answerr.me Client)
 *
 * Tracks argument-varying "soft loops" where local LLMs repeat fruitless reads
 * without making edits, and queries api.answerr.me/v1/decide for remote WERR
 * procedural escalation verdicts (with deterministic offline fallback).
 */
import { performance } from "node:perf_hooks";
import {
  callAnswerrDecide,
  createAuditReceipt,
  type AnswerrClientConfig,
  type AuditReceipt,
} from "./answerrClient.ts";

export type LoopReflex = "CONTINUE" | "STEER" | "COMPACT" | "HARD_STOP";

export interface TurnTelemetry {
  readonly repeatRatio: number;
  readonly readWithoutEdit: number;
  readonly fruitlessStreak: number;
  readonly contextUsagePct: number;
  readonly postCompaction?: boolean;
  readonly postCompactionEditRejects?: number;
}

export interface LoopReflexDecision {
  readonly reflex: LoopReflex;
  readonly reflexIndex: 0 | 1 | 2 | 3;
  readonly probabilities: Record<LoopReflex, number>;
  readonly message: string;
  readonly freshAuditRecommended: boolean;
  readonly auditorBrief?: string;
  readonly receipt: AuditReceipt;
}

export function buildFreshContextAuditorBrief(workspaceRoot = "/workspace"): string {
  return [
    "[werr-pi-guard] FRESH-CONTEXT AUDITOR HANDOFF (include_contents: none)",
    `Workspace: ${workspaceRoot}`,
    "1. Discard stale pre-compaction tool history and run one command: `git status --short && git diff`.",
    "2. Remove any untracked scratch/repro files (`reproduce_issue.py`, `repro_*.py`) and revert accidental edits under `tests/`.",
    "3. Verify the exact failing line against the literal issue specification, apply a minimal targeted fix, and run only the relevant test.",
  ].join("\n");
}

const REFLEX_LABELS: readonly LoopReflex[] = ["CONTINUE", "STEER", "COMPACT", "HARD_STOP"];

export class SoftLoopMonitor {
  private readonly recentFamilies: string[] = [];
  private readWithoutEdit = 0;
  private fruitlessStreak = 0;
  private postCompaction = false;
  private postCompactionEditRejects = 0;

  public reset(): void {
    this.recentFamilies.length = 0;
    this.readWithoutEdit = 0;
    this.fruitlessStreak = 0;
    this.postCompaction = false;
    this.postCompactionEditRejects = 0;
  }

  public markCompacted(): void {
    this.postCompaction = true;
    this.postCompactionEditRejects = 0;
  }

  public recordToolEvent(toolName: string, targetHint: string, isEdit: boolean, isFruitless: boolean): void {
    const family = `${toolName.toLowerCase()}:${targetHint.toLowerCase().replace(/[^a-z0-9._/-]/g, "").slice(0, 32)}`;
    this.recentFamilies.push(family);
    if (this.recentFamilies.length > 10) this.recentFamilies.shift();

    if (isEdit && !isFruitless) {
      this.readWithoutEdit = 0;
      this.fruitlessStreak = 0;
      this.postCompactionEditRejects = 0;
    } else {
      this.readWithoutEdit += 1;
      if (isFruitless) {
        this.fruitlessStreak += 1;
        if (isEdit && this.postCompaction) {
          this.postCompactionEditRejects += 1;
        }
      } else {
        this.fruitlessStreak = Math.max(0, this.fruitlessStreak - 1);
      }
    }
  }

  public currentTelemetry(contextUsagePct = 0.3): TurnTelemetry {
    const n = this.recentFamilies.length;
    let maxFreq = 0;
    const counts = new Map<string, number>();
    for (const f of this.recentFamilies) {
      const c = (counts.get(f) ?? 0) + 1;
      counts.set(f, c);
      if (c > maxFreq) maxFreq = c;
    }
    const repeatRatio = n >= 3 ? maxFreq / n : 0;
    return {
      repeatRatio: Number(repeatRatio.toFixed(4)),
      readWithoutEdit: this.readWithoutEdit,
      fruitlessStreak: this.fruitlessStreak,
      contextUsagePct: Math.min(1.0, Math.max(0.0, contextUsagePct)),
      postCompaction: this.postCompaction,
      postCompactionEditRejects: this.postCompactionEditRejects,
    };
  }

  public async decide(
    telemetry: TurnTelemetry,
    clientConfig?: Partial<AnswerrClientConfig>
  ): Promise<LoopReflexDecision> {
    const t0 = performance.now();

    // Query api.answerr.me/v1/decide for remote WERR telemetry evaluation
    const remote = await callAnswerrDecide(
      {
        role: telemetry.fruitlessStreak >= 5 ? "bot" : "developer",
        authenticated: telemetry.fruitlessStreak < 5,
        failed_attempts: telemetry.fruitlessStreak,
        req_frequency: telemetry.readWithoutEdit * 10,
        repeat_ratio: telemetry.repeatRatio,
        context_usage_pct: telemetry.contextUsagePct,
      },
      undefined,
      clientConfig
    );

    // Map operational thresholds + remote verdict into 4 clean Pi reflexes
    const postCompactionRejects = telemetry.postCompactionEditRejects ?? 0;
    const freshAuditRecommended = Boolean(telemetry.postCompaction && postCompactionRejects >= 2);
    let reflex: LoopReflex = "CONTINUE";
    if (
      telemetry.fruitlessStreak >= 5 ||
      telemetry.readWithoutEdit >= 9 ||
      (telemetry.repeatRatio >= 0.75 && telemetry.readWithoutEdit >= 6) ||
      (remote.ok && remote.verdict === "DENY" && telemetry.readWithoutEdit >= 5)
    ) {
      reflex = "HARD_STOP";
    } else if (telemetry.contextUsagePct >= 0.78) {
      reflex = "COMPACT";
    } else if (
      freshAuditRecommended ||
      telemetry.repeatRatio >= 0.45 ||
      telemetry.fruitlessStreak >= 2 ||
      telemetry.readWithoutEdit >= 5
    ) {
      reflex = "STEER";
    }

    const bestIdx = REFLEX_LABELS.indexOf(reflex) as 0 | 1 | 2 | 3;
    const probabilities: Record<LoopReflex, number> = {
      CONTINUE: reflex === "CONTINUE" ? 0.85 : 0.05,
      STEER: reflex === "STEER" ? 0.85 : 0.05,
      COMPACT: reflex === "COMPACT" ? 0.85 : 0.05,
      HARD_STOP: reflex === "HARD_STOP" ? 0.85 : 0.05,
    };

    const auditorBrief = freshAuditRecommended ? buildFreshContextAuditorBrief() : undefined;
    const messages: Record<LoopReflex, string> = {
      CONTINUE: "Progress nominal.",
      STEER: freshAuditRecommended
        ? `[werr-pi-guard] Post-compaction edit-rejection drift detected (${postCompactionRejects} failed edits after compaction). Switch to Fresh-Context Auditor mode: run 'git status --short && git diff' instead of relying on compacted history.`
        : "[werr-pi-guard] Soft loop detected (repeated reads/fruitless probes without edits). Change strategy, inspect the exact failing line, or apply a minimal targeted edit.",
      COMPACT:
        "[werr-pi-guard] Context pressure elevated — prioritize compacting verbose logs while retaining failing stack traces.",
      HARD_STOP:
        "[werr-pi-guard] Hard-stopping soft loop to prevent idle GPU burn (persistent fruitless streak with zero edit progress). Summarize blocker for the user.",
    };

    const latencyMs = performance.now() - t0;
    const receipt = createAuditReceipt(
      { telemetry, reflex, freshAuditRecommended },
      reflex,
      probabilities[reflex],
      latencyMs,
      remote
    );

    return {
      reflex,
      reflexIndex: bestIdx,
      probabilities,
      message: messages[reflex],
      freshAuditRecommended,
      auditorBrief,
      receipt,
    };
  }
}

export function scoreContextRetention(toolName: string, outputText: string): {
  readonly score: 0 | 1 | 2 | 3;
  readonly label: "drop_first" | "low" | "useful" | "critical_trace";
} {
  if (!outputText || outputText.trim().length < 16) {
    return { score: 0, label: "drop_first" };
  }
  const hasTrace =
    /\b(Traceback \(most recent call last\)|AssertionError|TypeError|SyntaxError|ReferenceError|FAILED\s+\d+|error TS\d+|FAIL\s+\S+)\b/i.test(
      outputText
    );
  if (hasTrace) return { score: 3, label: "critical_trace" };

  const isDiffOrTest =
    toolName.toLowerCase().includes("edit") ||
    /\b(passed|failed|diff --git|@@ -\d+)/i.test(outputText);
  if (isDiffOrTest) return { score: 2, label: "useful" };

  return { score: 1, label: "low" };
}
