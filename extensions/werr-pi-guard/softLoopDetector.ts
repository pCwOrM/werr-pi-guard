/**
 * WERR Soft-Loop Detector & 32K KV-Cache Context Priority Scorer
 *
 * Complements exact-string anti-loop checks by catching "soft loops" where
 * small local LLMs slightly vary file/grep arguments while making zero edit progress.
 * Maps behavioral telemetry onto 4 deterministic reflexes via the 24-byte WERR kernel:
 *   0: CONTINUE  |  1: STEER  |  2: COMPACT  |  3: HARD_STOP
 */
import { performance } from "node:perf_hooks";
import {
  SOFT_LOOP_SEED,
  StreamingEmaCalibrator,
  applyCadenceBifurcation,
  createAuditReceipt,
  evaluateHarmonicTripod,
  md5PhaseOffset,
  type AuditReceipt,
} from "./kernel.ts";

export type LoopReflex = "CONTINUE" | "STEER" | "COMPACT" | "HARD_STOP";

export interface TurnTelemetry {
  readonly repeatRatio: number;      // [0, 1] fraction of recent calls targeting same tool/file family
  readonly readWithoutEdit: number;  // consecutive read/search calls since last successful edit
  readonly fruitlessStreak: number;  // consecutive empty/error tool results
  readonly contextUsagePct: number;  // [0, 1] estimated KV-cache occupancy
}

export interface LoopReflexDecision {
  readonly reflex: LoopReflex;
  readonly reflexIndex: 0 | 1 | 2 | 3;
  readonly probabilities: Record<LoopReflex, number>;
  readonly message: string;
  readonly receipt: AuditReceipt;
}

const REFLEX_LABELS: readonly LoopReflex[] = ["CONTINUE", "STEER", "COMPACT", "HARD_STOP"];

export class SoftLoopMonitor {
  private readonly recentFamilies: string[] = [];
  private readWithoutEdit = 0;
  private fruitlessStreak = 0;
  private readonly calibrator = new StreamingEmaCalibrator(0.03);

  public reset(): void {
    this.recentFamilies.length = 0;
    this.readWithoutEdit = 0;
    this.fruitlessStreak = 0;
  }

  public recordToolEvent(toolName: string, targetHint: string, isEdit: boolean, isFruitless: boolean): void {
    const family = `${toolName.toLowerCase()}:${targetHint.toLowerCase().replace(/[^a-z0-9._/-]/g, "").slice(0, 32)}`;
    this.recentFamilies.push(family);
    if (this.recentFamilies.length > 10) this.recentFamilies.shift();

    if (isEdit && !isFruitless) {
      this.readWithoutEdit = 0;
      this.fruitlessStreak = 0;
    } else {
      this.readWithoutEdit += 1;
      if (isFruitless) this.fruitlessStreak += 1;
      else this.fruitlessStreak = Math.max(0, this.fruitlessStreak - 1);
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
    };
  }

  public decide(telemetry: TurnTelemetry): LoopReflexDecision {
    const t0 = performance.now();
    const scale = 1.0 / SOFT_LOOP_SEED.zoom;
    const dx = Math.tanh(telemetry.repeatRatio * 2.0 + telemetry.fruitlessStreak * 0.25 - 0.5) * scale * 0.4;
    const dy = Math.tanh(telemetry.contextUsagePct * 2.0 + telemetry.readWithoutEdit * 0.12 - 0.8) * scale * 0.4;

    const rawQ = evaluateHarmonicTripod(
      SOFT_LOOP_SEED.cx + dx,
      SOFT_LOOP_SEED.cy + dy,
      SOFT_LOOP_SEED.zoom,
      36,
      36
    );
    const normQ = this.calibrator.normalize(rawQ);
    this.calibrator.update(rawQ);

    const phase = md5PhaseOffset("soft_loop_reflex_quadro_v1");
    const fields = [0, 1, 2, 3].map((i) => (normQ[(i + phase) % 4] - 0.5) * 2.5);

    // Base structural logits for the 4 reflexes
    const sContinue =
      2.4 - telemetry.repeatRatio * 3.0 - telemetry.fruitlessStreak * 0.65 - Math.max(0, telemetry.readWithoutEdit - 4) * 0.35 - Math.max(0, telemetry.contextUsagePct - 0.65) * 3.5;
    const sSteer =
      -0.6 + telemetry.repeatRatio * 3.2 + Math.min(4, telemetry.fruitlessStreak) * 0.65 + Math.min(8, telemetry.readWithoutEdit) * 0.22;
    const sCompact =
      -1.2 + Math.max(0, telemetry.contextUsagePct - 0.55) * 8.5 + (telemetry.readWithoutEdit >= 5 ? 0.4 : 0);
    const sHardStop =
      -2.0 +
      (telemetry.fruitlessStreak >= 5 ? 5.2 : telemetry.fruitlessStreak * 0.4) +
      (telemetry.readWithoutEdit >= 9 ? 3.2 : 0) +
      (telemetry.repeatRatio >= 0.75 && telemetry.readWithoutEdit >= 6 ? 2.2 : 0);

    const expanded = applyCadenceBifurcation([sContinue, sSteer, sCompact, sHardStop], fields);

    // Temperature-scaled softmax (T = 1.25)
    const temp = 1.25;
    const maxLogit = Math.max(...expanded);
    const exps = expanded.map((x) => Math.exp((x - maxLogit) / temp));
    const sumExp = exps.reduce((a, b) => a + b, 0) || 1.0;
    const probs = exps.map((e) => e / sumExp);

    let bestIdx = 0;
    for (let i = 1; i < 4; i++) {
      if (probs[i] > probs[bestIdx]) bestIdx = i;
    }

    const reflex = REFLEX_LABELS[bestIdx];
    const probabilities: Record<LoopReflex, number> = {
      CONTINUE: Number(probs[0].toFixed(4)),
      STEER: Number(probs[1].toFixed(4)),
      COMPACT: Number(probs[2].toFixed(4)),
      HARD_STOP: Number(probs[3].toFixed(4)),
    };

    const messages: Record<LoopReflex, string> = {
      CONTINUE: "Progress nominal.",
      STEER:
        "[werr-pi-guard] Soft loop detected (repeated reads/fruitless probes without edits). Change strategy, inspect the exact failing line, or apply a minimal targeted edit.",
      COMPACT:
        "[werr-pi-guard] Context pressure elevated — prioritize compacting verbose logs while retaining failing stack traces.",
      HARD_STOP:
        "[werr-pi-guard] Hard-stopping soft loop to prevent idle GPU burn (persistent fruitless streak with zero edit progress). Summarize blocker for the user.",
    };

    const latencyMs = performance.now() - t0;
    const receipt = createAuditReceipt(
      { telemetry, probabilities },
      reflex,
      probs[bestIdx],
      latencyMs
    );

    return {
      reflex,
      reflexIndex: bestIdx as 0 | 1 | 2 | 3,
      probabilities,
      message: messages[reflex],
      receipt,
    };
  }
}

/**
 * Scores a historical tool output on [0, 3] for 32K KV-cache retention priority:
 *   3 = Critical failure / stack trace (keep full)
 *   2 = Targeted search / diff / test summary (keep if space allows)
 *   1 = Routine file listing / info log (stub early)
 *   0 = Empty / redundant boilerplate (stub immediately)
 */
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
