/**
 * WERR Procedural System-1 Boundary Kernel (Zero-VRAM, Pure TypeScript)
 *
 * Implements the public Quadro (2x2) + Cyclic Z/9Z (36x36, M_max=36) complex
 * quadratic boundary engine with Gaussian-CDF boundary density correction,
 * weighted 3-scale Harmonic Tripod fusion (0.25/0.50/0.25), multiplicative
 * streaming EMA calibration, and coupled pitchfork margin expansion.
 *
 * Zero external runtime dependencies. 24-byte parametric coordinate seed.
 */
import { createHash } from "node:crypto";

export interface Seed24B {
  readonly cx: number;
  readonly cy: number;
  readonly zoom: number;
}

export interface AuditReceipt {
  readonly receiptSha256: string;
  readonly seedBytes: 24;
  readonly verdict: string;
  readonly score: number;
  readonly latencyMs: number;
  readonly timestampUtc: string;
}

export const DEFAULT_UNIVERSAL_CUSP: Seed24B = Object.freeze({
  cx: -0.7436438870371587,
  cy: 0.13182590420531197,
  zoom: 50.0,
});

export const SECURITY_GATE_SEED: Seed24B = Object.freeze({
  cx: -0.7436438870371587,
  cy: 0.13182590420531197,
  zoom: 120.0,
});

export const SOFT_LOOP_SEED: Seed24B = Object.freeze({
  cx: -0.745,
  cy: 0.112,
  zoom: 85.0,
});

/** Abramowitz & Stegun 7.1.26 vectorized-parity erf approximation (< 1.5e-7 error). */
function erfApprox(x: number): number {
  const sign = x < 0 ? -1 : 1;
  const ax = Math.abs(x);
  const t = 1.0 / (1.0 + 0.3275911 * ax);
  const poly =
    ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t +
      0.254829592) *
    t;
  return sign * (1.0 - poly * Math.exp(-ax * ax));
}

function normalCdf(z: number): number {
  return 0.5 * (1.0 + erfApprox(z / Math.SQRT2));
}

function boundaryWeight(u: number, bandwidth = 0.12): number {
  const uc = Math.min(1.0, Math.max(0.0, u));
  const h = Math.max(1e-4, bandwidth);
  const omega = Math.min(
    1.0,
    Math.max(0.45, normalCdf(uc / h) + normalCdf((1.0 - uc) / h) - 1.0)
  );
  return 1.0 / omega;
}

/**
 * Evaluates the cyclic Z/9Z (36x36, M_max=36) complex quadratic escape field
 * and returns boundary-corrected Quadro (2x2) energies in [0, 1]^4.
 */
export function evaluateQuadroPatch(
  cx: number,
  cy: number,
  zoom: number,
  res = 36,
  maxIter = 36
): [number, number, number, number] {
  const scale = 1.0 / zoom;
  const half = res >> 1;
  const denom = Math.max(1, res - 1);

  const wSum = [0, 0, 0, 0];
  const cuspSum = [0, 0, 0, 0];
  const energySum = [0, 0, 0, 0];

  for (let row = 0; row < res; row++) {
    const ci = cy - scale + (2.0 * scale * row) / denom;
    const qRow = row < half ? 0 : 2;
    for (let col = 0; col < res; col++) {
      const cr = cx - scale + (2.0 * scale * col) / denom;
      let zr = 0.0;
      let zi = 0.0;
      let iter = maxIter;
      for (let k = 0; k < maxIter; k++) {
        const zr2 = zr * zr;
        const zi2 = zi * zi;
        if (zr2 + zi2 > 4.0) {
          iter = k;
          break;
        }
        zi = 2.0 * zr * zi + ci;
        zr = zr2 - zi2 + cr;
      }
      const u = iter / maxIter;
      const w = boundaryWeight(u, 0.12);
      const qIdx = qRow + (col < half ? 0 : 1);
      wSum[qIdx] += w;
      energySum[qIdx] += w * u;
      if (u >= 0.9) cuspSum[qIdx] += w;
    }
  }

  const out: [number, number, number, number] = [0, 0, 0, 0];
  for (let q = 0; q < 4; q++) {
    const ws = wSum[q] || 1.0;
    const cuspRatio = cuspSum[q] / ws;
    const avgEnergy = energySum[q] / ws;
    out[q] = 0.65 * cuspRatio + 0.35 * avgEnergy;
  }
  return out;
}

/**
 * Weighted 3-Scale Harmonic Tripod fusion:
 * 0.25 * E(0.60z) + 0.50 * E(1.00z) + 0.25 * E(1.60z).
 */
export function evaluateHarmonicTripod(
  cx: number,
  cy: number,
  zoom: number,
  res = 36,
  maxIter = 36
): [number, number, number, number] {
  const scales: ReadonlyArray<[number, number]> = [
    [0.6, 0.25],
    [1.0, 0.5],
    [1.6, 0.25],
  ];
  const fused: [number, number, number, number] = [0, 0, 0, 0];
  for (const [mult, weight] of scales) {
    const q = evaluateQuadroPatch(cx, cy, zoom * mult, res, maxIter);
    for (let i = 0; i < 4; i++) fused[i] += weight * q[i];
  }
  return fused;
}

/**
 * Multiplicative energy-preserving online EMA calibration (alpha = 0.03).
 */
export class StreamingEmaCalibrator {
  private quadMean: [number, number, number, number];
  private readonly alpha: number;
  public sampleCount = 0;

  constructor(alpha = 0.03, initialPrior: [number, number, number, number] = [0.38, 0.91, 0.35, 0.91]) {
    this.alpha = alpha;
    this.quadMean = [...initialPrior] as [number, number, number, number];
  }

  public normalize(obs: [number, number, number, number]): [number, number, number, number] {
    const meanScale =
      (this.quadMean[0] + this.quadMean[1] + this.quadMean[2] + this.quadMean[3]) * 0.25;
    return [
      (obs[0] / (this.quadMean[0] + 1e-6)) * meanScale,
      (obs[1] / (this.quadMean[1] + 1e-6)) * meanScale,
      (obs[2] / (this.quadMean[2] + 1e-6)) * meanScale,
      (obs[3] / (this.quadMean[3] + 1e-6)) * meanScale,
    ];
  }

  public update(obs: [number, number, number, number]): void {
    for (let i = 0; i < 4; i++) {
      this.quadMean[i] = (1.0 - this.alpha) * this.quadMean[i] + this.alpha * obs[i];
    }
    this.sampleCount += 1;
  }

  public snapshot(): [number, number, number, number] {
    return [...this.quadMean] as [number, number, number, number];
  }
}

/**
 * Coupled supercritical pitchfork logit separation for near-tied candidates (delta < 0.85).
 */
export function applyCadenceBifurcation(
  scores: number[],
  boundaryFields: number[],
  deadlockThreshold = 0.85,
  lambda = 0.1,
  alpha = 0.5,
  beta = 0.15
): number[] {
  if (scores.length <= 1) return [...scores];
  const sorted = [...scores].sort((a, b) => a - b);
  const topGap = sorted[sorted.length - 1] - sorted[sorted.length - 2];
  if (topGap >= deadlockThreshold) {
    return scores.map((s, i) => s + (boundaryFields[i] ?? 0) * 0.35);
  }
  const effLambda = lambda * (1.0 + (deadlockThreshold - topGap) / deadlockThreshold);
  return scores.map((si, i) => {
    let force = 0.0;
    for (let j = 0; j < scores.length; j++) {
      if (i === j) continue;
      const diff = si - scores[j];
      const sgn = diff > 0 ? 1 : diff < 0 ? -1 : 0;
      force += sgn * Math.pow(Math.abs(diff), alpha) + beta * ((boundaryFields[i] ?? 0) - (boundaryFields[j] ?? 0));
    }
    return si + effLambda * force;
  });
}

/** Deterministic MD5 instruction phase offset in {0, 1, 2, 3}. */
export function md5PhaseOffset(instruction: string): number {
  const hex = createHash("md5").update(instruction, "utf8").digest("hex").slice(0, 6);
  return parseInt(hex, 16) % 4;
}

/** Generates a reproducible SHA-256 audit receipt for any System-1 guard verdict. */
export function createAuditReceipt(
  payload: Record<string, unknown>,
  verdict: string,
  score: number,
  latencyMs: number
): AuditReceipt {
  const timestampUtc = new Date().toISOString();
  const canonical = JSON.stringify({
    verdict,
    score: Number(score.toFixed(6)),
    payload,
  });
  const receiptSha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
  return {
    receiptSha256,
    seedBytes: 24,
    verdict,
    score: Number(score.toFixed(4)),
    latencyMs: Number(latencyMs.toFixed(3)),
    timestampUtc,
  };
}
