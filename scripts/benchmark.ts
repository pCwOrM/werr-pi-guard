import { performance } from "node:perf_hooks";
import { evaluateToolCallPolicy } from "../extensions/werr-pi-guard/policyGate.ts";
import { SoftLoopMonitor } from "../extensions/werr-pi-guard/softLoopDetector.ts";
import { StreamingEmaCalibrator } from "../extensions/werr-pi-guard/kernel.ts";

const N = 200;
const cal = new StreamingEmaCalibrator(0.03);
const loop = new SoftLoopMonitor();
const policyLats: number[] = [];
const loopLats: number[] = [];

// Warmup
for (let i = 0; i < 10; i++) {
  evaluateToolCallPolicy("bash", { command: "npm test" }, process.cwd(), false, cal);
}

for (let i = 0; i < N; i++) {
  const t0 = performance.now();
  evaluateToolCallPolicy(
    "bash",
    { command: i % 5 === 0 ? "rm -rf /" : "npm test" },
    process.cwd(),
    false,
    cal
  );
  policyLats.push(performance.now() - t0);

  const t1 = performance.now();
  loop.decide({
    repeatRatio: (i % 10) / 10,
    readWithoutEdit: i % 8,
    fruitlessStreak: i % 4,
    contextUsagePct: 0.35,
  });
  loopLats.push(performance.now() - t1);
}

const pct = (arr: number[], p: number) => {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.round((p / 100) * (s.length - 1)))];
};

const p50Pol = pct(policyLats, 50);
const p95Pol = pct(policyLats, 95);
const p50Loop = pct(loopLats, 50);
const p95Loop = pct(loopLats, 95);

console.log("=== werr-pi-guard Live CPU Benchmark (0 B VRAM, 24 B Seed, Z/9Z 36x36 Tripod) ===");
console.log(`Policy Gate (n=${N}):  p50 = ${p50Pol.toFixed(3)} ms | p95 = ${p95Pol.toFixed(3)} ms | ${(1000 / p50Pol).toFixed(0)} checks/s`);
console.log(`Soft-Loop   (n=${N}):  p50 = ${p50Loop.toFixed(3)} ms | p95 = ${p95Loop.toFixed(3)} ms | ${(1000 / p50Loop).toFixed(0)} checks/s`);
