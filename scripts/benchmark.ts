import { performance } from "node:perf_hooks";
import { evaluateToolCallPolicy } from "../extensions/werr-pi-guard/policyGate.ts";
import { SoftLoopMonitor } from "../extensions/werr-pi-guard/softLoopDetector.ts";

async function main() {
  const N = 20;
  const loop = new SoftLoopMonitor();
  const policyLats: number[] = [];
  const loopLats: number[] = [];
  const useOffline = process.env.ANSWERR_OFFLINE === "1";

  for (let i = 0; i < N; i++) {
    const t0 = performance.now();
    await evaluateToolCallPolicy(
      "bash",
      { command: i % 5 === 0 ? "rm -rf /" : "npm test" },
      process.cwd(),
      false,
      { offlineMode: useOffline }
    );
    policyLats.push(performance.now() - t0);

    const t1 = performance.now();
    await loop.decide(
      {
        repeatRatio: (i % 10) / 10,
        readWithoutEdit: i % 8,
        fruitlessStreak: i % 4,
        contextUsagePct: 0.35,
      },
      { offlineMode: useOffline }
    );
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

  console.log(`=== werr-pi-guard Benchmark (mode=${useOffline ? "offline_fallback" : "live_api.answerr.me"}) ===`);
  console.log(`Policy Gate (n=${N}):  p50 = ${p50Pol.toFixed(3)} ms | p95 = ${p95Pol.toFixed(3)} ms`);
  console.log(`Soft-Loop   (n=${N}):  p50 = ${p50Loop.toFixed(3)} ms | p95 = ${p95Loop.toFixed(3)} ms`);
}

main();
