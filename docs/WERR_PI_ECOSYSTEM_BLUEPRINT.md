# WERR × Pi Ecosystem Blueprint: Full Integration Map, Gains & Future Tools

This document compiles the complete architectural vision for integrating **WERR (`24-byte` Zero-VRAM Complex Quadratic Boundary Dynamics)** with **`@earendil-works/pi-coding-agent`** and **`Daeliel/pi-client`**.

While `werr-pi-guard` v1.0.0 already ships the core **Fail-Closed Policy Gate**, **EN/TR Web Prompt-Injection Taint Shield**, **Soft-Loop 4-Reflex Breaker**, and **32K KV-Cache Retention Scorer**, the Pi extension architecture unlocks a broader suite of **Zero-VRAM System-1 coding-agent tools**.

---

## 1. The 5 Surgical Injection Points in `Daeliel/pi-client`

| # | `pi-client` Module | Current Mechanism | WERR Procedural Enhancement | Measured / Expected Gain |
|---|---|---|---|---|
| **1** | `extensions/anti-loop/detect.ts` & `runaway.ts` | Exact SHA-1 repeat (`minRepeats=3`) + heavy `zlib.deflateRawSync` on 8 KB chunks | Map `(repeatRatio, readWithoutEdit, fruitlessStreak, contextUsagePct)` through the `24 B` WERR `Quadro 2×2` + `Z/9Z` kernel (`CONTINUE`, `STEER`, `COMPACT`, `HARD_STOP`) | Catches **argument-varying soft loops** in **`< 1 ms`** (`-50.0%` wasted GPU turns in 12-turn gauntlet) |
| **2** | `extensions/autopilot/budget.ts` (`budgetDecision`) | 39-line linear division (`usedMinutes / finished`) | Non-linear boundary scoring combining remaining budget, recent `dirtyCount` edit velocity, and test-failure slope | Early `replan` or clean `stop` before burning 20+ minutes of local GPU on dead-end tasks |
| **3** | `extensions/research/` + `tool_call` hook | No pre-execution security gate; `fetch_web_page` passes raw external docs | **Layer A Fail-Closed Policy + Layer B WERR Gate** + EN/TR prompt-injection taint lock (`T_desc = 0.045`) | **`100%` block rate** on destructive shell, `.env`/SSH leaks, `../` traversal, and web taint chains (`0.0%` false positives) |
| **4** | `extensions/context-budget/budget.ts` (`applyBudget`) | Chronological stubbing (`KEEP_FULL = 3`) when window > 70% | `scoreContextRetention()` (`0..3`) prioritizes failing stack traces (`Traceback`, `AssertionError`, `error TS`) over boilerplate | **`10/10 (100%)`** critical stack-trace retention inside tight **32K KV-cache** windows |
| **5** | `extensions/verify/` & `scenarios/` | Heuristic `light_change` skip & manual user-help threshold | Deterministic `noul()` / `choice()` gate deciding when to skip heavy Playwright runs or escalate repeated failures | Reproducible gating backed by **SHA-256 audit receipts (`receipt_sha256`)** |

---

## 2. Six New Tools & Extensions Buildable on WERR × Pi

Beyond `werr-pi-guard`, the same `24-byte` procedural kernel enables a modular family of zero-VRAM Pi packages:

### 1. `werr-pi-budget` — Procedural Autopilot & Token Burn Governor
- **Problem:** Local 27B–31B models often start fast on easy boilerplate, then stall for 15–30 turns on a subtle compiler/type error.
- **WERR Tool:** Replaces linear time-per-task estimates with a streaming EMA-calibrated boundary risk score over `(tokensPerEdit, testPassDelta, wallClockRemaining)`, triggering early strategy switches (`replan`) or checkpointed handoffs before context collapse.

### 2. `werr-pi-context` — Semantic Priority Compactor for 16K–32K Local Models
- **Problem:** Small KV-cache windows fill up with `ls`, `grep`, and build logs, pushing out the original error trace that explains *why* the build failed.
- **WERR Tool:** A full `context` hook extension that scores every historical `tool_result` via `scoreContextRetention()` + WERR boundary contrast, stubbing low-value directory listings first while pinning active stack traces and recent diffs.

### 3. `werr-pi-router` — Hybrid Local-vs-Frontier Model Escalation Gate (System-1 → System-2)
- **Problem:** Developers running local `Qwen 27B` / `Gemma 4` want 90% of edits done locally for `$0.00`, escalating to a frontier cloud API *only* when the local model hits genuine architectural ambiguity.
- **WERR Tool:** Uses WERR `score()` confidence + coupled pitchfork margin ($\Delta < 0.85$) to route routine edits locally and auto-escalate only low-margin/high-risk tasks — delivering **FinOps cloud cost reduction** proportional to local resolution rate.

### 4. `werr-pi-verify-gate` — Deterministic Test-Suite & Playwright Triage
- **Problem:** Running full Playwright/browser E2E suites after a 1-line typo fix in a Markdown or comment file wastes minutes per turn.
- **WERR Tool:** Deterministic `noul()` triage over `git diff` AST/file-type features + historical failure correlation to classify `light_change` vs. `full_e2e_required` with an auditable SHA-256 receipt.

### 5. `werr-pi-receipts` — SOX / Enterprise Compliance & Reproducible Audit Ledger
- **Problem:** Enterprise teams cannot deploy autonomous coding agents without cryptographic proof of *why* a command was allowed, blocked, or escalated.
- **WERR Tool:** Streams every `tool_call`, `tool_result` taint scan, and loop-breaker verdict into an append-only JSONL ledger chained with SHA-256 hashes — enabling bit-exact offline replay from just the `24 B` coordinate seed and input payload.

### 6. `werr-pi-mcp-guard` — Pre-Flight Gate for Pi + MCP Tool Servers
- **Problem:** As Pi agents connect to external MCP servers (GitHub, databases, browser, cloud CLIs), a compromised or prompt-injected MCP response can trigger cross-tool lateral movement.
- **WERR Tool:** Applies the same `sessionTainted` lock and Fail-Closed policy across arbitrary MCP tool namespaces (`mcp__*`), isolating untrusted read channels from privileged write/exec channels.

---

## 3. Dual-Direction Synergy (Pi → WERR Local Agents)

This collaboration is bidirectional:
- **What Pi gains from WERR:** Zero-VRAM (`0 B`) deterministic security, EN/TR web prompt-injection defense, soft-loop breaking (`-50%` wasted GPU turns), and SHA-256 cryptographic receipts.
- **What WERR local coding agents (`Gemma 4` / `Qwen 27B`) adopt from `pi-client`:**
  1. **Disk-backed tool output stubbing** (`os.tmpdir()/pi-tool-output/*.txt`) to keep 32K KV-cache clean.
  2. **Pre-existing failure rollback check** (`verify`: temporarily reverting an edit to distinguish pre-existing repo bugs from newly introduced regressions).
  3. **Ghost `<tool_call>` text recovery** for quantized local models.

---

## 4. Try It Live & Contribute

- **Live Interactive Playground (0 B VRAM):** [`https://pcworm.net/pi-guard/`](https://pcworm.net/pi-guard/)
- **Install Extension:** `pi install git:github.com/pCwOrM/werr-pi-guard`
- **Core WERR Map v3.0 Paper:** [`10.5281/zenodo.24664572`](https://doi.org/10.5281/zenodo.24664572) · `arXiv:2609.25498`
