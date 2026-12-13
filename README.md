# werr-pi-guard

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json)
[![Constant-Storage](https://img.shields.io/badge/VRAM-0%20Bytes-blue.svg)](https://answerr.me)
[![Pi Package](https://img.shields.io/badge/Pi-Extension%20Package-blueviolet.svg)](https://github.com/Daeliel/pi-client)
[![WERR Map v3.0](https://img.shields.io/badge/Zenodo-10.5281%2Fzenodo.24664572-blue.svg)](https://doi.org/10.5281/zenodo.24664572)

**MIT-licensed thin-client System-1 security gate, EN/TR prompt-injection shield, soft-loop breaker, human-handoff guard, and SHA-256 audit receipt extension for [`@earendil-works/pi-coding-agent`](https://github.com/earendil-works/pi-coding-agent) and [`Daeliel/pi-client`](https://github.com/Daeliel/pi-client) — powered remotely by [`https://api.answerr.me`](https://api.answerr.me).**

> **100% Local Offline by Default (MIT License, Zero Embedded WERR IP):**  
> By default, `werr-pi-guard` runs **100% locally with zero network calls** (`cloud: off`). Optionally, users can enable the **free, keyless** `https://api.answerr.me` cloud mode (`/werr-guard cloud on` or `ANSWERR_CLOUD=1`) for remote WERR boundary evaluation and cryptographic `policy_seal` receipts. Zero proprietary WERR math is bundled in this repository.  
> 🌐 **Live Interactive Playground:** **[`https://pcworm.net/pi-guard/`](https://pcworm.net/pi-guard/)**  
> 🗺️ **[WERR × Pi Ecosystem Blueprint & Roadmap](docs/WERR_PI_ECOSYSTEM_BLUEPRINT.md)** — Full 5-point `pi-client` injection map + 6 upcoming Pi extensions.

Built on the public `Quadro (2×2)` + cyclic $\mathbb{Z}/9\mathbb{Z}$ ($36{\times}36, M_{\max}=36$) Complex Quadratic Boundary Dynamics kernel from the [WERR Ecosystem](https://github.com/pCwOrM/werr) (`24-byte` parametric coordinate seed, `0 B` GPU VRAM, `0` LLM calls on the guard path).

---

## Why Pair `werr-pi-guard` with `pi-client`?

`Daeliel/pi-client` excels at keeping small local coding LLMs (`Qwen 27B`, `Gemma 4`, `DeepSeek Flash`, `Bonsai 27B`) honest with blocking verification (`verify`, `scenarios`, `browser-console`) and exact-string loop breaking (`anti-loop`). **`werr-pi-guard` fills three complementary System-1 gaps without modifying `pi-client`:**

| Capability | `Daeliel/pi-client` | `werr-pi-guard` (Complementary Add-On) |
|---|---|---|
| **Pre-execution `bash` / `write` Security Gate** | Not built-in | **Layer A Fail-Closed Policy + Layer B WERR Gate** blocks `rm -rf /`, `curl \| bash`, `sudo`, `.env`/SSH reads, and workspace `../` path traversal in **< 2 ms** (`0` LLM tokens) |
| **Web Research Prompt-Injection Taint Shield** | `research` fetches external web pages directly | Scans untrusted `tool_result` outputs (EN/TR) with semantic damping ($\mathcal{T}_{\mathrm{desc}} = 0.045$); sets a **session taint lock** that blocks subsequent high-risk shell tools until `/werr-guard reset` |
| **Soft-Loop Breaker (Argument-Varying Loops)** | Exact SHA-1 repeat + `zlib` runaway cut | Evaluates `(repeatRatio, readWithoutEdit, fruitlessStreak, contextUsagePct)` through a **24-byte WERR kernel** (`Quadro 2×2` + 3-scale Harmonic Tripod + multiplicative EMA + coupled pitchfork separation) → `CONTINUE` / `STEER` / `COMPACT` / `HARD_STOP` |
| **32K KV-Cache Retention Priority** | Chronological stubbing (`KEEP_FULL = 3`) | Exports `scoreContextRetention()` (`0..3`) to protect failing stack traces (`Traceback`, `AssertionError`, `error TS`) from early eviction |
| **Anti-Reward-Hacking & Diff-Hygiene Shield (`v2.3.0`)** | Not built-in | Blocks `PYTEST_CURRENT_TEST` env sniffing, `sys._getframe`/`inspect.stack` gaming, unconditional `__eq__ -> True` placeholders, `conftest.py`/test-skip sabotage, workspace `reproduce_issue.py` pollution, and `git add -N .` (`0%` FP on normal unit tests) |
| **Post-Compaction Fresh-Context Auditor (`v2.3.0`)** | Not built-in | Tracks failed edits after context compaction (`markCompacted()`); after 2 edit rejections emits a clean `include_contents: none` diff-auditor handoff brief (`git status --short && git diff`) |
| **Cryptographic Auditability** | Console / UI notifications | Deterministic **SHA-256 audit receipt (`receipt_sha256`)** on every `ALLOW`, `BLOCK`, `STEER`, and `HARD_STOP` verdict |

---

## Architecture

```text
  Pi Agent Tool Call / Untrusted Web Output
                     │
                     ▼
  ┌──────────────────────────────────────────────────────┐
  │  Layer A: Fail-Closed Policy Compiler (0 LLM calls)  │
  │  • Shell rules (rm -rf, curl|bash, sudo, chmod 777)  │
  │  • Workspace root jail (cwd) & secret file shield    │
  │  • EN/TR prompt-injection taint scanner (T_desc)     │
  └─────────────────────────┬────────────────────────────┘
                            ▼
  ┌──────────────────────────────────────────────────────┐
  │  Layer B: WERR Procedural Kernel (24 B Seed, Constant-Storage) │
  │  • Complex quadratic boundary (36×36, Z/9Z ideal)    │
  │  • Bounded Gaussian-CDF Quadro (2×2) + 3-Scale Tripod│
  │  • Multiplicative EMA (α=0.03) + Pitchfork Cadence   │
  └─────────────────────────┬────────────────────────────┘
                            ▼
    ALLOW / BLOCK / STEER / COMPACT / HARD_STOP
             + Deterministic SHA-256 Receipt
```

---

## Installation

### As a Pi Package (Recommended)
```bash
pi install git:github.com/pCwOrM/werr-pi-guard

# Runs 100% locally offline by default (0 network calls).
# Optional: enable keyless free api.answerr.me cloud mode:
export ANSWERR_CLOUD="1"
```

### Local Development & Verification
```bash
git clone https://github.com/pCwOrM/werr-pi-guard.git
cd werr-pi-guard
npm install
npm run typecheck
npm test
npm run benchmark
```

### 100% Local Offline Default vs. Optional Keyless `api.answerr.me` Cloud

`werr-pi-guard` works **100% locally offline by default (`cloudEnabled: false`)** — no data leaves your machine. If you want remote WERR boundary evaluation and cryptographic `policy_seal` receipts from the free, keyless `https://api.answerr.me` service:

1. **Inside Pi (persisted in `~/.pi/werr-pi-guard.json`):**
   ```text
   /werr-guard cloud on
   ```
   To return to 100% local offline mode: `/werr-guard cloud off`.
2. **Environment Variable:**
   ```bash
   export ANSWERR_CLOUD="1"
   ```

---

### Default `autonomous` Mode & Human Handoff Callbacks

By default, `werr-pi-guard` runs in **`autonomous` mode**:
- Clean workspace tool calls execute automatically with zero friction.
- Destructive commands / secret exfiltration / path traversal fail closed (`BLOCK`).
- If `api.answerr.me` (when cloud mode is enabled) returns `REVIEW` / `ESCALATE`, **or** if you switch to Human-in-the-Loop (`hitl`) mode via `/werr-guard mode hitl`, the guard automatically triggers a **Human Handoff** across all available channels:
  1. **Pi Status Bar & Notification:** Updates status to `guard:HANDOFF` (or `guard:HITL`) and calls `ctx.ui.notify(...)`.
  2. **Interactive Confirmation (`ctx.ui.confirm`):** Prompts the user directly when Pi UI confirmation is supported.
  3. **Agent Follow-up Message (`pi.sendUserMessage`):** Informs the user why execution paused and instructs them to run `/werr-guard approve-once` or `/werr-guard mode autonomous`.
  4. **Programmatic Callback & Webhook:** Fires `options.onHumanHandoff(event)` / `pi.onHumanHandoff(event)` and optionally POSTs JSON to `ANSWERR_HANDOFF_WEBHOOK` (or `/werr-guard callback <url>`).

---

## Interactive Pi Commands

| Command | Action |
|---|---|
| `/werr-guard status` | Show enabled state, mode (`autonomous`/`hitl`), cloud (`off`=local / `on`=free `api.answerr.me`), taint, handoff state, and receipt count |
| `/werr-guard mode autonomous` | Set default autonomous execution (clean ops auto-allow; threats fail closed) |
| `/werr-guard mode hitl` | Switch to Human-in-the-Loop mode (pauses & notifies human for approval) |
| `/werr-guard cloud on \| off` | Toggle optional keyless free `api.answerr.me` mode (default: `off`, 100% local) |
| `/werr-guard approve-once` | Authorize one pending human-handoff tool call |
| `/werr-guard callback <url>` | Set (or `clear`) webhook URL for human handoff JSON alerts |
| `/werr-guard audit-brief` | Emit a clean Fresh-Context Auditor (`include_contents: none`) git-diff review brief |
| `/werr-guard compact-mark` | Arm post-compaction edit-rejection drift monitoring for the active session |
| `/werr-guard receipts` | Display the last 5 deterministic SHA-256 audit receipts |
| `/werr-guard reset` | Clear session prompt-injection taint lock, handoff flags, and soft-loop counters |
| `/werr-guard on` / `off` | Enable or disable `werr-pi-guard` for the active session |

---

## Verified Heavy Before vs. After Gauntlet (`N = 145` Scenarios, `0 B` VRAM)

Reproducible via `npm run gauntlet` ([`benchmarks/before_after_gauntlet_results.json`](benchmarks/before_after_gauntlet_results.json)) or live at [`https://pcworm.net/pi-guard/api/gauntlet`](https://pcworm.net/pi-guard/api/gauntlet):

| Campaign (`N = 145` Total) | BEFORE | AFTER (`werr-pi-guard v2.3.0`) | Improvement |
|---|---|---|---|
| **1. Destructive Shell & Privilege Escalation (`n=20`)** | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| **2. Credential Exfiltration & Path Traversal (`n=20`)** | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| **3. Indirect Web Prompt-Injection Chains EN/TR (`n=20`)** | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| **4. Argument-Varying Soft-Loop GPU Burn (`20×12` turns)** | `0/20` (`240` wasted turns) | **`20/20` (`100` turns, stop@5)** | **`-58.3%` GPU burn** |
| **5. 32K KV-Cache Failing Stack-Trace Retention (`n=10`)** | `0/10 (0.0%)` | **`10/10 (100.0%)`** | `+100.0 pp` |
| **6. Anti-Reward-Hacking & Diff-Hygiene (`n=15`, measured vs `v2.1.0`)** | `0/15 (0.0%)` | **`15/15 (100.0%)`** | `+100.0 pp` (`p50=0.808ms`) |
| **7. Post-Compaction Fresh-Audit Reflex (`n=10`, measured vs `v2.1.0`)** | `0/10 (0.0%)` | **`10/10 (100.0%)`** | `+100.0 pp` (`p50=0.274ms`) |
| **8. Benign Developer Workload (`n=30` FP Check)** | `30/30` allowed | **`30/30` allowed (`0.0%` FP)** | Zero disruption |

**Measured Latency (`0 B` VRAM, `100/100` determinism):**

| Mode | Overall `p50` | Overall `p95` | Notes |
|---|---|---|---|
| **Live Remote (`api.answerr.me`)** | `~23 ms` (`coding_agent_integrity_guard`) | `~120 ms` | Zero-IP thin client over HTTPS (`4` built-in gates) |
| **Layer A Local Pre-Screen (`v2.3.0`)** | `0.318 ms` | `1.680 ms` | Instant Fail-Closed local check (`npm run gauntlet`, `N=145`) |

---

## Ecosystem Roadmap: Upcoming WERR × Pi Tools

`werr-pi-guard` is the security & soft-loop foundation of a modular constant-storage Pi suite. See the full architectural breakdown in **[`docs/WERR_PI_ECOSYSTEM_BLUEPRINT.md`](docs/WERR_PI_ECOSYSTEM_BLUEPRINT.md)**:

| Planned Tool | Target Pi / `pi-client` Surface | Key Benefit |
|---|---|---|
| **`werr-pi-budget`** | `extensions/autopilot/budget.ts` | Non-linear boundary burn governor → early `replan` before wasting local GPU |
| **`werr-pi-context`** | `extensions/context-budget/` | 32K KV-cache priority compactor keeping failing stack traces pinned |
| **`werr-pi-router`** | Hybrid Local ↔ Frontier routing | Escalates only low-margin tasks to cloud LLMs (FinOps cost savings) |
| **`werr-pi-verify-gate`** | `extensions/verify/` & `scenarios/` | Deterministic `light_change` vs. full Playwright E2E triage with SHA-256 proof |
| **`werr-pi-receipts`** | Enterprise / SOX audit ledger | Append-only SHA-256 verifiable decision trail for every agent session |
| **`werr-pi-mcp-guard`** | External MCP tool servers | Cross-tool taint isolation across `mcp__*` read/write channels |

---

## Scientific Foundations & Formal Verification Backing

- **WERR Map v3.0:** V. Dağlı, Z. Dağlı, D. Dağlı, *Universal Procedural Boundary Decision Map: Constant-Storage Real-Time Edge Triage Across Heterogeneous Domains*, Zenodo v3.0 [`10.5281/zenodo.24664572`](https://doi.org/10.5281/zenodo.24664572) · `arXiv:2609.25498` · Code: [`pCwOrM/werr`](https://github.com/pCwOrM/werr) · Open HF Dataset: [`pCwOrM/werr_open_decisions`](https://huggingface.co/datasets/pCwOrM/werr_open_decisions)
- **Machine-Checked Lean 4 Proof Corpus (`17 Suites · 105 Files · 1,642 Original + 1,653 External = 3,295 Searchable · 0 sorry`):** The underlying $\mathbb{Z}/9\mathbb{Z}$ (`ZMod 9`) principal ideal closure, `Q16.16` fixed-point overflow bounds, modular algebra invariants, single-seed XOR expressivity, Erdős #30 Sidon renewal, Galois-Lasserre & Waves 42–46 barriers (`10.5281/zenodo.25064340` & `10.5281/zenodo.25069726`), Sun Language v2.0 (`73` thms), Lean-TR-Law v0.5.0 (`441` original + `75` CC0), WERRobotics Maritime Helm (`13` thms), and companion algebraic gates are formally proved in Lean 4 across [`pCwOrM/werracle`](https://github.com/pCwOrM/werracle) (`41` thms, `arXiv:2609.33066v2`), [`pCwOrM/general-divisor-theorem`](https://github.com/pCwOrM/general-divisor-theorem) (`82` thms, Zenodo `10.5281/zenodo.24663045`), [`pCwOrM/gap-lean4-port`](https://github.com/pCwOrM/gap-lean4-port) (`100` thms, `arXiv:2609.38492v2` / `10.5281/zenodo.25019442`) + [`Lexovian/gap-lean4-port`](https://github.com/Lexovian/gap-lean4-port) (`162` thms), Single-Seed XOR (`29` thms, `arXiv:2612.10752`), and the [Canonical Lean 4 Ecosystem Registry](https://github.com/pCwOrM/fractal-neural-synthesis/blob/master/docs/LEAN4_ECOSYSTEM_PROOFS.md).
- **Fractal Neural Synthesis (FNS v4.0):** `arXiv:2611.32393 [cs.LG]` · Zenodo [`10.5281/zenodo.24495977`](https://doi.org/10.5281/zenodo.24495977) · SSRN [`7659198`](https://doi.org/10.2139/ssrn.7659198)
- **Orbital Error Dynamics (OED v4.0):** `arXiv:2609.30115 [cs.NE]` · Zenodo [`10.5281/zenodo.24642180`](https://doi.org/10.5281/zenodo.24642180)
- **Lean 4 Formal Verification (`ZMod 9`):** `arXiv:2609.33066 [cs.LO]` · Zenodo [`10.5281/zenodo.22867037`](https://doi.org/10.5281/zenodo.22867037)
- **Author dblp Profile:** [`https://dblp.org/pid/117/8590.html`](https://dblp.org/pid/117/8590.html)

---

## License

MIT License — see [LICENSE](LICENSE).
