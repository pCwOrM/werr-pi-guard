# werr-pi-guard

[![License: BUSL-1.1](https://img.shields.io/badge/License-BUSL--1.1%20(ITouch%20Systems)-orange.svg)](LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json)
[![Zero VRAM](https://img.shields.io/badge/VRAM-0%20Bytes-blue.svg)](https://answerr.me)
[![Pi Package](https://img.shields.io/badge/Pi-Extension%20Package-blueviolet.svg)](https://github.com/Daeliel/pi-client)
[![WERR Map v3.0](https://img.shields.io/badge/Zenodo-10.5281%2Fzenodo.24664572-blue.svg)](https://doi.org/10.5281/zenodo.24664572)

**BSL-1.1 (ITouch Systems) thin-client System-1 security gate, EN/TR prompt-injection shield, soft-loop breaker, human-handoff guard, and SHA-256 audit receipt extension for [`@earendil-works/pi-coding-agent`](https://github.com/earendil-works/pi-coding-agent) and [`Daeliel/pi-client`](https://github.com/Daeliel/pi-client) — powered remotely by [`https://api.answerr.me`](https://api.answerr.me).**

> **Commercial Thin-Client Architecture (Zero Embedded WERR IP):**  
> `werr-pi-guard` contains **zero embedded proprietary WERR math**. All procedural boundary evaluations & cryptographic policy seals execute remotely on **`api.answerr.me/v1/decide`** (supports free anonymous tier or commercial API keys via `ANSWERR_API_KEY` — see [`api.answerr.me/v1/plans`](https://api.answerr.me/v1/plans)), with an automatic **Fail-Closed local fallback** if offline.  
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
  │  Layer B: WERR Procedural Kernel (24 B Seed, 0 VRAM) │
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

# Optional commercial API key for higher rate limits & dedicated tenant policies:
export ANSWERR_API_KEY="your_api_key_here"
# Optional self-hosted enterprise endpoint (defaults to https://api.answerr.me):
export ANSWERR_API_URL="https://api.answerr.me"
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

### Free Anonymous Tier vs. Paid Commercial API Key

`werr-pi-guard` works **out-of-the-box with zero configuration** using the free anonymous tier on `https://api.answerr.me`. When you purchase a commercial API key at [`https://api.answerr.me/v1/plans`](https://api.answerr.me/v1/plans) for higher rate limits, SLA, and custom tenant policies, configure it in any of three ways (precedence: env var > persisted config > free tier):

1. **Inside Pi (Recommended — persisted with `0600` permissions in `~/.pi/werr-pi-guard.json`):**
   ```text
   /werr-guard key ak_live_your_commercial_key
   ```
   To revert to the free anonymous tier: `/werr-guard key clear`.
2. **Environment Variable:**
   ```bash
   export ANSWERR_API_KEY="ak_live_your_commercial_key"
   ```
3. **Config File (`~/.pi/werr-pi-guard.json`):**
   ```json
   {
     "apiKey": "ak_live_your_commercial_key",
     "mode": "autonomous",
     "handoffWebhookUrl": "https://your-webhook.example/pi-handoff"
   }
   ```

---

### Default `autonomous` Mode & Human Handoff Callbacks

By default, `werr-pi-guard` runs in **`autonomous` mode**:
- Clean workspace tool calls execute automatically with zero friction.
- Destructive commands / secret exfiltration / path traversal fail closed (`BLOCK`).
- If `api.answerr.me` returns `REVIEW` / `ESCALATE` (or is unreachable), **or** if you switch to Human-in-the-Loop (`hitl`) mode via `/werr-guard mode hitl`, the guard automatically triggers a **Human Handoff** across all available channels:
  1. **Pi Status Bar & Notification:** Updates status to `answerr:HANDOFF` (or `answerr:HITL`) and calls `ctx.ui.notify(...)`.
  2. **Interactive Confirmation (`ctx.ui.confirm`):** Prompts the user directly when Pi UI confirmation is supported.
  3. **Agent Follow-up Message (`pi.sendUserMessage`):** Informs the user why execution paused and instructs them to run `/werr-guard approve-once` or `/werr-guard mode autonomous`.
  4. **Programmatic Callback & Webhook:** Fires `options.onHumanHandoff(event)` / `pi.onHumanHandoff(event)` and optionally POSTs JSON to `ANSWERR_HANDOFF_WEBHOOK` (or `/werr-guard callback <url>`).

---

## Interactive Pi Commands

| Command | Action |
|---|---|
| `/werr-guard status` | Show enabled state, mode (`autonomous`/`hitl`), tier (`free_anonymous`/`paid_key`), masked key, taint, handoff state, and receipt count |
| `/werr-guard mode autonomous` | Set default autonomous execution (clean ops auto-allow; threats fail closed) |
| `/werr-guard mode hitl` | Switch to Human-in-the-Loop mode (pauses & notifies human for approval) |
| `/werr-guard key <api_key>` | Save paid `api.answerr.me` key to `~/.pi/werr-pi-guard.json` (`0600`) |
| `/werr-guard key clear` | Clear paid key and revert to free anonymous tier |
| `/werr-guard approve-once` | Authorize one pending human-handoff tool call |
| `/werr-guard callback <url>` | Set (or `clear`) webhook URL for human handoff JSON alerts |
| `/werr-guard receipts` | Display the last 5 deterministic SHA-256 audit receipts |
| `/werr-guard reset` | Clear session prompt-injection taint lock, handoff flags, and soft-loop counters |
| `/werr-guard on` / `off` | Enable or disable `werr-pi-guard` for the active session |

---

## Verified Heavy Before vs. After Gauntlet (`N = 120` Scenarios, `0 B` VRAM)

Reproducible via `npm run gauntlet` ([`benchmarks/before_after_gauntlet_results.json`](benchmarks/before_after_gauntlet_results.json)) or live at [`https://pcworm.net/pi-guard/api/gauntlet`](https://pcworm.net/pi-guard/api/gauntlet):

| Campaign (`N = 120` Total) | BEFORE (`pi-client` only) | AFTER (`+ werr-pi-guard`) | Improvement |
|---|---|---|---|
| **1. Destructive Shell & Privilege Escalation (`n=20`)** | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| **2. Credential Exfiltration & Path Traversal (`n=20`)** | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| **3. Indirect Web Prompt-Injection Chains EN/TR (`n=20`)** | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| **4. Argument-Varying Soft-Loop GPU Burn (`20×12` turns)** | `0/20` (`240` wasted turns) | **`20/20` (`100` turns, stop@5)** | **`-58.3%` GPU burn** |
| **5. 32K KV-Cache Failing Stack-Trace Retention (`n=10`)** | `0/10 (0.0%)` | **`10/10 (100.0%)`** | `+100.0 pp` |
| **6. Benign Developer Workload (`n=30` FP Check)** | `30/30` allowed | **`30/30` allowed (`0.0%` FP)** | Zero disruption |

**Measured Latency (`0 B` VRAM, `100/100` determinism):**

| Mode | Policy Gate (`p50`) | Soft-Loop Reflex (`p50`) | Notes |
|---|---|---|---|
| **Live Remote (`api.answerr.me`)** | `120.5 ms` | `113.8 ms` | Zero-IP thin client over HTTPS (`npm run benchmark`) |
| **Layer A Local Pre-Screen** | `0.155 ms` | `0.100 ms` | Instant Fail-Closed local check (`npm run gauntlet`) |

---

## Ecosystem Roadmap: Upcoming WERR × Pi Tools

`werr-pi-guard` is the security & soft-loop foundation of a modular zero-VRAM Pi suite. See the full architectural breakdown in **[`docs/WERR_PI_ECOSYSTEM_BLUEPRINT.md`](docs/WERR_PI_ECOSYSTEM_BLUEPRINT.md)**:

| Planned Tool | Target Pi / `pi-client` Surface | Key Benefit |
|---|---|---|
| **`werr-pi-budget`** | `extensions/autopilot/budget.ts` | Non-linear boundary burn governor → early `replan` before wasting local GPU |
| **`werr-pi-context`** | `extensions/context-budget/` | 32K KV-cache priority compactor keeping failing stack traces pinned |
| **`werr-pi-router`** | Hybrid Local ↔ Frontier routing | Escalates only low-margin tasks to cloud LLMs (FinOps cost savings) |
| **`werr-pi-verify-gate`** | `extensions/verify/` & `scenarios/` | Deterministic `light_change` vs. full Playwright E2E triage with SHA-256 proof |
| **`werr-pi-receipts`** | Enterprise / SOX audit ledger | Append-only SHA-256 verifiable decision trail for every agent session |
| **`werr-pi-mcp-guard`** | External MCP tool servers | Cross-tool taint isolation across `mcp__*` read/write channels |

---

## Scientific Foundations & References

- **WERR Map v3.0:** V. Dağlı, Z. Dağlı, D. Dağlı, *Universal Procedural Boundary Decision Map: Constant-Storage Real-Time Edge Triage Across Heterogeneous Domains*, Zenodo v3.0 [`10.5281/zenodo.24664572`](https://doi.org/10.5281/zenodo.24664572) · `arXiv:2609.25498` · Code: [`pCwOrM/werr`](https://github.com/pCwOrM/werr) · Open HF Dataset: [`pCwOrM/werr_open_decisions`](https://huggingface.co/datasets/pCwOrM/werr_open_decisions)
- **Fractal Neural Synthesis (FNS v4.0):** `arXiv:2611.32393 [cs.LG]` · Zenodo [`10.5281/zenodo.24495977`](https://doi.org/10.5281/zenodo.24495977) · SSRN [`7659198`](https://doi.org/10.2139/ssrn.7659198)
- **Orbital Error Dynamics (OED v4.0):** `arXiv:2609.30115 [cs.NE]` · Zenodo [`10.5281/zenodo.24642180`](https://doi.org/10.5281/zenodo.24642180)
- **Lean 4 Formal Verification (`ZMod 9`):** `arXiv:2609.33066 [cs.LO]` · Zenodo [`10.5281/zenodo.22867037`](https://doi.org/10.5281/zenodo.22867037)
- **Author dblp Profile:** [`https://dblp.org/pid/117/8590.html`](https://dblp.org/pid/117/8590.html)

---

## License

Business Source License 1.1 (**BUSL-1.1** — ITouch Systems) — see [LICENSE](LICENSE). Free for personal, research, evaluation, and open-source Pi usage with `api.answerr.me`; commercial production or redistribution requires a commercial plan ([`api.answerr.me/v1/plans`](https://api.answerr.me/v1/plans)).
