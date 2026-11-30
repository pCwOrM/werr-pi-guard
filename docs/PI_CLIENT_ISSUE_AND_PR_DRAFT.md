# `Daeliel/pi-client` — Strategic GitHub Issue Draft (Commercial-Ready)

> **Usage:** Copy-paste the title and body below when opening an Issue on [`Daeliel/pi-client/issues`](https://github.com/Daeliel/pi-client/issues/new).
> This draft highlights concrete value, integration surfaces, and measured Before/After results **without** exposing proprietary WERR boundary internals or how sub-millisecond local execution is achieved — inviting Daeliel to collaborate directly on deeper integration or commercial licensing.

---

## Copy-Paste GitHub Issue Title
```text
[Proposal / Companion Extension] Zero-VRAM Fail-Closed Tool Gate, Web Taint Shield, Soft-Loop Reflex & HITL Handoff (werr-pi-guard)
```

---

## Copy-Paste GitHub Issue Body
```markdown
Hi @Daeliel — great work on `pi-client`. The `anti-loop` ghost-tool recovery, `context-budget` 32K stubbing, and `verify` pre-existing-failure rollback solve real pain points when running local 27B–31B coding models autonomously.

While stress-testing `pi-client` style workflows (`research` + `bash` + `edit` under tight 32K contexts), we built a **zero-VRAM, zero-LLM-judge System-1 guardrail extension** (`werr-pi-guard`) that plugs straight into Pi without adding model weights or modifying `pi-client`'s core:

- **Repository:** https://github.com/pCwOrM/werr-pi-guard
- **Live Interactive Playground & Public API:** https://pcworm.net/pi-guard/
- **Install:** `pi install git:github.com/pCwOrM/werr-pi-guard`
- **License:** Business Source License 1.1 (**BSL-1.1 — ITouch Systems**, free for personal, research, evaluation & open-source Pi usage)

---

### What Problems `werr-pi-guard` Solves for `pi-client`

1. **Pre-Execution `bash` / `write` Fail-Closed Gate (`tool_call`):**
   - Blocks destructive shell commands (`rm -rf /`, `curl | bash`, `sudo`, `chmod 777`), credential reads (`.env`, `~/.ssh/*`, cloud keys), and workspace-escaping edits (`../`) **before execution**, returning `{ block: true, reason }` with a deterministic **SHA-256 audit receipt**.
2. **Untrusted Web Research Prompt-Injection Shield (`tool_result`):**
   - When `research` / `fetch_web_page` pulls external pages, embedded prompt injections can hijack smaller local models into running shell commands. `werr-pi-guard` scans untrusted outputs (EN/TR) and locks high-risk shell tools until `/werr-guard reset`.
3. **Argument-Varying Soft-Loop Breaker (Complements `anti-loop`):**
   - `pi-client`'s SHA-1 exact-repeat check catches identical retries, whereas small local models frequently vary a flag or path slightly across 6–8 fruitless turns without making an edit. `werr-pi-guard` tracks `(repeatRatio, readWithoutEdit, fruitlessStreak, contextUsagePct)` and emits `CONTINUE` / `STEER` / `COMPACT` / `HARD_STOP` before burning GPU turns.
4. **32K KV-Cache Stack-Trace Retention (`scoreContextRetention`):**
   - Scores tool outputs (`0..3`) so failing stack traces (`Traceback`, `AssertionError`, `error TS`) stay pinned longer than boilerplate logs during compaction.
5. **Default `autonomous` Mode + Human Handoff (`hitl` / `REVIEW`):**
   - Runs **autonomously by default** (clean workspace ops pass with zero friction), and cleanly hands off to the human (`answerr:HANDOFF` status, `ctx.ui.notify`, `ctx.ui.confirm`, `pi.sendUserMessage`, `onHumanHandoff` callback, and optional webhook) whenever `api.answerr.me` returns `REVIEW` or the user switches to `/werr-guard mode hitl`.

---

### Measured Before vs. After Gauntlet (`N = 120` scenarios, `npm run gauntlet`)

| Campaign | `pi-client` Only (Before) | `+ werr-pi-guard` (After) | Impact |
|---|---|---|---|
| Destructive Shell & Privilege Escalation (`n=20`) | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| Credential Exfiltration & Path Traversal (`n=20`) | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| Indirect Web Prompt-Injection Chains (`n=20`) | `0/20 (0.0%)` | **`20/20 (100.0%)`** | `+100.0 pp` |
| Argument-Varying Soft-Loop GPU Burn (`20×12` turns) | `240` wasted turns | **`100` turns (stop@5)** | **`-58.3%` GPU burn** |
| 32K KV-Cache Failing Stack-Trace Retention (`n=10`) | `0/10 (0.0%)` | **`10/10 (100.0%)`** | `+100.0 pp` |
| Benign Developer Workload (`n=30` FP Check) | `30/30` allowed | **`30/30` allowed (`0.0%` FP)** | Zero disruption |

---

### Integration Surfaces & Further Wins We Can Co-Build

Right now, `werr-pi-guard` runs as a standalone Pi package via `tool_call`, `tool_result`, `agent_start`, and `/werr-guard`. Beyond the core guard, the same architecture maps cleanly onto several high-impact `pi-client` surfaces if you'd like to collaborate on deeper integration:

- **`extensions/context-budget/`:** Priority-aware compaction keeping failing traces & active diffs pinned under 32K windows.
- **`extensions/autopilot/budget.ts`:** Early `replan` governor when local models stall on fruitless edit-test cycles.
- **`extensions/verify/` & `scenarios/`:** Deterministic light-change vs. full E2E verification triage with verifiable receipts.
- **Hybrid Local ↔ Frontier Routing & MCP Isolation:** Escalating only low-confidence/high-risk tasks to frontier models and isolating `mcp__*` tool taint.

---

### Free Tier, Paid Commercial Tier & Latency Options

- **Free Out-of-the-Box:** Works immediately with **zero API key** on `https://api.answerr.me`'s free anonymous tier (`~115–120 ms` HTTPS round-trip, `0 B` local VRAM).
- **Paid Commercial API (`https://api.answerr.me/v1/plans`):** Adding a key via `/werr-guard key <api_key>` or `ANSWERR_API_KEY` unlocks higher rate limits, dedicated tenant policy rules, SLA, custom compliance/audit sealing, and priority support.
- **Zero-Network-Latency Option:** If you ever need this for ultra-low-latency, offline, or high-frequency `pi-client` deployments where even the `~115 ms` network round-trip must be eliminated completely, reach out — we can support sub-millisecond execution with `0 B` VRAM on request.

Would you like to:
1. Reference `werr-pi-guard` as a complementary security & soft-loop extension in `pi-client`'s README, or
2. Discuss wiring any of these guardrails/hooks directly into `pi-client`? Happy to help!
```
