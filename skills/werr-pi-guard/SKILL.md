---
name: werr-pi-guard
description: Commercial thin-client System-1 security gate, EN/TR prompt-injection shield, soft-loop breaker, and human-handoff extension for Pi coding agent sessions — powered remotely by api.answerr.me.
---

# werr-pi-guard

Use this skill when operating local or cloud LLMs (`Qwen 27B`, `Gemma 4`, `DeepSeek`, `Llama`) inside `@earendil-works/pi-coding-agent` or `Daeliel/pi-client`.

## Tiering: Free vs. Paid API Key
- **Free Anonymous Tier:** Works automatically out-of-the-box with no API key (`https://api.answerr.me`).
- **Paid Commercial Tier (`https://api.answerr.me/v1/plans`):** Configure a key anytime via:
  - `/werr-guard key <api_key>` (persisted to `~/.pi/werr-pi-guard.json` with `0600`)
  - `export ANSWERR_API_KEY="ak_live_..."`
  - Revert to free tier with `/werr-guard key clear`.

## Execution Modes & Human Handoff
- **Default (`autonomous`):** Clean workspace operations run automatically; critical threats fail closed (`BLOCK`); `REVIEW` escalations or offline failures trigger a human handoff.
- **Human-in-the-Loop (`hitl`):** Switch with `/werr-guard mode hitl`. Every gated tool call notifies the user (`ctx.ui.notify`, `answerr:HANDOFF` status, `ctx.ui.confirm`, `pi.sendUserMessage`, optional `onHumanHandoff` callback & `ANSWERR_HANDOFF_WEBHOOK`) and waits for `/werr-guard approve-once` or `/werr-guard mode autonomous`.

## Active Protections
1. **Remote `api.answerr.me` Policy Gate (`tool_call`):** Blocks destructive shell commands (`rm -rf /`, `curl | bash`, `sudo`, `chmod 777`), credential reads (`.env`, `~/.ssh/*`, cloud credentials), and writes escaping the workspace root (`cwd`), emitting a SHA-256 audit receipt for every verdict.
2. **Untrusted Web Taint Shield (`tool_result`):** Scans `fetch_web_page` / `research` outputs for English and Turkish prompt-injection directives. When tainted, high-risk shell tools are automatically locked until `/werr-guard reset`.
3. **Remote Soft-Loop Breaker (`tool_call` / `tool_result`):** Evaluates `(repeatRatio, readWithoutEdit, fruitlessStreak, contextUsagePct)` via `api.answerr.me/v1/decide` to emit `CONTINUE`, `STEER`, `COMPACT`, or `HARD_STOP` before idle GPU burn.

## Commands
- `/werr-guard status` — Show mode, tier (free/paid), masked key, taint state, and receipts.
- `/werr-guard mode autonomous | hitl` — Switch between default autonomous mode and HITL handoff mode.
- `/werr-guard key <api_key> | clear` — Configure or clear a paid `api.answerr.me` API key.
- `/werr-guard approve-once` — Authorize one pending human-handoff tool call.
- `/werr-guard callback <url> | clear` — Configure a webhook URL for human handoff notifications.
- `/werr-guard receipts` — Display the last 5 SHA-256 audit receipts.
- `/werr-guard reset` — Clear session prompt-injection taint, handoff flags, and soft-loop counters.
- `/werr-guard on` / `/werr-guard off` — Enable or disable guard for the active session.
