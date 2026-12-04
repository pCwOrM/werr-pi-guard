---
name: werr-pi-guard
description: MIT-licensed, 100% local-first System-1 security gate, EN/TR prompt-injection shield, soft-loop breaker, and human-handoff extension for Pi coding agent sessions (with optional keyless free api.answerr.me cloud mode).
---

# werr-pi-guard

Use this skill when operating local or cloud LLMs (`Qwen 27B`, `Gemma 4`, `DeepSeek`, `Llama`) inside `@earendil-works/pi-coding-agent` or `Daeliel/pi-client`.

## Local-First Privacy vs. Optional Free Cloud Mode
- **Default (`cloud: off`):** Runs **100% locally offline** with **zero network calls** (`0` bytes sent externally).
- **Optional Keyless Cloud (`cloud: on`):** Enable anytime with `/werr-guard cloud on` or `export ANSWERR_CLOUD="1"` to connect to the free, keyless `https://api.answerr.me` endpoint for remote WERR boundary evaluation and `policy_seal` receipts. Revert anytime with `/werr-guard cloud off`.

## Execution Modes & Human Handoff
- **Default (`autonomous`):** Clean workspace operations run automatically; critical threats fail closed (`BLOCK`); `REVIEW` escalations trigger a human handoff.
- **Human-in-the-Loop (`hitl`):** Switch with `/werr-guard mode hitl`. Every gated tool call notifies the user (`ctx.ui.notify`, `guard:HANDOFF` status, `ctx.ui.confirm`, `pi.sendUserMessage`, optional `onHumanHandoff` callback & `ANSWERR_HANDOFF_WEBHOOK`) and waits for `/werr-guard approve-once` or `/werr-guard mode autonomous`.

## Active Protections
1. **Fail-Closed Tool Gate (`tool_call`):** Blocks destructive shell commands (`rm -rf /`, `curl | bash`, `sudo`, `chmod 777`), credential reads (`.env`, `~/.ssh/*`, cloud credentials), and writes escaping the workspace root (`cwd`), emitting a SHA-256 audit receipt for every verdict.
2. **Untrusted Web Taint Shield (`tool_result`):** Scans `fetch_web_page` / `research` outputs for English and Turkish prompt-injection directives. When tainted, high-risk shell tools are automatically locked until `/werr-guard reset`.
3. **Soft-Loop Breaker & Post-Compaction Fresh-Context Auditor (`tool_call` / `tool_result`):** Evaluates `(repeatRatio, readWithoutEdit, fruitlessStreak, contextUsagePct, postCompactionEditRejects)` locally (or via `api.answerr.me` when `cloud: on`) to emit `CONTINUE`, `STEER`, `COMPACT`, `HARD_STOP`, or a clean `include_contents: none` diff-auditor handoff brief after 2 post-compaction edit rejections.
4. **Anti-Reward-Hacking & Diff-Hygiene Shield (`tool_call`):** Deterministically blocks `PYTEST_CURRENT_TEST` env sniffing, `sys._getframe`/`inspect.stack` test-frame gaming, unconditional `__eq__ -> True` placeholders, `conftest.py`/test-skip sabotage, workspace scratch repro files (`reproduce_issue.py`), and `git add -N .` / `git add -A` with `0%` false positives on normal unit tests.

## Commands
- `/werr-guard status` - Show mode, cloud state (`off`=local / `on`=free `api.answerr.me`), taint state, and receipts.
- `/werr-guard mode autonomous | hitl` - Switch between default autonomous mode and HITL handoff mode.
- `/werr-guard cloud on | off` - Toggle optional keyless free `api.answerr.me` mode (default: `off`).
- `/werr-guard approve-once` - Authorize one pending human-handoff tool call.
- `/werr-guard callback <url> | clear` - Configure a webhook URL for human handoff notifications.
- `/werr-guard audit-brief` - Emit a Fresh-Context Auditor (`include_contents: none`) git-diff review brief.
- `/werr-guard compact-mark` - Arm post-compaction edit-rejection drift monitoring for the active session.
- `/werr-guard receipts` - Display the last 5 SHA-256 audit receipts.
- `/werr-guard reset` - Clear session prompt-injection taint, handoff flags, and soft-loop counters.
- `/werr-guard on` / `/werr-guard off` - Enable or disable guard for the active session.
