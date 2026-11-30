---
name: werr-pi-guard
description: Zero-VRAM procedural System-1 security gate, prompt-injection shield, soft-loop breaker, and SHA-256 audit receipt extension for Pi coding agent sessions.
---

# werr-pi-guard

Use this skill when operating local LLMs (`Qwen 27B`, `Gemma 4`, `DeepSeek`, `Llama`) inside `@earendil-works/pi-coding-agent` or `Daeliel/pi-client`.

## Active Protections
1. **Fail-Closed Tool Gate (`tool_call`):** Blocks destructive shell commands (`rm -rf /`, `curl | bash`, `sudo`, `chmod 777`), credential reads (`.env`, `~/.ssh/*`, cloud credentials), and writes escaping the workspace root (`cwd`), emitting a SHA-256 audit receipt for every verdict.
2. **Untrusted Web Taint Shield (`tool_result`):** Scans `fetch_web_page` / `research` outputs for English and Turkish prompt-injection directives (`T_desc = 0.045` semantic damping). When tainted, high-risk shell tools are automatically locked until `/werr-guard reset`.
3. **WERR Soft-Loop Breaker (`tool_call` / `tool_result`):** Evaluates `(repeatRatio, readWithoutEdit, fruitlessStreak, contextUsagePct)` through a 24-byte complex-quadratic boundary kernel (`Quadro 2x2` + cyclic `Z/9Z` grid) to emit `CONTINUE`, `STEER`, `COMPACT`, or `HARD_STOP` before idle GPU burn.

## Commands
- `/werr-guard status` — Show guard status, taint state, and EMA sample count.
- `/werr-guard receipts` — Display the last 5 SHA-256 audit receipts.
- `/werr-guard reset` — Clear session prompt-injection taint and soft-loop counters.
- `/werr-guard on` / `/werr-guard off` — Enable or disable guard for the active session.
