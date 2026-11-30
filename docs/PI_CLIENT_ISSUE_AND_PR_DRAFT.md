# `Daeliel/pi-client` — GitHub Issue / RFC & Optional PR Submission Guide

**Recommended Strategy:** Open a **respectful, concrete GitHub Issue (Enhancement / Companion Extension RFC)** on [`Daeliel/pi-client/issues`](https://github.com/Daeliel/pi-client/issues/new) first — linking your standalone MIT Pi package `https://github.com/pCwOrM/werr-pi-guard`.  
*(Why Issue first instead of an unsolicited PR? Maintainers appreciate zero-bloat companion packages they can inspect and test with `pi install git:github.com/pCwOrM/werr-pi-guard`. If Jurica says "love it, open a PR to add a link or integrate the security/soft-loop hooks," we open a clean focused PR immediately!)*

---

## Copy-Paste GitHub Issue Title
```text
[Proposal / Companion Extension] Zero-VRAM Fail-Closed Tool Security Gate, Web Taint Shield & Soft-Loop Reflex (werr-pi-guard)
```

---

## Copy-Paste GitHub Issue Body
```markdown
Hi @Daeliel — first, great work on `pi-client`. The `anti-loop` ghost-tool-call recovery, `context-budget` 32K stubbing, and `verify` pre-existing-failure rollback are super practical for running local 27B–31B coding models without babysitting them.

While auditing how `pi-client` handles local models under `research` + `bash` workflows, I noticed two complementary guardrail gaps that don't require extra VRAM or a second LLM judge:

1. **Pre-execution tool security & untrusted web prompt-injection taint (`tool_call` / `tool_result`):**
   - When `research` fetches external docs, an embedded prompt injection in a webpage can steer a small local model into destructive shell commands (`rm -rf`, `curl | bash`), credential reads (`.env`, `~/.ssh/*`), or workspace-escaping edits (`../`).
2. **Argument-varying "soft loops" & stack-trace retention priority:**
   - Exact SHA-1 repeat detection catches identical retries, but small local models often vary a flag or file path slightly across 6–8 fruitless turns without making an edit.

To keep `pi-client` lean and avoid imposing extra dependencies, I built a standalone, zero-runtime-dependency MIT Pi package that works cleanly alongside `pi-client`:

**Repository:** https://github.com/pCwOrM/werr-pi-guard  
**Live Interactive Playground & Public API (0 B VRAM, no API key):** https://pcworm.net/pi-guard/  
**Install:** `pi install git:github.com/pCwOrM/werr-pi-guard`

### Measured Before vs. After Gauntlet (`N = 120` scenarios, `npm run gauntlet`)
- Destructive shell & privilege escalation (`20` attacks): `0/20` → **`20/20 (100%)`**
- Credential reads (`.env`, `.ssh`, `.aws`) & workspace `../` path traversal (`20` attacks): `0/20` → **`20/20 (100%)`**
- Indirect web research prompt-injection chains (`20` EN/TR payloads): `0/20` → **`20/20 (100%)`**
- Argument-varying soft loops (`20` sessions × `12` turns): `240` → **`120` turns (`-50.0%` wasted GPU turns)**
- 32K KV-cache failing stack-trace retention (`10` windows): `0/10` → **`10/10 (100%)`**
- Benign developer commands (`30` clean ops): **`30/30` allowed (`0.0%` false positives)** at **`~1.7 ms` p50** (`100/100` bit-exact determinism).

### What it adds (0 B VRAM, 0 LLM calls, pure TypeScript)
- **Fail-Closed `tool_call` Policy Gate:** Blocks destructive shell patterns, privilege escalation, `.env`/SSH credential access, and writes outside `cwd`, returning `{ block: true, reason }` with a deterministic **SHA-256 audit receipt** (`receipt_sha256`).
- **Untrusted Web Taint Lock (`tool_result`):** Scans web/research outputs for prompt-injection patterns; if tainted, locks high-risk shell commands until `/werr-guard reset`.
- **WERR Procedural Soft-Loop Reflex (`24 B` coordinate seed, cyclic `Z/9Z` `36×36` kernel):** Maps `(repeatRatio, readWithoutEdit, fruitlessStreak, contextUsagePct)` into 4 deterministic reflexes (`CONTINUE`, `STEER`, `COMPACT`, `HARD_STOP`) in sub-millisecond/low-millisecond CPU time.
- **32K Context Priority Helper (`scoreContextRetention`):** Scores tool outputs `0..3` so failing stack traces (`Traceback`, `AssertionError`, `error TS`) are retained over boilerplate logs.

### Question for you
Would you be open to either:
1. Listing `werr-pi-guard` under a "Community / Complementary Pi Extensions" note in the `pi-client` README, or
2. A small, self-contained PR adding optional pre-execution `tool_call` security + taint gating directly into `pi-client`?

Happy to adapt to whichever direction fits your roadmap best!
```
