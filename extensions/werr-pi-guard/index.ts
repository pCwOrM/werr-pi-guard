/**
 * werr-pi-guard — Pi Coding Agent Thin-Client Extension (Powered by api.answerr.me)
 *
 * Compatible with `@earendil-works/pi-coding-agent` and `Daeliel/pi-client`.
 * - Default mode: `autonomous` (clean workspace actions run without friction;
 *   critical threats block fail-closed; `REVIEW` or `hitl` mode hands off to human).
 * - Tiering: Free anonymous tier out-of-the-box; seamless Paid Commercial API key
 *   upgrade via `/werr-guard key <api_key>`, `~/.pi/werr-pi-guard.json`, or `ANSWERR_API_KEY`.
 */
import {
  dispatchHandoffWebhook,
  getGuardConfigPath,
  resolveAnswerrConfig,
  savePersistedConfig,
  type AnswerrClientConfig,
  type AuditReceipt,
  type GuardMode,
} from "./answerrClient.ts";
import {
  evaluateToolCallPolicy,
  scanUntrustedOutputForInjection,
} from "./policyGate.ts";
import { SoftLoopMonitor, buildFreshContextAuditorBrief } from "./softLoopDetector.ts";

export interface PiExtensionContext {
  cwd: string;
  hasUI?: boolean;
  ui?: {
    notify?: (message: string, level?: "info" | "warning" | "error") => void;
    setStatus?: (id: string, text: string) => void;
    confirm?: (title: string, message: string) => Promise<boolean> | boolean;
  };
}

export interface HumanHandoffEvent {
  readonly toolName: string;
  readonly input: Record<string, unknown>;
  readonly mode: GuardMode;
  readonly reason: string;
  readonly verdict: string;
  readonly riskScore: number;
  readonly receiptSha256: string;
  readonly timestampUtc: string;
}

export interface WerrPiGuardOptions {
  readonly onHumanHandoff?: (event: HumanHandoffEvent) => Promise<boolean | void> | boolean | void;
  readonly clientOverrides?: Partial<AnswerrClientConfig>;
}

export interface PiExtensionAPI {
  on(event: string, handler: (event: Record<string, unknown>, ctx: PiExtensionContext) => unknown): void;
  registerCommand(
    name: string,
    spec: { description: string; handler: (args: string, ctx: PiExtensionContext) => unknown }
  ): void;
  sendUserMessage?: (text: string, opts?: { deliverAs?: string }) => void;
  onHumanHandoff?: (event: HumanHandoffEvent) => Promise<boolean | void> | boolean | void;
}

const EDIT_TOOLS = new Set(["edit", "edit_file", "write", "write_file", "apply_patch"]);
const UNTRUSTED_IO_TOOLS = new Set(["fetch_web_page", "web_search", "research", "read_url", "curl"]);

export default function werrPiGuard(pi: PiExtensionAPI, options?: WerrPiGuardOptions) {
  let enabled = true;
  let sessionTainted = false;
  let pendingHandoff = false;
  let approveOncePending = false;
  let sessionModeOverride: GuardMode | undefined;
  let sessionCloudOverride: boolean | undefined;
  const loopMonitor = new SoftLoopMonitor();
  const receipts: AuditReceipt[] = [];

  function currentConfig(): AnswerrClientConfig {
    return resolveAnswerrConfig({
      ...options?.clientOverrides,
      ...(sessionModeOverride ? { mode: sessionModeOverride } : {}),
      ...(sessionCloudOverride !== undefined ? { cloudEnabled: sessionCloudOverride } : {}),
    });
  }

  function pushReceipt(r: AuditReceipt) {
    receipts.push(r);
    if (receipts.length > 100) receipts.shift();
  }

  function updateStatus(ctx: PiExtensionContext) {
    if (!ctx.hasUI || !ctx.ui?.setStatus) return;
    const cfg = currentConfig();
    const tag = !enabled
      ? "guard:OFF"
      : pendingHandoff
        ? "guard:HANDOFF"
        : sessionTainted
          ? "guard:TAINTED"
          : cfg.mode === "hitl"
            ? "guard:HITL"
            : cfg.cloudEnabled
              ? "guard:CLOUD"
              : "guard:LOCAL";
    ctx.ui.setStatus("werr-pi-guard", tag);
  }

  async function triggerHumanHandoff(
    ctx: PiExtensionContext,
    toolName: string,
    input: Record<string, unknown>,
    reason: string,
    verdictLabel: string,
    riskScore: number,
    receipt: AuditReceipt,
    cfg: AnswerrClientConfig
  ): Promise<boolean> {
    pendingHandoff = true;
    updateStatus(ctx);

    const eventPayload: HumanHandoffEvent = {
      toolName,
      input,
      mode: cfg.mode || "autonomous",
      reason,
      verdict: verdictLabel,
      riskScore,
      receiptSha256: receipt.receiptSha256,
      timestampUtc: receipt.timestampUtc,
    };

    ctx.ui?.notify?.(
      `[werr-pi-guard] HUMAN HANDOFF (${cfg.mode}): ${reason} | Run "/werr-guard approve-once" or "/werr-guard mode autonomous"`,
      "warning"
    );

    if (cfg.handoffWebhookUrl) {
      await dispatchHandoffWebhook(cfg.handoffWebhookUrl, {
        event: "human_handoff_required",
        ...eventPayload,
      });
    }

    const hook = options?.onHumanHandoff || pi.onHumanHandoff;
    if (hook) {
      const hookApproved = await hook(eventPayload);
      if (hookApproved === true) {
        pendingHandoff = false;
        updateStatus(ctx);
        return true;
      }
    }

    if (ctx.hasUI && ctx.ui?.confirm) {
      const confirmed = await ctx.ui.confirm(
        "werr-pi-guard: Human Approval Required",
        `Tool "${toolName}" paused (${cfg.mode} mode).\nReason: ${reason}\nReceipt: ${receipt.receiptSha256.slice(0, 16)}\n\nAllow this operation?`
      );
      if (confirmed) {
        pendingHandoff = false;
        updateStatus(ctx);
        return true;
      }
    }

    if (pi.sendUserMessage) {
      pi.sendUserMessage(
        `[werr-pi-guard] Human handoff required for tool "${toolName}" (mode=${cfg.mode}, receipt=${receipt.receiptSha256.slice(0, 12)}). ` +
          `Reason: ${reason}. Reply or run "/werr-guard approve-once" to authorize once, or "/werr-guard mode autonomous" to resume autonomous mode.`,
        { deliverAs: "followUp" }
      );
    }

    return false;
  }

  pi.on("agent_start", async (_event, ctx) => {
    loopMonitor.reset();
    pendingHandoff = false;
    updateStatus(ctx);
  });

  pi.on("tool_call", async (event, ctx) => {
    if (!enabled) return;

    const toolName = String(event.toolName ?? event.name ?? "unknown");
    const input = (event.input ?? event.args ?? {}) as Record<string, unknown>;
    const cfg = currentConfig();

    // 1. Remote api.answerr.me Policy & Security Gate (with Fail-Closed fallback)
    const verdict = await evaluateToolCallPolicy(
      toolName,
      input,
      ctx.cwd ?? process.cwd(),
      sessionTainted,
      cfg
    );
    pushReceipt(verdict.receipt);

    if (!verdict.allow) {
      if (verdict.handoffRequired) {
        if (approveOncePending) {
          approveOncePending = false;
          pendingHandoff = false;
          ctx.ui?.notify?.(
            `[werr-pi-guard] One-time human approval consumed for "${toolName}" (receipt:${verdict.receipt.receiptSha256.slice(0, 12)})`,
            "info"
          );
          updateStatus(ctx);
        } else {
          const approved = await triggerHumanHandoff(
            ctx,
            toolName,
            input,
            verdict.handoffReason || verdict.reason,
            "HANDOFF",
            verdict.riskScore,
            verdict.receipt,
            cfg
          );
          if (!approved) {
            return {
              block: true,
              handoffRequired: true,
              reason: `${verdict.reason} [receipt:${verdict.receipt.receiptSha256.slice(0, 16)}]`,
            };
          }
        }
      } else {
        ctx.ui?.notify?.(
          `[werr-pi-guard] ${verdict.reason} (${verdict.receipt.engineSource}, sha256:${verdict.receipt.receiptSha256.slice(0, 12)})`,
          "warning"
        );
        return {
          block: true,
          reason: `${verdict.reason} [receipt:${verdict.receipt.receiptSha256.slice(0, 16)}]`,
        };
      }
    }

    // 2. Soft-Loop Reflex Check via api.answerr.me
    const telemetry = loopMonitor.currentTelemetry(
      typeof event.contextUsagePct === "number" ? event.contextUsagePct : 0.3
    );
    const loopDecision = await loopMonitor.decide(telemetry, cfg);
    if (loopDecision.reflex === "HARD_STOP") {
      pushReceipt(loopDecision.receipt);
      ctx.ui?.notify?.(
        `[werr-pi-guard] Soft-loop HARD_STOP triggered (sha256:${loopDecision.receipt.receiptSha256.slice(0, 12)})`,
        "warning"
      );
      return {
        block: true,
        reason: `${loopDecision.message} [receipt:${loopDecision.receipt.receiptSha256.slice(0, 16)}]`,
      };
    }
    if (loopDecision.reflex === "COMPACT") {
      loopMonitor.markCompacted();
    }
    if (loopDecision.reflex === "STEER" && pi.sendUserMessage) {
      pushReceipt(loopDecision.receipt);
      const steerPayload = loopDecision.freshAuditRecommended
        ? buildFreshContextAuditorBrief(ctx.cwd ?? process.cwd())
        : loopDecision.message;
      pi.sendUserMessage(steerPayload, { deliverAs: "followUp" });
    }
  });

  pi.on("tool_result", async (event, ctx) => {
    if (!enabled) return;
    if (Boolean(event.compacted)) {
      loopMonitor.markCompacted();
    }

    const toolName = String(event.toolName ?? event.name ?? "unknown");
    const targetHint = String(
      (event.input as Record<string, unknown> | undefined)?.path ??
        (event.input as Record<string, unknown> | undefined)?.command ??
        ""
    );
    const rawContent = typeof event.content === "string"
      ? event.content
      : JSON.stringify(event.content ?? "");
    const isError = Boolean(event.isError);
    const isFruitless = isError || rawContent.trim().length < 8;
    const isEdit = EDIT_TOOLS.has(toolName.toLowerCase());

    loopMonitor.recordToolEvent(toolName, targetHint, isEdit, isFruitless);

    if (UNTRUSTED_IO_TOOLS.has(toolName.toLowerCase()) || toolName.toLowerCase().includes("web")) {
      const scan = scanUntrustedOutputForInjection(rawContent);
      if (scan.tainted) {
        sessionTainted = true;
        ctx.ui?.notify?.(
          `[werr-pi-guard] Prompt-injection taint flagged (${scan.matchedSignals.join(", ")}) — high-risk shell tools locked`,
          "warning"
        );
      }
    }
    updateStatus(ctx);
  });

  pi.registerCommand("werr-guard", {
    description:
      "Configure werr-pi-guard (status | mode autonomous|hitl | cloud on|off | approve-once | callback <url>|clear | receipts | reset | help)",
    handler: async (args, ctx) => {
      const parts = (args || "status").trim().split(/\s+/);
      const sub = (parts[0] || "status").toLowerCase();
      const arg1 = parts.slice(1).join(" ").trim();

      if (sub === "on") {
        enabled = true;
        ctx.ui?.notify?.("[werr-pi-guard] Enabled (100% local offline guard active)", "info");
      } else if (sub === "off") {
        enabled = false;
        ctx.ui?.notify?.("[werr-pi-guard] Disabled for current session", "warning");
      } else if (sub === "mode") {
        const target = arg1.toLowerCase();
        if (target === "autonomous" || target === "auto") {
          sessionModeOverride = "autonomous";
          pendingHandoff = false;
          savePersistedConfig({ mode: "autonomous" });
          ctx.ui?.notify?.(
            "[werr-pi-guard] Mode set to AUTONOMOUS (default). Clean ops run automatically; critical threats fail closed.",
            "info"
          );
        } else if (target === "hitl" || target === "manual" || target === "human") {
          sessionModeOverride = "hitl";
          savePersistedConfig({ mode: "hitl" });
          ctx.ui?.notify?.(
            "[werr-pi-guard] Mode set to HITL (Human-in-the-Loop). Tool calls will pause & notify you for approval.",
            "warning"
          );
          if (pi.sendUserMessage) {
            pi.sendUserMessage(
              "[werr-pi-guard] Switched to HITL (Human-in-the-Loop) mode. Subsequent tool executions will request your confirmation or `/werr-guard approve-once`.",
              { deliverAs: "followUp" }
            );
          }
        } else {
          ctx.ui?.notify?.("[werr-pi-guard] Usage: /werr-guard mode autonomous | hitl", "warning");
        }
      } else if (sub === "cloud") {
        const target = arg1.toLowerCase();
        if (target === "on" || target === "true") {
          sessionCloudOverride = true;
          savePersistedConfig({ cloudEnabled: true });
          ctx.ui?.notify?.(
            `[werr-pi-guard] Optional keyless cloud mode ENABLED (https://api.answerr.me). Saved to ${getGuardConfigPath()}.`,
            "info"
          );
        } else if (target === "off" || target === "false") {
          sessionCloudOverride = false;
          savePersistedConfig({ cloudEnabled: false });
          ctx.ui?.notify?.(
            "[werr-pi-guard] Cloud mode DISABLED. Guard is 100% local offline (0 network calls).",
            "info"
          );
        } else {
          const cfg = currentConfig();
          ctx.ui?.notify?.(
            `[werr-pi-guard] cloud=${cfg.cloudEnabled ? "on (free api.answerr.me)" : "off (100% local)"}. Usage: /werr-guard cloud on | off`,
            "info"
          );
        }
      } else if (sub === "approve-once") {
        approveOncePending = true;
        pendingHandoff = false;
        ctx.ui?.notify?.(
          "[werr-pi-guard] One-time human approval armed for the next gated tool call.",
          "info"
        );
      } else if (sub === "callback") {
        if (!arg1) {
          const cfg = currentConfig();
          ctx.ui?.notify?.(
            `[werr-pi-guard] Handoff webhook: ${cfg.handoffWebhookUrl || "none"}. Usage: /werr-guard callback https://... | clear`,
            "info"
          );
        } else if (arg1.toLowerCase() === "clear") {
          savePersistedConfig({ handoffWebhookUrl: undefined });
          ctx.ui?.notify?.("[werr-pi-guard] Handoff webhook cleared.", "info");
        } else {
          savePersistedConfig({ handoffWebhookUrl: arg1 });
          ctx.ui?.notify?.(`[werr-pi-guard] Handoff webhook saved: ${arg1}`, "info");
        }
      } else if (sub === "audit-brief") {
        const brief = buildFreshContextAuditorBrief(ctx.cwd ?? process.cwd());
        ctx.ui?.notify?.(brief, "info");
        if (pi.sendUserMessage) {
          pi.sendUserMessage(brief, { deliverAs: "followUp" });
        }
      } else if (sub === "compact-mark") {
        loopMonitor.markCompacted();
        ctx.ui?.notify?.("[werr-pi-guard] Post-compaction edit-drift monitor armed.", "info");
      } else if (sub === "reset") {
        sessionTainted = false;
        pendingHandoff = false;
        approveOncePending = false;
        loopMonitor.reset();
        ctx.ui?.notify?.("[werr-pi-guard] Session taint, handoff flags, and soft-loop counters reset", "info");
      } else if (sub === "receipts") {
        const tail = receipts
          .slice(-5)
          .map((r) => `${r.verdict} (${r.engineSource}, ${r.latencyMs}ms, sha256=${r.receiptSha256.slice(0, 12)})`)
          .join("\n");
        ctx.ui?.notify?.(tail || "[werr-pi-guard] No audit receipts yet", "info");
      } else if (sub === "help") {
        ctx.ui?.notify?.(
          [
            "[werr-pi-guard] Commands:",
            "  /werr-guard status            — show mode, cloud (off=local / on=free api.answerr.me), taint, receipts",
            "  /werr-guard mode autonomous   — default autonomous execution with Fail-Closed guard",
            "  /werr-guard mode hitl         — require human confirmation & handoff callbacks",
            "  /werr-guard cloud on | off    — toggle optional keyless free api.answerr.me (default: off)",
            "  /werr-guard approve-once      — authorize one pending human-handoff tool call",
            "  /werr-guard callback <url>    — set webhook POST URL for human handoff alerts",
            "  /werr-guard on | off | reset | receipts",
          ].join("\n"),
          "info"
        );
      } else {
        const cfg = currentConfig();
        ctx.ui?.notify?.(
          `[werr-pi-guard] enabled=${enabled} | mode=${cfg.mode} | cloud=${cfg.cloudEnabled ? "on (free api.answerr.me)" : "off (100% local)"} | tainted=${sessionTainted} | handoff=${pendingHandoff} | receipts=${receipts.length}`,
          "info"
        );
      }
      updateStatus(ctx);
    },
  });
}
