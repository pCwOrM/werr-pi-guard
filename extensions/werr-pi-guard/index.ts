/**
 * werr-pi-guard — Pi Coding Agent Extension Entry Point
 *
 * Compatible with `@earendil-works/pi-coding-agent` and `Daeliel/pi-client`.
 * Hooks into:
 *   - `agent_start`: resets per-turn soft-loop telemetry
 *   - `tool_call`: Layer A Fail-Closed policy + Layer B WERR procedural gate + soft-loop breaker
 *   - `tool_result`: untrusted output prompt-injection taint scan + progress telemetry
 *   - `/werr-guard`: live status, toggle, receipt inspection, and reset command
 */
import {
  StreamingEmaCalibrator,
  type AuditReceipt,
} from "./kernel.ts";
import {
  evaluateToolCallPolicy,
  scanUntrustedOutputForInjection,
} from "./policyGate.ts";
import { SoftLoopMonitor } from "./softLoopDetector.ts";

// Minimal structural types matching `@earendil-works/pi-coding-agent` ExtensionAPI
// so werr-pi-guard runs with zero runtime dependencies.
export interface PiExtensionContext {
  cwd: string;
  hasUI?: boolean;
  ui?: {
    notify?: (message: string, level?: "info" | "warning" | "error") => void;
    setStatus?: (id: string, text: string) => void;
  };
}

export interface PiExtensionAPI {
  on(event: string, handler: (event: Record<string, unknown>, ctx: PiExtensionContext) => unknown): void;
  registerCommand(
    name: string,
    spec: { description: string; handler: (args: string, ctx: PiExtensionContext) => unknown }
  ): void;
  sendUserMessage?: (text: string, opts?: { deliverAs?: string }) => void;
}

const EDIT_TOOLS = new Set(["edit", "edit_file", "write", "write_file", "apply_patch"]);
const UNTRUSTED_IO_TOOLS = new Set(["fetch_web_page", "web_search", "research", "read_url", "curl"]);

export default function werrPiGuard(pi: PiExtensionAPI) {
  let enabled = true;
  let sessionTainted = false;
  const calibrator = new StreamingEmaCalibrator(0.03);
  const loopMonitor = new SoftLoopMonitor();
  const receipts: AuditReceipt[] = [];

  function pushReceipt(r: AuditReceipt) {
    receipts.push(r);
    if (receipts.length > 100) receipts.shift();
  }

  function updateStatus(ctx: PiExtensionContext) {
    if (!ctx.hasUI || !ctx.ui?.setStatus) return;
    const tag = !enabled ? "werr:OFF" : sessionTainted ? "werr:TAINTED" : "werr:OK";
    ctx.ui.setStatus("werr-pi-guard", tag);
  }

  pi.on("agent_start", async (_event, ctx) => {
    loopMonitor.reset();
    updateStatus(ctx);
  });

  pi.on("tool_call", async (event, ctx) => {
    if (!enabled) return;

    const toolName = String(event.toolName ?? event.name ?? "unknown");
    const input = (event.input ?? event.args ?? {}) as Record<string, unknown>;

    // 1. Fail-Closed Security & Prompt-Injection Policy Gate
    const verdict = evaluateToolCallPolicy(
      toolName,
      input,
      ctx.cwd ?? process.cwd(),
      sessionTainted,
      calibrator
    );
    pushReceipt(verdict.receipt);

    if (!verdict.allow) {
      ctx.ui?.notify?.(
        `[werr-pi-guard] ${verdict.reason} (sha256:${verdict.receipt.receiptSha256.slice(0, 12)})`,
        "warning"
      );
      return {
        block: true,
        reason: `${verdict.reason} [receipt:${verdict.receipt.receiptSha256.slice(0, 16)}]`,
      };
    }

    // 2. Soft-Loop Reflex Check (catches subtle argument-varying loops)
    const telemetry = loopMonitor.currentTelemetry(
      typeof event.contextUsagePct === "number" ? event.contextUsagePct : 0.3
    );
    const loopDecision = loopMonitor.decide(telemetry);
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
    if (loopDecision.reflex === "STEER" && pi.sendUserMessage) {
      pushReceipt(loopDecision.receipt);
      pi.sendUserMessage(loopDecision.message, { deliverAs: "followUp" });
    }
  });

  pi.on("tool_result", async (event, ctx) => {
    if (!enabled) return;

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

    // Scan untrusted web/research outputs for embedded prompt-injection directives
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
    description: "Inspect or toggle werr-pi-guard (status | on | off | receipts | reset)",
    handler: async (args, ctx) => {
      const sub = (args || "status").trim().toLowerCase();
      if (sub === "on") {
        enabled = true;
        ctx.ui?.notify?.("[werr-pi-guard] Enabled (Fail-Closed + Soft-Loop Guard active)", "info");
      } else if (sub === "off") {
        enabled = false;
        ctx.ui?.notify?.("[werr-pi-guard] Disabled for current session", "warning");
      } else if (sub === "reset") {
        sessionTainted = false;
        loopMonitor.reset();
        ctx.ui?.notify?.("[werr-pi-guard] Session taint and soft-loop counters reset", "info");
      } else if (sub === "receipts") {
        const tail = receipts
          .slice(-5)
          .map((r) => `${r.verdict} (score=${r.score}, ${r.latencyMs}ms, sha256=${r.receiptSha256.slice(0, 12)})`)
          .join("\n");
        ctx.ui?.notify?.(tail || "[werr-pi-guard] No audit receipts yet", "info");
      } else {
        ctx.ui?.notify?.(
          `[werr-pi-guard] enabled=${enabled} | tainted=${sessionTainted} | receipts=${receipts.length} | ema_samples=${calibrator.sampleCount}`,
          "info"
        );
      }
      updateStatus(ctx);
    },
  });
}
