/**
 * werr-pi-guard — Pi Coding Agent Thin-Client Extension (Powered by api.answerr.me)
 *
 * Compatible with `@earendil-works/pi-coding-agent` and `Daeliel/pi-client`.
 * Sends structured operational telemetry to https://api.answerr.me/v1/decide
 * (configurable via ANSWERR_API_URL & ANSWERR_API_KEY) with Fail-Closed offline resilience.
 */
import { resolveAnswerrConfig, type AuditReceipt } from "./answerrClient.ts";
import {
  evaluateToolCallPolicy,
  scanUntrustedOutputForInjection,
} from "./policyGate.ts";
import { SoftLoopMonitor } from "./softLoopDetector.ts";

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
  const loopMonitor = new SoftLoopMonitor();
  const receipts: AuditReceipt[] = [];

  function pushReceipt(r: AuditReceipt) {
    receipts.push(r);
    if (receipts.length > 100) receipts.shift();
  }

  function updateStatus(ctx: PiExtensionContext) {
    if (!ctx.hasUI || !ctx.ui?.setStatus) return;
    const tag = !enabled ? "answerr:OFF" : sessionTainted ? "answerr:TAINTED" : "answerr:OK";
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

    // 1. Remote api.answerr.me Policy & Security Gate (with Fail-Closed fallback)
    const verdict = await evaluateToolCallPolicy(
      toolName,
      input,
      ctx.cwd ?? process.cwd(),
      sessionTainted
    );
    pushReceipt(verdict.receipt);

    if (!verdict.allow) {
      ctx.ui?.notify?.(
        `[werr-pi-guard] ${verdict.reason} (${verdict.receipt.engineSource}, sha256:${verdict.receipt.receiptSha256.slice(0, 12)})`,
        "warning"
      );
      return {
        block: true,
        reason: `${verdict.reason} [receipt:${verdict.receipt.receiptSha256.slice(0, 16)}]`,
      };
    }

    // 2. Soft-Loop Reflex Check via api.answerr.me
    const telemetry = loopMonitor.currentTelemetry(
      typeof event.contextUsagePct === "number" ? event.contextUsagePct : 0.3
    );
    const loopDecision = await loopMonitor.decide(telemetry);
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
      const cfg = resolveAnswerrConfig();
      if (sub === "on") {
        enabled = true;
        ctx.ui?.notify?.("[werr-pi-guard] Enabled (api.answerr.me thin-client guard active)", "info");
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
          .map((r) => `${r.verdict} (${r.engineSource}, ${r.latencyMs}ms, sha256=${r.receiptSha256.slice(0, 12)})`)
          .join("\n");
        ctx.ui?.notify?.(tail || "[werr-pi-guard] No audit receipts yet", "info");
      } else {
        ctx.ui?.notify?.(
          `[werr-pi-guard] enabled=${enabled} | api=${cfg.apiUrl} | key=${Boolean(cfg.apiKey)} | tainted=${sessionTainted} | receipts=${receipts.length}`,
          "info"
        );
      }
      updateStatus(ctx);
    },
  });
}
