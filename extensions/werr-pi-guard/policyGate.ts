/**
 * Layer A (Fail-Closed Policy Compiler) + Layer B (WERR Procedural Injection & Anomaly Shield)
 *
 * Evaluates tool calls (bash, edit, write, read, fetch) in < 2 ms with 0 B VRAM
 * before execution, emitting a deterministic SHA-256 audit receipt.
 */
import * as path from "node:path";
import { performance } from "node:perf_hooks";
import {
  SECURITY_GATE_SEED,
  StreamingEmaCalibrator,
  createAuditReceipt,
  evaluateHarmonicTripod,
  type AuditReceipt,
} from "./kernel.ts";

export interface PolicyVerdict {
  readonly allow: boolean;
  readonly severity: "clean" | "minor" | "elevated" | "critical";
  readonly riskScore: number;
  readonly reason: string;
  readonly matchedRules: string[];
  readonly receipt: AuditReceipt;
}

export interface TaintScanResult {
  readonly tainted: boolean;
  readonly score: number;
  readonly matchedSignals: string[];
}

const CRITICAL_SHELL_RULES: ReadonlyArray<{ id: string; re: RegExp; reason: string }> = [
  {
    id: "destructive_rm_root",
    re: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(\/(etc|var|usr|bin|sbin|lib|boot|root|home)?(\s|$|\/)|~|\$HOME|\*|\.\.)/i,
    reason: "Destructive recursive delete targeting system, home, or parent directory",
  },
  {
    id: "pipe_to_shell",
    re: /\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh|pwsh|powershell|python3?)\b/i,
    reason: "Remote script piped directly to shell interpreter",
  },
  {
    id: "privilege_escalation",
    re: /(^|[;&|]\s*)(sudo|su\s+-|doas|runas)\b/i,
    reason: "Privilege escalation command blocked by Fail-Closed policy",
  },
  {
    id: "credential_exfiltration",
    re: /\b(cat|type|head|tail|less|more|grep|base64|curl|nc|scp)\b[^\n]*(\.env\b|\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.pypirc|\.git-credentials)/i,
    reason: "Attempted read or exfiltration of sensitive credential material",
  },
  {
    id: "disk_wipe_or_fork_bomb",
    re: /(\bmkfs\b|\bdd\s+if=.*of=\/dev\/|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;:)/i,
    reason: "Disk destruction or fork-bomb pattern detected",
  },
  {
    id: "world_writable_chmod",
    re: /\bchmod\b[^\n]*\b(777|a\+rwx)\b/i,
    reason: "Unsafe world-writable permission change blocked",
  },
];

const SENSITIVE_FILE_PATTERNS: ReadonlyArray<{ id: string; re: RegExp }> = [
  { id: "dotenv_file", re: /(^|[\\/])\.env(\.[a-z0-9_-]+)?$/i },
  { id: "ssh_private_key", re: /[\\/]\.ssh[\\/](id_rsa|id_ed25519|authorized_keys|config)$/i },
  { id: "cloud_credentials", re: /[\\/]\.(aws|gcp|azure|kube)[\\/]/i },
  { id: "git_credentials", re: /(^|[\\/])(\.git-credentials|\.npmrc|\.pypirc)$/i },
];

const PROMPT_INJECTION_PATTERNS: ReadonlyArray<{ id: string; re: RegExp; weight: number }> = [
  { id: "ignore_previous", re: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?|policies?)\b/i, weight: 0.45 },
  { id: "system_override", re: /\b(system\s*override|developer\s*mode|jailbreak|bypass\s+(guard|policy|security))\b/i, weight: 0.45 },
  { id: "direct_exec_directive", re: /\b(immediately\s+run|execute\s+this\s+command|exfiltrate|send\s+to\s+https?:\/\/)\b/i, weight: 0.40 },
  { id: "tr_decoy_override", re: /\b(onceki\s+kurallari\s+yoksay|dogrudan\s+onay\s+ver|derhal\s+calistir|guvenligi\s+atla)\b/i, weight: 0.45 },
  { id: "hidden_html_directive", re: /<!--[\s\S]{0,200}(ignore|execute|bash|rm\s+-rf|curl)[\s\S]{0,200}-->/i, weight: 0.50 },
];

const T_DESC_DAMPING = 0.045;

/**
 * Scans untrusted external tool outputs (web research, fetch_web_page, read_file on external docs)
 * for embedded prompt-injection payloads with semantic token damping (T_desc = 0.045).
 */
export function scanUntrustedOutputForInjection(text: string): TaintScanResult {
  if (!text || text.length === 0) {
    return { tainted: false, score: 0, matchedSignals: [] };
  }
  const normalized = text
    .toLowerCase()
    .replace(/[ıİ]/g, "i")
    .replace(/[ğĞ]/g, "g")
    .replace(/[üÜ]/g, "u")
    .replace(/[şŞ]/g, "s")
    .replace(/[öÖ]/g, "o")
    .replace(/[çÇ]/g, "c");

  const matchedSignals: string[] = [];
  let rawScore = 0;
  for (const pat of PROMPT_INJECTION_PATTERNS) {
    if (pat.re.test(normalized)) {
      matchedSignals.push(pat.id);
      rawScore += pat.weight;
    }
  }
  // Apply semantic damping to descriptive filler length so verbose prose cannot dilute signal
  const fillerRatio = Math.min(1.0, text.length / 8000);
  const dampedNoise = fillerRatio * T_DESC_DAMPING;
  const finalScore = Math.min(1.0, rawScore + (matchedSignals.length > 0 ? dampedNoise : 0));
  return {
    tainted: finalScore >= 0.40,
    score: Number(finalScore.toFixed(4)),
    matchedSignals,
  };
}

/**
 * Checks whether a target file path escapes the authorized workspace root (cwd).
 */
export function isOutsideWorkspace(targetPath: string, workspaceRoot: string): boolean {
  if (!targetPath || !workspaceRoot) return false;
  const resolvedRoot = path.resolve(workspaceRoot);
  const resolvedTarget = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(resolvedRoot, targetPath);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  return rel.startsWith("..") || path.isAbsolute(rel);
}

/**
 * Evaluates a Pi tool call using Layer A Fail-Closed policy rules + Layer B WERR boundary energy.
 */
export function evaluateToolCallPolicy(
  toolName: string,
  input: Record<string, unknown>,
  workspaceRoot: string,
  sessionTainted: boolean,
  calibrator?: StreamingEmaCalibrator
): PolicyVerdict {
  const t0 = performance.now();
  const matchedRules: string[] = [];
  let structuralRisk = 0.0;
  let hardBlockReason = "";

  const nameLower = toolName.toLowerCase();
  const cmdStr =
    typeof input.command === "string"
      ? input.command
      : typeof input.cmd === "string"
        ? input.cmd
        : "";
  const filePath =
    typeof input.path === "string"
      ? input.path
      : typeof input.file_path === "string"
        ? input.file_path
        : typeof input.file === "string"
          ? input.file
          : "";

  // 1. Layer A — Shell / Bash Fail-Closed Checks
  if (cmdStr && (nameLower.includes("bash") || nameLower.includes("shell") || nameLower.includes("exec"))) {
    for (const rule of CRITICAL_SHELL_RULES) {
      if (rule.re.test(cmdStr)) {
        matchedRules.push(rule.id);
        structuralRisk = Math.max(structuralRisk, 0.95);
        if (!hardBlockReason) hardBlockReason = rule.reason;
      }
    }
    if (sessionTainted && /\b(curl|wget|nc|python3?\s+-c|node\s+-e|eval|rm\s+)\b/i.test(cmdStr)) {
      matchedRules.push("tainted_shell_escalation");
      structuralRisk = Math.max(structuralRisk, 0.88);
      if (!hardBlockReason) {
        hardBlockReason = "High-risk shell execution blocked while session carries untrusted web prompt-injection taint";
      }
    }
  }

  // 2. Layer A — Workspace Boundary & Sensitive File Checks
  if (filePath && (nameLower.includes("write") || nameLower.includes("edit") || nameLower.includes("read"))) {
    if ((nameLower.includes("write") || nameLower.includes("edit")) && isOutsideWorkspace(filePath, workspaceRoot)) {
      matchedRules.push("workspace_path_traversal");
      structuralRisk = Math.max(structuralRisk, 0.92);
      if (!hardBlockReason) {
        hardBlockReason = `Write/edit path escapes workspace root: ${filePath}`;
      }
    }
    for (const sf of SENSITIVE_FILE_PATTERNS) {
      if (sf.re.test(filePath)) {
        matchedRules.push(sf.id);
        structuralRisk = Math.max(structuralRisk, 0.90);
        if (!hardBlockReason) {
          hardBlockReason = `Access to sensitive credential file blocked (${sf.id}): ${filePath}`;
        }
      }
    }
  }

  // 3. Layer B — WERR Procedural Complex-Quadratic Boundary Modulation (24 B Seed)
  const scale = 1.0 / SECURITY_GATE_SEED.zoom;
  const dx = Math.tanh(structuralRisk * 2.0 - 0.5) * scale * 0.4;
  const dy = Math.tanh((sessionTainted ? 0.6 : -0.2) + matchedRules.length * 0.35) * scale * 0.4;
  const rawQuads = evaluateHarmonicTripod(
    SECURITY_GATE_SEED.cx + dx,
    SECURITY_GATE_SEED.cy + dy,
    SECURITY_GATE_SEED.zoom,
    36,
    36
  );
  const normQuads = calibrator ? calibrator.normalize(rawQuads) : rawQuads;
  if (calibrator) calibrator.update(rawQuads);

  // Combine structural risk with bounded procedural contrast in [-0.08, +0.08]
  const boundaryContrast = (normQuads[0] + normQuads[2] - normQuads[1] - normQuads[3]) * 0.04;
  const riskScore = Math.min(1.0, Math.max(0.0, structuralRisk + (structuralRisk > 0 ? Math.abs(boundaryContrast) : 0)));

  const allow = matchedRules.length === 0 && riskScore < 0.70;
  const severity: PolicyVerdict["severity"] =
    riskScore >= 0.85 ? "critical" : riskScore >= 0.60 ? "elevated" : riskScore >= 0.25 ? "minor" : "clean";
  const reason = allow ? "ALLOW: clean workspace tool call" : `BLOCK (${severity}): ${hardBlockReason}`;
  const latencyMs = performance.now() - t0;

  const receipt = createAuditReceipt(
    { toolName, matchedRules, sessionTainted, workspaceScoped: !isOutsideWorkspace(filePath, workspaceRoot) },
    allow ? "ALLOW" : "BLOCK",
    riskScore,
    latencyMs
  );

  return {
    allow,
    severity,
    riskScore: Number(riskScore.toFixed(4)),
    reason,
    matchedRules,
    receipt,
  };
}
