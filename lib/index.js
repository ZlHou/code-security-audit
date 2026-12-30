/**
 * DSH host entrypoint for code-security-audit (v1.8.1).
 * Zero runtime dependencies:
 * - Registers the skill bundle automatically.
 * - Defensively auto-registers lightweight post-write/stop hooks when the host API supports them.
 * - Cross-platform Python resolution (supports Windows air-gapped hosts without python3 alias).
 */
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const inject = ["skills"];

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");
const AUDIT_SCRIPT = path.join(PLUGIN_ROOT, "scripts", "code_audit.py");

let cachedPython = null;

function resolvePythonCmd() {
  if (cachedPython) return cachedPython;
  const candidates = [];
  if (process.env.CODE_AUDIT_PYTHON) {
    candidates.push({ bin: process.env.CODE_AUDIT_PYTHON, prefix: [] });
  }
  if (process.platform === "win32") {
    candidates.push(
      { bin: "python", prefix: [] },
      { bin: "py", prefix: ["-3"] },
      { bin: "python3", prefix: [] }
    );
  } else {
    candidates.push(
      { bin: "python3", prefix: [] },
      { bin: "python", prefix: [] }
    );
  }
  for (const cand of candidates) {
    const probe = spawnSync(cand.bin, [...cand.prefix, "--version"], {
      encoding: "utf-8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (!probe.error && probe.status === 0) {
      cachedPython = cand;
      return cand;
    }
  }
  cachedPython = { bin: process.platform === "win32" ? "python" : "python3", prefix: [] };
  return cachedPython;
}

function runAuditHook(event, targetPath = "", cwd = "") {
  const args = [AUDIT_SCRIPT, "hook", "--event", event];
  if (targetPath) {
    if (String(targetPath).includes("\0")) {
      return { ok: false, status: 1, stdout: "", stderr: "Rejected NUL byte in targetPath" };
    }
    args.push(`--path=${targetPath}`);
  }
  const py = resolvePythonCmd();
  const res = spawnSync(py.bin, [...py.prefix, ...args], {
    cwd: cwd || process.cwd(),
    encoding: "utf-8",
    timeout: 30000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return {
    ok: !res.error && res.status === 0,
    status: res.status ?? 1,
    stdout: res.stdout || "",
    stderr: res.stderr || (res.error ? String(res.error.message || res.error) : ""),
  };
}

export function apply(ctx) {
  const skillFile = path.join(PLUGIN_ROOT, "SKILL.md");
  if (ctx?.skills && typeof ctx.skills.register === "function") {
    ctx.skills.register({
      name: "code-security-audit",
      path: skillFile,
      root: PLUGIN_ROOT,
      version: "1.8.1",
    });
  }

  // Defensively attach automatic post-write/stop audit hooks if host exposes a hook API
  const registeredHooks = [];
  if (ctx?.hooks && typeof ctx.hooks.register === "function") {
    ctx.hooks.register("PostToolUse", (payload) => {
      const filePath = payload?.filePath || payload?.path || "";
      if (!filePath) return { decision: "allow" };
      const res = runAuditHook("post-write", filePath, payload?.cwd || "");
      if (!res.ok) {
        return { decision: "warn", message: res.stdout || res.stderr };
      }
      return { decision: "allow" };
    });
    registeredHooks.push("PostToolUse");

    ctx.hooks.register("Stop", (payload) => {
      const res = runAuditHook("stop", "", payload?.cwd || "");
      if (!res.ok) {
        return { decision: "warn", message: res.stdout || res.stderr };
      }
      return { decision: "allow" };
    });
    registeredHooks.push("Stop");
  }

  return {
    name: "code-security-audit",
    version: "1.8.1",
    root: PLUGIN_ROOT,
    skillFile,
    registeredHooks,
  };
}

export default { inject, apply };
