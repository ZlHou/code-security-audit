/**
 * DSH host entrypoint for code-security-audit (v1.8.0).
 * Zero runtime dependencies:
 * - Registers the skill bundle automatically.
 * - Defensively auto-registers lightweight post-write/stop hooks when the host API supports them.
 */
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const inject = ["skills"];

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");
const AUDIT_SCRIPT = path.join(PLUGIN_ROOT, "scripts", "code_audit.py");

function runAuditHook(event, targetPath = "") {
  const args = [AUDIT_SCRIPT, "hook", "--event", event];
  if (targetPath) {
    if (String(targetPath).includes("\0")) {
      return { ok: false, status: 1, stdout: "", stderr: "Rejected NUL byte in targetPath" };
    }
    args.push(`--path=${targetPath}`);
  }
  const res = spawnSync("python3", args, {
    encoding: "utf-8",
    timeout: 30000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? 0,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
  };
}

export function apply(ctx) {
  const skillFile = path.join(PLUGIN_ROOT, "SKILL.md");
  if (ctx?.skills && typeof ctx.skills.register === "function") {
    ctx.skills.register({
      name: "code-security-audit",
      path: skillFile,
      root: PLUGIN_ROOT,
      version: "1.8.0",
    });
  }

  // Defensively attach automatic post-write/stop audit hooks if host exposes a hook API
  const registeredHooks = [];
  if (ctx?.hooks && typeof ctx.hooks.register === "function") {
    ctx.hooks.register("PostToolUse", (payload) => {
      const filePath = payload?.filePath || payload?.path || "";
      if (!filePath) return { decision: "allow" };
      const res = runAuditHook("post-write", filePath);
      if (!res.ok) {
        return { decision: "warn", message: res.stdout || res.stderr };
      }
      return { decision: "allow" };
    });
    registeredHooks.push("PostToolUse");

    ctx.hooks.register("Stop", () => {
      const res = runAuditHook("stop");
      if (!res.ok) {
        return { decision: "warn", message: res.stdout || res.stderr };
      }
      return { decision: "allow" };
    });
    registeredHooks.push("Stop");
  }

  return {
    name: "code-security-audit",
    version: "1.8.0",
    root: PLUGIN_ROOT,
    skillFile,
    registeredHooks,
  };
}

export default { inject, apply };
