#!/usr/bin/env python3
"""Safe idempotent installer/uninstaller for code-security-audit hooks and AGENTS.md snippet."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import stat
from pathlib import Path
from typing import Any, Dict, List

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
AUDIT_SCRIPT = PLUGIN_ROOT / "scripts" / "code_audit.py"
AGENTS_SNIPPET = PLUGIN_ROOT / "adapters" / "codex" / "AGENTS_audit_snippet.md"

HOOK_MARKER = "code_audit.py"
GIT_BEGIN = "# BEGIN code-security-audit"
GIT_END = "# END code-security-audit"
MD_BEGIN = "<!-- BEGIN code-security-audit -->"
MD_END = "<!-- END code-security-audit -->"


SAFE_PY_RE = re.compile(r"^[A-Za-z0-9_./\\:\-]{1,200}$")

def _validate_python_cmd(python_cmd: str) -> str:
    if not SAFE_PY_RE.fullmatch(python_cmd) or ".." in python_cmd:
        raise ValueError(f"Rejected unsafe --python-cmd value: {python_cmd!r}")
    return python_cmd

def _hook_cmd(python_cmd: str, event: str, extra: str = "") -> str:
    py = _validate_python_cmd(python_cmd)
    script = shlex.quote(AUDIT_SCRIPT.as_posix())
    return f"{shlex.quote(py)} {script} hook --event {event}{extra}".strip()


def _build_claude_hooks(python_cmd: str) -> Dict[str, List[Dict[str, Any]]]:
    return {
        "PreToolUse": [
            {
                "matcher": "Write|Edit",
                "hooks": [
                    {
                        "type": "command",
                        "command": _hook_cmd(python_cmd, "pre-write", ' --path="$CLAUDE_FILE_PATH"'),
                    }
                ],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "Write|Edit",
                "hooks": [
                    {
                        "type": "command",
                        "command": _hook_cmd(python_cmd, "post-write", ' --path="$CLAUDE_FILE_PATH"'),
                    }
                ],
            }
        ],
        "Stop": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": _hook_cmd(python_cmd, "stop"),
                    }
                ]
            }
        ],
    }


def _entry_has_marker(entry: Dict[str, Any]) -> bool:
    for h in entry.get("hooks", []):
        if isinstance(h, dict) and HOOK_MARKER in str(h.get("command", "")):
            return True
    return False


def handle_claude(target: Path, python_cmd: str, uninstall: bool, dry_run: bool) -> str:
    settings_path = target / ".claude" / "settings.json"
    data: Dict[str, Any] = {}
    if settings_path.is_file():
        data = json.loads(settings_path.read_text(encoding="utf-8"))

    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}

    if uninstall:
        removed = 0
        for event in list(hooks.keys()):
            entries = hooks.get(event)
            if not isinstance(entries, list):
                continue
            kept = [e for e in entries if not (isinstance(e, dict) and _entry_has_marker(e))]
            removed += len(entries) - len(kept)
            if kept:
                hooks[event] = kept
            else:
                hooks.pop(event, None)
        if hooks:
            data["hooks"] = hooks
        else:
            data.pop("hooks", None)
        if removed == 0:
            return f"claude: nothing to remove in {settings_path}"
        if not dry_run:
            settings_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return f"claude: {'would remove' if dry_run else 'removed'} {removed} hook entry(ies) from {settings_path}"

    # Install / update idempotently
    desired = _build_claude_hooks(python_cmd)
    for event, new_entries in desired.items():
        existing = hooks.get(event, [])
        if not isinstance(existing, list):
            existing = []
        cleaned = [e for e in existing if not (isinstance(e, dict) and _entry_has_marker(e))]
        cleaned.extend(new_entries)
        hooks[event] = cleaned
    data["hooks"] = hooks

    if not dry_run:
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return f"claude: {'would install' if dry_run else 'installed'} PreToolUse/PostToolUse/Stop hooks in {settings_path}"


def handle_git_pre_commit(target: Path, python_cmd: str, fail_level: str, uninstall: bool, dry_run: bool) -> str:
    git_dir = target / ".git"
    if not git_dir.is_dir():
        return f"git-pre-commit: skipped ({git_dir} not found)"
    hook_path = git_dir / "hooks" / "pre-commit"
    existing = hook_path.read_text(encoding="utf-8") if hook_path.is_file() else "#!/usr/bin/env sh\n"

    block_re = re.compile(rf"\n?{re.escape(GIT_BEGIN)}.*?{re.escape(GIT_END)}\n?", re.S)
    if uninstall:
        if not block_re.search(existing):
            return f"git-pre-commit: nothing to remove in {hook_path}"
        updated = block_re.sub("\n", existing).rstrip() + "\n"
        if not dry_run:
            hook_path.write_text(updated, encoding="utf-8")
        return f"git-pre-commit: {'would remove' if dry_run else 'removed'} managed block from {hook_path}"

    py = shlex.quote(_validate_python_cmd(python_cmd))
    script = shlex.quote(AUDIT_SCRIPT.as_posix())
    fail_flag = "--fail-on-high" if fail_level == "HIGH" else ""
    extra_check = (
        f"{py} {script} scan --staged {fail_flag}".strip()
        if fail_level == "HIGH"
        else f"{py} {script} hook --event stop"
    )
    block = (
        f"\n{GIT_BEGIN}\n"
        f'if [ "${{ALLOW_CODE_AUDIT:-0}}" != "1" ]; then\n'
        f"  {extra_check} || exit 1\n"
        f"fi\n"
        f"{GIT_END}\n"
    )
    cleaned = block_re.sub("\n", existing).rstrip() + "\n"
    if not cleaned.startswith("#!"):
        cleaned = "#!/usr/bin/env sh\n" + cleaned
    updated = cleaned + block
    if not dry_run:
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        hook_path.write_text(updated, encoding="utf-8")
        mode = hook_path.stat().st_mode
        hook_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return f"git-pre-commit: {'would install' if dry_run else 'installed'} hook at {hook_path}"


def handle_codex_agents(target: Path, uninstall: bool, dry_run: bool) -> str:
    agents_path = target / "AGENTS.md"
    existing = agents_path.read_text(encoding="utf-8") if agents_path.is_file() else ""
    block_re = re.compile(rf"\n?{re.escape(MD_BEGIN)}.*?{re.escape(MD_END)}\n?", re.S)

    if uninstall:
        if not block_re.search(existing):
            return f"codex-agents: nothing to remove in {agents_path}"
        updated = block_re.sub("\n", existing).strip() + "\n"
        if not dry_run:
            agents_path.write_text(updated, encoding="utf-8")
        return f"codex-agents: {'would remove' if dry_run else 'removed'} managed block from {agents_path}"

    snippet = AGENTS_SNIPPET.read_text(encoding="utf-8").strip() if AGENTS_SNIPPET.is_file() else ""
    snippet = snippet.replace("<plugin>", PLUGIN_ROOT.as_posix())
    block = f"\n{MD_BEGIN}\n{snippet}\n{MD_END}\n"
    cleaned = block_re.sub("\n", existing).rstrip()
    updated = (cleaned + "\n" + block) if cleaned else block.lstrip()
    if not dry_run:
        agents_path.write_text(updated, encoding="utf-8")
    return f"codex-agents: {'would install' if dry_run else 'installed'} AGENTS.md snippet at {agents_path}"


def main() -> int:
    p = argparse.ArgumentParser(description="Install or uninstall code-security-audit automatic hooks")
    p.add_argument("--target", default=".", help="Target repository directory (default: current directory)")
    p.add_argument("--claude", action="store_true", help="Install/remove Claude Code hooks in .claude/settings.json")
    p.add_argument("--git-pre-commit", action="store_true", help="Install/remove Git pre-commit hook")
    p.add_argument("--codex-agents", action="store_true", help="Install/remove AGENTS.md rule snippet")
    p.add_argument("--all", action="store_true", help="Apply all supported targets")
    p.add_argument("--python-cmd", default="python3", help="Python executable name (use 'python' on Windows if needed)")
    p.add_argument("--fail-level", choices=["CRITICAL", "HIGH"], default="CRITICAL", help="Git pre-commit block threshold")
    p.add_argument("--dry-run", action="store_true", help="Preview actions without modifying files")
    p.add_argument("--uninstall", action="store_true", help="Remove managed hooks/snippets cleanly")
    args = p.parse_args()

    target = Path(args.target).resolve()
    if not target.is_dir():
        print(f"Error: target directory not found: {target}")
        return 2

    do_claude = args.all or args.claude
    do_git = args.all or args.git_pre_commit
    do_codex = args.all or args.codex_agents
    if not (do_claude or do_git or do_codex):
        do_claude = do_git = do_codex = True

    actions: List[str] = []
    if do_claude:
        actions.append(handle_claude(target, args.python_cmd, args.uninstall, args.dry_run))
    if do_git:
        actions.append(handle_git_pre_commit(target, args.python_cmd, args.fail_level, args.uninstall, args.dry_run))
    if do_codex:
        actions.append(handle_codex_agents(target, args.uninstall, args.dry_run))

    for line in actions:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
