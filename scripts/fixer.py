#!/usr/bin/env python3
"""One-click safe patcher (DryRun / Apply / Re-scan Verify / Rollback) for 离线代码安全与形式化审查."""

from __future__ import annotations

import ast
import difflib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from integrity import is_safe_backup_id
from models import Finding, detect_language, get_work_dir


def _propose_line_patch(line: str, autofix_kind: str) -> Optional[str]:
    """Deterministic, high-confidence single-line remediations."""
    if autofix_kind == "py_shell_false":
        return re.sub(r"\bshell\s*=\s*True\b", "shell=False", line)
    if autofix_kind == "py_yaml_safe_load":
        return re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", line)
    if autofix_kind == "py_verify_true":
        return re.sub(r"\bverify\s*=\s*False\b", "verify=True", line)
    if autofix_kind == "py_bare_except":
        return re.sub(r"^(\s*)except\s*:", r"\1except Exception:", line)
    if autofix_kind == "py_mqtt_tls_secure":
        return re.sub(r"\.tls_insecure_set\s*\(\s*True\s*\)", ".tls_insecure_set(False)", line)
    return None


def _make_unified_diff(rel_file: str, old_lines: List[str], new_lines: List[str]) -> str:
    diff = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{rel_file}",
        tofile=f"b/{rel_file}",
        lineterm="",
    )
    return "\n".join(diff)


def _validate_syntax(file_path: Path, content: str) -> Tuple[bool, str]:
    if detect_language(file_path) == "python":
        try:
            ast.parse(content, filename=str(file_path))
            return True, "Python AST syntax valid"
        except SyntaxError as exc:
            return False, f"SyntaxError: {exc.msg} at line {exc.lineno}"
    return True, "No AST syntax checker required"


def preview_or_apply_fixes(
    findings_data: Dict[str, Any],
    repo_root: Path,
    apply_ids: Optional[List[str]] = None,
    apply_all_safe: bool = False,
) -> Dict[str, Any]:
    findings = [Finding.from_dict(x) for x in findings_data.get("findings", [])]
    apply_set = set(apply_ids or [])
    do_apply = bool(apply_set or apply_all_safe)

    work_dir = get_work_dir(repo_root)
    backup_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = work_dir / "backups" / backup_id

    results: List[Dict[str, Any]] = []
    backed_up_files: Dict[str, Path] = {}

    for f in findings:
        if f.state in {"FIXED", "DISMISSED"} or not f.autofix_kind:
            continue
        if apply_set and f.id not in apply_set:
            continue

        raw_fp = repo_root / f.file
        if raw_fp.is_symlink():
            results.append({'id': f.id, 'status': 'skipped', 'reason': 'Refused to patch symlink'})
            continue
        fp = raw_fp.resolve()
        if not fp.is_file():
            results.append({"id": f.id, "status": "skipped", "reason": "File not found"})
            continue
        try:
            fp.relative_to(repo_root.resolve())
        except ValueError:
            results.append({"id": f.id, "status": "skipped", "reason": "Outside repository root"})
            continue

        orig_text = fp.read_text(encoding="utf-8", errors="replace")
        orig_lines = orig_text.splitlines()
        if not (1 <= f.line <= len(orig_lines)):
            results.append({"id": f.id, "status": "skipped", "reason": "Line out of range"})
            continue

        new_line = _propose_line_patch(orig_lines[f.line - 1], f.autofix_kind)
        if new_line is None or new_line == orig_lines[f.line - 1]:
            results.append({
                "id": f.id,
                "status": "manual_review_required",
                "reason": "Requires contextual main-agent rewrite rather than blind single-line patch.",
            })
            continue

        new_lines = list(orig_lines)
        new_lines[f.line - 1] = new_line
        new_text = "\n".join(new_lines) + ("\n" if orig_text.endswith("\n") else "")
        diff = _make_unified_diff(f.file, orig_lines, new_lines)
        f.patch_diff = diff

        if not do_apply:
            results.append({"id": f.id, "file": f.file, "line": f.line, "status": "dry_run", "diff": diff})
            continue

        # Backup before write
        if f.file not in backed_up_files:
            bpath = backup_dir / f.file
            bpath.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fp, bpath)
            backed_up_files[f.file] = bpath

        ok, msg = _validate_syntax(fp, new_text)
        if not ok:
            results.append({"id": f.id, "file": f.file, "status": "rejected_syntax", "reason": msg})
            continue

        fp.write_text(new_text, encoding="utf-8")
        # Anti-overfitting post-patch re-scan verification (ACM CSUR 2024, 10.1145/3704997)
        from scanner import run_scan
        rescan = run_scan(target=fp, repo_root=repo_root, scan_scope="single_file")
        still_present = any(
            rf.get("rule_id") == f.rule_id and int(rf.get("line", -1)) == f.line
            for rf in rescan.get("findings", [])
        )
        if still_present:
            shutil.copy2(backed_up_files[f.file], fp)
            results.append({"id": f.id, "file": f.file, "status": "rolled_back_regression", "reason": "Post-patch re-scan showed original finding remained; auto-rolled back."})
            continue
        f.state = "FIXED"
        f.fix_source = "AUTO_PATCH"
        f.verification_note = f"Auto-patched ({f.autofix_kind}), syntax verified, and post-patch re-scan confirmed cleared. Backup: {backup_id}"
        results.append({"id": f.id, "file": f.file, "line": f.line, "status": "applied", "diff": diff})

    return {
        "schema_version": "1.0.0",
        "mode": "apply" if do_apply else "dry_run",
        "backup_id": backup_id if backed_up_files else None,
        "backup_dir": backup_dir.as_posix() if backed_up_files else None,
        "results": results,
        "findings": [f.to_dict() for f in findings],
    }


def rollback_backup(repo_root: Path, backup_id: str) -> Dict[str, Any]:
    if not is_safe_backup_id(backup_id):
        return {"status": "error", "reason": "Rejected invalid backup_id format (path traversal defense)."}
    work_dir = get_work_dir(repo_root)
    backups_root = (work_dir / "backups").resolve()
    backup_dir = (backups_root / backup_id).resolve()
    try:
        backup_dir.relative_to(backups_root)
    except ValueError:
        return {"status": "error", "reason": "Rejected backup path outside backups root."}
    if not backup_dir.is_dir():
        return {"status": "error", "reason": f"Backup not found: {backup_id}"}

    restored: List[str] = []
    for src in sorted(backup_dir.rglob("*")):
        if not src.is_file() or src.is_symlink():
            continue
        rel = src.relative_to(backup_dir)
        dst = (repo_root / rel).resolve()
        try:
            dst.relative_to(repo_root.resolve())
        except ValueError:
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        restored.append(rel.as_posix())

    return {"status": "rolled_back", "backup_id": backup_id, "restored_files": restored}
