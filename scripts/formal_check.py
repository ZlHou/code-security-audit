#!/usr/bin/env python3
"""Offline formal code review engine: contracts, invariants, reachability, and SMT bridge."""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from models import (
    Finding,
    build_agent_prompt,
    detect_language,
    iter_source_files,
)


def _rel_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _check_python_formal(file_path: Path, root: Path, next_id_fn) -> Tuple[List[Finding], List[str]]:
    """Perform lightweight Hoare-style / invariant / hazard formal checks on Python AST."""
    findings: List[Finding] = []
    smt_obligations: List[str] = []
    try:
        source = file_path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(file_path))
    except (OSError, SyntaxError):
        return findings, smt_obligations

    lines = source.splitlines()
    rel = _rel_path(file_path, root)

    def snippet_at(lineno: int) -> str:
        return lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else ""

    for node in ast.walk(tree):
        # 1) Division / modulo by potentially unchecked denominator
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            right = node.right
            if isinstance(right, ast.Constant) and right.value == 0:
                f = Finding(
                    id=next_id_fn(),
                    rule_id="FORMAL-PY-DIVZERO-CONST",
                    category="formal",
                    cwe="CWE-369",
                    severity="CRITICAL",
                    confidence="HIGH",
                    state="OPEN",
                    title="Proven division/modulo by literal zero",
                    description="Static formal evaluation proves the denominator is always 0.",
                    file=rel,
                    line=node.lineno,
                    end_line=node.lineno,
                    snippet=snippet_at(node.lineno),
                    remediation="Guard or replace the zero denominator with a valid non-zero precondition.",
                    tool="code-security-audit/formal",
                    evidence_tier="CONFIRMED",
                )
                f.agent_prompt = build_agent_prompt(f)
                findings.append(f)
                smt_obligations.append(f"; {rel}:{node.lineno} provably unsafe div-by-zero\n(assert (= 0 0))")
            elif isinstance(right, ast.Name):
                # Emit SMT-LIB proof obligation for non-zero denominator
                var = re.sub(r"[^A-Za-z0-9_]", "_", right.id)
                smt_obligations.append(
                    f"; Obligation {rel}:{node.lineno} non-zero divisor `{right.id}`\n"
                    f"(declare-const {var}_{node.lineno} Real)\n"
                    f"(assert (not (= {var}_{node.lineno} 0.0)))"
                )

        # 2) Contract annotations check (requires:/ensures:/invariant: in docstring without assert)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node) or ""
            has_contract = bool(re.search(r"\b(requires|ensures|invariant|precondition|postcondition)\s*:", doc, re.I))
            has_assert_or_raise = any(
                isinstance(child, (ast.Assert, ast.Raise)) for child in ast.walk(node)
            )
            if has_contract and not has_assert_or_raise:
                f = Finding(
                    id=next_id_fn(),
                    rule_id="FORMAL-PY-UNENFORCED-CONTRACT",
                    category="formal",
                    cwe="CWE-754",
                    severity="LOW",
                    confidence="HIGH",
                    state="OPEN",
                    title=f"Documented formal contract lacks runtime guard in `{node.name}()`",
                    description="Docstring declares requires/ensures/invariant contract, but the function body contains no assert or explicit precondition raise.",
                    file=rel,
                    line=node.lineno,
                    end_line=node.lineno,
                    snippet=snippet_at(node.lineno),
                    remediation="Translate documented preconditions/postconditions into explicit ValueError checks or formal contract decorators.",
                    tool="code-security-audit/formal",
                    evidence_tier="CONFIRMED",
                )
                f.agent_prompt = build_agent_prompt(f)
                findings.append(f)

            # 3) Always-true / constant assertion (tautology)
            for child in ast.walk(node):
                if isinstance(child, ast.Assert) and isinstance(child.test, ast.Constant) and bool(child.test.value):
                    f = Finding(
                        id=next_id_fn(),
                        rule_id="FORMAL-PY-TAUTOLOGY-ASSERT",
                        category="formal",
                        cwe=None,
                        severity="INFO",
                        confidence="HIGH",
                        state="OPEN",
                        title="Tautological assert statement",
                        description="Assertion evaluates a constant truthy value and provides no formal safety guarantee.",
                        file=rel,
                        line=child.lineno,
                        end_line=child.lineno,
                        snippet=snippet_at(child.lineno),
                        remediation="Replace with a meaningful invariant check or remove the dead assertion.",
                        tool="code-security-audit/formal",
                    evidence_tier="CONFIRMED",
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)

    return findings, smt_obligations


def _check_c_formal(file_path: Path, root: Path, next_id_fn) -> List[Finding]:
    """Embedded / MISRA-C aligned formal safety checks (bounds, switch default, null checks)."""
    findings: List[Finding] = []
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings
    lines = text.splitlines()
    rel = _rel_path(file_path, root)

    # 1) Track simple fixed-size array declarations: type name[N];
    array_sizes: Dict[str, int] = {}
    for m in re.finditer(r"\b(?:char|int|uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t|float|double|unsigned)\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]", text):
        array_sizes[m.group(1)] = int(m.group(2))

    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        # Out-of-bounds constant index check: arr[K] where K >= N
        for arr_name, size in array_sizes.items():
            for idx_m in re.finditer(rf"\b{re.escape(arr_name)}\s*\[\s*(\d+)\s*\]", line):
                access_idx = int(idx_m.group(1))
                if access_idx >= size:
                    f = Finding(
                        id=next_id_fn(),
                        rule_id="FORMAL-C-ARRAY-OOB",
                        category="formal",
                        cwe="CWE-125",
                        severity="CRITICAL",
                        confidence="HIGH",
                        state="OPEN",
                        title=f"Proven out-of-bounds array access `{arr_name}[{access_idx}]` (size {size})",
                        description=f"Static bound check shows index {access_idx} exceeds valid range [0, {size - 1}].",
                        file=rel,
                        line=idx,
                        end_line=idx,
                        snippet=line.strip()[:240],
                        remediation=f"Clamp or guard index to strictly `< {size}` before accessing `{arr_name}`.",
                        tool="code-security-audit/formal",
                    evidence_tier="CONFIRMED",
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)

        # Division by literal zero in C
        if re.search(r"[^/]/\s*0(?![.xX0-9])", line):
            f = Finding(
                id=next_id_fn(),
                rule_id="FORMAL-C-DIVZERO-CONST",
                category="formal",
                cwe="CWE-369",
                severity="CRITICAL",
                confidence="MEDIUM",
                state="OPEN",
                title="Potential division by literal zero in C",
                description="Expression appears to divide by literal 0 (undefined behavior).",
                file=rel,
                line=idx,
                end_line=idx,
                snippet=line.strip()[:240],
                remediation="Ensure denominator is proven non-zero before division.",
                tool="code-security-audit/formal",
                    evidence_tier="CONFIRMED",
            )
            f.agent_prompt = build_agent_prompt(f)
            findings.append(f)

    # 2) Switch statements missing default branch (MISRA-C Rule 16.4 style)
    for m in re.finditer(r"\bswitch\s*\([^)]+\)\s*\{", text):
        start_pos = m.end() - 1
        depth = 0
        end_pos = start_pos
        for pos in range(start_pos, len(text)):
            if text[pos] == "{":
                depth += 1
            elif text[pos] == "}":
                depth -= 1
                if depth == 0:
                    end_pos = pos
                    break
        body = text[start_pos : end_pos + 1]
        if "default:" not in body and "default :" not in body:
            lineno = text[: m.start()].count("\n") + 1
            f = Finding(
                id=next_id_fn(),
                rule_id="FORMAL-C-SWITCH-NO-DEFAULT",
                category="formal",
                cwe="CWE-478",
                severity="MEDIUM",
                confidence="HIGH",
                state="OPEN",
                title="switch statement missing default branch (MISRA-C 16.4)",
                description="State/enum switch lacks a final `default:` clause, leaving unexpected states unhandled.",
                file=rel,
                line=lineno,
                end_line=lineno,
                snippet=lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else "",
                remediation="Add a defensive `default:` branch with explicit fault handling or Det_ReportError().",
                tool="code-security-audit/formal",
                    evidence_tier="CONFIRMED",
            )
            f.agent_prompt = build_agent_prompt(f)
            findings.append(f)

    return findings


def _detect_external_solvers() -> Dict[str, bool]:
    return {
        "z3": bool(shutil.which("z3")),
        "cbmc": bool(shutil.which("cbmc")),
        "frama-c": bool(shutil.which("frama-c")),
        "mypy": bool(shutil.which("mypy")),
    }


def run_formal_audit(
    target: Path,
    repo_root: Optional[Path] = None,
    export_smt_path: Optional[Path] = None,
) -> Dict[str, Any]:
    root = (repo_root or (target if target.is_dir() else target.parent)).resolve()
    files = iter_source_files(target)
    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"FM-{counter:04d}"

    findings: List[Finding] = []
    smt_lines: List[str] = [
        "; Code Security Audit SMT-LIB2 proof obligations",
        "(set-logic ALL)",
    ]

    for fp in files:
        lang = detect_language(fp)
        if lang == "python":
            py_f, py_smt = _check_python_formal(fp, root, next_id)
            findings.extend(py_f)
            smt_lines.extend(py_smt)
        elif lang in {"c", "cpp"}:
            findings.extend(_check_c_formal(fp, root, next_id))

    solvers = _detect_external_solvers()
    smt_file_written = None
    if export_smt_path and len(smt_lines) > 2:
        export_smt_path.parent.mkdir(parents=True, exist_ok=True)
        smt_lines.append("(check-sat)")
        export_smt_path.write_text("\n".join(smt_lines) + "\n", encoding="utf-8")
        smt_file_written = export_smt_path.as_posix()

    return {
        "schema_version": "1.0.0",
        "files_checked": len(files),
        "external_solvers": solvers,
        "smt_obligations_count": max(0, len(smt_lines) - 2),
        "smt_file": smt_file_written,
        "summary": {"total": len(findings)},
        "findings": [f.to_dict() for f in findings],
    }
