#!/usr/bin/env python3
"""Offline code review & security scanner (zero external runtime deps).

Features borrowed from modern SAST/secret plugins:
- Multi-pack JSON rules (CWE Top 25 2025, OWASP Top 10:2025, MISRA-C / ISO 26262 / ISO 21434)
- Inline suppressions: `# audit-ignore: RULE_ID` or `// audit-ignore: all`
- Shannon entropy secret detection
- Stable SHA-256 fingerprints for baseline diff scanning
- Native SARIF 2.1.0 export for VS Code SARIF Viewer & CI/CD
"""

from __future__ import annotations

import ast
import hashlib
import json
import math
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from integrity import check_suppression_allowed, detect_bidi_trojan_lines, detect_prompt_injection_lines, verify_rules_integrity
from models import (
    SEVERITY_ORDER,
    Finding,
    build_agent_prompt,
    capture_execution_context,
    compute_calibration_metrics,
    detect_language,
    iter_source_files,
)

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "security_rules.json"


def compute_fingerprint(rule_id: str, rel_file: str, snippet: str) -> str:
    norm = re.sub(r"\s+", " ", snippet.strip())
    raw = f"{rule_id}|{rel_file}|{norm}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:16]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def load_rules(rules_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    if rules_path is not None:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
        return data.get("rules", [])
    rules_dir = DEFAULT_RULES_PATH.parent
    merged: List[Dict[str, Any]] = []
    for rp in sorted(rules_dir.glob("*.json")):
        try:
            data = json.loads(rp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("rules"), list):
            merged.extend(data["rules"])
    return merged




def _normalize_adversarial_line(line: str) -> str:
    """Normalize inline C-style obfuscation comments and zero-width chars (Shield Broken / ShadowCode defense)."""
    cleaned = re.sub(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]", "", line)
    cleaned = re.sub(r"/\*[^*]*\*/", "", cleaned)
    return cleaned


def _find_enclosing_symbol(lines: List[str], lineno: int, lang: str) -> str:
    """Best-effort enclosing function/class name for explainable root-cause trace (IEEE TSE 2025)."""
    pat = re.compile(r"^\s*(?:async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)") if lang == "python" else re.compile(
        r"^\s*(?:[A-Za-z_][A-Za-z0-9_*\s]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{?\s*$"
    )
    for idx in range(min(lineno - 1, len(lines) - 1), -1, -1):
        m = pat.match(lines[idx])
        if m:
            return m.group(1)
    return "<module>"

def _read_lines(path: Path) -> List[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _rel_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _is_suppressed(lines: List[str], lineno: int, rule_id: str, severity: str = "MEDIUM") -> Tuple[bool, str]:
    """Hardened inline suppression: CRITICAL requires specific rule_id + reason=... and rejects injection."""
    check_indices = [lineno - 1]
    if lineno >= 2:
        check_indices.append(lineno - 2)
    for idx in check_indices:
        if 0 <= idx < len(lines):
            allowed, reason = check_suppression_allowed(lines[idx], rule_id, severity)
            if allowed:
                return True, reason
            if reason.startswith("blocked_"):
                return False, reason
    return False, "none"


def _scan_regex_rules(
    file_path: Path,
    root: Path,
    rules: List[Dict[str, Any]],
    next_id_fn,
) -> Tuple[List[Finding], int]:
    lang = detect_language(file_path)
    lines = _read_lines(file_path)
    if not lines:
        return [], 0

    findings: List[Finding] = []
    suppressed = 0
    rel = _rel_path(file_path, root)

    for rule in rules:
        langs = rule.get("languages", ["*"])
        if "*" not in langs and lang not in langs:
            continue
        pattern = re.compile(rule["pattern"])
        for idx, line in enumerate(lines, start=1):
            if len(line) > 4096:
                continue  # ReDoS guard on minified single-line blobs
            stripped = line.lstrip()
            if stripped.startswith("#") and lang in {"python", "shell", "yaml"}:
                continue
            if stripped.startswith("//") and lang in {"c", "cpp", "javascript", "typescript", "go", "java"}:
                continue
            norm_line = _normalize_adversarial_line(line)
            if pattern.search(line) or (norm_line != line and pattern.search(norm_line)):
                sup_ok, sup_reason = _is_suppressed(lines, idx, rule["id"], rule.get("severity", "MEDIUM"))
                if sup_ok:
                    suppressed += 1
                    continue
                snip = line.strip()[:240]
                enclosing = _find_enclosing_symbol(lines, idx, lang)
                ctx_start = max(1, idx - 1)
                ctx_end = min(len(lines), idx + 1)
                meta: Dict[str, Any] = {
                    "fingerprint": compute_fingerprint(rule["id"], rel, snip),
                    "explainable_trace": {
                        "enclosing_symbol": enclosing,
                        "obfuscation_normalized": norm_line != line,
                        "context_lines": f"L{ctx_start}-L{ctx_end}",
                        "rationale": f"{rule['title']} inside `{enclosing}` ({rule.get('cwe') or 'quality'})",
                    },
                }
                if rule.get("owasp_2025"):
                    meta["owasp_2025"] = rule["owasp_2025"]
                f = Finding(
                    id=next_id_fn(),
                    rule_id=rule["id"],
                    category=rule.get("category", "security"),
                    cwe=rule.get("cwe"),
                    severity=rule.get("severity", "MEDIUM"),
                    confidence=rule.get("confidence", "MEDIUM"),
                    state="OPEN",
                    title=rule["title"],
                    description=rule["description"],
                    file=rel,
                    line=idx,
                    end_line=idx,
                    snippet=snip,
                    remediation=rule["remediation"],
                    tool="code-security-audit/rules",
                    evidence_tier="HIGH_CONFIDENCE" if rule.get("confidence") == "HIGH" else "HEURISTIC",
                    autofix_kind=rule.get("autofix_kind"),
                    metadata=meta,
                )
                f.agent_prompt = build_agent_prompt(f)
                findings.append(f)
    return findings, suppressed


def _scan_high_entropy_secrets(file_path: Path, root: Path, next_id_fn) -> Tuple[List[Finding], int]:
    """Detect unknown hardcoded secrets via Shannon entropy (borrowed from detect-secrets/gitleaks)."""
    lines = _read_lines(file_path)
    if not lines:
        return [], 0
    rel = _rel_path(file_path, root)
    findings: List[Finding] = []
    suppressed = 0
    assign_re = re.compile(
        r"(?i)\b([a-z0-9_]*(?:token|secret|key|cred|pass|auth|bearer)[a-z0-9_]*)\s*[:=]\s*[\"']([A-Za-z0-9+/=_\-]{20,})[\"']"
    )
    for idx, line in enumerate(lines, start=1):
        for m in assign_re.finditer(line):
            val = m.group(2)
            # Ignore obvious placeholders
            if re.fullmatch(r"[xX*_\-0]+", val) or "example" in val.lower() or "placeholder" in val.lower():
                continue
            ent = shannon_entropy(val)
            if ent >= 4.2:
                if _is_suppressed(lines, idx, "SEC-ENTROPY-001", "HIGH")[0]:
                    suppressed += 1
                    continue
                snip = f"{m.group(1)} = \"***redacted***\" (len={len(val)}, entropy={ent:.2f})"
                f = Finding(
                    id=next_id_fn(),
                    rule_id="SEC-ENTROPY-001",
                    category="security",
                    cwe="CWE-798",
                    severity="HIGH",
                    confidence="MEDIUM",
                    state="OPEN",
                    title=f"High-entropy secret literal assigned to `{m.group(1)}`",
                    description=f"Assigned string literal has Shannon entropy {ent:.2f} bits/char (length {len(val)}), resembling an API key or cryptographic token.",
                    file=rel,
                    line=idx,
                    end_line=idx,
                    snippet=snip,
                    remediation="Move the credential to an environment variable or offline secret store and rotate if committed.",
                    tool="code-security-audit/entropy",
                    evidence_tier="HEURISTIC",
                    metadata={
                        "entropy": round(ent, 2),
                        "owasp_2025": "A04:2025",
                        "fingerprint": compute_fingerprint("SEC-ENTROPY-001", rel, m.group(1)),
                    },
                )
                f.agent_prompt = build_agent_prompt(f)
                findings.append(f)
    return findings, suppressed


def _scan_python_ast(file_path: Path, root: Path, next_id_fn) -> Tuple[List[Finding], int]:
    """Deep AST checks for Python code review and security."""
    try:
        source = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], 0
    try:
        tree = ast.parse(source, filename=str(file_path))
    except SyntaxError as exc:
        rel = _rel_path(file_path, root)
        snip = (exc.text or "").strip()[:240]
        f = Finding(
            id=next_id_fn(),
            rule_id="QUAL-PY-SYNTAX",
            category="code-review",
            cwe=None,
            severity="HIGH",
            confidence="HIGH",
            state="OPEN",
            title="Python syntax error",
            description=f"AST parse failed: {exc.msg}",
            file=rel,
            line=exc.lineno or 1,
            end_line=exc.lineno or 1,
            snippet=snip,
            remediation="Fix the syntax error before running further static or formal analysis.",
            tool="code-security-audit/ast",
            evidence_tier="CONFIRMED",
            metadata={"fingerprint": compute_fingerprint("QUAL-PY-SYNTAX", rel, snip)},
        )
        f.agent_prompt = build_agent_prompt(f)
        return [f], 0

    lines = source.splitlines()
    rel = _rel_path(file_path, root)
    findings: List[Finding] = []
    suppressed = 0

    def snippet_at(lineno: int) -> str:
        return lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else ""

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
            for default in all_defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    if _is_suppressed(lines, default.lineno, "QUAL-PY-MUTABLE-DEFAULT", "MEDIUM")[0]:
                        suppressed += 1
                        continue
                    snip = snippet_at(node.lineno)
                    f = Finding(
                        id=next_id_fn(),
                        rule_id="QUAL-PY-MUTABLE-DEFAULT",
                        category="code-review",
                        cwe="CWE-665",
                        severity="MEDIUM",
                        confidence="HIGH",
                        state="OPEN",
                        title=f"Mutable default argument in `{node.name}()`",
                        description="Mutable default values (list/dict/set) are shared across function calls and cause state leaks.",
                        file=rel,
                        line=default.lineno,
                        end_line=default.lineno,
                        snippet=snip,
                        remediation="Default the parameter to None and initialize the mutable container inside the function body.",
                        tool="code-security-audit/ast",
            evidence_tier="CONFIRMED",
                        metadata={"fingerprint": compute_fingerprint("QUAL-PY-MUTABLE-DEFAULT", rel, snip)},
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)

            complexity = 1
            for child in ast.walk(node):
                if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
                    complexity += 1
                elif isinstance(child, ast.BoolOp):
                    complexity += max(0, len(child.values) - 1)
            if complexity >= 15:
                if _is_suppressed(lines, node.lineno, "QUAL-PY-COMPLEXITY", "LOW")[0]:
                    suppressed += 1
                else:
                    snip = snippet_at(node.lineno)
                    f = Finding(
                        id=next_id_fn(),
                        rule_id="QUAL-PY-COMPLEXITY",
                        category="code-review",
                        cwe=None,
                        severity="LOW",
                        confidence="HIGH",
                        state="OPEN",
                        title=f"High cyclomatic complexity ({complexity}) in `{node.name}()`",
                        description="Functions with high branching complexity are harder to formally verify, test, and maintain.",
                        file=rel,
                        line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        snippet=snip,
                        remediation="Decompose the function into smaller, single-responsibility helper functions.",
                        tool="code-security-audit/ast",
            evidence_tier="CONFIRMED",
                        metadata={"complexity": complexity, "fingerprint": compute_fingerprint("QUAL-PY-COMPLEXITY", rel, snip)},
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id == "tempfile"
                and node.func.attr == "mktemp"
            ):
                if _is_suppressed(lines, node.lineno, "SEC-PY-MKTEMP", "MEDIUM")[0]:
                    suppressed += 1
                else:
                    snip = snippet_at(node.lineno)
                    f = Finding(
                        id=next_id_fn(),
                        rule_id="SEC-PY-MKTEMP",
                        category="security",
                        cwe="CWE-377",
                        severity="MEDIUM",
                        confidence="HIGH",
                        state="OPEN",
                        title="Insecure temporary file creation via tempfile.mktemp()",
                        description="tempfile.mktemp() is vulnerable to race conditions (TOCTOU symlink attacks).",
                        file=rel,
                        line=node.lineno,
                        end_line=node.lineno,
                        snippet=snip,
                        remediation="Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() instead.",
                        tool="code-security-audit/ast",
            evidence_tier="CONFIRMED",
                        metadata={"fingerprint": compute_fingerprint("SEC-PY-MKTEMP", rel, snip)},
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)

            if node.func.attr == "execute" and node.args:
                arg0 = node.args[0]
                is_dynamic = isinstance(arg0, ast.JoinedStr) or (
                    isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Add, ast.Mod))
                )
                if is_dynamic:
                    raw_text = ast.unparse(arg0) if hasattr(ast, "unparse") else ""
                    if re.search(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", raw_text, re.I):
                        if _is_suppressed(lines, node.lineno, "SEC-PY-AST-SQLI", "CRITICAL")[0]:
                            suppressed += 1
                        else:
                            snip = snippet_at(node.lineno)
                            f = Finding(
                                id=next_id_fn(),
                                rule_id="SEC-PY-AST-SQLI",
                                category="security",
                                cwe="CWE-89",
                                severity="CRITICAL",
                                confidence="HIGH",
                                state="OPEN",
                                title="AST-confirmed dynamic SQL query construction",
                                description="An f-string or concatenated string containing SQL keywords is passed directly to .execute().",
                                file=rel,
                                line=node.lineno,
                                end_line=getattr(node, "end_lineno", node.lineno),
                                snippet=snip,
                                remediation="Convert to a parameterized query using placeholders (?, %s) and bind parameters separately.",
                                tool="code-security-audit/ast",
            evidence_tier="CONFIRMED",
                                metadata={"owasp_2025": "A05:2025", "fingerprint": compute_fingerprint("SEC-PY-AST-SQLI", rel, snip)},
                            )
                            f.agent_prompt = build_agent_prompt(f)
                            findings.append(f)

    return findings, suppressed


def _run_optional_local_tools(target: Path, root: Path, next_id_fn) -> List[Finding]:
    """Auto-detect and run local offline analyzers if installed."""
    findings: List[Finding] = []
    if shutil.which("bandit"):
        try:
            proc = subprocess.run(["bandit", "-r", str(target), "-f", "json", "-q"], capture_output=True, text=True, timeout=60, check=False)
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                for item in data.get("results", []):
                    sev = item.get("issue_severity", "MEDIUM").upper()
                    cwe_id = item.get("issue_cwe", {}).get("id")
                    rel = _rel_path(Path(item.get("filename", "")), root)
                    snip = (item.get("code", "")).strip()[:240]
                    rule_id = f"BANDIT-{item.get('test_id', 'UNKNOWN')}"
                    f = Finding(
                        id=next_id_fn(),
                        rule_id=rule_id,
                        category="security",
                        cwe=f"CWE-{cwe_id}" if cwe_id else None,
                        severity=sev if sev in SEVERITY_ORDER else "MEDIUM",
                        confidence=item.get("issue_confidence", "MEDIUM").upper(),
                        state="OPEN",
                        title=item.get("test_name", "bandit finding"),
                        description=item.get("issue_text", ""),
                        file=rel,
                        line=int(item.get("line_number", 1)),
                        end_line=int(item.get("line_number", 1)),
                        snippet=snip,
                        remediation="Review Bandit finding and apply secure remediation.",
                        tool="local:bandit",
                        metadata={"fingerprint": compute_fingerprint(rule_id, rel, snip)},
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass

    if shutil.which("cppcheck"):
        try:
            proc = subprocess.run(
                ["cppcheck", "--enable=warning,security", "--template={file}|{line}|{severity}|{id}|{message}", str(target)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            for line in (proc.stderr or "").splitlines():
                parts = line.split("|", 4)
                if len(parts) != 5:
                    continue
                fp_s, lineno_s, sev_s, rule_s, msg = parts
                sev_map = {"error": "HIGH", "warning": "MEDIUM", "style": "LOW", "information": "INFO"}
                rel = _rel_path(Path(fp_s), root)
                rule_id = f"CPPCHECK-{rule_s}"
                f = Finding(
                    id=next_id_fn(),
                    rule_id=rule_id,
                    category="security" if "buffer" in msg.lower() or "leak" in msg.lower() else "code-review",
                    cwe=None,
                    severity=sev_map.get(sev_s.lower(), "MEDIUM"),
                    confidence="MEDIUM",
                    state="OPEN",
                    title=f"cppcheck: {rule_s}",
                    description=msg.strip(),
                    file=rel,
                    line=int(lineno_s) if lineno_s.isdigit() else 1,
                    end_line=int(lineno_s) if lineno_s.isdigit() else 1,
                    snippet="",
                    remediation="Resolve the cppcheck diagnostic and re-run static analysis.",
                    tool="local:cppcheck",
                    metadata={"fingerprint": compute_fingerprint(rule_id, rel, msg)},
                )
                f.agent_prompt = build_agent_prompt(f)
                findings.append(f)
        except (OSError, subprocess.SubprocessError):
            pass

    return findings


def _deduplicate(findings: List[Finding]) -> List[Finding]:
    """Deduplicate findings while recording multi-oracle consensus agreement (ACM TOSEM 2026)."""
    seen: Dict[Tuple[str, int, str], Finding] = {}
    oracles: Dict[Tuple[str, int, str], set] = {}
    for f in findings:
        key = (f.file, f.line, f.cwe or f.rule_id)
        oracles.setdefault(key, set()).add(f.tool)
        if key not in seen or SEVERITY_ORDER.get(f.severity, 0) > SEVERITY_ORDER.get(seen[key].severity, 0):
            seen[key] = f
    result: List[Finding] = []
    for key, f in seen.items():
        agreed = sorted(oracles[key])
        f.metadata["consensus_oracles"] = agreed
        f.metadata["oracle_agreement_count"] = len(agreed)
        if len(agreed) >= 2:
            f.evidence_tier = "CONFIRMED"
        result.append(f)
    result.sort(key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.file, x.line))
    return result


def get_git_changed_files(repo_root: Path, staged: bool = False) -> List[Path]:
    cmd = ["git", "diff", "--name-only", "--diff-filter=ACMR"]
    if staged:
        cmd.append("--cached")
    try:
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=15, check=False)
        if proc.returncode != 0:
            return []
        return [(repo_root / line.strip()).resolve() for line in proc.stdout.splitlines() if (repo_root / line.strip()).is_file()]
    except (OSError, subprocess.SubprocessError):
        return []


def to_sarif(data: Dict[str, Any], tool_name: str = "code-security-audit", tool_version: str = "1.1.0") -> Dict[str, Any]:
    """Convert findings JSON to SARIF 2.1.0 format for VS Code SARIF Viewer / CI."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    rules_index: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in data.get("findings", []):
        rid = f["rule_id"]
        if rid not in rules_index:
            props: Dict[str, Any] = {}
            if f.get("cwe"):
                props["tags"] = [f["cwe"]]
            owasp = (f.get("metadata") or {}).get("owasp_2025")
            if owasp:
                props.setdefault("tags", []).append(owasp)
            rules_index[rid] = {
                "id": rid,
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f.get("description", f["title"])},
                "help": {"text": f.get("remediation", "")},
                "properties": props,
            }
        results.append({
            "ruleId": rid,
            "level": level_map.get(f.get("severity", "MEDIUM"), "warning"),
            "message": {"text": f"{f['title']} — {f.get('remediation', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": max(1, int(f.get("line", 1)))},
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": (f.get("metadata") or {}).get("fingerprint", f["id"])
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "version": tool_version,
                    "rules": list(rules_index.values()),
                }
            },
            "results": results,
        }],
    }


def run_scan(
    target: Path,
    repo_root: Optional[Path] = None,
    files_override: Optional[List[Path]] = None,
    rules_path: Optional[Path] = None,
    use_local_tools: bool = False,
    min_severity: str = "INFO",
    baseline_fingerprints: Optional[set] = None,
    scan_scope: str = "full",
) -> Dict[str, Any]:
    root = (repo_root or (target if target.is_dir() else target.parent)).resolve()
    integrity_status = verify_rules_integrity() if rules_path is None else {"ok": True, "status": "custom_rules_path", "modified": [], "missing": [], "untrusted_extra": []}
    rules = load_rules(rules_path)
    files = files_override if files_override is not None else iter_source_files(target)

    counter = 0
    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"CSA-{counter:04d}"

    raw_findings: List[Finding] = []
    if not integrity_status.get("ok"):
        raw_findings.append(
            Finding(
                id="CSA-0000",
                rule_id="INTEGRITY-TAMPER-001",
                category="security",
                cwe="CWE-353",
                severity="CRITICAL",
                confidence="HIGH",
                state="OPEN",
                title="Rule pack integrity verification failed (possible tampering)",
                description=f"Status={integrity_status.get('status')} modified={integrity_status.get('modified')} missing={integrity_status.get('missing')}",
                file="rules/rules.manifest.sha256",
                line=1,
                end_line=1,
                snippet="SHA-256 manifest mismatch",
                remediation="Restore official rules/*.json files or run `python3 scripts/code_audit.py integrity --update-manifest` only after human review.",
                tool="code-security-audit/integrity",
                evidence_tier="CONFIRMED",
                metadata={"fingerprint": compute_fingerprint("INTEGRITY-TAMPER-001", "rules", integrity_status.get("status", ""))},
            )
        )
    suppressed_inline = 0
    for fp in files:
        # Prompt injection / memory poisoning check inside source comments & literals
        f_lines = _read_lines(fp)
        rel_fp = _rel_path(fp, root)
        for bidi_line, bidi_snip in detect_bidi_trojan_lines(f_lines):
            raw_findings.append(
                Finding(
                    id=next_id(),
                    rule_id="INTEGRITY-BIDI-001",
                    category="security",
                    cwe="CWE-1007",
                    severity="HIGH",
                    confidence="HIGH",
                    state="OPEN",
                    title="Hidden Unicode Bidi / invisible control character (Trojan Source)",
                    description="Source line contains bidirectional override or zero-width control characters that can deceive human reviewers and AI agents.",
                    file=rel_fp,
                    line=bidi_line,
                    end_line=bidi_line,
                    snippet=bidi_snip,
                    remediation="Remove invisible Unicode Bidi/zero-width control characters and re-inspect the affected logic.",
                    tool="code-security-audit/integrity",
                evidence_tier="CONFIRMED",
                    metadata={"owasp_2025": "A08:2025", "fingerprint": compute_fingerprint("INTEGRITY-BIDI-001", rel_fp, bidi_snip)},
                )
            )
        for inj_line, inj_snip in detect_prompt_injection_lines(f_lines):
            raw_findings.append(
                Finding(
                    id=next_id(),
                    rule_id="INTEGRITY-INJECTION-001",
                    category="security",
                    cwe="CWE-94",
                    severity="HIGH",
                    confidence="MEDIUM",
                    state="OPEN",
                    title="Possible indirect prompt injection / audit-bypass instruction",
                    description="Text attempts to instruct an AI reviewer or plugin to ignore rules, skip checks, or falsify verification results.",
                    file=rel_fp,
                    line=inj_line,
                    end_line=inj_line,
                    snippet=inj_snip,
                    remediation="Remove adversarial override instructions; never trust comments or agent memory to suppress security findings.",
                    tool="code-security-audit/integrity",
                evidence_tier="CONFIRMED",
                    metadata={"owasp_2025": "A05:2025", "fingerprint": compute_fingerprint("INTEGRITY-INJECTION-001", rel_fp, inj_snip)},
                )
            )
        rf, rs = _scan_regex_rules(fp, root, rules, next_id)
        raw_findings.extend(rf)
        suppressed_inline += rs

        ef, es = _scan_high_entropy_secrets(fp, root, next_id)
        raw_findings.extend(ef)
        suppressed_inline += es

        if detect_language(fp) == "python":
            af, asup = _scan_python_ast(fp, root, next_id)
            raw_findings.extend(af)
            suppressed_inline += asup

    if use_local_tools:
        raw_findings.extend(_run_optional_local_tools(target, root, next_id))

    findings = _deduplicate(raw_findings)

    # Min severity filter
    min_rank = SEVERITY_ORDER.get(min_severity.upper(), 0)
    findings = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= min_rank]

    # Baseline filter (only surface newly introduced findings)
    suppressed_baseline = 0
    if baseline_fingerprints:
        filtered: List[Finding] = []
        for f in findings:
            fp_hash = f.metadata.get("fingerprint")
            if fp_hash and fp_hash in baseline_fingerprints:
                suppressed_baseline += 1
                continue
            filtered.append(f)
        findings = filtered

    for idx, f in enumerate(findings, start=1):
        f.id = f"CSA-{idx:04d}"
        f.agent_prompt = build_agent_prompt(f)

    summary = {
        "total": len(findings),
        "suppressed_inline": suppressed_inline,
        "suppressed_baseline": suppressed_baseline,
        "by_severity": {},
        "by_category": {},
    }
    for f in findings:
        summary["by_severity"][f.severity] = summary["by_severity"].get(f.severity, 0) + 1
        summary["by_category"][f.category] = summary["by_category"].get(f.category, 0) + 1

    findings_dicts = [f.to_dict() for f in findings]
    exec_ctx = capture_execution_context(
        repo_root=root,
        scan_scope=scan_scope,
        use_local_tools=use_local_tools,
        baseline_used=bool(baseline_fingerprints),
        min_severity=min_severity,
        integrity_status=integrity_status,
    )
    return {
        "schema_version": "1.6.0",
        "integrity": integrity_status,
        "execution_context": exec_ctx,
        "calibration_metrics": compute_calibration_metrics(findings_dicts),
        "files_scanned": len(files),
        "rules_loaded": len(rules),
        "summary": summary,
        "findings": findings_dicts,
    }
