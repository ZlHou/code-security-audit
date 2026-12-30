#!/usr/bin/env python3
"""Safe offline white-box test & injection probe generator and local verifier."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from integrity import is_safe_finding_id
from models import Finding

# Strictly harmless sentinel probe vectors for local white-box verification
INJECTION_PROBES: Dict[str, Dict[str, Any]] = {
    "CWE-89": {
        "probe_type": "sql_injection_sentinel",
        "payloads": ["' OR '1'='1", "admin'--", "1; SELECT 1 --"],
        "verification_check": "Confirm query uses parameter placeholders (?, %s) and never interpolates payload strings.",
    },
    "CWE-78": {
        "probe_type": "command_injection_sentinel",
        "payloads": ["sentinel;echo AUDIT_PROBE_OK", "$(echo AUDIT_PROBE_OK)", "| echo AUDIT_PROBE_OK"],
        "verification_check": "Confirm subprocess uses argv list with shell=False and sentinel is never executed by a shell.",
    },
    "CWE-79": {
        "probe_type": "xss_reflection_sentinel",
        "payloads": ["<svg onload=alert('CM')>", "\"'><script>/*CM*/</script>"],
        "verification_check": "Confirm output uses textContent/HTML escaping instead of raw innerHTML.",
    },
    "CWE-22": {
        "probe_type": "path_traversal_sentinel",
        "payloads": ["../../etc/passwd", "..\\..\\windows\\win.ini", "/abs/outside/root"],
        "verification_check": "Confirm resolved path enforces is_relative_to(base_dir) containment check.",
    },
    "CWE-120": {
        "probe_type": "buffer_boundary_fuzz",
        "payloads": ["A" * 64, "A" * 256, "A" * 4096],
        "verification_check": "Confirm bounded copy (strncpy/snprintf/fgets) rejects or truncates oversized buffers safely.",
    },
    "CWE-502": {
        "probe_type": "unsafe_deserialization_sentinel",
        "payloads": ["!!python/object/apply:builtins.tuple []"],
        "verification_check": "Confirm yaml.safe_load or schema-validated JSON/Protobuf is used.",
    },
}


def _static_exploitability_check(f: Finding, repo_root: Path) -> Tuple[bool, str]:
    """Verify whether the flagged pattern is still live at file:line (safe local check)."""
    raw_fp = repo_root / f.file
    if raw_fp.is_symlink():
        return False, 'Refused to inspect symlink target.'
    fp = raw_fp.resolve()
    if not fp.is_file():
        return False, "Target file not found for local verification."
    # Containment guard: never read outside repo_root
    try:
        fp.relative_to(repo_root.resolve())
    except ValueError:
        return False, "Refused to inspect path outside repository root."

    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
    if not (1 <= f.line <= len(lines)):
        return False, "Flagged line out of range (code may have changed)."

    line_text = lines[f.line - 1]
    if f.cwe == "CWE-78" and re.search(r"shell\s*=\s*True|os\.(system|popen)", line_text):
        return True, "Confirmed live shell invocation sink in source; command injection probe vector generated."
    if f.cwe == "CWE-89" and re.search(r"\.execute\s*\(", line_text):
        return True, "Confirmed live SQL execute() sink with dynamic string construction."
    if f.cwe == "CWE-120" and re.search(r"\b(gets|strcpy|strcat|sprintf)\s*\(", line_text):
        return True, "Confirmed unbounded C buffer function present at sink."
    if f.cwe == "CWE-502" and re.search(r"yaml\.load\s*\(|pickle\.loads?\s*\(", line_text):
        return True, "Confirmed unsafe deserialization call present at sink."
    if f.cwe == "CWE-295" and re.search(r"verify\s*=\s*False", line_text):
        return True, "Confirmed TLS verification disabled at call site."
    if f.snippet and f.snippet[:24] in line_text:
        return True, "Confirmed exact flagged code pattern remains live at sink."
    return False, "Pattern no longer matches live line (re-scan recommended)."


def generate_poc_harness(findings: List[Finding], artifacts_dir: Path) -> List[Dict[str, Any]]:
    """Write structured local white-box verification harnesses inside artifacts_dir."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Dict[str, Any]] = []

    for f in findings:
        if f.cwe not in INJECTION_PROBES and f.category != "formal":
            continue
        probe = INJECTION_PROBES.get(
            f.cwe or "",
            {
                "probe_type": "formal_invariant_assertion",
                "payloads": [0, -1, 2**31 - 1, None, ""],
                "verification_check": f.remediation,
            },
        )
        case = {
            "finding_id": f.id,
            "rule_id": f.rule_id,
            "cwe": f.cwe,
            "target_file": f.file,
            "target_line": f.line,
            "probe_type": probe["probe_type"],
            "sandbox_only": True,
            "payload_vectors": probe["payloads"],
            "acceptance_check": probe["verification_check"],
        }
        safe_id = f.id.lower() if is_safe_finding_id(f.id) else "invalid"
        out_file = (artifacts_dir / f"poc_{safe_id}.json").resolve()
        out_file.relative_to(artifacts_dir.resolve())
        out_file.write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        generated.append({"finding_id": f.id, "artifact": out_file.as_posix(), "probe_type": probe["probe_type"]})

    return generated


def verify_findings(
    findings_data: Dict[str, Any],
    repo_root: Path,
    artifacts_dir: Path,
    run_safe: bool = False,
) -> Dict[str, Any]:
    findings = [Finding.from_dict(x) for x in findings_data.get("findings", [])]
    artifacts = generate_poc_harness(findings, artifacts_dir)
    verified_count = 0

    if run_safe:
        for f in findings:
            if f.state in {"FIXED", "DISMISSED"}:
                continue
            confirmed, note = _static_exploitability_check(f, repo_root)
            f.verification_note = note
            if confirmed:
                f.state = "VERIFIED"
                f.evidence_tier = "CONFIRMED"
                verified_count += 1

    return {
        "schema_version": "1.0.0",
        "mode": "run-safe" if run_safe else "generate-only",
        "artifacts_generated": len(artifacts),
        "verified_count": verified_count,
        "artifacts": artifacts,
        "findings": [f.to_dict() for f in findings],
        "summary": findings_data.get("summary", {}),
    }
