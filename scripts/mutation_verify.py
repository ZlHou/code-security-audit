#!/usr/bin/env python3
"""Mutation-guided security verification engine (zero external runtime deps).

Inspired by:
- Mutation-Guided Unit Test Generation With a Large Language Model (IEEE TSE 2026, 10.1109/TSE.2026.3682975)
- Hallucination to Consensus: Multi-Agent LLMs for End-to-End JUnit Test Generation (ACM TOSEM 2026, 10.1145/3803418)

Generates deterministic security-relevant mutants on Python source in an isolated
sandbox copy and verifies whether the scanner/test oracle kills each mutant.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from scanner import run_scan

# (mutant_name, regex_pattern, replacement, description)
SECURITY_MUTATION_OPERATORS: List[Tuple[str, str, str, str]] = [
    ("flip_shell_false_to_true", r"\bshell\s*=\s*False\b", "shell=True", "Revert safe shell=False back to shell=True"),
    ("flip_yaml_safe_to_unsafe", r"\byaml\.safe_load\s*\(", "yaml.load(", "Revert yaml.safe_load back to unsafe yaml.load"),
    ("flip_verify_true_to_false", r"\bverify\s*=\s*True\b", "verify=False", "Disable TLS verification (verify=False)"),
    ("flip_mqtt_tls_insecure", r"\.tls_insecure_set\s*\(\s*False\s*\)", ".tls_insecure_set(True)", "Enable insecure MQTT TLS mode"),
    ("weaken_bound_lt_to_le", r"(\b[A-Za-z_]\w*\s*)<(\s*[A-Za-z0-9_]+\b)", r"\1<=\2", "Off-by-one boundary weakening (< to <=)"),
]


def generate_mutants(source: str, max_mutants: int = 12) -> List[Dict[str, Any]]:
    """Produce deterministic security mutants for a source text."""
    mutants: List[Dict[str, Any]] = []
    lines = source.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for op_name, pat, repl, desc in SECURITY_MUTATION_OPERATORS:
            if len(mutants) >= max_mutants:
                return mutants
            if re.search(pat, line):
                mutated_line = re.sub(pat, repl, line, count=1)
                if mutated_line != line:
                    new_lines = list(lines)
                    new_lines[lineno - 1] = mutated_line
                    mutants.append({
                        "id": f"MUT-{len(mutants) + 1:03d}",
                        "operator": op_name,
                        "line": lineno,
                        "description": desc,
                        "original_line": line.strip()[:160],
                        "mutated_line": mutated_line.strip()[:160],
                        "mutated_source": "\n".join(new_lines) + "\n",
                    })
    return mutants


def run_mutation_check(
    target_file: Path,
    repo_root: Optional[Path] = None,
    test_cmd: Optional[str] = None,
    max_mutants: int = 12,
) -> Dict[str, Any]:
    """Run security mutation testing inside an isolated temporary directory."""
    fp = target_file.resolve()
    if not fp.is_file():
        return {"status": "error", "reason": f"Target file not found: {fp}"}

    orig_source = fp.read_text(encoding="utf-8", errors="replace")
    mutants = generate_mutants(orig_source, max_mutants=max_mutants)
    if not mutants:
        return {
            "schema_version": "1.7.0",
            "target": fp.name,
            "total_mutants": 0,
            "killed": 0,
            "survived": 0,
            "mutation_score": 1.0,
            "note": "No applicable security mutation sites found in target file.",
            "results": [],
        }

    # Baseline finding count on unmodified file
    base_res = run_scan(target=fp, repo_root=repo_root or fp.parent, scan_scope="single_file")
    base_count = base_res["summary"]["total"]

    killed = 0
    results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="csa_mut_") as tmpdir:
        tmp_path = Path(tmpdir) / fp.name
        for m in mutants:
            tmp_path.write_text(m["mutated_source"], encoding="utf-8")
            m_res = run_scan(target=tmp_path, repo_root=Path(tmpdir), scan_scope="single_file")
            m_count = m_res["summary"]["total"]
            killed_by_scanner = m_count > base_count
            killed_by_tests = False
            if test_cmd and not killed_by_scanner:
                # Only run user-provided test command inside repo_root if explicitly requested
                try:
                    proc = subprocess.run(
                        test_cmd.split(),
                        cwd=str(repo_root or fp.parent),
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    killed_by_tests = proc.returncode != 0
                except (OSError, subprocess.SubprocessError):
                    killed_by_tests = False

            is_killed = killed_by_scanner or killed_by_tests
            if is_killed:
                killed += 1
            results.append({
                "id": m["id"],
                "operator": m["operator"],
                "line": m["line"],
                "description": m["description"],
                "status": "KILLED" if is_killed else "SURVIVED",
                "killed_by": "scanner_oracle" if killed_by_scanner else ("test_suite" if killed_by_tests else None),
            })

    total = len(mutants)
    score = round(killed / total, 4) if total else 1.0
    return {
        "schema_version": "1.7.0",
        "target": fp.name,
        "total_mutants": total,
        "killed": killed,
        "survived": total - killed,
        "mutation_score": score,
        "results": results,
    }
