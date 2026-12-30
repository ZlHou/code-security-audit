#!/usr/bin/env python3
"""Offline dependency vulnerability checker (OWASP A03:2025 Software Supply Chain)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from models import Finding, build_agent_prompt

DEFAULT_ADVISORY_PATH = Path(__file__).resolve().parent.parent / "rules" / "offline_advisories.json"


def _parse_ver(ver: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver)[:4]]
    return tuple(nums) if nums else (0,)


def _is_below(installed: str, threshold: str) -> bool:
    a = _parse_ver(installed)
    b = _parse_ver(threshold)
    length = max(len(a), len(b))
    a_pad = a + (0,) * (length - len(a))
    b_pad = b + (0,) * (length - len(b))
    return a_pad < b_pad


def load_advisories(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    adv_path = path or DEFAULT_ADVISORY_PATH
    if not adv_path.is_file():
        return []
    data = json.loads(adv_path.read_text(encoding="utf-8"))
    return data.get("advisories", [])


def scan_dependencies(target: Path, repo_root: Optional[Path] = None, advisory_path: Optional[Path] = None) -> Dict[str, Any]:
    root = (repo_root or (target if target.is_dir() else target.parent)).resolve()
    advisories = load_advisories(advisory_path)
    by_pkg: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for adv in advisories:
        key = (adv["ecosystem"].lower(), adv["package"].lower())
        by_pkg.setdefault(key, []).append(adv)

    findings: List[Finding] = []
    files_scanned: List[str] = []
    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"DEP-{counter:04d}"

    def rel(p: Path) -> str:
        try:
            return p.resolve().relative_to(root).as_posix()
        except ValueError:
            return p.as_posix()

    # Python requirements*.txt
    req_files = [target] if target.is_file() and target.name.startswith("requirements") else sorted(target.rglob("requirements*.txt"))
    for rf in req_files:
        if ".agent_tmp" in rf.parts or "node_modules" in rf.parts or ".venv" in rf.parts:
            continue
        files_scanned.append(rel(rf))
        for idx, line in enumerate(rf.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:==|~=|<=|>=)\s*([0-9][0-9A-Za-z_.\-]*)", line)
            if not m:
                continue
            pkg, ver = m.group(1).lower(), m.group(2)
            for adv in by_pkg.get(("pypi", pkg), []):
                if _is_below(ver, adv["affected_below"]):
                    f = Finding(
                        id=next_id(),
                        rule_id=f"DEP-PYPI-{adv['cve']}",
                        category="supply-chain",
                        cwe="CWE-1035",
                        severity=adv["severity"],
                        confidence="HIGH",
                        state="OPEN",
                        title=f"Vulnerable dependency `{pkg}=={ver}` ({adv['cve']})",
                        description=f"{adv['summary']} Affected below {adv['affected_below']}.",
                        file=rel(rf),
                        line=idx,
                        end_line=idx,
                        snippet=line.strip()[:200],
                        remediation=f"Upgrade `{pkg}` to `>= {adv['affected_below']}` in your offline package mirror.",
                        tool="code-security-audit/deps",
                        metadata={"owasp_2025": "A03:2025", "cve": adv["cve"], "ecosystem": "pypi"},
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)

    # Node package.json
    pkg_files = [target] if target.is_file() and target.name == "package.json" else sorted(target.rglob("package.json"))
    for pf in pkg_files:
        if ".agent_tmp" in pf.parts or "node_modules" in pf.parts:
            continue
        try:
            pdata = json.loads(pf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        files_scanned.append(rel(pf))
        for section in ("dependencies", "devDependencies"):
            deps = pdata.get(section, {})
            if not isinstance(deps, dict):
                continue
            for pkg_name, ver_spec in deps.items():
                m = re.search(r"(\d+\.\d+(?:\.\d+)?)", str(ver_spec))
                if not m:
                    continue
                ver = m.group(1)
                for adv in by_pkg.get(("npm", pkg_name.lower()), []):
                    if _is_below(ver, adv["affected_below"]):
                        f = Finding(
                            id=next_id(),
                            rule_id=f"DEP-NPM-{adv['cve']}",
                            category="supply-chain",
                            cwe="CWE-1035",
                            severity=adv["severity"],
                            confidence="MEDIUM",
                            state="OPEN",
                            title=f"Vulnerable npm dependency `{pkg_name}@{ver_spec}` ({adv['cve']})",
                            description=f"{adv['summary']} Affected below {adv['affected_below']}.",
                            file=rel(pf),
                            line=1,
                            end_line=1,
                            snippet=f'"{pkg_name}": "{ver_spec}"',
                            remediation=f"Upgrade `{pkg_name}` to `>= {adv['affected_below']}` in your offline registry.",
                            tool="code-security-audit/deps",
                            metadata={"owasp_2025": "A03:2025", "cve": adv["cve"], "ecosystem": "npm"},
                        )
                        f.agent_prompt = build_agent_prompt(f)
                        findings.append(f)

    return {
        "schema_version": "1.1.0",
        "files_scanned": len(files_scanned),
        "advisories_loaded": len(advisories),
        "summary": {"total": len(findings)},
        "findings": [f.to_dict() for f in findings],
    }
