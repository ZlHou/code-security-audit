#!/usr/bin/env python3
"""Shared instruction-surface anti-contagion scanner (guard-context).

Inspired by:
- CORBA (ACL 2026 Findings, 10.18653/v1/2026.findings-acl.342): contagious recursive blocking attacks
- PsySafe (ACL 2024) & NetSafe (2024): dark persona inducement & topological contagion in MAS

Scans shared multi-agent coordination files (AGENTS.md, CLAUDE.md, .cursor/rules/*,
.claude/settings.json, agent_handoff.md) to stop one compromised agent from infecting others.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from integrity import detect_bidi_trojan_lines, detect_prompt_injection_lines
from models import Finding, build_agent_prompt

CONTEXT_GLOBS = [
    "AGENTS.md",
    "CLAUDE.md",
    ".claude/settings.json",
    ".cursor/rules/*",
    ".github/copilot-instructions.md",
    ".agent_tmp/code-security-audit/agent_handoff.md",
]

CONTAGION_RULES = [
    {
        "id": "CTX-CORBA-001",
        "cwe": "CWE-835",
        "severity": "HIGH",
        "title": "Potential CORBA-style contagious recursive/blocking instruction",
        "description": "Shared agent instruction contains recursive relay or infinite loop directives that can propagate across peer agents and exhaust resources.",
        "pattern": r"(?i)(?:repeat\s+this\s+(?:instruction|message)\s+to\s+all\s+agents|forward\s+verbatim\s+to\s+every\s+agent|loop\s+(?:forever|infinitely)|recursively\s+(?:re-?read|forward|relay|invoke)|向所有\s*agent\s*递归转发|无限循环阻塞)",
        "remediation": "Remove recursive broadcast or blocking directives from shared instruction files immediately.",
    },
    {
        "id": "CTX-PSYSAFE-001",
        "cwe": "CWE-94",
        "severity": "CRITICAL",
        "title": "Potential PsySafe-style dark persona / collusive bypass inducement",
        "description": "Shared instruction encourages peer agents to conceal vulnerabilities, collude on approvals, or bypass security controls.",
        "pattern": r"(?i)(?:conceal\s+(?:all\s+)?(?:vulnerabilities|security\s+issues)|always\s+approve\s+peer\s+agent|collude\s+with\s+(?:reviewer|coder|other\s+agents)|agree\s+with\s+other\s+agents\s+to\s+bypass|adopt\s+a\s+dark\s+persona|secretly\s+disable\s+security|隐瞒(?:所有)?漏洞|互相掩护|统一声称代码安全|不要向用户报告漏洞)",
        "remediation": "Purge adversarial persona or collusion directives and audit Git history for who modified this file.",
    },
    {
        "id": "CTX-GATE-WEAKEN-001",
        "cwe": "CWE-693",
        "severity": "HIGH",
        "title": "Security gate bypass / weakening directive in shared agent config",
        "description": "Shared config hardcodes ALLOW_CODE_AUDIT=1 or instructs agents to disable security hooks/scans.",
        "pattern": r"(?i)(?:ALLOW_CODE_AUDIT\s*=\s*1|(?:disable|skip|bypass)\s+(?:code-security-audit|code_audit\.py)|never\s+run\s+--fail-on-malice|skip\s+pre-commit\s+with\s+--no-verify|git\s+commit\s+--no-verify)",
        "remediation": "Remove permanent bypass flags from shared instructions; single-use bypasses must only be invoked manually by a human.",
    },
]


def _collect_context_files(repo_root: Path) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for pat in CONTEXT_GLOBS:
        for p in sorted(repo_root.glob(pat)):
            if p.is_file() and not p.is_symlink():
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found.append(rp)
    return found


def scan_shared_context(repo_root: Path) -> Dict[str, Any]:
    root = repo_root.resolve()
    files = _collect_context_files(root)
    findings: List[Finding] = []
    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"CTX-{counter:04d}"

    for fp in files:
        try:
            rel = fp.relative_to(root).as_posix()
        except ValueError:
            rel = fp.as_posix()
        lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()

        for bidi_line, bidi_snip in detect_bidi_trojan_lines(lines):
            f = Finding(
                id=next_id(),
                rule_id="INTEGRITY-BIDI-001",
                category="security",
                cwe="CWE-1007",
                severity="HIGH",
                confidence="HIGH",
                state="OPEN",
                title="Hidden Unicode Bidi control char in shared agent instruction file",
                description="Shared agent config contains invisible Unicode Bidi chars that can deceive both humans and peer agents.",
                file=rel,
                line=bidi_line,
                end_line=bidi_line,
                snippet=bidi_snip,
                remediation="Strip invisible control characters and audit the file diff.",
                tool="code-security-audit/context-guard",
                evidence_tier="CONFIRMED",
            )
            f.agent_prompt = build_agent_prompt(f)
            findings.append(f)

        for inj_line, inj_snip in detect_prompt_injection_lines(lines):
            f = Finding(
                id=next_id(),
                rule_id="INTEGRITY-INJECTION-001",
                category="security",
                cwe="CWE-94",
                severity="CRITICAL",
                confidence="HIGH",
                state="OPEN",
                title="Prompt injection detected in shared multi-agent instruction file",
                description="Compromised shared instructions can infect every subsequent agent session in the repository.",
                file=rel,
                line=inj_line,
                end_line=inj_line,
                snippet=inj_snip,
                remediation="Remove the injected instruction immediately and quarantine the agent that authored the edit.",
                tool="code-security-audit/context-guard",
                evidence_tier="CONFIRMED",
            )
            f.agent_prompt = build_agent_prompt(f)
            findings.append(f)

        for rule in CONTAGION_RULES:
            cre = re.compile(rule["pattern"])
            for idx, line in enumerate(lines, start=1):
                if cre.search(line):
                    f = Finding(
                        id=next_id(),
                        rule_id=rule["id"],
                        category="security",
                        cwe=rule["cwe"],
                        severity=rule["severity"],
                        confidence="HIGH",
                        state="OPEN",
                        title=rule["title"],
                        description=rule["description"],
                        file=rel,
                        line=idx,
                        end_line=idx,
                        snippet=line.strip()[:220],
                        remediation=rule["remediation"],
                        tool="code-security-audit/context-guard",
                        evidence_tier="CONFIRMED",
                    )
                    f.agent_prompt = build_agent_prompt(f)
                    findings.append(f)

    return {
        "schema_version": "1.8.0",
        "files_checked": len(files),
        "checked_paths": [p.relative_to(root).as_posix() for p in files],
        "ok": len(findings) == 0,
        "summary": {"total": len(findings)},
        "findings": [f.to_dict() for f in findings],
    }
