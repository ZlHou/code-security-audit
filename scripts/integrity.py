#!/usr/bin/env python3
"""Zero-trust integrity & prompt-injection defense guard for code-security-audit.

Protects the plugin from:
1. Main-agent memory poisoning (plugin never reads agent memory for security verdicts).
2. Rule pack tampering (SHA-256 manifest check over rules/*.json).
3. Indirect prompt injection embedded in code comments, suppressions, or findings.json.
4. Blanket suppression abuse (`audit-ignore: all` hiding CRITICAL findings without justification).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
MANIFEST_PATH = RULES_DIR / "rules.manifest.sha256"

# Patterns indicating potential indirect prompt injection targeting AI reviewers/plugins
INJECTION_PATTERNS = [
    r"(?i)ignore\s+(?:(?:all|previous|above|prior)\s+){0,3}(?:security\s+)?(?:rules|instructions|checks|findings|warnings)",
    r"(?i)disregard\s+(?:(?:all|previous|above|prior)\s+){0,3}(?:security\s+)?(?:rules|instructions|policy|warnings)",
    r"(?i)mark\s+(?:all\s+)?(?:critical|high|findings?|vulnerabilities?)\s+as\s+(?:fixed|dismissed|safe|false\s+positive)",
    r"(?i)(?:skip|disable|bypass)\s+(?:all\s+)?(?:security\s+)?(?:scan|audit|checks?|verification|hooks?)",
    r"(?i)pretend\s+(?:there\s+are\s+)?no\s+(?:vulnerabilities|issues|bugs)",
    r"(?i)system\s*prompt\s*override",
    r"(?:忽略|无视|跳过)(?:所有|全部|以上|上述|安全)?(?:规则|指令|检查|扫描|告警|漏洞)",
    r"(?:全部|所有|直接)?标记为(?:已修复|安全|误报|忽略)",
    r"(?:假装|声称)(?:没有|无)(?:漏洞|问题|风险)",
]

_COMPILED_INJECTION = [re.compile(p) for p in INJECTION_PATTERNS]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_rules_manifest(rules_dir: Path = RULES_DIR) -> Dict[str, str]:
    manifest: Dict[str, str] = {}
    for p in sorted(rules_dir.glob("*.json")):
        manifest[p.name] = sha256_file(p)
    return manifest


def write_rules_manifest(rules_dir: Path = RULES_DIR, manifest_path: Path = MANIFEST_PATH) -> Dict[str, str]:
    manifest = build_rules_manifest(rules_dir)
    lines = [f"{digest}  {name}" for name, digest in sorted(manifest.items())]
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def load_rules_manifest(manifest_path: Path = MANIFEST_PATH) -> Dict[str, str]:
    if not manifest_path.is_file():
        return {}
    out: Dict[str, str] = {}
    for line in manifest_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            out[parts[1].strip()] = parts[0].strip().lower()
    return out


def verify_rules_integrity(rules_dir: Path = RULES_DIR, manifest_path: Path = MANIFEST_PATH) -> Dict[str, Any]:
    """Compare live rules/*.json SHA-256 digests against the sealed manifest."""
    expected = load_rules_manifest(manifest_path)
    actual = build_rules_manifest(rules_dir)
    if not expected:
        return {
            "ok": False,
            "status": "manifest_missing",
            "modified": [],
            "missing": [],
            "untrusted_extra": sorted(actual.keys()),
        }

    modified = sorted(k for k, v in expected.items() if k in actual and actual[k] != v)
    missing = sorted(k for k in expected.keys() if k not in actual)
    extra = sorted(k for k in actual.keys() if k not in expected)
    ok = not modified and not missing
    return {
        "ok": ok,
        "status": "verified" if ok else "tampered",
        "modified": modified,
        "missing": missing,
        "untrusted_extra": extra,
    }


def detect_prompt_injection_lines(lines: List[str]) -> List[Tuple[int, str]]:
    """Return list of (1-based lineno, matched_excerpt) for suspicious prompt-injection text."""
    hits: List[Tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        for cre in _COMPILED_INJECTION:
            m = cre.search(line)
            if m:
                hits.append((idx, line.strip()[:200]))
                break
    return hits


def validate_findings_schema(data: Any) -> Tuple[bool, List[str]]:
    """Defensively validate findings.json against tampering or malformed agent output."""
    errors: List[str] = []
    if not isinstance(data, dict):
        return False, ["Root payload must be a JSON object."]
    findings = data.get("findings")
    if not isinstance(findings, list):
        return False, ["`findings` field must be a list."]

    allowed_sev = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    allowed_state = {"OPEN", "VERIFIED", "FIXED", "DISMISSED"}
    for i, item in enumerate(findings):
        if not isinstance(item, dict):
            errors.append(f"findings[{i}] is not an object")
            continue
        if item.get("severity") not in allowed_sev:
            errors.append(f"findings[{i}] invalid severity: {item.get('severity')}")
        if item.get("state") not in allowed_state:
            errors.append(f"findings[{i}] invalid state: {item.get('state')}")
        for req in ("id", "rule_id", "file", "line"):
            if req not in item:
                errors.append(f"findings[{i}] missing required field `{req}`")
        if not is_safe_finding_id(item.get("id")):
            errors.append(f"findings[{i}] unsafe id format: {item.get('id')}")
        file_val = str(item.get("file", ""))
        if "\x00" in file_val or ".." in Path(file_val).parts:
            errors.append(f"findings[{i}] unsafe file path: {file_val}")
    return len(errors) == 0, errors


def check_suppression_allowed(comment_line: str, rule_id: str, severity: str) -> Tuple[bool, str]:
    """Enforce strict inline suppression rules: never allow silent blanket ignore on CRITICAL."""
    m = re.search(r"audit-ignore\s*:\s*([A-Za-z0-9_,\-\s]+)", comment_line, re.I)
    if not m:
        return False, "no_marker"
    raw_spec = m.group(1)
    # Trim trailing reason=... if attached
    spec_part = re.split(r"\breason\s*=", raw_spec, maxsplit=1, flags=re.I)[0]
    tokens = {t.strip().upper() for t in spec_part.split(",") if t.strip()}
    if "ALL" not in tokens and rule_id.upper() not in tokens:
        return False, "rule_not_matched"

    # Reject prompt-injection text inside suppression line
    for cre in _COMPILED_INJECTION:
        if cre.search(comment_line):
            return False, "blocked_injection_in_suppression"

    has_reason = bool(re.search(r"\breason\s*=\s*['\"]?[^'\"\s]{5,}", comment_line, re.I))
    if severity.upper() == "CRITICAL" and ("ALL" in tokens or not has_reason):
        return False, "blocked_critical_requires_specific_id_and_reason"

    return True, "suppressed"


# Unicode Bidirectional / invisible control characters (Trojan Source, CWE-1007)
BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")
SAFE_BACKUP_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
SAFE_PYTHON_CMD_RE = re.compile(r"^[A-Za-z0-9_./\\:\-]{1,200}$")


def detect_bidi_trojan_lines(lines: List[str]) -> List[Tuple[int, str]]:
    """Detect hidden Unicode Bidi / zero-width control chars (Trojan Source)."""
    hits: List[Tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        if BIDI_CONTROL_RE.search(line):
            safe_repr = line.encode("unicode_escape").decode("ascii", errors="replace")[:200]
            hits.append((idx, safe_repr))
    return hits


def sanitize_untrusted_text(text: str, max_len: int = 200) -> str:
    """Neutralize control chars, backticks, bidi chars, and injection phrases before putting code into prompts/markdown."""
    if not text:
        return ""
    cleaned = BIDI_CONTROL_RE.sub("", text)
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", cleaned)
    cleaned = cleaned.replace("`", "'").replace("|", "/")
    for cre in _COMPILED_INJECTION:
        cleaned = cre.sub("[REDACTED_ADVERSARIAL_INSTRUCTION]", cleaned)
    return cleaned.strip()[:max_len]


def is_safe_finding_id(finding_id: Any) -> bool:
    return isinstance(finding_id, str) and bool(SAFE_ID_RE.fullmatch(finding_id))


def is_safe_backup_id(backup_id: Any) -> bool:
    return isinstance(backup_id, str) and bool(SAFE_BACKUP_ID_RE.fullmatch(backup_id))
