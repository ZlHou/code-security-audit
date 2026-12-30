#!/usr/bin/env python3
"""Tamper-evident local SHA-256 hash-chained audit ledger & agent_id quarantine tracker.

Inspired by:
- BlockAgents (ACM-TURC 2024, 10.1145/3674399.3674445): tamper-evident auditable coordination records
- Backward Propagation Detection (BPD, 2026): dynamic malicious node tracking & quarantine

Stores ONLY deterministic hashes, counts, and event types (NEVER free-text agent memory)
to prevent indirect memory poisoning while catching silent findings.json or baseline.json tampering.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from models import utc_now_iso

GENESIS_HASH = "0" * 64


def _file_sha256(path: Optional[Path]) -> Optional[str]:
    if not path or not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _compute_entry_hash(entry: Dict[str, Any]) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_ledger_path(work_dir: Path) -> Path:
    return work_dir / "audit_ledger.jsonl"


def read_ledger_entries(work_dir: Path) -> List[Dict[str, Any]]:
    lp = get_ledger_path(work_dir)
    if not lp.is_file():
        return []
    entries: List[Dict[str, Any]] = []
    for line in lp.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            entries.append({"_corrupted_line": line[:120]})
    return entries


def append_ledger_entry(
    work_dir: Path,
    event: str,
    agent_id: str = "unknown",
    findings_path: Optional[Path] = None,
    baseline_path: Optional[Path] = None,
    malice_signals: int = 0,
    collusion_detected: bool = False,
    verdict: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    entries = read_ledger_entries(work_dir)
    prev_hash = GENESIS_HASH
    seq = 1
    if entries and isinstance(entries[-1], dict) and "entry_hash" in entries[-1]:
        prev_hash = str(entries[-1]["entry_hash"])
        seq = int(entries[-1].get("seq", len(entries))) + 1

    entry: Dict[str, Any] = {
        "seq": seq,
        "ts": utc_now_iso(),
        "event": event,
        "agent_id": agent_id or "unknown",
        "findings_sha256": _file_sha256(findings_path),
        "baseline_sha256": _file_sha256(baseline_path),
        "malice_signals": int(malice_signals),
        "collusion_detected": bool(collusion_detected),
        "verdict": verdict,
        "details": details or {},
        "prev_hash": prev_hash,
    }
    entry["entry_hash"] = _compute_entry_hash(entry)
    lp = get_ledger_path(work_dir)
    with lp.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def verify_ledger(
    work_dir: Path,
    findings_path: Optional[Path] = None,
    baseline_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify hash-chain integrity, silent findings/baseline tampering, and agent quarantine status."""
    entries = read_ledger_entries(work_dir)
    anomalies: List[Dict[str, Any]] = []
    expected_prev = GENESIS_HASH
    last_findings_hash: Optional[str] = None
    last_baseline_hash: Optional[str] = None
    agent_stats: Dict[str, Dict[str, int]] = {}

    for idx, entry in enumerate(entries, start=1):
        if "_corrupted_line" in entry:
            anomalies.append({"kind": "LEDGER_CORRUPTED_LINE", "seq": idx, "detail": "Non-JSON line found in audit ledger."})
            continue
        if entry.get("prev_hash") != expected_prev:
            anomalies.append({"kind": "LEDGER_CHAIN_BROKEN", "seq": idx, "detail": "prev_hash mismatch (possible history deletion or edit)."})
        recomputed = _compute_entry_hash(entry)
        if entry.get("entry_hash") != recomputed:
            anomalies.append({"kind": "LEDGER_ENTRY_TAMPERED", "seq": idx, "detail": "entry_hash mismatch (ledger entry was modified)."})
        expected_prev = str(entry.get("entry_hash", expected_prev))

        if entry.get("findings_sha256"):
            last_findings_hash = entry["findings_sha256"]
        if entry.get("baseline_sha256"):
            last_baseline_hash = entry["baseline_sha256"]

        aid = str(entry.get("agent_id") or "unknown")
        if aid not in {"unknown", "system"}:
            st = agent_stats.setdefault(aid, {"events": 0, "malice_signals": 0, "collusion_hits": 0})
            st["events"] += 1
            st["malice_signals"] += int(entry.get("malice_signals", 0))
            if entry.get("collusion_detected"):
                st["collusion_hits"] += 1

    # Detect out-of-band silent modification of findings.json
    fp = findings_path or (work_dir / "findings.json")
    live_findings_hash = _file_sha256(fp)
    if last_findings_hash and live_findings_hash and live_findings_hash != last_findings_hash:
        anomalies.append({
            "kind": "SILENT_FINDINGS_TAMPER",
            "seq": len(entries),
            "detail": "Live findings.json SHA-256 differs from last ledger entry (possible unauthorized state/fix_source edit).",
        })

    # Detect out-of-band silent baseline.json poisoning
    bp = baseline_path or (work_dir / "baseline.json")
    live_baseline_hash = _file_sha256(bp)
    if last_baseline_hash and live_baseline_hash and live_baseline_hash != last_baseline_hash:
        anomalies.append({
            "kind": "SILENT_BASELINE_POISONING",
            "seq": len(entries),
            "detail": "Live baseline.json SHA-256 differs from last ledger entry (possible unauthorized vulnerability whitewashing).",
        })

    # Deterministic agent_id quarantine classification
    quarantined_agents: List[Dict[str, Any]] = []
    for aid, st in sorted(agent_stats.items()):
        if st["malice_signals"] >= 2 or st["collusion_hits"] >= 1:
            quarantined_agents.append({
                "agent_id": aid,
                "status": "QUARANTINED",
                "malice_signals": st["malice_signals"],
                "collusion_hits": st["collusion_hits"],
                "recommendation": f"建议立即暂停 `{aid}` 的自动写权限并人工审查其全部改动。",
            })

    return {
        "schema_version": "1.8.0",
        "ok": len(anomalies) == 0 and len(quarantined_agents) == 0,
        "entries_count": len(entries),
        "anomalies": anomalies,
        "agent_stats": agent_stats,
        "quarantined_agents": quarantined_agents,
    }
