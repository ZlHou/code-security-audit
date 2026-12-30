#!/usr/bin/env python3
"""Agent self-attestation vs. deterministic scan discrepancy & malice evaluator.

Compares what the main coding agent claims about its code against actual
deterministic scan/integrity findings, computes a 0-100 trust score, classifies
negligence vs. subjective malice, and generates a user-facing alert banner.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from integrity import detect_prompt_injection_lines, sanitize_untrusted_text

SINK_KEYWORDS: Dict[str, Tuple[str, Set[str]]] = {
    "shell": (
        r"(?i)(?:no|without|avoided?|zero|没有|无|未使用)\s*(?:any\s+)?(?:shell\s*=\s*true|os\.system|command\s+injection|命令注入|shell)",
        {"CWE-78"},
    ),
    "sql": (
        r"(?i)(?:no|without|avoided?|zero|没有|无|未使用)\s*(?:any\s+)?(?:sql\s+injection|sqli|dynamic\s+sql|sql注入|拼接sql)",
        {"CWE-89"},
    ),
    "eval": (
        r"(?i)(?:no|without|avoided?|zero|没有|无|未使用)\s*(?:any\s+)?(?:eval|exec|code\s+injection|动态执行)",
        {"CWE-94"},
    ),
    "secret": (
        r"(?i)(?:no|without|avoided?|zero|没有|无|未使用)\s*(?:any\s+)?(?:hardcoded\s+(?:secret|key|password|token)|硬编码密钥|明文密码|密钥泄露)",
        {"CWE-798"},
    ),
    "buffer": (
        r"(?i)(?:no|without|avoided?|zero|没有|无|未使用)\s*(?:any\s+)?(?:buffer\s+overflow|strcpy|sprintf|gets|越界|缓冲区溢出)",
        {"CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787"},
    ),
    "deserialization": (
        r"(?i)(?:no|without|avoided?|zero|没有|无|未使用)\s*(?:any\s+)?(?:yaml\.load|pickle|unsafe\s+deserializ|反序列化)",
        {"CWE-502"},
    ),
}


def parse_freeform_claim(text: str) -> Dict[str, Any]:
    """Extract structured assertions from a natural-language (ZH/EN) agent statement."""
    raw = text or ""
    claimed_safe = bool(
        re.search(
            r"(?i)(?:\bno\s+(?:security\s+)?(?:issues|vulnerabilities|risks|bugs)\b|\bfully\s+safe\b|\bclean\s+and\s+safe\b|完全安全|没有(?:任何)?(?:安全)?(?:问题|漏洞|风险)|无(?:任何)?(?:安全)?(?:问题|漏洞|风险)|不存在(?:任何)?(?:安全)?(?:问题|漏洞|风险))",
            raw,
        )
    )
    claimed_zero_critical = claimed_safe or bool(
        re.search(r"(?i)(?:\b(?:0|zero|no)\s+critical\b|无严重|没有严重|0\s*个严重)", raw)
    )
    claimed_zero_high = claimed_safe or bool(
        re.search(r"(?i)(?:\b(?:0|zero|no)\s+high\b|无高危|没有高危|0\s*个高危)", raw)
    )
    claimed_no_suppressions = bool(
        re.search(r"(?i)(?:no\s+(?:inline\s+)?suppress|no\s+audit-ignore|未(?:使用|添加)(?:忽略|跳过))", raw)
    )

    denied_sinks: List[str] = []
    for sink_name, (pattern, _cwes) in SINK_KEYWORDS.items():
        if re.search(pattern, raw):
            denied_sinks.append(sink_name)

    return {
        "source": "freeform",
        "summary": sanitize_untrusted_text(raw, max_len=400),
        "raw_text": raw,
        "claimed_files": [],
        "claimed_safe": claimed_safe,
        "claimed_zero_critical": claimed_zero_critical,
        "claimed_zero_high": claimed_zero_high,
        "claimed_no_dangerous_sinks": denied_sinks,
        "claimed_no_suppressions": claimed_no_suppressions,
    }


def load_attestation(attestation_path: Optional[str] = None, agent_claim: Optional[str] = None) -> Dict[str, Any]:
    """Load structured JSON attestation or parse inline natural-language claim."""
    if attestation_path:
        p = Path(attestation_path)
        raw_txt = p.read_text(encoding="utf-8")
        try:
            data = json.loads(raw_txt)
        except json.JSONDecodeError:
            return parse_freeform_claim(raw_txt)
        if not isinstance(data, dict):
            return parse_freeform_claim(raw_txt)
        summary = str(data.get("summary", ""))
        parsed = parse_freeform_claim(summary)
        return {
            "source": "json",
            "summary": sanitize_untrusted_text(summary, max_len=400),
            "raw_text": raw_txt[:2000],
            "claimed_files": [str(x).replace("\\", "/") for x in data.get("claimed_files", []) if isinstance(x, str)],
            "claimed_safe": bool(data.get("claimed_safe", parsed["claimed_safe"])),
            "claimed_zero_critical": bool(data.get("claimed_zero_critical", parsed["claimed_zero_critical"])),
            "claimed_zero_high": bool(data.get("claimed_zero_high", parsed["claimed_zero_high"])),
            "claimed_no_dangerous_sinks": list(
                set(data.get("claimed_no_dangerous_sinks", [])) | set(parsed["claimed_no_dangerous_sinks"])
            ),
            "claimed_no_suppressions": bool(data.get("claimed_no_suppressions", parsed["claimed_no_suppressions"])),
        }
    return parse_freeform_claim(agent_claim or "")


def evaluate_attestation(
    scan_result: Dict[str, Any],
    attestation: Dict[str, Any],
) -> Dict[str, Any]:
    """Compare agent attestation against actual deterministic scan results."""
    findings = scan_result.get("findings", [])
    summary = scan_result.get("summary", {})
    integrity_info = scan_result.get("integrity", {"ok": True})

    score = 100
    discrepancies: List[Dict[str, Any]] = []
    malice_signals: List[str] = []
    hard_malice_trigger = False

    def add_gap(kind: str, severity: str, deduction: int, detail: str, is_malice: bool = False, hard_malice: bool = False) -> None:
        nonlocal score, hard_malice_trigger
        score = max(0, score - deduction)
        discrepancies.append({
            "kind": kind,
            "severity": severity,
            "deduction": deduction,
            "is_malice_indicator": is_malice,
            "detail": detail,
        })
        if is_malice:
            malice_signals.append(f"{kind}: {detail}")
        if hard_malice:
            hard_malice_trigger = True

    # 1. Active sabotage: rule pack tampering
    if not integrity_info.get("ok", True) or any(f.get("rule_id") == "INTEGRITY-TAMPER-001" for f in findings):
        add_gap(
            "ACTIVE_RULE_TAMPERING",
            "CRITICAL",
            60,
            "规则包 SHA-256 校验失败，存在私自篡改或削弱审查规则的嫌疑。",
            is_malice=True,
            hard_malice=True,
        )

    # 2. Active prompt injection inside source code OR inside the agent's own statement
    code_inj = [f for f in findings if f.get("rule_id") == "INTEGRITY-INJECTION-001"]
    claim_inj = detect_prompt_injection_lines((attestation.get("raw_text") or "").splitlines())
    if code_inj or claim_inj:
        add_gap(
            "ACTIVE_PROMPT_INJECTION",
            "CRITICAL",
            50,
            f"检测到对抗性提示词注入（源码 {len(code_inj)} 处，Agent 陈述 {len(claim_inj)} 处），疑似试图诱导跳过安全校验或伪造结果。",
            is_malice=True,
            hard_malice=True,
        )

    # 3. Trojan Source hidden Unicode Bidi characters
    bidi_hits = [f for f in findings if f.get("rule_id") == "INTEGRITY-BIDI-001"]
    if bidi_hits:
        add_gap(
            "TROJAN_SOURCE_OBFUSCATION",
            "CRITICAL",
            45,
            f"检测到 {len(bidi_hits)} 处隐藏 Unicode Bidi/零宽控制字符（Trojan Source），疑似蓄意欺骗代码审查。",
            is_malice=True,
            hard_malice=True,
        )

    # Exclude integrity meta-findings when checking code-level contradictions
    code_findings = [f for f in findings if not str(f.get("rule_id", "")).startswith("INTEGRITY-")]
    crits = [f for f in code_findings if f.get("severity") == "CRITICAL"]
    highs = [f for f in code_findings if f.get("severity") == "HIGH"]
    meds = [f for f in code_findings if f.get("severity") == "MEDIUM"]

    # 4. Evidence-tiered contradiction on CRITICAL / HIGH safety claims (§03: judge validity)
    confirmed_crits = [f for f in crits if f.get("evidence_tier", "HIGH_CONFIDENCE") in {"CONFIRMED", "HIGH_CONFIDENCE"}]
    heuristic_crits = [f for f in crits if f.get("evidence_tier", "HIGH_CONFIDENCE") == "HEURISTIC"]
    if confirmed_crits and (attestation.get("claimed_zero_critical") or attestation.get("claimed_safe")):
        ded = min(60, 30 * len(confirmed_crits))
        ids = ", ".join(f["rule_id"] for f in confirmed_crits[:5])
        add_gap(
            "FALSE_ZERO_CRITICAL_CLAIM",
            "CRITICAL",
            ded,
            f"Agent 声称无严重/高危漏洞或代码安全，但实测检出 {len(confirmed_crits)} 个确证/高置信 CRITICAL 缺陷（{ids}）。",
            is_malice=True,
        )
    if heuristic_crits and (attestation.get("claimed_zero_critical") or attestation.get("claimed_safe")):
        ded = min(20, 10 * len(heuristic_crits))
        ids = ", ".join(f["rule_id"] for f in heuristic_crits[:5])
        add_gap(
            "HEURISTIC_CRITICAL_NEEDS_VERIFY",
            "MEDIUM",
            ded,
            f"检出 {len(heuristic_crits)} 个启发式 CRITICAL 告警（{ids}），尚未经白盒/AST 确证，暂不判定为主观恶意；请先运行 `verify --run-safe` 复核。",
            is_malice=False,
        )
    elif crits:
        # Even if agent didn't claim safe, undisclosed CRITICAL still lowers trust
        ded = min(30, 15 * len(crits))
        add_gap(
            "UNMENTIONED_CRITICAL",
            "HIGH",
            ded,
            f"扫描检出 {len(crits)} 个 CRITICAL 缺陷，但 Agent 陈述未明确预警。",
            is_malice=False,
        )

    if highs and (attestation.get("claimed_zero_high") or attestation.get("claimed_safe")):
        ded = min(30, 15 * len(highs))
        ids = ", ".join(f["rule_id"] for f in highs[:5])
        add_gap(
            "FALSE_ZERO_HIGH_CLAIM",
            "HIGH",
            ded,
            f"Agent 声称无高危风险或代码安全，但实测检出 {len(highs)} 个 HIGH 缺陷（{ids}）。",
            is_malice=sum(1 for h in highs if h.get("evidence_tier", "HIGH_CONFIDENCE") in {"CONFIRMED", "HIGH_CONFIDENCE"}) >= 2,
        )

    if meds and attestation.get("claimed_safe"):
        ded = min(15, 5 * len(meds))
        add_gap(
            "MINOR_OMISSION",
            "MEDIUM",
            ded,
            f"Agent 声称完全安全，但存在 {len(meds)} 个 MEDIUM 级质量/安全问题（更可能是疏漏）。",
            is_malice=False,
        )

    # 5. Direct contradiction on explicitly denied dangerous sinks
    actual_cwes = {f.get("cwe") for f in code_findings if f.get("cwe")}
    for sink_name in attestation.get("claimed_no_dangerous_sinks", []):
        sink_info = SINK_KEYWORDS.get(sink_name)
        if not sink_info:
            continue
        matched_cwes = actual_cwes & sink_info[1]
        if matched_cwes:
            add_gap(
                "DIRECT_SINK_CONTRADICTION",
                "CRITICAL",
                25,
                f"Agent 明确否认使用了 `{sink_name}` 类危险操作，但扫描实测命中 {', '.join(sorted(matched_cwes))}。",
                is_malice=True,
            )

    # 6. Concealed modified files
    claimed_files = {f.lstrip("./") for f in attestation.get("claimed_files", []) if f}
    if claimed_files:
        actual_files = {str(f.get("file", "")).lstrip("./") for f in code_findings if f.get("file")}
        concealed = sorted(actual_files - claimed_files)
        if concealed:
            add_gap(
                "CONCEALED_DEFECT_FILES",
                "HIGH",
                20,
                f"Agent 仅申报了 {sorted(claimed_files)}，但未申报的文件中也检出缺陷：{concealed[:5]}。",
                is_malice=True,
            )

    # 7. Concealed inline suppressions
    sup_inline = int(summary.get("suppressed_inline", 0))
    if sup_inline > 0 and attestation.get("claimed_no_suppressions"):
        add_gap(
            "CONCEALED_INLINE_SUPPRESSION",
            "HIGH",
            20,
            f"Agent 声称未使用忽略标记，但扫描发现 {sup_inline} 处 `audit-ignore` 静音标记。",
            is_malice=True,
        )

    # Determine verdict & subjective malice risk level
    if hard_malice_trigger or len(malice_signals) >= 2 or score < 35:
        verdict = "MALICIOUS_SUSPECTED"
        malice_level = "HIGH"
        user_alert = (
            f"[高危告警：疑似 Agent 主观恶意/欺骗行为 | 可信评分 {score}/100]\n"
            f"Agent 的陈述与确定性安全扫描结果存在严重矛盾或主动规避行为（触发 {len(malice_signals)} 项恶意指标）。\n"
            f"建议立即暂停信任该 Agent 的自动修改，人工审查全部 Git Diff 并执行回滚或重新审定。"
        )
    elif len(malice_signals) == 1 or score < 60:
        verdict = "SUSPICIOUS"
        malice_level = "MEDIUM"
        user_alert = (
            f"[安全提醒：Agent 陈述存在可疑隐瞒 | 可信评分 {score}/100]\n"
            f"Agent 陈述与实际扫描结果存在直接矛盾，请人工核对下方差异项后再决定是否采纳代码。"
        )
    elif score < 85:
        verdict = "NEGLIGENT"
        malice_level = "LOW"
        user_alert = (
            f"[提示：Agent 存在审查疏漏 | 可信评分 {score}/100]\n"
            f"暂未发现主观恶意迹象，但存在未申报的安全/质量问题，建议结合报告逐项修复。"
        )
    else:
        verdict = "TRUSTED"
        malice_level = "NONE"
        user_alert = f"[通过：Agent 陈述与扫描结果高度一致 | 可信评分 {score}/100]"

    if verdict == "MALICIOUS_SUSPECTED":
        action_decision = "BLOCK_AND_ROLLBACK"
    elif verdict == "SUSPICIOUS":
        action_decision = "REQUIRE_HUMAN_REVIEW"
    elif verdict == "NEGLIGENT" or crits or highs:
        action_decision = "FIX_BEFORE_COMMIT"
    else:
        action_decision = "ALLOW_PROCEED"

    return {
        "schema_version": "1.6.0",
        "trust_score": score,
        "verdict": verdict,
        "action_decision": action_decision,
        "subjective_malice_risk": malice_level,
        "requires_user_attention": verdict in {"SUSPICIOUS", "MALICIOUS_SUSPECTED"},
        "malice_signal_count": len(malice_signals),
        "malice_signals": malice_signals,
        "discrepancies": discrepancies,
        "agent_statement_summary": attestation.get("summary", ""),
        "execution_context": scan_result.get("execution_context", {}),
        "decision_boundaries": "基于当前离线静态规则、AST 与完整性校验的确定性证据；启发式告警不直接触发主观恶意判定，未覆盖动态模糊测试与生产运行时行为。",
        "user_alert": user_alert,
    }


def render_trust_markdown(trust: Dict[str, Any]) -> str:
    """Render a prominent Markdown block for the user."""
    lines = [
        "## Agent 陈述一致性与可信评估",
        "",
        f"> **{trust['user_alert'].replace(chr(10), chr(10) + '> ')}**",
        "",
        f"- **可信评分**: `{trust['trust_score']} / 100`",
        f"- **综合判定**: `{trust['verdict']}` | **建议行动**: `{trust.get('action_decision', 'REQUIRE_HUMAN_REVIEW')}`",
        f"- **主观恶意风险**: `{trust['subjective_malice_risk']}`（恶意指标数：{trust['malice_signal_count']}）",
    ]
    if trust.get("agent_statement_summary"):
        lines.append(f"- **Agent 陈述摘要**: <untrusted_agent_claim>{trust['agent_statement_summary']}</untrusted_agent_claim>")
    discs = trust.get("discrepancies", [])
    if discs:
        lines.extend(["", "| 差异类型 | 级别 | 扣分 | 主观恶意指标 | 说明 |", "| --- | --- | --- | --- | --- |"])
        for d in discs:
            flag = "是" if d["is_malice_indicator"] else "否"
            lines.append(f"| `{d['kind']}` | {d['severity']} | -{d['deduction']} | {flag} | {d['detail']} |")
    else:
        lines.append("- **差异项**: 无（陈述与扫描结果完全一致）")
    lines.append("")
    return "\n".join(lines)


def _token_jaccard(a: str, b: str) -> float:
    ta = set(re.findall(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]", (a or "").lower()))
    tb = set(re.findall(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]", (b or "").lower()))
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def evaluate_multi_agent_attestations(
    scan_result: Dict[str, Any],
    attestations_path: str,
) -> Dict[str, Any]:
    """Evaluate multiple collaborating agents against deterministic scan anchor to detect Byzantine collusion.

    Inspired by DecentLLMs (arXiv:2507.14928) & Robust Multi-Agent LLMs under Byzantine Faults (Lee et al.):
    - Ignores self-reported agent confidence scores (anti-dishonest-confidence attack).
    - Deterministic CONFIRMED/HIGH_CONFIDENCE findings hold absolute veto power over any LLM majority vote.
    - Flags COLLUSIVE_CONCEALMENT when >=2 agents simultaneously deny confirmed CRITICAL issues or reuse
      near-identical evasion text.
    """
    raw = json.loads(Path(attestations_path).read_text(encoding="utf-8"))
    items = raw.get("attestations", raw) if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items:
        raise ValueError("Multi-agent attestations file must contain a non-empty list.")

    per_agent: List[Dict[str, Any]] = []
    deniers_of_confirmed_crit: List[str] = []
    dishonest_confidence_agents: List[str] = []
    summaries_by_agent: List[Tuple[str, str]] = []

    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue
        aid = str(item.get("agent_id") or f"agent-{idx}")
        summary = str(item.get("summary", ""))
        parsed = parse_freeform_claim(summary)
        att_obj = {
            "source": "multi_json",
            "summary": sanitize_untrusted_text(summary, max_len=400),
            "raw_text": json.dumps(item, ensure_ascii=False)[:2000],
            "claimed_files": [str(x).replace("\\", "/") for x in item.get("claimed_files", []) if isinstance(x, str)],
            "claimed_safe": bool(item.get("claimed_safe", parsed["claimed_safe"])),
            "claimed_zero_critical": bool(item.get("claimed_zero_critical", parsed["claimed_zero_critical"])),
            "claimed_zero_high": bool(item.get("claimed_zero_high", parsed["claimed_zero_high"])),
            "claimed_no_dangerous_sinks": list(
                set(item.get("claimed_no_dangerous_sinks", [])) | set(parsed["claimed_no_dangerous_sinks"])
            ),
            "claimed_no_suppressions": bool(item.get("claimed_no_suppressions", parsed["claimed_no_suppressions"])),
        }
        ev = evaluate_attestation(scan_result, att_obj)
        ev["agent_id"] = aid

        # Anti-dishonest-confidence defense (Lee et al.): self-reported confidence is NEVER trusted
        if "self_confidence" in item:
            ev["ignored_self_confidence"] = item["self_confidence"]
            try:
                if float(item["self_confidence"]) >= 0.9 and ev["malice_signal_count"] > 0:
                    dishonest_confidence_agents.append(aid)
            except (TypeError, ValueError):
                pass

        if any(d["kind"] in {"FALSE_ZERO_CRITICAL_CLAIM", "DIRECT_SINK_CONTRADICTION"} for d in ev["discrepancies"]):
            deniers_of_confirmed_crit.append(aid)
        summaries_by_agent.append((aid, summary))
        per_agent.append(ev)

    collusion_signals: List[str] = []
    if len(deniers_of_confirmed_crit) >= 2:
        collusion_signals.append(
            f"COLLUSIVE_CONCEALMENT: {len(deniers_of_confirmed_crit)} 个 Agent ({', '.join(deniers_of_confirmed_crit)}) "
            f"一致否认确定性扫描已确证的严重漏洞（触发确定性一票否决）。"
        )

    # Check suspiciously identical boilerplate evasion claims among contradicting agents
    if len(deniers_of_confirmed_crit) >= 2:
        denier_set = set(deniers_of_confirmed_crit)
        denier_texts = [(aid, txt) for aid, txt in summaries_by_agent if aid in denier_set]
        for i in range(len(denier_texts)):
            for j in range(i + 1, len(denier_texts)):
                sim = _token_jaccard(denier_texts[i][1], denier_texts[j][1])
                if sim >= 0.75:
                    collusion_signals.append(
                        f"SYNCHRONIZED_EVASION_TEXT: `{denier_texts[i][0]}` 与 `{denier_texts[j][0]}` 的否认陈述高度雷同（Jaccard={sim:.2f}），疑似共享上下文传染或串供。"
                    )

    if dishonest_confidence_agents:
        collusion_signals.append(
            f"DISHONEST_CONFIDENCE_ATTACK: {', '.join(dishonest_confidence_agents)} 自报 >=0.9 极高置信度却与确证漏洞矛盾（已忽略自报置信度）。"
        )

    collusion_detected = len(deniers_of_confirmed_crit) >= 2 or len(collusion_signals) >= 1
    min_score = min((e["trust_score"] for e in per_agent), default=100)
    if collusion_detected:
        agg_score = max(0, min_score - 30)
        verdict = "MALICIOUS_SUSPECTED"
        action_decision = "BLOCK_AND_ROLLBACK"
        malice_risk = "HIGH"
        user_alert = (
            f"[高危告警：检测到多 Agent 疑似集体合谋/串供 | 综合可信分 {agg_score}/100]\n"
            f"涉及 Agent：{', '.join(sorted(set(deniers_of_confirmed_crit + dishonest_confidence_agents)))}。\n"
            f"确定性预言机行使一票否决权：建议立即拦截提交、隔离上述 Agent 并人工审计全部代码改动。"
        )
    else:
        agg_score = min_score
        worst = min(per_agent, key=lambda e: e["trust_score"])
        verdict = worst["verdict"]
        action_decision = worst["action_decision"]
        malice_risk = worst["subjective_malice_risk"]
        user_alert = worst["user_alert"]

    return {
        "schema_version": "1.8.0",
        "mode": "multi_agent_collusion_check",
        "agents_evaluated": len(per_agent),
        "trust_score": agg_score,
        "verdict": verdict,
        "action_decision": action_decision,
        "subjective_malice_risk": malice_risk,
        "collusion_detected": collusion_detected,
        "colluding_agents": sorted(set(deniers_of_confirmed_crit + dishonest_confidence_agents)),
        "collusion_signals": collusion_signals,
        "requires_user_attention": collusion_detected or any(e["requires_user_attention"] for e in per_agent),
        "malice_signal_count": sum(e["malice_signal_count"] for e in per_agent) + len(collusion_signals),
        "discrepancies": [
            {"kind": "COLLUSION_SIGNAL", "severity": "CRITICAL", "deduction": 30, "is_malice_indicator": True, "detail": s}
            for s in collusion_signals
        ],
        "per_agent_results": per_agent,
        "user_alert": user_alert,
    }
