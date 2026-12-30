# Code Security Audit (Offline Multi-Harness Plugin & Agent Skill)

[![Version](https://img.shields.io/badge/version-1.8.1-blue.svg)](https://github.com/ZlHou/code-security-audit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-brightgreen.svg)](package.json)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](scripts/code_audit.py)
[![Offline Ready](https://img.shields.io/badge/mode-air--gapped%20offline-orange.svg)](#key-capabilities)

[中文](README.md) | [English](README.en.md)

**Code Security Audit** is a zero-dependency, offline-first security review, formal verification, and anti-multi-agent collective malice plugin / Agent Skill designed for **air-gapped environments**. It guards AI-assisted coding workflows end to end — **Auto-Scan → Formal Audit → White-Box / Mutation Verification → Safe Patch & Rollback → Zero-Trust & Multi-Agent Collusion Defense** — across **DSH, OpenClaw, Claude Code, Codex, Antigravity (agy), and OpenCode**.

## Key Capabilities

- **Multi-Language Security & Code Review**: Python AST analysis plus offline rule packs covering CWE Top 25 (2025), OWASP Top 10:2025, and embedded/automotive standards (MISRA-C / AUTOSAR / ISO 26262 / ISO/SAE 21434), with adversarial perturbation normalization and Shannon-entropy secret detection.
- **Formal Verification & Contract Checking**: Python invariant/division-by-zero reachability analysis, SMT-LIB2 (`.smt2`) proof obligation export, and C/embedded fixed-array bounds and missing `switch default` checks.
- **White-Box & Mutation-Guided Verification**: Harmless local PoC probes (`verify --run-safe`) and security mutation checks (`mutate`) advancing findings through `OPEN -> VERIFIED -> FIXED / DISMISSED` with explicit evidence tiers (`CONFIRMED`, `HIGH_CONFIDENCE`, `HEURISTIC`).
- **Safe Patching & Rollback**: `--dry-run` unified diff preview, automatic backup under `.agent_tmp/code-security-audit/backups/`, post-patch AST validation, and one-command `--rollback`.
- **Zero-Trust & Anti-Multi-Agent Collective Malice (v1.8+)**:
  - SHA-256 rule-pack integrity verification (`integrity --strict`), indirect prompt-injection detection, and Trojan Source Bidi scanning;
  - Single/multi-agent self-attestation trust scoring & collusion detection (`--agent-claim` / `--attestations`) with deterministic veto power over LLM majority votes;
  - Shared instruction-surface anti-contagion auditing (`guard-context` for `AGENTS.md`, `CLAUDE.md`, hook configs);
  - Local SHA-256 hash-chained tamper-evident audit ledger and deterministic `agent_id` quarantine alerts (`ledger --strict`).
- **Zero Runtime Dependencies**: All 13 core scripts rely exclusively on the Python 3 standard library and optionally integrate with local `bandit`, `cppcheck`, `z3`, `cbmc`, `frama-c`, and `mypy`.

## Multi-Harness Support

| Harness | Integration | Enforcement Mechanism | Auto-Detected Env |
| :--- | :--- | :--- | :--- |
| **DSH** | Native ESM plugin (`lib/index.js`, `export const inject = ["skills"]`) | `PostToolUse` + `Stop` (with Windows Python fallback) | `DSH_ENV` |
| **OpenClaw** | Standalone Skill (`<workspace>/skills/code-security-audit/`) or Plugin (`openclaw.plugin.json`) | Single-line JSON `SKILL.md` `requires.bins` gating + CLI / Git Hook | `OPENCLAW_SESSION` / `OPENCLAW_HOME` |
| **Claude Code** | Native Plugin (`.claude-plugin/plugin.json`) or `install_hooks.py --claude` | `PreToolUse` (`stdin` JSON + exit code `2` deny) + `PostToolUse` + `Stop` | `CLAUDE_CODE` / `CLAUDE_FILE_PATH` |
| **Codex** | `.agents/skills/code-security-audit/` + `install_hooks.py --codex-agents --git-pre-commit` | `AGENTS.md` rules + Git `pre-commit` (`--staged --fail-on-critical`) | `CODEX_HOME` / `CODEX_THREAD_ID` |
| **OpenCode** | `.opencode/skills/code-security-audit/` + `AGENTS.md` | Skill auto-discovery + Git `pre-commit` | `OPENCODE_SESSION` |
| **Antigravity (agy)** | `.agent/skills/code-security-audit/` + `AGENTS.md` | Skill auto-discovery + Git `pre-commit` | `AGY_SESSION` / `AGY_HOME` |

See [`references/multi_harness_setup.md`](references/multi_harness_setup.md) for detailed setup instructions.

## Quick Start

```bash
# Check offline runtime & optional local analyzers
python3 scripts/code_audit.py doctor

# Full scan with offline HTML & SARIF 2.1.0 outputs
python3 scripts/code_audit.py scan . \
  --report .agent_tmp/code-security-audit/report.html \
  --sarif .agent_tmp/code-security-audit/results.sarif

# Install deterministic hooks (Claude Code + Git pre-commit + AGENTS.md)
python3 scripts/install_hooks.py --target . --all --dry-run
python3 scripts/install_hooks.py --target . --all

# Verify rule-pack integrity, shared context, and tamper-evident audit ledger
python3 scripts/code_audit.py integrity --strict
python3 scripts/code_audit.py guard-context . --strict
python3 scripts/code_audit.py ledger --strict

# Cross-check agent self-attestation or multi-agent collusion (exit 2 on malice)
python3 scripts/code_audit.py scan --worktree --agent-claim "No security issues found" --fail-on-malice
python3 scripts/code_audit.py scan . --attestations attestations.json --fail-on-malice
```

## Academic References

Core mechanisms draw from peer-reviewed software engineering and security literature (see [`README.md`](README.md) for full bibliographic entries with DOIs):

- **Vulnerability Detection & Repair**: ACM TOSEM 2025 (`10.1145/3708522`), IEEE TSE 2025 (`10.1109/TSE.2025.3605442`), ACM CSUR 2024 (`10.1145/3704997`), ACM TOSEM 2026 (`10.1145/3800963`), PACMSE 2026 (`10.1145/3832270`).
- **Multi-Oracle Consensus & Mutation Verification**: ACM TOSEM 2026 (`10.1145/3803418`), IEEE TSE 2026 (`10.1109/TSE.2026.3682975`).
- **Embedded / Adversarial / Multi-Agent Security**: IEEE TDSC 2026 (`10.1109/TDSC.2026.3665343`, `10.1109/TDSC.2026.3703498`), IEEE TSE 2026 (`10.1109/TSE.2025.3638998`), Findings of ACL 2026 (`10.18653/v1/2026.findings-acl.342`), ACM-TURC 2024 (`10.1145/3674399.3674445`), and `10.1145/3774904.3792200`.

## License

Released under the [MIT License](LICENSE).
