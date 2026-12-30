# 离线代码安全与形式化审查（Code Security Audit）

[![Version](https://img.shields.io/badge/version-1.8.1-blue.svg)](https://github.com/ZlHou/code-security-audit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-brightgreen.svg)](package.json)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](scripts/code_audit.py)
[![Offline Ready](https://img.shields.io/badge/mode-air--gapped%20offline-orange.svg)](#核心特性)

[中文](README.md) | [English](README.en.md)

**离线代码安全与形式化审查（Code Security Audit）** 是一款面向 **无外网 / 内网隔离（Air-Gapped）** 环境的跨宿主代码安全插件与 Agent Skill（**零第三方运行时依赖**）。它围绕 AI 编程（vibe coding）全流程构建确定性安全闭环：**写后即扫 → 形式化审查 → 白盒/变异验证 → 安全修复与回滚 → 零信任防投毒与抗多智能体集体恶意审计**，兼容 **DSH、OpenClaw、Claude Code、Codex、Antigravity (agy) 与 OpenCode**。

## 核心特性

- **多语言安全与代码审查**：基于 Python AST 深度分析与多语言规则包（覆盖 CWE Top 25 (2025)、OWASP Top 10:2025、MISRA-C / AUTOSAR / ISO 26262 / ISO/SAE 21434），支持 Python、C/C++、JS/TS、Shell 等语言，自动识别命令注入、SQL 注入、硬编码密钥（含香农熵检测）、不安全反序列化、缓冲区溢出等缺陷，并支持对抗扰动归一化预处理。
- **形式化审查与契约核验**：支持 Python 契约/不变量核验、除零可达性证明、SMT-LIB2（`.smt2`）证明义务导出，以及 C/嵌入式定长数组越界与 `switch` 缺失 `default` 检查。
- **白盒探针与变异引导验证**：生成无害化本地沙盒探针（`verify --run-safe`）与安全变异体（`mutate`），推进缺陷四态生命周期（`OPEN -> VERIFIED -> FIXED / DISMISSED`），并提供证据充分度分级（`CONFIRMED` / `HIGH_CONFIDENCE` / `HEURISTIC`）。
- **一键修复、AST 复核与回滚**：默认 `--dry-run` 预览 Unified Diff；应用修复前自动备份至 `.agent_tmp/code-security-audit/backups/`，写后自动校验语法与回归复扫，支持 `--rollback` 一键回滚。
- **零信任与抗多智能体集体恶意（v1.8+）**：
  - **规则包 SHA-256 防篡改**（`integrity --strict`）与源码/注释间提示词注入、Trojan Source Bidi 检测；
  - **单/多 Agent 陈述可信评分与合谋检测**（`--agent-claim` / `--attestations`，确定性证据一票否决、忽略自报置信度）；
  - **共享指令面防传染扫描**（`guard-context`，覆盖 `AGENTS.md`、`CLAUDE.md`、`.claude/settings.json`、`.git/hooks/pre-commit` 等）；
  - **本地 SHA-256 哈希链防篡改审计账本与 `agent_id` 隔离告警**（`ledger --strict`）。
- **零依赖离线优先**：核心 13 个 Python 脚本仅依赖 Python 3 标准库；若本机已安装 `bandit`、`cppcheck`、`z3`、`cbmc`、`frama-c`、`mypy` 等工具，可自动发现并联动增强。

## 六大宿主兼容与接入

| 宿主 | 接入方式 | 自动拦截机制 | 环境识别变量 |
| :--- | :--- | :--- | :--- |
| **DSH** | 插件目录加载 `lib/index.js`（`export const inject = ["skills"]`） | `PostToolUse` + `Stop`（含 Windows Python 自动回退） | `DSH_ENV` |
| **OpenClaw** | 独立 Skill（`<workspace>/skills/code-security-audit/`）或原生 Plugin（`openclaw.plugin.json`） | `SKILL.md` 单行 JSON `requires.bins` 门控 + CLI / Git Hook | `OPENCLAW_SESSION` / `OPENCLAW_HOME` |
| **Claude Code** | 原生 Plugin（`.claude-plugin/plugin.json`）或 `install_hooks.py --claude` | `PreToolUse`（`stdin` JSON + 硬阻断退出码 `2`）+ `PostToolUse` + `Stop` | `CLAUDE_CODE` / `CLAUDE_FILE_PATH` |
| **Codex** | `.agents/skills/code-security-audit/` + `install_hooks.py --codex-agents --git-pre-commit` | `AGENTS.md` 规范 + Git `pre-commit`（`--staged --fail-on-critical`） | `CODEX_HOME` / `CODEX_THREAD_ID` |
| **OpenCode** | `.opencode/skills/code-security-audit/` + `AGENTS.md` | Skill 自动发现 + Git `pre-commit` | `OPENCODE_SESSION` |
| **Antigravity (agy)** | `.agent/skills/code-security-audit/` + `AGENTS.md` | Skill 自动发现 + Git `pre-commit` | `AGY_SESSION` / `AGY_HOME` |

> 详细接入说明见 [`references/multi_harness_setup.md`](references/multi_harness_setup.md)。

## 快速开始

### 1. 环境体检与基础扫描

```bash
# 离线运行环境与可选本地工具体检
python3 scripts/code_audit.py doctor

# 全量扫描并生成离线 HTML 与 SARIF 2.1.0 报告
python3 scripts/code_audit.py scan . \
  --report .agent_tmp/code-security-audit/report.html \
  --sarif .agent_tmp/code-security-audit/results.sarif

# 校验规则包 SHA-256 完整性
python3 scripts/code_audit.py integrity --strict
```

### 2. 一键挂载确定性 Hook

```bash
# 预览将修改的配置（不落盘）
python3 scripts/install_hooks.py --target . --all --dry-run

# 一键安装 Claude Code Hooks + Git pre-commit + AGENTS.md 规则片段
python3 scripts/install_hooks.py --target . --all

# Windows 如无 python3 别名，指定 --python-cmd python
python scripts/install_hooks.py --target . --all --python-cmd python

# 一键卸载（仅移除本工具托管块，不影响原有配置）
python3 scripts/install_hooks.py --target . --all --uninstall
```

### 3. 完整审查与抗多智能体恶意闭环

```bash
# 带 Agent 陈述一致性校验与恶意拦截（可疑/恶意返回退出码 2）
python3 scripts/code_audit.py scan --worktree \
  --agent-claim "本次仅修改了业务逻辑，无任何安全漏洞" \
  --fail-on-malice

# 多 Agent 协作合谋检测
python3 scripts/code_audit.py scan . --attestations attestations.json --fail-on-malice

# 共享指令面防传染扫描（AGENTS.md / CLAUDE.md / Hooks）
python3 scripts/code_audit.py guard-context . --strict

# 校验本地哈希链审计账本与 agent_id 隔离状态
python3 scripts/code_audit.py ledger --strict

# 形式化审查、白盒验证、安全修复预览与主 Agent 交接
python3 scripts/code_audit.py formal .
python3 scripts/code_audit.py verify --findings .agent_tmp/code-security-audit/findings.json --run-safe
python3 scripts/code_audit.py fix --findings .agent_tmp/code-security-audit/findings.json --dry-run
python3 scripts/code_audit.py handoff --findings .agent_tmp/code-security-audit/findings.json --out .agent_tmp/code-security-audit/agent_handoff.md
```

## 目录结构

```text
code-security-audit/
├── SKILL.md                             # Agent Skills 标准定义（兼容 OpenClaw 单行 JSON 门控）
├── README.md / README.en.md             # 中英文文档
├── LICENSE                              # MIT 许可证
├── package.json                         # Node/DSH 插件清单（零运行时依赖）
├── openclaw.plugin.json                 # OpenClaw 原生插件清单
├── .claude-plugin/plugin.json           # Claude Code 原生插件清单
├── lib/index.js                         # DSH ESM 宿主入口（含 Windows Python 回退）
├── adapters/                            # Claude Code Hooks 与 Codex AGENTS.md 模板
├── rules/                               # 离线规则包、剧本库、CVE 建议库与 SHA-256 封印清单
├── references/                          # 嵌入式/车载规则、形式化审查与多宿主配置指南
└── scripts/                             # 13 个零依赖 Python 3 核心引擎脚本
```

## 学术参考与方法论来源（Academic References）

本插件的核心架构（多源共识、可解释根因追踪、变异引导验证、过程知识剧本、对抗扰动归一化、零信任防提示词注入及抗多智能体集体恶意）参考并吸收了以下软件工程与安全顶刊/顶会研究：

1. **Xin Zhou, Sicong Cao, Xiaobing Sun, David Lo.** *Large Language Model for Vulnerability Detection and Repair: Literature Review and the Road Ahead.* ACM TOSEM, 34(5):1–31, 2025. DOI: `10.1145/3708522`
2. **Qiheng Mao, Zhenhao Li, Xing Hu, Kui Liu, Xin Xia, Jianling Sun.** *Towards Explainable Vulnerability Detection With Large Language Models.* IEEE TSE, 2025. DOI: `10.1109/TSE.2025.3605442`
3. **Joseph Renzullo, Pemma Reiter, Stephanie Forrest et al.** *Automated Program Repair: Emerging Trends Pose and Expose Problems for Benchmarks.* ACM CSUR, 2024. DOI: `10.1145/3704997`
4. **Qinghua Xu, Guancheng Wang, Lionel Briand, Kui Liu.** *Hallucination to Consensus: Multi-Agent LLMs for End-to-End JUnit Test Generation.* ACM TOSEM, 2026. DOI: `10.1145/3803418`
5. **Guancheng Wang, Qinghua Xu, Lionel Briand, Kui Liu.** *Mutation-Guided Unit Test Generation With a Large Language Model.* IEEE TSE, 2026. DOI: `10.1109/TSE.2026.3682975`
6. **Xu Yang, Jiayuan Zhou, Michael Pacheco, Wenhan Zhu, Pengfei He, Shaowei Wang, Kui Liu, Ruiqi Pan.** *Lingxi: Repository-Level Issue Resolution Framework Enhanced by Procedural Knowledge Guided Scaling.* PACMSE, 2026. DOI: `10.1145/3832270`
7. **Zezhou Yang, Cuiyun Gao, Zhaoqiang Guo, Zhenhao Li, Kui Liu, Xin Xia, Yuming Zhou.** *A Roadmap for Modern Code Review: Challenges and Opportunities.* ACM TOSEM, 2026. DOI: `10.1145/3800963`
8. **LIVA Authors.** *LIVA: A Multi-Agent LLM-Assisted System for IoT Vulnerability Analysis.* IEEE TDSC, 2026. DOI: `10.1109/TDSC.2026.3665343`
9. **Shield Broken Authors.** *Shield Broken: Black-Box Adversarial Attacks on LLM-Based Vulnerability Detectors.* IEEE TSE, 52:246–265, 2026. DOI: `10.1109/TSE.2025.3638998`
10. **Yuchen Yang, Yiming Li, Hongwei Yao, Bingrun Yang, Yiling He, Tianwei Zhang, Dacheng Tao, Zhan Qin.** *ShadowCode: Toward (Automatic) External Prompt Injection Attack Against Code LLMs.* IEEE TDSC, 23(5):10527–10540, 2026. DOI: `10.1109/TDSC.2026.3703498`
11. **Zhenhong Zhou, Zherui Li, Jie Zhang, Yuanhe Zhang, Kun Wang, Yang Liu, Qing Guo.** *CORBA: Contagious Recursive Blocking Attacks on Multi-Agent Systems Based on Large Language Models.* Findings of ACL 2026, pp. 6899–6908. DOI: `10.18653/v1/2026.findings-acl.342`
12. **BlockAgents Authors.** *BlockAgents: Towards Byzantine-Robust LLM-Based Multi-Agent Coordination via Blockchain.* ACM-TURC 2024. DOI: `10.1145/3674399.3674445`
13. **Zhaoqi Wang, Daqing He, Zijian Zhang et al.** *Combating Knowledge Corruption in Agent Systems: A Byzantine-Tolerant Secure Collaborative RAG Framework.* 2026. DOI: `10.1145/3774904.3792200`

## 版本演进

- **v1.8.1**：六大宿主兼容性加固（Git `pre-commit` 修复为 `scan --staged --fail-on-critical`；Claude Code `stdin` JSON + `PreToolUse` 退出码 `2` + `${CLAUDE_PLUGIN_ROOT}`；OpenClaw 单行 JSON `metadata` + `openclaw.plugin.json`；忽略项目内 `.agents`/`.opencode`/`.agent`/`.claude`/`.openclaw` 防自扫污染；DSH Windows Python 回退与 `OPENCLAW_*`/`AGY_*` 识别）。
- **v1.8.0**：新增抗多智能体集体恶意四件套（多 Agent 合谋检测 `--attestations`、共享指令面防传染扫描 `guard-context`、SHA-256 哈希链审计账本 `ledger`、`agent_id` 隔离告警）。
- **v1.7.0**：融合顶刊方法论（多源共识计数、可解释根因链 `explainable_trace`、安全变异验证 `mutate`、过程知识剧本库、对抗扰动归一化）。
- **v1.6.0**：落地证据充分度分级、`execution_context` 执行快照、修复归因分离校准（`resolve`）与四级行动决策阈值。

## 许可证

本项目采用 [MIT License](LICENSE) 开源。
