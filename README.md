# 离线代码安全与形式化审查（离线代码安全与形式化审查 v1.8.1）

在**无外网 / 内网隔离（Air-Gapped）**环境下实现离线端到端代码安全与形式化审查闭环，提供兼容 **DSH、Claude Code、Codex、OpenCode 与 agy** 的多宿主插件与 Skill。

## 核心特性

- **代码审查与安全扫描**：Python AST 深度分析 + C/C++/JS/TS/Shell/通用 CWE 规则引擎（SQL 注入、命令注入、XSS、路径穿越、硬编码密钥、缓冲区溢出、弱哈希、不安全反序列化、TLS 校验禁用等）。
- **代码形式化审查**：Python 契约/不变量核验、除零可达性证明、SMT-LIB2 证明义务导出、C/嵌入式定长数组越界与 `switch` 缺失 `default` 检查（MISRA-C 16.4 风格）。
- **白盒测试与注入验证**：生成无害化本地沙盒探针（`poc_*.json`），验证漏洞是否仍处于活跃状态并推进四态生命周期（`OPEN -> VERIFIED -> FIXED / DISMISSED`）。
- **一键修复与回滚**：默认 `--dry-run` 预览 Unified Diff；应用修复前自动备份至 `.agent_tmp/code-security-audit/backups/`，写后强制 AST 语法校验，支持一键回滚。
- **主 Agent 对话闭环**：`handoff` 一键导出结构化修复提示词，驱动主 Agent 在开发过程中持续自修复。
- **离线零依赖**：核心引擎仅依赖 Python 3 标准库；自动发现本地已安装的 `bandit`、`cppcheck`、`z3`、`cbmc`、`frama-c`、`mypy` 协同增强。

## 快速开始

```bash
python3 scripts/code_audit.py doctor
python3 scripts/code_audit.py scan . --report .agent_tmp/code-security-audit/report.html
python3 scripts/code_audit.py formal .
python3 scripts/code_audit.py verify --findings .agent_tmp/code-security-audit/findings.json --run-safe
python3 scripts/code_audit.py fix --findings .agent_tmp/code-security-audit/findings.json --dry-run
python3 scripts/code_audit.py handoff --findings .agent_tmp/code-security-audit/findings.json --out .agent_tmp/code-security-audit/agent_handoff.md
```

## 规则包

- `rules/security_rules.json`：通用多语言安全与代码审查规则（19 条）
- `rules/embedded_automotive_rules.json`：嵌入式 / AUTOSAR / ADAS / CAN / UDS / ISO 26262 / ISO/SAE 21434 规则（18 条）

## 一键挂载自动触发 Hook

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

## 学术参考与方法论来源（Academic References）

本插件的架构设计与核心模块（多源共识、可解释根因追踪、变异引导验证、过程知识剧本、对抗扰动归一化与防提示词注入）参考并吸收了以下软件工程与信息安全顶刊研究：

1. **Xin Zhou, Sicong Cao, Xiaobing Sun, David Lo.** *Large Language Model for Vulnerability Detection and Repair: Literature Review and the Road Ahead.* ACM Transactions on Software Engineering and Methodology (TOSEM), 34(5):1–31, 2025. DOI: `10.1145/3708522` — 指导整体“结构化证据 + 显式安全约束 + 可验证修复”架构。
2. **Qiheng Mao, Zhenhao Li, Xing Hu, Kui Liu, Xin Xia, Jianling Sun.** *Towards Explainable Vulnerability Detection With Large Language Models.* IEEE Transactions on Software Engineering (TSE), 2025. DOI: `10.1109/TSE.2025.3605442` — 指导 `explainable_trace`（归属函数、上下文窗口与 CWE 根因链）设计。
3. **Joseph Renzullo, Pemma Reiter, Stephanie Forrest et al.** *Automated Program Repair: Emerging Trends Pose and Expose Problems for Benchmarks.* ACM Computing Surveys (CSUR), 2024. DOI: `10.1145/3704997` — 指导补丁防过拟合的写后自动复扫与回归回滚验证（`fixer.py`）。
4. **Qinghua Xu, Guancheng Wang, Lionel Briand, Kui Liu.** *Hallucination to Consensus: Multi-Agent LLMs for End-to-End JUnit Test Generation.* ACM Transactions on Software Engineering and Methodology (TOSEM), 2026. DOI: `10.1145/3803418` — 指导多预言机共识计数（`consensus_oracles` / `oracle_agreement_count`）以降低单源误报与幻觉。
5. **Guancheng Wang, Qinghua Xu, Lionel Briand, Kui Liu.** *Mutation-Guided Unit Test Generation With a Large Language Model.* IEEE Transactions on Software Engineering (TSE), 2026. DOI: `10.1109/TSE.2026.3682975` — 指导安全变异验证模块（`scripts/mutation_verify.py` / `code_audit.py mutate`）。
6. **Xu Yang, Jiayuan Zhou, Michael Pacheco, Wenhan Zhu, Pengfei He, Shaowei Wang, Kui Liu, Ruiqi Pan.** *Lingxi: Repository-Level Issue Resolution Framework Enhanced by Procedural Knowledge Guided Scaling.* Proceedings of the ACM on Software Engineering (PACMSE), 2026. DOI: `10.1145/3832270` — 指导面向仓库级修复的过程知识剧本库（`rules/procedural_playbooks.json`）。
7. **Zezhou Yang, Cuiyun Gao, Zhaoqiang Guo, Zhenhao Li, Kui Liu, Xin Xia, Yuming Zhou.** *A Roadmap for Modern Code Review: Challenges and Opportunities.* ACM Transactions on Software Engineering and Methodology (TOSEM), 2026. DOI: `10.1145/3800963` — 指导人工补救与自主修复分离校准（`resolve` / `calibration_metrics`）。
8. **LIVA Authors.** *LIVA: A Multi-Agent LLM-Assisted System for IoT Vulnerability Analysis.* IEEE Transactions on Dependable and Secure Computing (TDSC), 2026. DOI: `10.1109/TDSC.2026.3665343` — 指导嵌入式/车载固件多维安全规则包与排查剧本。
9. **Shield Broken Authors.** *Shield Broken: Black-Box Adversarial Attacks on LLM-Based Vulnerability Detectors.* IEEE Transactions on Software Engineering (TSE), 52:246–265, 2026. DOI: `10.1109/TSE.2025.3638998` — 指导扫描前对抗扰动归一化预处理（`_normalize_adversarial_line`）。
10. **Yuchen Yang, Yiming Li, Hongwei Yao, Bingrun Yang, Yiling He, Tianwei Zhang, Dacheng Tao, Zhan Qin.** *ShadowCode: Toward (Automatic) External Prompt Injection Attack Against Code LLMs.* IEEE Transactions on Dependable and Secure Computing (TDSC), 23(5):10527–10540, 2026. DOI: `10.1109/TDSC.2026.3703498` — 指导零信任防提示词注入检测（`INTEGRITY-INJECTION-001`）与 `<untrusted_code_evidence>` 惰性数据隔离。
11. **Zhenhong Zhou, Zherui Li, Jie Zhang, Yuanhe Zhang, Kun Wang, Yang Liu, Qing Guo.** *CORBA: Contagious Recursive Blocking Attacks on Multi-Agent Systems Based on Large Language Models.* Findings of ACL 2026, pp. 6899–6908. DOI: `10.18653/v1/2026.findings-acl.342` — 指导共享指令面防传染扫描（`scripts/context_guard.py` / `guard-context`）。
12. **BlockAgents Authors.** *BlockAgents: Towards Byzantine-Robust LLM-Based Multi-Agent Coordination via Blockchain.* ACM-TURC 2024. DOI: `10.1145/3674399.3674445` — 指导离线轻量级 SHA-256 哈希链防篡改审计账本（`scripts/audit_ledger.py` / `ledger`）。
13. **Zhaoqi Wang, Daqing He, Zijian Zhang et al.** *Combating Knowledge Corruption in Agent Systems: A Byzantine-Tolerant Secure Collaborative RAG Framework.* 2026. DOI: `10.1145/3774904.3792200` — 指导多 Agent 合谋检测与确定性锚点一票否决（`evaluate_multi_agent_attestations`）。

### v1.8.1 六大宿主兼容性加固
- **Git `pre-commit` 修复**：默认 `--fail-level CRITICAL` 改为 `scan --staged --fail-on-critical`，彻底修复暂存区 `CRITICAL` 漏洞在 `git commit` 时被漏拦的问题。
- **Claude Code 原生协议对齐**：`cmd_hook` 支持官方 `stdin` JSON（`tool_input.file_path` / `cwd`）与 `$CLAUDE_FILE_PATH` 双回退；`PreToolUse` 硬阻断返回退出码 `2` 并附带 `hookSpecificOutput.permissionDecision="deny"`；`hooks_config.example.json` 改用 `${CLAUDE_PLUGIN_ROOT}`；`plugin.json` `skills` 改为目录路径 `"."`。
- **OpenClaw 规范对齐**：`SKILL.md` `metadata` 改为单行 JSON（含 `openclaw.requires.bins`），新增 `openclaw.plugin.json` 原生插件清单。
- **防项目内 Skill 目录自扫污染**：`IGNORED_DIRS` 新增 `.agents`、`.opencode`、`.agent`、`.claude`、`.openclaw`。
- **DSH / Windows 与宿主识别加固**：`lib/index.js` 增加 Windows `python` / `py -3` 回退与 `cwd` 传递；`detect_harness_name()` 新增 `OPENCLAW_*`、`AGY_*` 自动识别；补齐中文“无任何安全漏洞”零漏洞陈述正则。
