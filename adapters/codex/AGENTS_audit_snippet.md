## Code Security Audit & Formal Review Gate

在当前仓库编写、修改或审查代码时，遵循以下离线安全闭环：

1. **变更前/后自动扫描**：涉及安全敏感模块（认证、SQL、子进程、序列化、文件读写、C/C++ 缓冲区与嵌入式状态机）时，执行：
   `python3 <plugin>/scripts/code_audit.py scan --worktree --fail-on-high`
2. **形式化契约与边界核验**：涉及数值除零、数组下标、状态机 `switch` 或文档声明 `requires:`/`ensures:` 时，执行：
   `python3 <plugin>/scripts/code_audit.py formal <target_path>`
3. **白盒验证优先于盲改**：对高危缺陷先运行：
   `python3 <plugin>/scripts/code_audit.py verify --findings .agent_tmp/code-security-audit/findings.json --run-safe`
4. **安全修复与回滚**：先 `--dry-run` 预览 Unified Diff；可自动修复的确定性项执行 `--apply-all-safe`，深层逻辑缺陷通过 `handoff` 导出提示词与用户对齐后再修改。
5. **目录卫生**：报告、PoC 与备份仅写入已 gitignore 的 `.agent_tmp/code-security-audit/`，禁止写入根目录或系统临时目录。
