# 多宿主集成指南（Multi-Harness Setup）

本插件同时提供两种离线分发包：

- `code-security-audit-skill.zip`：独立 Skill 包（根目录即 `SKILL.md`），适合直接导入支持 Agent Skills 标准的宿主。
- `code-security-audit.zip`：完整多宿主插件包（含 `.claude-plugin/plugin.json`、`lib/index.js`、`hooks/hooks.json` 与 `adapters/`）。

## 各宿主接入方式

1. **DSH**：解压 `code-security-audit.zip` 至插件目录，DSH 将通过 `lib/index.js`（导出 `inject = ["skills"]`）零依赖注册技能。
2. **Claude Code**：解压插件包并加载 `.claude-plugin/plugin.json`；按需启用 `hooks/hooks.json` 的 `PreToolUse` / `PostToolUse` / `Stop` 三件套拦截。
3. **OpenAI Codex**：将 `adapters/codex/AGENTS_audit_snippet.md` 内容合并至项目根 `AGENTS.md` 或 `~/.codex/AGENTS.md`，将工具目录放到 `~/.codex/skills/code-security-audit/`。
4. **OpenCode / agy**：复制技能目录至宿主 skills 目录，并引用 `SKILL.md` 与 `adapters/codex/AGENTS_audit_snippet.md`。
5. **Windows PowerShell**：若环境无 `python3` 别名，请将命令中的 `python3` 替换为 `python`。
