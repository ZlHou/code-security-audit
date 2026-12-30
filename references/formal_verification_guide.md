# 代码形式化审查指南（Offline Formal Verification Guide）

本模块在不依赖外网的前提下，结合**内置 AST/静态证明检查**与**可选离线外部求解器**，实现分层形式化审查：

## 1. 零依赖内置审查层

- **Python AST 契约检查**：识别函数 docstring 中的 `requires:` / `ensures:` / `invariant:` 声明；若函数体内既无 `assert` 也无显式 `raise` 防御，则报告 `FORMAL-PY-UNENFORCED-CONTRACT`。
- **除零可达性**：证明字面量除零（`FORMAL-PY-DIVZERO-CONST` / `FORMAL-C-DIVZERO-CONST`），并为变量分母生成 SMT-LIB2 非零证明义务 `(assert (not (= x 0.0)))`。
- **C / 嵌入式安全约束（MISRA-C 风格）**：
  - 定长数组常量下标越界证明（`FORMAL-C-ARRAY-OOB`）
  - `switch` 状态机缺失 `default:` 分支告警（`FORMAL-C-SWITCH-NO-DEFAULT`，对应 MISRA-C Rule 16.4）
- **恒真断言检测**：拦截 `assert True` 等无保护意义的空断言。

## 2. 可选离线求解器协同

在内网环境安装以下任一工具后，可在 `.agent_tmp/code-security-audit/proof_obligations.smt2` 基础上做更深层的数学证明：

- **Z3**: `z3 .agent_tmp/code-security-audit/proof_obligations.smt2`
- **CBMC**（C/嵌入式有界模型检验）: `cbmc src/module.c --bounds-check --pointer-check --signed-overflow-check`
- **Frama-C**（ACSL 契约）: `frama-c -wp src/module.c`
- **mypy**（Python 静态类型不变量）: `mypy src/`
