# 嵌入式与车载系统审查规则清单

本规则包（`rules/embedded_automotive_rules.json`）面向 **嵌入式 C/C++、AUTOSAR Classic/Adaptive、ADAS 控制算法、CAN/UDS 诊断、Green Hills 编译器环境** 以及 **车端-云端 Python/MQTT/Protobuf 遥测与故障检测服务**，对齐 MISRA-C:2012、CERT C、ISO 26262 与 ISO/SAE 21434 的核心静态审查要求。

## 规则总览

| 规则 ID | 类别 | 标准/CWE | 级别 | 检查重点 |
| --- | --- | --- | --- | --- |
| `EMB-C-001` | code-review | MISRA-C 21.3 / CWE-676 | HIGH | 禁止动态堆分配（`malloc`/`calloc`/`realloc`/`free`） |
| `EMB-C-002` | code-review | MISRA-C 21.8 / CWE-758 | HIGH | 禁止 ECU 固件调用 `abort`/`exit`/`atexit` |
| `EMB-C-003` | code-review | MISRA-C 21.6 / CWE-676 | MEDIUM | 生产固件中使用 `printf`/`scanf`/`fopen` 标准 I/O |
| `EMB-C-004` | code-review | MISRA-C 21.4 / CWE-457 | HIGH | 禁止 `setjmp`/`longjmp` 非局部跳转 |
| `EMB-C-005` | security | MISRA-C 11.8 / CWE-704 | MEDIUM | 强转剥离 `const`/`volatile` 限定符 |
| `EMB-C-006` | formal | ADAS/IEEE-754 / CWE-682 | MEDIUM | 浮点数直接用 `==`/`!=` 与字面量比较 |
| `EMB-C-007` | code-review | MISRA-C 15.1 / CWE-758 | LOW | 使用 `goto` 破坏结构化控制流 |
| `EMB-C-008` | code-review | MISRA-C Dir 4.3 | LOW | 内联汇编（含 Green Hills `__asm`）需安全评审注释 |
| `EMB-C-009` | code-review | ISO 26262 / CWE-835 | HIGH | 无超时或看门狗标记的死循环轮询 |
| `AUTO-C-001` | security | AUTOSAR / CWE-252 | HIGH | 忽略 `Rte_Read_`/`Rte_Write_`/`Can_Write`/`CanIf_Transmit`/`Com_SendSignal`/`Dem_SetEventStatus` 返回值 |
| `AUTO-C-002` | security | CERT C INT34-C / CWE-190 | HIGH | CAN 报文解包/打包位移量 `>= 32` |
| `AUTO-C-003` | security | ISO/SAE 21434 / CWE-120 | CRITICAL | `memcpy` 直接使用外部 `SduLength`/`dlc`/`dataLen` |
| `AUTO-C-004` | security | ISO/SAE 21434 / CWE-798 | CRITICAL | 硬编码 SecOC / UDS 0x27 诊断密钥或种子密钥 |
| `AUTO-C-005` | security | ISO/SAE 21434 / CWE-306 | HIGH | 可疑的 UDS 安全访问绕过（如 `key == seed`） |
| `AUTO-C-006` | code-review | ISO 26262 / CWE-754 | MEDIUM | 控制算法中除以未保护的 `dt`/`denom`/`divisor` |
| `AUTO-PY-001` | security | CWE-295 | HIGH | MQTT `tls_insecure_set(True)`（支持一键修复为 `False`） |
| `AUTO-PY-002` | security | CWE-20 | MEDIUM | Protobuf `ParseFromString` 前缺少载荷长度校验 |
| `AUTO-PY-003` | security | CWE-319 | LOW | 使用明文 MQTT 1883 端口 |

## 离线自定义扩展

`scripts/scanner.py` 会自动加载 `rules/` 目录下全部 `*.json` 规则包。内网团队可直接新增自定义文件（如 `rules/team_autosar_rules.json`），无需修改任何 Python 源代码即可生效。
