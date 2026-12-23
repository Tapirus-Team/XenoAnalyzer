# XenoAnalyzer 侦察与路由

## 概述

`triage` 是整条工具流的入口：把样本复制进 workspace，静态解析格式/架构/节表/入口/导入（PE/ELF/Mach-O/APK），用保守 YARA 规则匹配已知保护壳，然后由 `route` 给出下一步。

能力边界：

- 只做静态解析，不执行样本。
- 保护识别是**候选 + 证据**，不是断言；字符串命中只算 `medium`。
- 未知保护不猜测，`route` 返回 `needs_human` 时必须交接人工。

## 前置

```powershell
uv run xa doctor --json          # ok=true 才继续；features.* 决定后续可用能力
uv run xa catalog --json         # 查看当前插件、阶段、后端、profile 与 skill refs
```

没有 workspace 时先 `init`，不要直接分析原始样本。

## 工作流

```powershell
uv run xa init <sample> --json                               # -> {"ws": "...", "sha256": ...}
uv run xa stage triage --ws <ws> --json                      # artifacts/triage.json
uv run xa route --ws <ws> --json                             # next[] + note
uv run xa stage strings --ws <ws> --param min_len=6 --json   # artifacts/strings.json
```

MCP 等价：`xa_workspace(op="init")` → `xa_stage(ws_path, "triage")` → `xa_workspace(op="route")` → `xa_stage(ws_path, "strings")`。

读 `artifacts/triage.json` 的 `format` / `arch` / `bits` / `sections` / `entry` / `entry_in_exec` / `imports.count` / `entropy` / `candidates[]` / `recommended_route` / `route_note`。

## 读 §0 的能力面（导入表为主，字符串补充）

`xa report --ws <ws>` 在 `reports/report.md` §0 渲染两块：

**1. `imports by module`（主）**：来自 `artifacts/triage.json` 的 `imports.entries`，即 PE 导入表本身。每个 DLL 一行，给出条目数和 4 个示例名，`(+N more)` 表示其余在 JSON 里。所有模块都会列出，不按条数截断——`WINHTTP.dll`、`CRYPT32.dll` 这类小模块最能说明能力。

- 这里出现的名字代表**镜像声明依赖**该函数（导入表条目 + loader 解析），但代码是否真的调用它仍需反编译或运行证据；没有这类证据时按 `likely` 写，不要写成“已调用”。
- 回答“能不能读写别的进程 / 有没有网络 / 会不会写注册表”时，先看对应模块与函数：`KERNEL32.dll` 的 `OpenProcess`/`ReadProcessMemory`、`WINHTTP.dll`、`ADVAPI32.dll` 的 `Reg*Value*`。

**2. `string surface`（补充）**：来自 `artifacts/strings.json`（证据编号见 `report` §10 的 `E-xxx`，按 stage/path 动态生成）的字符串分桶，每桶最多 4 条。

| 桶 | 命中形态 | 说明 |
|---|---|---|
| http client | `https://`、`Content-Type`、`User-Agent`、`WinHttp*` | 网络客户端与协议 |
| process memory | `OpenProcess`、`ReadProcessMemory`、`VirtualAllocEx`、`Nt*VirtualMemory`、`CreateToolhelp32Snapshot` | 跨进程读写/枚举 |
| input hooks and windows | `SetWindowsHookEx*`、`GetAsyncKeyState`、`EnumWindows` | 全局输入与窗口枚举 |
| certificates and hashing | `Crypt*`、`Cert*`、`PFXImportCertStore` | 证书/哈希 |
| registry writes | `Reg*Value*`、`RegCreateKeyEx*` | 注册表读写 |
| child processes | `ShellExecute*`、`CreateProcess*`、`WinExec` | 拉起外部程序 |
| endpoints | `^/[A-Za-z]…` 且含小写元音段 | 服务端路径，如 `/version`、`/WoHaha` |
| registry paths | `HKEY…`、`Software\…` | 配置位置 |
| analysis tool names | `x64dbg.exe`、`ida.exe`、`wireshark.exe` 等 | 反调试/反抓包名单 |
| executables | `*.exe` | 目标/伴随程序 |
| game / addon paths | `\Interface\AddOns`、`\WTF\Account` 等 | 目标目录布局 |
| config and data files | `*.json`、`*.dat`、`*.lua`、`*.zip` | 配置与资源 |
| keys and sessions | `CardKey`、`expiretime`、`sessions` | 授权/会话字段 |
| other api-like names | 未被上述桶认领的 API 形名字 | 兜底桶：不在白名单的 API 也不会被丢掉 |

- 字符串块是**补充**：它包含样本自己的字面量（协议字段、路径、端点、工具名单），字符串只证明字面量存在，**不证明被链接或调用**。
- 桶名是字符串的分类读数，不是运行验证；以 `xa report` 的实际输出为准。
- 写结论时逐条引用：导入表的 `模块!函数`（声明依赖，不证明调用），或字符串块里的具体串；没有运行证据的行为写 `likely` 或 NOT_RUN。
- 全量：`uv run xa stage strings --ws <ws> --param min_len=4 --param limit=100000 --json`。

## 门禁

- `triage` stage 的 `verification.result == "pass"`（`triage.parse`）才算侦察完成。
- 每个候选必须有 `evidence[]`；只有 YARA 命中的候选是 `medium`，不能据此下结论。
- `recommended_route` 为 `needs_human` 时按路由笔记显式选择；`native-x64`/`native-x86`/`native-arm64` 都走 mashbox-decomp 后端，`native-other` 交由外部原生工具链。
- `recommended_route=unsupported` 且候选是 `generic-packer`（`.text` raw_size=0 且入口不在 `.text`）表示“已加壳但节名不带保护器签名”：不要判死，按 `route_note` 显式试 `xa stage unpack:vmp --ws <ws>`，再用 `xa stage unpack:themida --ws <ws>`，保留 `unpack.dump` 通过的那个；试完仍失败才写 NOT_RUN。
- 已知壳（VMP/Themida）走 `unpack-vmp.md` / `unpack-themida.md`；`.tvm0` 走 `devirt-tvm.md`；APK 走 `apk.md`；原生样本可继续 `capabilities.md` 与 `native-decompile.md`。

## 常见坑

- 工具自身的字面量会命中保护规则（例如 `xa-emu.exe` 内含 "Themida"），因此字符串证据只算 `medium`；强证据只有保护器节名（`.vmp0`/`.vmp1`/`.themida`/`.tvm0`）与「`.text` raw_size=0 且入口不在 `.text`」的结构判据（后者只说明“已加壳”，不指家族，见 `generic-packer`）。
- workspace 名是 `<stem>-<sha256[:8]>`；样本路径会 ASCII 化，原始名记在 `manifest.sample.original_name`。
- `xa init` 对同一 SHA 复用已有 workspace；要并行多份用 `--force`（追加 `-b`/`-c`），不删旧目录。
- Mach-O 会被识别为 `Mach-O` 格式，aarch64 路由为 `native-arm64`；Java `.class` 不会因为 `0xCAFEBABE` 被误判为 Mach-O fat binary。

## 交付物

- `workspaces/<...>/manifest.json`（schema 2：stage、argv、artifact hash、plugins、harness、next）
- `artifacts/triage.json`、`artifacts/strings.json`
- 侦察结论：格式、架构、候选与证据、推荐路由
