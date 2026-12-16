# 原生反编译（fast-decomp）

## 概述

`xa fd` 在 workspace 里维护一个常驻 `fast-decomp serve` 会话（JSONL 协议），按需查询函数、伪 C、反汇编、xrefs、字符串、全局、类/虚表，并把注释写回项目。

能力边界：

- **x86-64 PE/ELF → fast-decomp**；**PE32 (x86) → Ghidra**（`xa fd open` 自动分派，见下节）。
- 其他架构（ARM64 等）在 `decompile:open` 前被 `GateError("native.arch")` 挡下，交由外部原生工具链。
- `likely` / `__unknown` / `goto` 是上游输出的启发式标记，不是结论。
- 反编译是静态结果，不做运行时证明。

## 前置

```powershell
uv run xa doctor --json | jq .features.native_decompile
```

样本必须是**已脱壳**的 x86-64；有壳时先走 unpack skill。

## 工作流

```powershell
uv run xa fd open          --ws <ws> --json                      # 建项目 + 启动会话，记录 functions 数
uv run xa fd info          --ws <ws> --json                      # 格式/架构/函数数/token
uv run xa fd functions     --ws <ws> --param limit=50 --json
uv run xa fd decompile     --ws <ws> --param function=0x140001050 --json
uv run xa fd decompile     --ws <ws> --param function=0x140001050 --param max_bytes=60000 --param offset=60000 --json
uv run xa fd disasm        --ws <ws> --param address=0x140001050 --json
uv run xa fd xrefs         --ws <ws> --param address=0x140001234 --json
uv run xa fd strings       --ws <ws> --param grep=error --json
uv run xa fd callers       --ws <ws> --param function=<name> --param depth=2 --json
uv run xa fd annotate      --ws <ws> --records notes.json --json   # 注释写回项目
uv run xa fd changes_since --ws <ws> --param token=<token> --json
uv run xa fd project_check --ws <ws> --json
```

MCP 等价：`xa_fd(ws_path, op="decompile", params={"function": "0x140001050"})`；会话按 workspace 缓存，空闲 30 分钟自动关闭。

完整的证据分级、停止条件与跨阶段交接见 `analysis.md`；下面是 native 的快捷回路。

## 从能力到代码（分析回路）

1. 先用 §0 的 imports/string surface 形成候选；它们只说明声明依赖/字面量存在，不是行为结论。
2. 找函数：`xa fd functions --ws <ws> --param regex=<pattern> --param limit=50 --json`；也支持 `name` / `class` / `source` 过滤。
3. 找引用：`xa fd xrefs --ws <ws> --param string=<text> --json` 或 `--param global=<addr>`；只查地址时用 `--param address=...`。
4. 读实现：`decompile`（大函数用 `max_bytes` + `offset` 翻页），必要时 `disasm`。
5. 走调用链：`callees --param function=<addr> --param depth=2`；反向用 `callers`。`common_refs` 需要 `refs` 列表：MCP 直接传数组，CLI 的 `--param` 只适合标量。数据/分派用 `globals --param name=<pattern>`、`classes --param name=<pattern>`、`vtables --param class=<name>` 定位全局对象与虚表。
6. 记录：`xa fd annotate --ws <ws> --records notes.jsonl --json` 把命名/注释写回项目，这是可进入 E-xxx 的锚定产物；手动 `decompile` 输出不会自动进 inventory，报告要引用时写明函数地址与伪代码。`notes.jsonl` 每行一条，如 `{"func":"0x140001050","name":"xa_entry"}`。
7. 结论：导入表只写“声明依赖”；要写“实际调用”必须给出 xref/调用点/函数地址，否则标 `likely` 或 NOT_RUN。

op 白名单：`info/functions/decompile/disasm/xrefs/strings/globals/classes/class/vtables/callers/callees/common_refs/annotate/project_init/project_check/project_status/changes_since/help`。未知参数会被拒绝。

## 32 位（PE32）走 Ghidra

`xa fd open` 按 triage 的 `format/arch/bits` 分派：PE32 自动走 Ghidra headless，不报 `native.arch`。

```powershell
uv run xa fd open      --ws <ws> --json                    # backend=ghidra，info 里带 threads/workers/elapsed_ms
uv run xa fd functions --ws <ws> --param limit=50 --json
uv run xa fd decompile --ws <ws> --param address=0x401000 --json
uv run xa fd open      --ws <ws> --jobs 4 --json           # 并行反编译线程数（默认取 Ghidra 线程池默认值）
```

- 一次 `analyzeHeadless` 运行完成“导入 + 分析 + 并行反编译”，产出与 fast-decomp 同 schema 的 `artifacts/decompile/inventory.json`（多出 `backend/threads/workers/elapsed_ms`，`report` §4 直接渲染）。
- 项目缓存在 `artifacts/decompile/<binary>.ghidra/`：第二次起用 `-process -noanalysis`，省掉重新分析；`info.cached` 标记是否复用。
- 后端只回答 `info/functions/decompile`：`disasm/xrefs/strings/annotate` 等需要常驻会话的 op 会返回 `ghidra.op`，不要硬试。
- `info.workers` 是实际参与反编译的池线程数，`info.elapsed_ms` 只统计并行反编译阶段（不含导入与分析），做线程对比时看这两个字段。
- Ghidra 版本从 `Ghidra/application.properties` 的 `application.version` 读取。
- 安装发现顺序：`XA_GHIDRA` → `GHIDRA_HOME` → `GHIDRA_INSTALL_DIR` → `config/xenoanalyzer.toml` 的 `ghidra=` → 本包 `tools/ghidra/`。环境变量存在就直接用系统安装，不下载。
- 以上都没有时，第一次 PE32 反编译会自动下载固定版本到 `tools/ghidra/`（版本与 sha256 写死在 `src/xenoanalyzer/tools/ghidra.py`，校验后解包）；离线失败报 `native.ghidra_missing`，不会静默跳过。
- Ghidra 需要 JDK 21+：优先 `JAVA_HOME`/PATH 里的 JDK；都没有时同样自动下载 Temurin 21 到 `tools/jdk/` 并注入 `JAVA_HOME`。只有离线或非 Windows 才报 `native.ghidra_java`（NOT_RUN）。`xa doctor` 的 ghidra detail 会提示“首次运行会下载”。
- 脚本编译缓存按 JDK 大版本分目录，跨 JDK 不会复用旧 class（否则 `UnsupportedClassVersionError`）。
- `xa doctor --json` 的 `tools` 里有 `ghidra` 条目：`path`、`version`、`detail`（`package-local tools/ghidra` 或 `from XA_GHIDRA/GHIDRA_HOME`）。

## 门禁

- `decompile:open` 的 `verification.result == "pass"`（`info.functions > 0`）才继续。
- 覆盖率按**实际反编译过的函数**统计，不能写“全程序已分析”。
- `likely`/未知块不得写进结论；需要断言时给出来源地址。
- 大函数文本可能超过 60,000 字节：用 `max_bytes` + `offset` 翻页，不要假设一次返回全文。
- PE32 由 Ghidra 后端处理；ARM64 等其余架构明确交由外部原生工具链，不在本工具流内硬做。
- `native_decompile=false`、样本未脱壳或架构不支持时写 `NOT_RUN` 并说明外部工具，不得伪造函数结论。

## 常见坑

- 项目目录固定在 `artifacts/decompile/<binary>.fdproj`；已存在时复用，不要重复 init。
- 大程序冷启动可能 20s+；MCP 侧超时不低于 600s。
- `annotate` 需要 JSONL 记录文件（`--records`）；`--param record=` 只适合单条。
- 会话 token 是项目变更计数，`changes_since` 用它做增量读取。
- 解释“哪个函数在干活”时先看 `reports/report.md` §0：`imports by module` 给出镜像声明依赖的 API（`KERNEL32.dll` 的 `OpenProcess`、`WINHTTP.dll` 的 `WinHttpSendRequest`），`string surface` 补充字符串里出现的名字、路径与端点。导入表只证明声明依赖、字符串只证明字面量存在，都不证明被调用；读法见 `skill://xenoanalyzer/references/triage.md` 的「读 §0 的能力面（导入表为主，字符串补充）」。

## 交付物

- `artifacts/decompile/<binary>.fdproj/`
- `artifacts/decompile/session.json`（session stage 的 hash 证据）
- 引用的函数地址/名称与结论
