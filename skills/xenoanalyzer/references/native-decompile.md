# 原生反编译（mashbox-decomp）

## 概述

原生反编译通过 `decompile` 查询域与 `decompile:open` 阶段暴露。唯一内置后端是 **mashbox-decomp**（priority 100，feature `native_decompile`）：

- 覆盖 PE/ELF（x86-64 / x86 / aarch64）与 Mach-O（aarch64 / x86-64），包括 Linux `.ko`、Windows `.sys`、AArch64/Mach-O 与 GPU/固件容器。
- 常驻 `serve` 会话（JSONL 协议）；项目目录 `artifacts/decompile/<binary>.mbproj`。
- 扩展 ops：`deobf`、`slice`、`diff`、`search_const`、`search_bytes`、`read_mem`、`hw_scan`、`decompile_tree`、`hot_trees`、`call_path`、`import_defs`、`defs`、`batch`、`inspect_container`、`trace`、`extract`、`migrate`、`sig_info` 等。

能力边界：

- 其它架构（非 PE/ELF/Mach-O 或 mashbox-decomp 不支持的架构）报 `decompile.unsupported`，交由外部原生工具链。
- `likely` / `__unknown` / `goto` 是上游输出的启发式标记，不是结论。
- 反编译是静态结果，不做运行时证明。

## 前置

```powershell
uv run xa doctor --json | jq '.features.native_decompile'
uv run xa catalog --json | jq '.backends.decompile'
```

样本必须是**已脱壳**的目标；有壳时先走 unpack skill。`mashbox-decomp` 是必需工具（`XA_MASHBOX_DECOMP` / `bin/mashbox-decomp.exe`）。

## 工作流

```powershell
uv run xa stage decompile:open --ws <ws> --json                # 记录 backend + functions 数
uv run xa query decompile open   --ws <ws> --json              # 启动会话并查询 info
uv run xa query decompile info   --ws <ws> --json
uv run xa query decompile functions --ws <ws> --param limit=50 --json
uv run xa query decompile decompile --ws <ws> --param function=0x140001050 --json
uv run xa query decompile decompile --ws <ws> --param function=0x140001050 --param max_bytes=60000 --param offset=60000 --json
uv run xa query decompile disasm --ws <ws> --param address=0x140001050 --json
uv run xa query decompile xrefs  --ws <ws> --param address=0x140001234 --json
uv run xa query decompile strings --ws <ws> --param grep=error --json
uv run xa query decompile callers --ws <ws> --param function=<name> --param depth=2 --json
uv run xa query decompile annotate --ws <ws> --records notes.jsonl --json
```

MCP 等价：`xa_stage(ws_path, "decompile:open", params={"backend": "auto"|"mashbox-decomp"})`；`xa_query(ws_path, domain="decompile", op=..., params={...})`。会话按 workspace 缓存，空闲 30 分钟自动关闭；解包成功后自动失效。

## 从能力到代码（分析回路）

1. 先用 §0 的 imports/string surface 与 §5 capabilities 形成候选；它们只说明声明依赖/字面量存在/规则命中，不是行为结论。
2. 找函数：`xa query decompile functions --ws <ws> --param regex=<pattern> --param limit=50 --json`；也支持 `name` / `class` / `source` / `address` / `flag` 过滤。
3. 找引用：`xa query decompile xrefs --ws <ws> --param string=<text> --json` 或 `--param global=<addr>`；只查地址时用 `--param address=...`。
4. 读实现：`decompile`（大函数用 `max_bytes` + `offset` 翻页），必要时 `disasm`。
5. 走调用链：`callees --param function=<addr> --param depth=2`；反向用 `callers`。`common_refs` 需要 `refs` 列表：用 `--params-file` 或 MCP 数组传；数据/分派用 `globals --param name=<pattern>`、`classes --param name=<pattern>`、`vtables --param class=<name>` 定位全局对象与虚表。
6. 记录：`xa query decompile annotate --ws <ws> --records notes.jsonl --json` 把命名/注释写回项目，这是可进入 E-xxx 的锚定产物；`notes.jsonl` 每行一条，如 `{"func":"0x140001050","name":"xa_entry"}`。
7. 结论：导入表只写“声明依赖”；要写“实际调用”必须给出 xref/调用点/函数地址，否则标 `likely` 或 NOT_RUN。

op 白名单：`info/functions/decompile/disasm/xrefs/strings/globals/classes/class/vtables/callers/callees/common_refs/annotate/project_init/project_check/project_status/changes_since/help`，以及 `search_const/search_bytes/read_mem/hw_scan/decompile_tree/hot_trees/call_path/import_defs/defs/batch/diff/inspect_container/deobf/slice/trace/extract/migrate/sig_info`；`functions` 额外接受 `address`/`flag`，`decompile` 额外接受 `exact`。常见别名会在进入协议前归一化（`va`/`addr`/`rva` → `address`，`size`/`length`/`count`/`rows` → `max_bytes`，`read_mem` 的 `size`/`len`/`count` → `length`），其他未知参数会被拒绝。`disasm` 对不在函数表中的地址（如 PE entry point）会回退到 `read_mem` + capstone 原始反汇编，结果带 `fallback=raw_disasm`；`decompile` 仍要求已知函数，unknown 时提示改用 `disasm`。

扩展 ops 示例（需 `--params-file`/MCP 数组传复杂参数）：

```powershell
uv run xa query decompile deobf --ws <ws> --param function=0x401000 --param mba=true --param opaque=true --param cff=true --json
uv run xa query decompile slice --ws <ws> --param function=0x401000 --param direction=forward --param sources='{"a": 1}' --json
uv run xa query decompile diff --ws <ws> --param other=active/new.exe --param function=0x401000 --json
uv run xa query decompile sig_info --ws <ws> --param path=rules/sig.json --json
```

写文件或读外部路径的参数（`extract_dir`/`header_path`/`dir`/`other`/`trace*`/`old_*`）必须落在 workspace 内，越界返回 `path.escape`。

## 32 位（x86）样本

PE32 / ELF32 x86 由 triage 路由为 `native-x86`，`decompile:open` 默认选择 mashbox-decomp，不需要额外参数：

```powershell
uv run xa stage decompile:open --ws <ws> --json
uv run xa query decompile functions --ws <ws> --param limit=50 --json
uv run xa query decompile decompile --ws <ws> --param address=0x401000 --json
```

## 门禁

- `decompile:open` 的 `verification.result == "pass"`（`info.functions > 0`）才继续；stage 记录带顶层 `backend` 字段（`mashbox-decomp`）。
- `decompile.open` 的 backend 选择走 `decompile` 注册表：PE/ELF x86-64/x86/aarch64 与 Mach-O aarch64/x86-64 需要 `native_decompile`；工具缺失或架构不支持时记 `decompile.mashbox-decomp_unavailable` / `decompile.unsupported`（`result="not_run"`）。
- 覆盖率按**实际反编译过的函数**统计，不能写“全程序已分析”。
- `likely`/未知块不得写进结论；需要断言时给出来源地址。
- 大函数文本可能超过 60,000 字节：用 `max_bytes` + `offset` 翻页，不要假设一次返回全文。
- 样本未脱壳或架构不支持时写 `NOT_RUN` 并说明外部工具，不得伪造函数结论。
- `annotate` 需要 JSONL 记录文件（`--records`）。

## 常见坑

- 项目目录固定在 `artifacts/decompile/<binary>.mbproj`；已存在时复用，不要重复 init，不要手工改。
- 大程序冷启动可能数秒；MCP 侧超时不低于 600s。
- `--param record=` 只适合单条；复杂结构用 `--params-file`。
- 会话 token 是项目变更计数，`changes_since` 用它做增量读取。
- 解释“哪个函数在干活”时先看 `reports/report.md` §0：`imports by module` 给出镜像声明依赖的 API，`string surface` 补充字符串里出现的名字、路径与端点；§5 `capabilities` 给出 capa-rs 规则命中（ATT&CK/MBC/security checks）。三者的读法见 `triage.md` 与 `capabilities.md`。

## 交付物

- `artifacts/decompile/<binary>.mbproj/`
- `artifacts/decompile/session.json`、`artifacts/decompile/inventory.json`
- 引用的函数地址/名称与结论
