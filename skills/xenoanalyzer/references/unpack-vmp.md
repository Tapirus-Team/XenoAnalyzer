# VMP 脱壳（vmp-unpack）

## 概述

用 `3rdparty/vmp-lazy-unpack` 的模拟执行恢复 VMProtect 保护程序的原始入口代码、重建导入并 dump。成功后 dump 成为 workspace 的**活动样本**，后续 `decompile:open` / `strings` / `yara` 默认作用于它。

能力边界：

- 只做脱壳 + IAT 恢复 + VM 入口识别，**不 devirtualize**；VM 函数还原不在本工具范围内。
- 仅 Windows PE；PE32 会自动加 `--32bit`。
- dump 的 `imports.json` 只有模块/条目元数据，没有 unresolved 计数，报告不要编造。

## 前置

```powershell
uv run xa doctor --json | jq .features.pe_unpack_vmp    # true 才可能跑
uv run xa catalog --json | jq '.backends.unpack'
```

`pe_unpack_vmp=false` 时（二进制缺失或 `vmp-unpack/catalog/{catalog.json,ntdll.dll}` 缺失）写 NOT_RUN。

## 工作流

```powershell
uv run xa stage triage --ws <ws> --json                     # route 可能是 vmp，也可能是 generic-packer/unsupported
uv run xa stage unpack:vmp --ws <ws> --json                 # 可加 --param trace=true 抓 scratch 轨迹
uv run xa status --ws <ws> --json                           # unpack:vmp + triage:dump
uv run xa query decompile info --ws <ws> --json             # 仅 dump 为 x86-64 时
```

常见加壳布局会清空原始节 raw data、把镜像放进匿名节，`.vmp0/.vmp1` 可能完全不存在；此时 triage 给 `generic-packer`（high）/`route=unsupported`，这是**预期**，用显式 `xa stage unpack:vmp --ws <ws>` 试，dump 通过 `unpack.dump` 表示 vmp-unpack 认领成功。注意 `vmp-unpack` 是通用模拟脱壳器（判据是模拟执行进入被写过的 packed range，无家族签名检查，版本记 `unknown`），所以这**不等于**“已确认 VMProtect”；可再用 `xa stage unpack:themida --ws <ws>` 做对照，两者都不产出 dump 才写 NOT_RUN。

MCP 等价：`xa_stage(ws_path, "unpack:vmp")` → `xa_workspace(op="status")` → `xa_query(domain="decompile", ...)`。

加 `trace=true` 时 wrapper 从 `scratch/trace_*/events.jsonl` 取 `emulation_reached_unpacked_entry`，写进 `summary.oep` 与 stage summary（`OEP 0x… (from trace)`）。dump 的 `AddressOfEntryPoint` 仍是壳 stub，反编译请以该 OEP 为起点：

```powershell
uv run xa query decompile decompile --ws <ws> --param function=<OEP> --json
```

检查：

- `artifacts/unpack/vmp/<stem>_unpacked.exe` 存在且 `triage:dump` 的 `format/arch` 合法；
- `active/<dump 文件名>`（VMP 即 `active/<stem>_unpacked.exe`；重跑追加 `-2`、`-3`）已切换，`manifest.active_sample` 指向它；
- `<dump>.imports.json` 记录模块与条目；
- `verification.gate == "unpack.dump"` 的 detail 写明 dump 解析与入口是否落在可执行节。

## 门禁

- dump 必须能重新解析（PE 头、节表、入口 VA 合法）才算 PASS；解析失败即 FAIL，不重试换工具。
- 分析起点用 `summary.oep`（来自 trace），不要拿 dump 的 PE 入口当程序入口；没有 `trace=true` 时 OEP 为 null，结论里注明“入口仍是壳 stub”。
- dump 是 PE32 时交给 `decompile:open`（路由 `native-x86`，默认 mashbox-decomp）。
- 自动模式严格跟随 triage 路由；路由不是 vmp 会得到 `unpack.wrong_route`。显式 `unpack:vmp` 仍要求 PE 格式与 `pe_unpack_vmp` 特征。
- 原始 `sample/` 不被修改；重跑会生成新的活动样本名；`unpack:*` 成功后缓存的 decompiler 会话会自动失效。

## 常见坑

- `vmp-unpack` **没有** `--help`/`--version`，`--help` 会被判 unknown argument；`doctor` 只检查可执行性。
- 二进制在 `3rdparty/vmp-lazy-unpack/artifacts/release/`（该仓库的 cargo config 重定向了 target 目录）。
- `--verbose` 才写 `scratch/trace_<millis>/`，且落在 cwd；wrapper 已把 cwd 设为 stage 目录，不要手工改。
- `Catalog::open` 的路径来自编译期 `CARGO_MANIFEST_DIR`；仓库搬动后必须重构建，不能只拷贝 exe。
- 导入模块不在 catalog 时报 `module missing from catalog <dll>`；wrapper 会把样本复制到 `artifacts/unpack/vmp/input/`，把该 DLL（按导入名）从样本目录或 `System32` 放到同级后重试，最多 8 个。staging 记录在 `summary.staged_modules`，DLL 只用于导出元数据。
- `.fptable` 是 UCRT 的函数指针缓存节，不是保护器标记；不要据此判定 VMP，也不要据此拒跑。

## 交付物

- `artifacts/unpack/vmp/`（dump、imports.json、可选 trace）
- `artifacts/triage-dump.json`
- manifest 中 `unpack:vmp` / `triage:dump` 的 stage 记录与 hash
