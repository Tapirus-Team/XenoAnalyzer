# Themida 脱壳（unthemidator）

## 概述

用 `3rdparty/unthemidator` 重建原始 PE、恢复导入，并输出 VM 入口列表。成功后 dump 成为活动样本。

能力边界：

- 只做脱壳与 PE 重建，**不 devirtualize**；VM 入口是“入口地址”，不是还原后的代码。
- WinLicense 需要 license 文件，没有时会失败，这是预期结果。
- 仅 Windows PE（x64/x86）；`.sys` 输入按内核驱动解析。

## 前置

```powershell
uv run xa doctor --json | jq .features.pe_unpack_themida
uv run xa catalog --json | jq '.backends.unpack'
```

`bin/` 下需要 `unthemidator.exe` 以及 `catalog.json` / `catalog_32.json`（工具从 cwd 读取）。

## 工作流

```powershell
uv run xa stage triage --ws <ws> --json                               # recommended_route == "themida"
uv run xa stage unpack:themida --ws <ws> --json                        # WinLicense 加 --param license_file=<path>
uv run xa status --ws <ws> --json
jq . artifacts/unpack/themida/<stem>.vms.json                          # VM 入口列表
uv run xa query decompile info --ws <ws> --json                        # 仅 x86-64 dump
```

MCP 等价：`xa_stage(ws_path, "unpack:themida")` → `xa_workspace(op="status")` → `xa_query(domain="decompile", ...)`。

## 门禁

- dump 可重新解析、入口落在可执行节，且 `vms.json` 是合法 JSON 数组（每项含地址/来源节）才算 PASS。
- `verification.gate == "unpack.dump"`；失败即 FAIL，不换工具重试。
- PE32 dump 交给 `decompile:open`（默认 mashbox-decomp）；导入/反编译失败记 `NOT_RUN`。
- VM 入口只作为“待还原位置”写进报告，不得写成“已还原”。
- `pe_unpack_themida=false` 或非 PE 样本记 `NOT_RUN`（`unpack.true_unavailable`/`unpack.format`）。

## 常见坑

- `catalog*.json` 与 `modules/` 都相对 **CWD** 解析；wrapper 把 cwd 设为 exe 所在目录（`bin/`），不要手工复制空 `modules/`。
- `--vm-depth` 默认 0；只脱壳时不要开深 VM 探索，慢且无收益。
- WinLicense 无 license 时失败是预期：报告写“缺 license”，不要循环重试。
- 输入扩展名决定用户态/内核态解析，改名会改变行为。

## 交付物

- `artifacts/unpack/themida/`（dump、imports.json、vms.json）
- `artifacts/triage-dump.json`
- manifest 中 `unpack:themida` / `triage:dump` 记录
