# Capabilities 与安全检查（capa-rs）

## 概述

`capabilities` stage 调用 `capa-rs` 的 `capa_cli`，对已解析的 PE / ELF / Mach-O 做能力规则匹配，产出能力命名空间、ATT&CK、MBC、security checks 与 PDB 元数据。它排在 `strings` 之后，属于可选的链上阶段：工具或规则缺失时记录 `NOT_RUN`，不会阻塞后续 YARA 与报告。

能力边界：

- capa 结果是**静态特征命中**，不是行为证明；`attacks`/`mbc` 是规则映射，不是运行时可观测事件。
- 规则集与签名集由外部提供，`capa-rs` 自身不内置规则；规则版本会影响结论。
- PDB 信息只来自产物 `properties` 中的 `pdb_guid`/`pdb_age`/`pdb_filename`，没有就是 null。
- FLIRT 签名（`--signatures`）由 `XA_CAPA_SIGS` 或 `[tool_specs]` 自动发现提供；`properties.flirt_enabled` 只记录是否启用，不代表匹配了哪些库函数。

## 前置

```powershell
uv run xa catalog --json
uv run xa doctor --json | jq .features.capabilities
```

`capabilities=true` 需要 `capa_cli`（`XA_CAPA` / `bin/capa_cli.exe` / `3rdparty/capa-rs/...`）与规则目录（`XA_CAPA_RULES` / `config/xenoanalyzer.toml` 的 `capa_rules=`）。可选 `XA_CAPA_SIGS` 指向 FLIRT 签名目录。

## 工作流

```powershell
uv run xa stage triage --ws <ws> --json
uv run xa stage strings --ws <ws> --json
uv run xa stage capabilities --ws <ws> --json      # artifacts/capabilities/capa.json
uv run xa pipeline <sample> --profile auto --json  # 自动注入 capabilities（strings 之后）
```

MCP 等价：`xa_catalog` 查能力，`xa_stage(ws_path, "capabilities")` 或 `xa_pipeline(sample, profile="auto")`。

读产物（`artifacts/capabilities/capa.json`）：

- `properties`：capa 元数据（含 `pdb_guid`/`pdb_age`/`pdb_filename`、可选 FLIRT 标记）；
- `capability_namespaces`：按命名空间统计的能力数，报告按数量从高到低列出；
- `attacks` / `mbc`：规则映射表；
- `security_checks`：capa 规则的安全检查项；
- `features_count` / `tags`：命中特征数量与标签；
- `pdb`：从 properties 提取的 `{guid, age, filename}`。

## 门禁

- `capabilities` 的 `verification.gate == "capa.analyze"` 且 `result == "pass"` 才算成功；报告里引用 ATT&CK/MBC/security checks 时必须带 stage 与 artifact。
- 格式不是 PE/ELF/Mach-O 时返回 `capa.format`（`result="not_run"`），写 `NOT_RUN`。
- `capa_cli` 缺失或 `capa_rules` 目录不存在时返回 `capa.unavailable`（`result="not_run"`），链上继续推进，不阻塞 YARA 与报告；报告里写 `NOT_RUN`，不要写成“没有能力”。
- `capa_cli` 返回 0 但没有写出 JSON（或输出非对象/非 JSON）一律判为 failed（`code="capa.failed"`），不能把 exit 0 当作通过。
- 产物缺失/不可读时记录 failed，`verification.result="fail"`；`capabilities` 的 `optional_in_chain=True` 只表示拒绝时可继续链，不表示失败可以当 PASS。

## 常见坑

- capa-rs 在 `from_file` 出错时可能打印错误到 stdout 并以 0 退出而不写 `--output` 文件；wrapper 会检查产物文件，缺失即失败。
- 规则目录不是单个 `.yml` 文件；`XA_CAPA_RULES` 必须指向目录。
- `capa` 是可选工具：`uv run xa doctor --json` 的 `strict_ok` 在可选工具缺失时为 false，这不影响核心流水线。
- 报告 §5 只在产物成功时列出 ATT&CK 表、MBC、命名空间、安全检查与 PDB；失败/未跑时显示 `NOT_RUN` 或失败状态。

## 交付物

- `artifacts/capabilities/capa.json`
- manifest 中 `capabilities` stage 记录（`verification.gate=capa.analyze`、data 含计数与 PDB）
- `reports/report.md` §5「Capabilities & security checks」
