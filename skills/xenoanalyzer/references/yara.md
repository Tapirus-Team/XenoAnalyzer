# YARA 特征与校验

## 概述

`xa yara suggest` 从 triage/strings/decompile/APK 产物中挑选候选（ASCII 字符串、不唯一的码窗口、DEX 字符串），生成 `draft.yara`；`compile` 用 yara-x 编译；`scan` 扫描目标或目录；`validate` 做“目标命中 + 基线零命中”的门禁。

能力边界：

- 规则文本必须 **ASCII-only**；中文注释会导致 yara-x 编译失败。
- 只使用保守语法（字符串、hex、`uint16/uint32`、`of them`），不覆盖旧 YARA 与 yara-x 的差异写法。
- 扫描对象是提取后的 DEX/PE/ELF，不是 APK 容器。

## 前置

```powershell
uv run xa doctor --json | jq .features.yara      # yara-x Python 绑定可用
```

`suggest` 依赖已有分析产物：先跑 `triage` + `strings`（native 还可先 `fd open`；APK 先 `extract`）。

## 工作流

```powershell
uv run xa yara suggest  --ws <ws> --kinds strings --include XA_UNIQUE_MARKER --max-rules 1 --json
uv run xa yara suggest  --ws <ws> --kinds all --max-rules 20 --json          # features.json + draft.yara
uv run xa yara compile  --ws <ws> --rules <ws>\artifacts\yara\draft.yara --json
uv run xa yara scan     --rules <ws>\artifacts\yara\draft.yara --sample <target> --json
uv run xa yara scan     --rules <ws>\artifacts\yara\draft.yara --dir <dir> --json
uv run xa yara validate --ws <ws> --rules <ws>\artifacts\yara\draft.yara --sample <target> `
  --baseline 3rdparty/fast-decomp/crates/fd-discover/tests/fixtures/thunks.exe --json
```

MCP 等价：`xa_yara_suggest` → `xa_yara_compile` → `xa_yara_scan` → `xa_yara_validate`。

## 门禁

- `compile` 失败是硬阻塞：先修规则（常见是非法标识符或非 ASCII），不要跳过。
- `validate` 通过要求：目标命中 ≥ 1 **且** 基线 0 命中；目标 0 命中不通过，基线命中不通过。
- `validation.json` 的 `baseline` 必须非空；空 baseline 时 `validate` 仍可能 `pass`，这不代表误报门禁通过，不能写“已验证”。
- `suggest` 生成的是候选字符串快照；交付前检查唯一性与区分度，用多个干净样本做 baseline。20 条单字符串规则不是家族特征。
- 规则名必须是 `[A-Za-z_][A-Za-z0-9_]*`，由样本名净化而来（`XA_<stem>_<kind>_<n>`）。
- 只把 `unique_count == 1` 的候选写进规则；`occurrences > 1` 的候选只能记录为“不唯一”。
- `yara=false`、没有可用候选或样本/基线缺失时写 `NOT_RUN`；不要用空规则集冒充“无特征”。

## 常见坑

- `features.json` 的 `rejected[]` 会写拒绝原因（`window occurs N times`、长度不足等）；报告里引用原因，不要只写“没选上”。
- 码窗口默认 48 字节；太短会大量误报，太长会随编译器版本失效。
- 不存在的 baseline 路径会被计入误报（说明路径写错），不要忽略。
- APK 要扫 `artifacts/apk/dumped/**/classes*.dex`，扫 APK 容器命中没有意义。
- APK 工作区的 `suggest` 自动使用 DEX 守卫，并把 `scan_target` 记为提取的 dex；没有提取到 dex 时 validate 目标为空（MCP 报 `yara.no_target`），先跑 `xa apk extract`。

## 交付物

- `artifacts/yara/features.json`（候选 + 拒绝原因）
- `artifacts/yara/draft.yara`
- `artifacts/yara/compile.json`、`artifacts/yara/validation.json`
- manifest 中 `yara:suggest` / `yara:compile` / `yara:validate` 记录
