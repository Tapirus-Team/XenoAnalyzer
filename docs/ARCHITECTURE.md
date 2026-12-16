# 架构

XenoAnalyzer 把一次逆向分析拆成「workspace 记录事实 → 工具适配器执行 → 能力模块守门 → CLI/MCP/skill 驱动」四层。所有结论都从 `manifest.json` 与它登记的 artifact 读出来，报告不引用未登记的文件。

## 1. 分层

```mermaid
flowchart LR
  S[sample] --> I[init: sample/ 只读副本]
  I --> T[triage]
  T --> R{route}
  R -->|vmp| U1[unpack:vmp]
  R -->|themida| U2[unpack:themida]
  R -->|tvm| D[devirt:scan/run/verify]
  R -->|native-x64| FD[decompile:open]
  R -->|apk| A[apk:recon/extract/decompile]
  U1 --> TD[triage:dump]
  U2 --> TD
  TD --> FD
  D --> ST[strings]
  A --> ST
  FD --> ST
  ST --> Y[yara:suggest/compile/validate]
  Y --> RP[report + E-xxx 证据表]
```

| 层 | 位置 | 职责 |
| --- | --- | --- |
| Workspace/Manifest | `workspace.py`、`stages.py`、`util.py`、`errors.py`、`config.py` | 样本副本、stage 追加、artifact 哈希、原子写、路径/配置解析 |
| 工具适配器 | `tools/*.py`、`toolchain.py` | 只做 argv 构造 → 子进程 → 解析输出/JSON → 规范化错误；不重写工具逻辑 |
| 能力模块 | `triage/strings/route/unpack/devirt/decompile/emulate/unicorn_engine/apk/yara_rules/report/pipeline` | 组合适配器、执行硬门禁、写 stage；`emulate` 在 xa-emu 与 unicorn 间分派 |
| 接口 | `cli.py`、`mcp_server.py` | `xa` 确定性命令面；`xa-mcp` stdio 协议面 |
| Skills | `skills/xenoanalyzer/SKILL.md` + `references/*.md` | 入口与路由分支在 SKILL.md；阶段工作流、门禁解释与交接边界在 references，按需加载 |

`toolchain.py` 的 `features` 决定能力是否开放：`native_decompile`、`emu_pe`、`emu_unicorn`、`pe_unpack_vmp`、`pe_unpack_themida`、`tvm_devirt`、`android`、`yara`。required 工具（`fast-decomp`、`xa-emu`、`yara_x`、Python 依赖）缺失时 `xa doctor` 退出 1；optional 工具缺失只把对应能力置 false，相关 stage 记 `NOT_RUN`。

## 2. workspace 布局

工作区目录为 `<stem>-<sha256[:8]>`；同路径已存在且内容不同（哈希不匹配）时 `init` 报 `workspace.hash_mismatch`，`--force` 会另建 `<key>-b`、`<key>-c`，不删除旧目录。

```text
workspaces/<stem>-<sha256[:8]>/
  manifest.json                       # 事实源（原子写）
  sample.json                         # 原始样本元数据
  sample/<safe_stem><ext>             # 只读副本，路径 ASCII 化
  active/<dump 名>                    # 脱壳成功后指向的活动样本副本
  artifacts/
    triage.json  triage-dump.json
    strings.json
    unpack/vmp/<stem>_unpacked<ext>   # + .imports.json  + summary.json
    unpack/vmp/scratch/trace_*/       # 仅 --trace（--verbose）
    unpack/themida/<stem>.unpacked<ext>
    unpack/themida/<stem>.imports.json
    unpack/themida/<stem>.vms.json
    unpack/themida/summary.json
    devirt/scan.json  devirt/run.json
    devirt/listings/0x<root>.txt  devirt/listings/0x<root>.guest-state.json
    devirt/verify/<write-devirt 产物>
    decompile/<binary>.fdproj/        # fast-decomp 项目
    decompile/<binary>.ghidra/        # Ghidra 项目（PE32 后端）
    decompile/inventory.json  decompile/ghidra/inventory.json
    decompile/session.json  decompile/annotations.jsonl  decompile/types.h
    emu/<run-id>/result.json  trace.jsonl  memory.bin
    apk/recon.json  classes.txt  AndroidManifest.xml  extract.json
    apk/findrefs-<kind>.json
    apk/dumped/...  apk/decompiled/...  apk/exported/...
    yara/features.json  draft.yara  compile.json  validation.json
    yara/draft.invalid.yara           # 仅 draft 编译失败时
  reports/report.md
  logs/<stage>-<YYYYmmdd-HHMMSS>.log   # stage 里的 ":" 换成 "-"
```

`active/` 目录随工作区在 `init` 时创建，里面的 dump 副本只在脱壳成功后写入；文件名重名时追加 `-2`、`-3`。`apk/dumped`、`apk/decompiled`、`apk/exported` 里的文件与 `active/` 副本不进证据表（见第 4 节）。

## 3. manifest.json

```json
{
  "schema": 1,
  "sample": {
    "original_path": "D:/samples/foo.exe",
    "original_name": "foo.exe",
    "workspace_path": "sample/foo.exe",
    "sha256": "<64 hex>",
    "size": 123456,
    "format": "PE",
    "arch": "x86-64",
    "created_at": "2026-12-12T12:00:00+08:00"
  },
  "active_sample": "active/foo_unpacked.exe",
  "stages": [
    {
      "id": "unpack:vmp",
      "status": "ok",
      "tool": "vmp-unpack",
      "tool_version": "unknown",
      "started_at": "2026-12-12T12:00:01+08:00",
      "duration_ms": 4200,
      "argv": ["vmp-unpack", "sample/foo.exe", "artifacts/unpack/vmp/foo_unpacked.exe"],
      "exit_code": 0,
      "summary": "vmp-unpack unknown; dump 81920 bytes; IAT 12 modules/210 entries; ...",
      "artifacts": [{"path": "artifacts/unpack/vmp/foo_unpacked.exe", "sha256": "<64 hex>", "size": 81920}],
      "verification": {"gate": "unpack.dump", "result": "pass", "detail": "dump parses, entry in an executable section"},
      "error": null
    }
  ],
  "next": [{"stage": "decompile:open", "tool": "fast-decomp", "reason": "native x86-64 sample; open a fast-decomp session", "required": true}]
}
```

| 字段 | 含义 |
| --- | --- |
| `schema` | 固定 `1`；打开时校验，不匹配报 `workspace.schema` |
| `sample.format/arch` | 由 `triage` 回填到 `sample` 元数据 |
| `active_sample` | `triage/strings/yara/decompile/emu` 默认使用的样本 |
| `stages[]` | 追加式记录，同一 `id` 可有多条；读取方取 `started_at` 最新一条 |
| `next[]` | 由 `route.recommend(manifest)` 计算，非用户输入；每项 `{stage, tool, reason, required}` |
| `next_note` | 链在无可执行动作处停下时的原因；没有时字段被移除 |

stage 记录字段：`id`、`status`、`tool`、`tool_version`、`started_at`、`duration_ms`、`argv`、`exit_code`、`summary`、`artifacts[]`（`path` 相对 workspace + `sha256` + `size`）、`verification`（`gate`、`result`、`detail`）、`error`，以及可选的 `data`（路由、计数、token 等结构化事实）。

- `status ∈ {ok, partial, failed, skipped, not_run}`：词表见 `stages.STATUSES`；当前 stage 只写 `ok/partial/failed/not_run`（`skipped` 是 pipeline 内部的执行结果，不落盘）。
- `verification.result ∈ {pass, fail, not_run}`：报告里的 `verification: pass` 只由 `result=pass` 产生；`status` 描述执行结果，`partial` 的 stage 通常是 `result=not_run`（有产物但不是完整结论）。
- `record_stage` 会校验每个 artifact 位于 workspace 内且存在，缺失直接抛 `artifact.missing`，不会写出没有证据的 stage。

## 4. 证据模型

- 报告与校验都只读每个 stage `id` 的**最新**记录（`stages.latest_stage/latest_stages`）；被重跑覆盖的旧记录保留在 `manifest.json`，但不参与证据锚定。
- artifact 以「相对路径 + SHA256 + size」登记；报告第 8 节的 `E-001…` 由最新记录按 `(stage, path)` 排序生成，确定性可复现。
- `report` stage 的门禁是 `report.evidence`：重新计算每个被引用 artifact 的哈希，任一缺失或不一致即 `result=fail`、`xa report` 退出 1，并把问题写进 `verification.detail` 与 `error`。
- 未登记为 artifact 的产物不是证据锚点：`active/` 副本、`apk/dumped|decompiled|exported` 的文件、`.fdproj` 内容、`strings.json` 之外的中间文件；要引用它们必须经过 stage 的 `summary`/`data` 或另写 artifact。
- 实测行为：`reports/report.md` 每次渲染都会重写，而上一份 `report` 记录登记的是旧内容的哈希；因此同一 workspace 上第二次 `xa report` 会报 `hash mismatch reports/report.md (stage report)` 并退出 1。需要干净的 `report.evidence` 时用新 workspace。
- `apk:decompile` 登记 `artifacts: []`：反编译覆盖只在 summary 里以 `ok/total` 形式出现，源码目录本身不逐个入账。

## 5. 信任边界

- **样本不可信**：`Workspace.create` 复制样本到 `sample/`，`Workspace.open` 每次重算 SHA256，不一致抛 `GateError("sample.hash")`；全流程只读使用副本，不写回、不覆盖。
- **默认不执行原始样本**：静态解析 + 进程内模拟（xa-emu / unicorn）+ tvm-recover 解释器。唯一 host execution 是 `xa devirt verify`：`write-devirt.ps1` 的 `miniload`/`diff_payload` 会运行**打过补丁的镜像**，必须 `--allow-host-exec` 或 `XA_ALLOW_HOST_EXEC=1`，否则 stage 记 `not_run`（gate `devirt.host_exec`）。
- **子进程**：`util.run_process` 只接受 argv 数组，不经 shell；cwd 显式给定（`unthemidator` 用 exe 目录，`tvm` 用 `engine/`，`vmp-unpack` 用 stage 目录）。
- **输出落点**：`ensure_under` 拒绝绝对路径与 `..`；APK ZIP 条目做路径净化（丢弃 `..`、替换 `<>:"|?*` 与控制字符），DEX 类名转路径后同样校验，失败计入 `skipped_unsafe`；样本文件名 `safe_name` 化，保证 3rdparty 工具不遇到非 ASCII 路径。
- **协议隔离**：`fast-decomp serve` 的 stdout 是 JSONL 协议，只把 stderr 写日志；`xa-mcp` 的 stdout 只承载 MCP 协议，日志走 stderr 与 workspace。
- **缺能力不猜**：工具/feature 缺失、样本路由不符、门禁未授权一律 `GateError` → stage `not_run`，不调用缺失工具，也不用“最高置信度”绕过 triage 路由。
