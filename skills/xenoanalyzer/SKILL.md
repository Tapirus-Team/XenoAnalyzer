---
name: xenoanalyzer
description: 用 XenoAnalyzer（`xa` CLI / `xa-mcp`）做样本逆向：工作区与侦察、VMP/Themida 脱壳、TVM 反虚拟化、原生反编译（mashbox-decomp）、capa-rs 能力与安全检查、受控模拟与 oracle 对比、APK/DEX 与容器审计（rust_ASC/droidsaw/apkparser）、YARA 特征与证据报告。当用户说「分析这个样本」「这是什么程序」「给份报告」「脱壳」「反编译」「YARA 特征」「APK 分析」，或拿到 PE/ELF/Mach-O/APK 不知从哪开始时使用。触发词：分析样本、端到端分析、xa pipeline、xa init、xa stage、xa query、xa catalog、xa skill、triage、路由选择、判断加壳、VMP、VMProtect、vmp-unpack、Themida、WinLicense、unthemidator、TVM、.tvm0、tvm-recover、guest listing、差分验证、mashbox-decomp、原生反编译、伪代码、交叉引用、模拟执行、emulation、xa-emu、unicorn、trace、寄存器对比、oracle、capa、ATT&CK、MBC、security checks、APK、DEX、rust_ASC、droidsaw、apkparser、findrefs、smali、YARA、特征提取、规则校验、baseline 误报、生成报告、详细分析、证据分级、报告模板、harness。
---

# XenoAnalyzer

单入口 skill：先跑 pipeline，再按 `stopped_at` 与路由加载 `references/` 里的参考手册。各阶段的参数、门禁与坑只在参考手册里维护一份；本文只保留入口、判读口径与交付格式。

## 能力边界

- 默认不执行原始样本；唯一例外是显式 `--allow-host-exec` 的 `devirt:verify`（运行打过补丁的镜像）。
- 保护识别与 API 能力都是静态证据：导入表证明**声明依赖**，字符串证明**字面量存在**，capa 命中是**规则映射**，都不证明被调用；模拟结果是模拟，不是真机。
- 缺工具/缺样本/门禁拒绝一律 `NOT_RUN`，不得写成 PASS。

## 前置

```powershell
uv run xa doctor --json          # ok=true 且 features.* 决定哪些阶段能跑
uv run xa catalog --json         # 插件、工具、阶段、后端、profile、查询域、action、skill refs
```

MCP 等价：`xa_catalog`（其中 `doctor` 即 toolchain 探测结果）。MCP 已配置时不需要 skill 也能跑；本 skill 固定**顺序与判读**。`xa skill --route <route> --json` 或 MCP `xa_skill(route=...)` 按路由加载手册。

## 入口：pipeline 优先

```powershell
uv run xa pipeline <sample> --profile auto --json
uv run xa pipeline <sample> --profile auto --baseline <clean-file-or-dir> --json   # 建议总是带 baseline
```

MCP：`xa_pipeline(sample, profile="auto", baseline=[...], verify=False, allow_host_exec=False)`。

返回 `{ok, ws, session_id, driver, profile, stages_run, stopped_at, note, next, report, transcript, exit_code}`，按 `stopped_at` 分支：

| stopped_at | 含义 | 下一步 |
|---|---|---|
| `null` | 基线链跑完 | 读 `reports/report.md`；详细分析先读 `analysis.md`，再按 profile/路由加载对应阶段手册（native/apk/tvm/vmp/themida），报告用 `report.md` 模板；不要停在基线报告 |
| `needs_human` | 多个高置信保护候选 | `xa stage unpack:vmp --ws <ws>`（或 `xa stage unpack:themida --ws <ws>`）显式选一次；成功后 dump 变 active，再 `xa pipeline` / `xa report` 继续 |
| `wrong_profile` | `--profile` 与 triage 路由不符 | 按 `note` 换 profile 或改 `auto` |
| `"<stage>"` 且 `ok=false` | 该阶段失败 | 看 `logs/<stage>-*.log`，加载对应参考手册处理 |

profile 与路由：`native` 覆盖 `native-x64`/`native-x86`/`native-arm64`/`native-other`，`vmp→vmp`、`themida→themida`、`tvm→tvm`、`apk→apk`。路由为 `unsupported` 且候选是 `generic-packer` 时，先显式试 `unpack:vmp`，失败再 `unpack:themida`，保留 `unpack.dump` 通过的那个。中途接手用 `xa status --ws <ws> --json` / `xa route --ws <ws> --json`（MCP `xa_workspace(op="status"|"route")`）看 `next[]`，不要凭记忆猜阶段。

## 参考手册（按需加载）

| 场景 | 手册 |
|---|---|
| 新样本侦察、`route` 判读、读报告 §0 的能力面（导入表为主，字符串补充） | `skill://xenoanalyzer/references/triage.md` |
| 详细分析回路：问题拆解、证据分级、调用链、停止与交接 | `skill://xenoanalyzer/references/analysis.md` |
| 技术报告模板：章节、claim 写法、E/S 引用、质量检查 | `skill://xenoanalyzer/references/report.md` |
| VMProtect / `.vmp0` / generic-packer 脱壳 | `skill://xenoanalyzer/references/unpack-vmp.md` |
| Themida / WinLicense / Code Virtualizer 脱壳与 VM 入口 | `skill://xenoanalyzer/references/unpack-themida.md` |
| `.tvm0` 反虚拟化与差分验证 | `skill://xenoanalyzer/references/devirt-tvm.md` |
| 原生反编译：mashbox-decomp（x86-64/x86/aarch64 PE/ELF/Mach-O） | `skill://xenoanalyzer/references/native-decompile.md` |
| capa-rs 能力、ATT&CK/MBC、security checks 与 PDB | `skill://xenoanalyzer/references/capabilities.md` |
| 受控模拟与 oracle 对比 | `skill://xenoanalyzer/references/emulation.md` |
| APK / DEX 侦察、提取、反编译与容器审计 | `skill://xenoanalyzer/references/apk.md` |
| YARA 候选、编译与误报门禁 | `skill://xenoanalyzer/references/yara.md` |

## 报告怎么读

1. §0 摘要：样本哈希、格式、保护候选、反编译顺序（OEP 优先）、`imports by module`（声明依赖）、`string surface`（补充）、capa 计数、APK 审计计数、YARA 计数。口径见 `references/triage.md`。
2. §1–§8 各阶段结论（`capabilities` 在 §5、`emulation` 在 §6、`APK` 在 §7、`YARA` 在 §8）；§9 逆向工程与安全评估（布局/熵/RWX、导入风险桶、字符串指标、ATT&CK/MBC/缓解检查、反编译覆盖与敏感 API 函数、模拟与 YARA 检测内容）；§10 `E-xxx` 证据表（stage、artifact 路径、sha256、门禁结果）；§11 限制；§12 工具流原理（含已加载插件与注册工具）。
3. 回答顺序固定：**机制 → 证据 → 限制**。机制要落到具体函数、调用链或伪代码行；只引用 imports/strings 时只能写“声明依赖/字面量存在”。说“已验证”时必须有 `verification.result=pass`；没有运行证据的行为写 `likely` 或 NOT_RUN。
4. `reports/report.md` 是机器生成物，每次 `xa report --ws <ws>` 重写；不要手改。详细分析写 `reports/analysis.md`（或 `reports/<name>.md`），按 `references/report.md` 模板；report §0 会把它标为“not a stage artifact and not an E-xxx anchor”。
5. 需要进入 manifest 证据的结论用 `xa query decompile annotate --ws <ws> --records notes.jsonl --json` 写入 `artifacts/decompile/annotations.jsonl`（stage `decompile:annotate`），报告引用对应 E-xxx；手动 `xa query decompile ...` 输出不入 manifest。手写报告与带外证据不要自编 E-xxx，用文件路径/工具输出另列（如 `S-x`）并注明非锚定。
6. 分析过程按 `references/analysis.md`：先写问题与成功判据，再沿证据升级阶梯走；报告格式、E/S 引用和质量检查见 `references/report.md`。

## 通用门禁

- `pipeline` 的 `ok=true` 只代表没有阶段失败；结论仍要看各 stage 的 `verification.result`。
- 只有 `status=ok` 且 `verification.result=pass` 的 stage 才能写“已验证”；`NOT_RUN` 表示门禁拒绝或未尝试（缺工具、缺样本、未授权），不得转写成 PASS。
- `xa report --ws <ws>` 每次都重建 `reports/report.md` 并重算已登记 artifact 的哈希；同一 workspace 可重复执行（`report` stage 本身不参与哈希校验）。`report.md` 会被重写，不要手改；详细分析另写 `reports/<name>.md`。
- 大函数/长 listing 可能被截断：`max_bytes` + `offset` 翻页，或按 `truncated` 口径写“下界”。
- `capabilities`（capa-rs）与 `apk:audit` 是可选链上阶段：缺工具/规则时记录 `NOT_RUN` 并继续，不要把 NOT_RUN 当失败或 PASS。

## 跨阶段常见坑

- `needs_human` 只由 **high** 置信度候选（节名 `.vmp0`/`.themida`/`.tvm0`）触发；字符串里出现 "Themida" 只算 `medium`。
- 反编译由 `decompile` 注册表统一使用 mashbox-decomp（priority 100，`native_decompile`，常驻会话，空闲 30 分钟关闭）：覆盖 x86-64/x86/aarch64 PE/ELF 与 x86-64/aarch64 Mach-O，项目目录 `.mbproj`，支持 deobf/slice/diff 等扩展 ops；其它架构报 `decompile.unsupported`，交由外部原生工具链继续。可用 `xa catalog --json` 查看后端。
- 模拟走 `xa query emu run|diff --ws <ws>`（`--param engine=auto|xa-emu|unicorn`）：PE32 与 `--param bits=32` 自动走 unicorn，x86-64 走 xa-emu，xa-emu 报 `unsupported` 时自动回退 unicorn；ARM64 仍记 NOT_RUN。PE32 未列入参数表的导入按调用点 ESP/清栈指令推断 `argc` 并继续，结果写在 `inferred_imports`；看不清调用点时仍以 `stop_reason=import` 停下。stage 的 `data.engine` 是实际后端，`fallback_from` 记录回退来源；外部模拟器的结果只能算带外证据。
- YARA 规则必须 ASCII；`validate` 要求目标命中且 baseline 零命中。`validation.json` 的 `baseline` 为空时 gate 仍可能 `pass`，这不算区分度验证，不能写“已验证”；规则质量审查见 `references/yara.md`。
- 失败阶段的 stderr 在 stage 记录的 `error.stderr_tail`，日志路径在 `artifacts[]`；从 `xa status --ws <ws> --json` 或 `manifest.json` 取，不要按固定文件名猜。
- 在已完成 workspace 上重跑只重跑 `pipeline` 链/`triage`，不会自动重做脱壳；要重跑整链用新样本路径或 `xa init --force` 另开目录。
- 能力边界：完整 VMP VM 还原、x86/ARM64 原生深挖、APK 的 native `.so` 都不在本工具链内，交由外部工具链继续。
- 内部 harness：`xa harness run --sample <sample> --driver deterministic --json` 或 `xa harness drivers/transcript`（MCP `xa_harness`）会把 `transcript.jsonl` 与 `summary.json` 写进 `artifacts/harness/<session>/`，并把 `manifest.harness` 标为 `internal`。多轮对话可用 `--messages <json|file>` 传入历史 `{role,content}` 轮次；续跑用 `--resume [--session-id <id>]`（省略 id 时取 workspace `last_session`），会沿用 notebook/conversation 并追加 transcript；超长历史按上下文预算只保留最近轮次，完整历史按 JSONL 追加到 `conversation.full.jsonl`（旧 `conversation.full.json` 会在续跑时迁移）；归档超过 32 MiB 时裁剪旧行到约 24 MiB，单条消息序列化超过 24 MiB 时截断并标注 `[harness archive truncated: ...]`，追加前会丢弃崩溃遗留的不完整尾行；追加/重写通过目录内锁文件串行化（Windows 独占句柄，Unix `flock`，进程退出自动释放），等待 30 秒超时。

## 交付物

- `reports/report.md`（机器生成，§0 摘要 + §9 逆向/安全评估 + §10 证据表；可重复 `xa report`，但会被重写）
- `manifest.json`（schema 2：stage、argv、artifact hash、`plugins[]`、`harness{}`、next）
- `artifacts/`（triage/strings/unpack/devirt/decompile/emu/apk/yara/capabilities 的原始产物）
- `artifacts/harness/<session>/{transcript.jsonl,summary.json}`（内部 harness 运行记录）
- 需要锚定的分析：`xa query decompile annotate` 写入 `artifacts/decompile/annotations.jsonl`（E-xxx 证据；mashbox-decomp 支持全部原生架构）；手写详细报告 `reports/analysis.md`（或 `<name>.md`，按 `references/report.md` 模板；非 E-xxx 锚定），带外证据另列 `S-x`
- 给用户的结论：机制（具体函数/调用链/伪代码行）、引用到的 `E-xxx` 或 `S-x`、NOT_RUN 清单
