# 工作流

五条命令序列对应 `route.recommend` 的五种路由。每条序列都以 `xa report` 收尾；报告与 `manifest.json` 是唯一交付物。

## 0. 前置

```powershell
uv run xa doctor --json                 # required 工具与 features
$ws = (uv run xa init samples\app.exe --json | ConvertFrom-Json).ws
uv run xa triage --ws $ws                # format/arch/candidates/recommended_route
uv run xa route --ws $ws                 # next[] 与 next_note
uv run xa status --ws $ws                # 每个 stage 的最新状态与门禁
```

`xa triage --sample <path>` 可代替 `init` + `triage`：自动建 workspace 再跑 triage。`xa triage` 在 `parse_ok=false` 时退出 1；门禁 `triage.parse` 还要求 entry 落在可执行节，两者不一定同时成立。

## 1. native（x86-64 PE/ELF）

```powershell
uv run xa fd open --ws $ws --json
uv run xa fd info --ws $ws --json
uv run xa fd functions --ws $ws --param limit=200 --json
uv run xa fd decompile --ws $ws --param address=0x140001050 --json
uv run xa fd xrefs --ws $ws --param address=0x140001050 --json
uv run xa fd annotate --ws $ws --records notes.jsonl --json
uv run xa fd changes_since --ws $ws --param token=<token> --json
uv run xa strings --ws $ws --json
uv run xa yara suggest --ws $ws --kinds strings --max-rules 20 --json
uv run xa yara compile --ws $ws --rules $ws\artifacts\yara\draft.yara --json
uv run xa yara validate --ws $ws --rules $ws\artifacts\yara\draft.yara --sample $ws\sample\app.exe --baseline fixtures\clean --json
uv run xa report --ws $ws
```

`notes.jsonl` 每行一条记录，例如 `{"func":"0x140001050","name":"xa_entry"}`；`annotate` 也接受 `--param record=...` 或 `--param types=...`。会话式分析走 MCP 的 `xa_fd`（会话按 workspace 缓存）。

| 期望 artifact | 门禁通过条件 |
| --- | --- |
| `artifacts/triage.json` | `triage.parse`：可解析且 entry 落在可执行节（APK 只要 ZIP 可读） |
| `artifacts/decompile/session.json` | `decompile.session`：`info.functions > 0` |
| `artifacts/decompile/annotations.jsonl` | `decompile.annotate`：没有被拒绝的记录且不是 dry run |
| `artifacts/strings.json` | `strings.extract`：至少 1 条 ASCII/UTF-16 字符串；0 条 → stage `partial`、result `not_run` |
| `artifacts/yara/features.json` + `artifacts/yara/draft.yara` | `yara.features`：至少 1 条规则且内存编译通过；空 draft → `partial` |
| `artifacts/yara/compile.json` | `yara.compile`：`ok=true` |
| `artifacts/yara/validation.json` | `yara.validate`：命中目标且 baseline 0 命中 |
| `reports/report.md` | `report.evidence`：所有被引用 artifact 存在且哈希一致 |

退路：`decompile.session` 失败（`functions=0`）说明项目/二进制不匹配，先 `xa query decompile info` 确认；`native.arch` / `native.format` 表示内置 mashbox-decomp 不覆盖该架构/格式，交给 `ida/binary-ninja` skill，`xa stage strings` 与 `xa stage yara:suggest` 仍可用。

## 2. VMP

```powershell
uv run xa triage --ws $ws
uv run xa unpack --ws $ws --tool vmp --trace --json
uv run xa status --ws $ws
uv run xa fd open --ws $ws --json
```

`xa unpack` 在成功后把 dump 复制到 `active/`、切换 `active_sample`，并自动记一条 `triage:dump`。

打包器常把原始节的 raw data 清零、把镜像放进匿名可执行节（本例即如此，完全没有 `.vmp0/.vmp1`）。这种样本的 triage 结果是 `generic-packer`（high）/ `route=unsupported`，**不是** `route=vmp`；若入口所在的匿名可执行节高熵，YARA 还会给出 `vmp`（medium）的 stripped-VM 疑点，但仅凭该疑点不自动改路由。此时用显式 `--tool vmp` 尝试。注意 `vmp-unpack` 是通用模拟脱壳器：成功条件是模拟执行进入被写过的 packed range，**不是** VMProtect 签名检查（summary 里版本也写 `unknown`），所以 dump 通过 `unpack.dump` 只表示“该工具认领了这个样本”，不等于家族已证实。实测记录：`tests/bin/YY83Fq1.exe`（11.9 MB，8 节，其中 3 个原始节 raw=0、两个匿名节、entry 0x14179fd2b，18 个导入模块）→ vmp-unpack 5s 产出 26.1 MB dump、696 条导入 / 18 模块、code entropy 4.84，`--trace` 的真实 OEP `0x140312eb8`，`triage:dump` 路由 `native-x64`，mashbox-decomp 打开 218,422 个函数；同一样本用 `--tool themida` 4s 失败（`themida v3: discover handler: failed to disassemble function`），未产出 dump，因此家族记为“vmp-unpack 可脱壳、归属未证实”。

| 期望 artifact | 门禁通过条件 |
| --- | --- |
| `artifacts/unpack/vmp/<stem>_unpacked<ext>` | `unpack.dump`：工具 exit 0；dump 能被解析、有字节、最小可执行节熵 < 7.2（任一可执行节未被压缩）或存在可读字符串；entry 在可执行节（DLL entry=0 视为通过） |
| `artifacts/unpack/vmp/<stem>_unpacked<ext>.imports.json` | 同上；`image_base` + `imports{module:[{symbol,iat_rva,iat_va,runtime_address}]}` 被解析成模块/条目统计 |
| `artifacts/unpack/vmp/summary.json` | 同上；记录 argv、exit_code、dump 哈希、IAT 统计、`staged_modules`、`--trace` 时的 `oep`/`oep_events`、`vmp-unpack does not devirtualize` |
| `artifacts/unpack/vmp/scratch/trace_*/` | 仅 `--trace`（转成 `vmp-unpack --verbose`） |
| `artifacts/triage-dump.json` | `triage.parse`：dump 的格式/架构/路由 |

退路：`--tool auto` 只会按 triage 路由分发，遇到以下情况直接拒绝，不猜：`unpack.wrong_route`（`.tvm0` 应走 `xa devirt`）、`unpack.not_needed`（路由为 `native-x64`）、`unpack.unsupported`（UPX/generic-packer/未知——此时按提示显式试 `--tool vmp`、`--tool themida`，保留能通过 `unpack.dump` 的那个）、`unpack.ambiguous`（多个高置信保护）。导入模块不在 catalog 时工具会报 `module missing from catalog <dll>`；wrapper 把样本复制到 `artifacts/unpack/vmp/input/`，按导入名把该 DLL 从样本目录或 `System32` 放到同级后重试（≤8 个，只读导出元数据，不执行）。dump 是 PE32 时 `triage:dump` 的路由为 `native-x86`，`xa stage decompile:open` 会自动选择 mashbox-decomp。工具失败时 stage `failed`，`error.stderr_tail` 保留末 50 行。

## 3. Themida / WinLicense

```powershell
uv run xa triage --ws $ws
uv run xa unpack --ws $ws --tool themida --license-file license.xml --json
uv run xa status --ws $ws
```

| 期望 artifact | 门禁通过条件 |
| --- | --- |
| `artifacts/unpack/themida/<stem>.unpacked<ext>` | `unpack.dump`，与 VMP 同一套 dump 结构校验 |
| `artifacts/unpack/themida/<stem>.imports.json` | 合法 JSON 数组，元素 `{iat_rva,module,function,is_ordinal,ordinal}`；只用于 IAT 统计，不参与门禁 |
| `artifacts/unpack/themida/<stem>.vms.json` | 合法 JSON 数组（可为空），元素 `{trampoline_address,vm_enter_address,is_packed,engine_version}`；不合法时 gate detail 带 `vms.json:` 前缀并判失败 |
| `artifacts/unpack/themida/summary.json` | 版本（stdout `Detected Themida version:`）、imports 数、VM entries 数、熵 |

退路：WinLicense 缺 license 时失败是预期，不要反复重试；`--vm-depth` 默认 0，只脱壳时不要开深 VM 探索。`vms.json` 是 VM 入口清单，不是还原后的代码；不 devirtualize。dump 为 PE32 时同上，`xa stage decompile:open` 自动选择 mashbox-decomp。

## 4. TVM（`.tvm0`）

```powershell
uv run xa devirt scan --ws $ws --json
uv run xa devirt run --ws $ws --root 0x<root> --json
uv run xa devirt run --ws $ws --steps 200000 --blocks 256 --json
uv run xa devirt verify --ws $ws --opt 2 --mem sealed --allow-host-exec --json
uv run xa strings --ws $ws
uv run xa yara suggest --ws $ws --json
```

| 期望 artifact | 门禁通过条件 |
| --- | --- |
| `artifacts/devirt/scan.json` | `devirt.scan`：`.tvm0` 存在性与 roots 数量一致 |
| `artifacts/devirt/run.json` + `listings/0x<root>.txt` | `devirt.listings`：每个选中的 root 都有 text/state；任一根 `truncated` 或 listing 为空 → stage `partial`、result `not_run` |
| `artifacts/devirt/verify/*` | `devirt.verify`：`write-devirt.ps1` 输出 `status VERIFIED`；`UNVERIFIED` 记 `failed` |
| `artifacts/devirt/scan.json` 的 `tvm0` 为 `null` | 不是错误，但 `xa devirt run` 会报 `devirt.no_tvm0` |

退路：没有 `.tvm0` 报 `devirt.no_tvm0`，roots 为空报 `devirt.no_roots`；verify 未加 `--allow-host-exec` 且未设 `XA_ALLOW_HOST_EXEC=1` 时写入 `not_run` 并让命令退出 1（`miniload`/`diff_payload` 会运行补丁镜像）。`--steps` 不传时沿用 tvm-recover 自己的步数预算，不要为了“保险”压低。截断的 listing 是下界，报告与结论按 `truncated` 口径写。

## 5. APK / DEX

```powershell
uv run xa apk recon --ws $ws --json
uv run xa apk extract --ws $ws --categories dex,so,asset --json
uv run xa apk listclass --ws $ws --prefix com.example --json
uv run xa apk decompile --ws $ws --prefix com.example --limit 200 --json
uv run xa apk getclass --ws $ws --value "Lcom/example/A;" --json
uv run xa apk findrefs --ws $ws --kind string --value "https://" --json
uv run xa apk export --ws $ws --prefix com.example --out artifacts/apk/exported --json
uv run xa strings --ws $ws
uv run xa yara suggest --ws $ws --kinds strings --json
uv run xa yara validate --ws $ws --rules $ws\rules\pkg.yara --sample $ws\artifacts\apk\dumped\classes.dex --json
```

APK 的 `suggest` 用 DEX 内容守卫（`uint32(0) == 0x0A786564`），扫描目标是提取后的 `artifacts/apk/dumped/**/classes*.dex`（记在 `features.json` 的 `scan_target`）。类描述符候选来自 `apk.recon` 的 `classes.txt` 与 `strings`，在 dex 中出现 ≤2 次才入选；没有独特候选时 draft 为空、`yara:suggest` 记 `partial`。`yara:validate` 的目标默认取提取的 dex（pipeline 与 MCP），CLI 需显式 `--sample <dex>`；拿 APK 容器当目标不会命中（守卫不成立），MCP 在没有 dex 时报 `yara.no_target`。

| 期望 artifact | 门禁通过条件 |
| --- | --- |
| `artifacts/apk/recon.json`、`classes.txt`、`AndroidManifest.xml` | `apk.recon`：列出类且 manifest 解码成功 |
| `artifacts/apk/extract.json` | `apk.extract`：`skipped_unsafe == 0` 且 `total > 0`；有跳过 → `partial` |
| `artifacts/apk/dumped/...` | 不单独入账；提取统计以 `extract.json` 为准 |
| `artifacts/apk/decompiled/...` | `apk.decompile`：`ok/total >= 0.9`；0 个成功记 `fail`，介于两者之间记 `not_run`；`artifacts: []`，覆盖只在 summary |
| `artifacts/yara/validation.json` | `yara.validate`，目标为提取后的 `classes*.dex` 或 `.so`，不是 APK 容器；规则由 `suggest` 生成（DEX 守卫）或自备 ASCII 规则 |

退路：`rust_ASC` 缺失（`features.android=false`）报 `tool.rust_ASC`，APK 相关 stage 记 `not_run`；单个类反编译失败不中断，计入 `fail`，类名越界计入 `skipped_unsafe`；`export` 的过滤模式复用 `getclass` 循环，`--out` 必须是 workspace 内的相对路径。native `.so` 交接原生工具链。

## 6. `xa pipeline` 语义

```powershell
uv run xa pipeline samples\app.exe --profile auto --json
uv run xa pipeline samples\app.exe --profile vmp --baseline fixtures\clean --json
uv run xa pipeline samples\app.exe --profile tvm --verify --allow-host-exec --json
```

| `stopped_at` | 含义 | 退出码 |
| --- | --- | --- |
| `null` | 计划跑完 | 0 |
| 某 stage id | 该 stage 失败，或 `auto` 遇到跑不动的动作 | 1 当该 stage 最新记录 `failed`，否则 0 |
| `wrong_profile` | triage 路由与 `--profile` 不匹配（如把 native 样本当 vmp 跑） | 0 |
| `needs_human` | 多个高置信保护，需 `xa unpack --tool vmp|themida` 指定 | 0 |
| `step_limit` | auto 循环达到 40 步上限 | 0 |

- `auto`：沿 `next[]` 只执行 `required=true` 的动作，遇到第一个 optional 动作即停（例如 `devirt:verify`、`apk:decompile`）。
- 固定 profile：按 `PLANS` 顺序执行；被门禁拒绝的步骤记 `not_run` 后继续，不算失败；只有实际执行并 `failed` 的 required stage 让管道失败。
- `--profile vmp|themida` 对 `route=unsupported` 且候选为 `generic-packer`/`unknown-packer` 的样本放行：这是“节名/字符串没有保护器签名”的已加壳样本，profile 是操作者声明家族，最终仍由 `unpack.dump` 判定该工具是否认领成功（不等于家族已证实）；`upx`/`native-x64` 不受影响，仍是 `wrong_profile`。实测 `tests/bin/YY83Fq1.exe --profile vmp` 跑完 `triage→unpack:vmp→triage:dump→decompile:open→strings→yara:→report`，退出 0。
- 管道开跑前会把 `active_sample` 重置为原始样本：上一次脱壳留下的 dump 不会让重跑去分析自己的产物。
- 管道结束若还没有 `report` stage，会写入报告；`report.evidence` 失败同样让 `exit_code=1`。
- `--verify` 只有同时 `--allow-host-exec`（或环境 `XA_ALLOW_HOST_EXEC=1`）才会跑 `devirt:verify`；否则该步 `skipped`，计划继续。

## 7. MCP 与 CLI 对应

| MCP 工具 | CLI |
| --- | --- |
| `xa_doctor` | `xa doctor` |
| `xa_init` | `xa init` |
| `xa_status` | `xa status` |
| `xa_triage` | `xa triage` |
| `xa_route` | `xa route` |
| `xa_strings` | `xa strings` |
| `xa_unpack` | `xa unpack` |
| `xa_devirt` | `xa devirt scan|run|verify` |
| `xa_emu` | `xa emu run|diff` |
| `xa_fd` | `xa fd <op>` |
| `xa_apk` | `xa apk <op>` |
| `xa_yara_suggest` | `xa yara suggest` |
| `xa_yara_compile` | `xa yara compile` |
| `xa_yara_scan` | `xa yara scan` |
| `xa_yara_validate` | `xa yara validate` |
| `xa_report` | `xa report` |
| `xa_pipeline` | `xa pipeline` |

MCP 参数名是 `ws_path`（不是 `--ws`）。`xa_query(domain="decompile")` 的 op 受 `mashbox.MASHBOX_OPS` 限制，项目检查用 `project_check`/`project_status`，没有 `check`。`xa_query(domain="emu")` 按 `engine`/`mode` 检查后端：`auto` 下 PE 有 xa-emu 或 unicorn 即放行，显式 `unicorn` 要求 `features.emu_unicorn`，显式 `xa-emu` 的 PE 仍要求 `features.emu_pe`。`xa_query(domain="yara", op="scan")` 默认扫描活动样本。

## 8. NOT_RUN

写 `NOT_RUN` 而不是 `PASS` 的三种情况：

- 缺样本：`XA_SAMPLE_VMP`、`XA_SAMPLE_THEMIDA`、`XA_SAMPLE_TVM`、`XA_SAMPLE_APK` 未设置；测试 `SKIPPED ... NOT_RUN (...)`。
- 缺工具/能力：`features.*=false`、`xa doctor` 报 missing、`tool.<name>` / `feature.<x>` 门禁错误。
- 未授权或前置未满足：`devirt.host_exec_denied`、`devirt.no_listings`、`unpack.wrong_route`、`decompile.unsupported`、`decompile.mashbox-decomp_unavailable`。

表现：stage `status=not_run`、`verification.result=not_run`、`detail` 写明原因；pipeline 把 `GateError` 转成这类记录。报告对应小节写 `NOT_RUN`。单条命令按各自 `ok` 决定退出码（`unpack`/`devirt`/`emu`/`yara` 失败或未达标都返回 1）；pipeline 只在实际执行的 required stage `failed` 或 `report.evidence` 失败时返回 1。
