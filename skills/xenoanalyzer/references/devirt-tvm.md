# TVM 反虚拟化（tvm-recover）

## 概述

扫描 `.tvm0` 节与 VM root，用解释器语义恢复 guest listing（可选 LLVM IR / 回写 PE），并用 `write-devirt.ps1` 的差分流程验证还原结果。

能力边界：

- 只针对 Tencent ACE `.tvm0` 样本，不做通用 VM 还原。
- 默认只做**解释执行**（模拟），不运行原始样本。
- **唯一例外**：`devirt:verify` 会实际运行**打过补丁的镜像**（`miniload` + `diff_payload`），必须显式 `--allow-host-exec`（或 `XA_ALLOW_HOST_EXEC=1`）并在授权/隔离环境执行；否则记 NOT_RUN。

## 前置

```powershell
uv run xa doctor --json | jq .features.tvm_devirt     # true 需要 tvm venv + capstone/llvmlite
uv run xa catalog --json | jq '.stages[] | select(.id | startswith("devirt"))'
```

verify 还要求 MSVC `link.exe`（wrapper 会把它 prepend 到 PATH 并校验路径含 `Microsoft Visual Studio`）。

## 工作流

```powershell
uv run xa stage triage --ws <ws> --json                              # recommended_route == "tvm"
uv run xa stage devirt:scan --ws <ws> --json                         # artifacts/devirt/scan.json
uv run xa stage devirt:run --ws <ws> --param root=0x140001000 --json # listings/<root>.txt
uv run xa stage devirt:run --ws <ws> --param root=0x... --param steps=200000 --param blocks=512 --json
uv run xa stage devirt:verify --ws <ws> --param opt=0 --param mem=sealed --json  # 需 --allow-host-exec
```

`devirt:verify` 是 `requires_host_exec` 阶段：CLI 必须加 `--allow-host-exec`，否则 runtime 在调用前记录 `NOT_RUN`；在 `--profile tvm` 计划里未传 `--verify` 也会记 `NOT_RUN`（`devirt.verify_not_requested`）。

MCP 等价：`xa_stage(ws_path, "devirt:scan"|"devirt:run"|"devirt:verify", params={...}, allow_host_exec=True)`。

读结果时确认：

- `scan.tvm0` 是节名与地址，`scan.roots[]` 是 VM root；
- 每个 listing 的 `truncated`；为 true 时是**下界**，不能当完整函数；
- `unresolved` 条目数与原因；
- `verify` 的 `status`：只有 `VERIFIED` 才能写“已验证”。

## 门禁

- 格式不是 PE 时 `devirt.scan` 返回 `devirt.format`（`result="not_run"`）；没有 `.tvm0` 或没有 root 时 `devirt:run` 分别返回 `devirt.no_tvm0` / `devirt.no_roots`（均为 `not_run`）。
- 报告里写“已还原”要求：listing 未截断 **且** 该函数 `unresolved == 0`；否则写 partial。
- `truncated` 为 true 时必须写明步数上限并考虑提高 `--param steps=...` 重跑。
- `verify` 只有在 `--allow-host-exec` 且输出 `VERIFIED` 时算通过；`UNVERIFIED` 记为失败原因；未授权记 NOT_RUN。
- 不要为“看起来更快”把 `steps` 调小：上游默认预算 1,500,000，只有用户显式要求时才传。

## 常见坑

- bridge 必须在 tvm venv 的 `engine/` cwd 下 import，stdout 只能有一个 JSON；wrapper 已处理，不要绕过。
- `TVM_STEPS`/`TVM_BLOCKS` 环境变量会覆盖上游默认；wrapper 只在显式传参时设置。
- 32 位/非 `.tvm0` 样本 `scan` 返回空 root，是正常结果，不是失败。
- 差分验证依赖 MSVC 链接器；Git 的 `link.exe` 抢先会导致失败，wrapper 已处理。
- `devirt:verify` 在 `--profile auto` 中是可选动作（`required=false`），pipeline 默认不会执行；需要时显式 `xa stage devirt:verify --ws <ws> --allow-host-exec` 或 `xa pipeline ... --profile tvm --verify --allow-host-exec`。

## 交付物

- `artifacts/devirt/scan.json`
- `artifacts/devirt/listings/<root>.txt` + `<root>.guest-state.json`
- `artifacts/devirt/verify/`（差分产物；仅授权时）
- manifest 中 `devirt:scan` / `devirt:run` / `devirt:verify` 记录
