# APK / DEX 分析（rust_ASC + droidsaw/apkparser）

## 概述

APK 分析由两类阶段组成：`apk:recon` / `apk:extract` / `apk:decompile` 用 rust_ASC 解析 DEX（类/方法/字符串清单、单类反编译、manifest、构件提取与批量导出）；`apk:audit` 用 `droidsaw`（优先）或 `apkparser`（兜底）检查容器本身（manifest、权限、签名 v1/v2/v3、ELFs、资源与安全发现）。

能力边界：

- rust_ASC 只读 DEX/APK；不解析 ELF so、资源语义与 assets 内容（只做提取）。
- `apk:audit` 的 `droidsaw` 覆盖 ELF/ARSC 硬化与 taint 流；`apkparser` 只覆盖宽松 ZIP、manifest、权限与 v1–v3 签名指纹，缺 EVM/ARSC 深度检查（产物 `notes` 会说明）。
- `findrefs` 是**引用点**查询；`getclass` 才是定义。
- native `.so` 的逆向不在本工具范围内，交由外部原生工具链。

## 前置

```powershell
uv run xa doctor --json | jq '.features | {android, apk_audit_droidsaw, apk_audit_apkparser, apk_audit}'
```

`android=false` 说明 `bin/rust_ASC.exe` 缺失或子模块未初始化；`apk_audit=false` 说明 droidsaw 和 apkparser 都没装。此时对应 stage 必须写 NOT_RUN。

## 工作流

```powershell
uv run xa stage apk:recon   --ws <ws> --json                         # artifacts/apk/recon.json + AndroidManifest.xml
uv run xa stage apk:extract --ws <ws> --param categories=dex,so --json  # artifacts/apk/dumped/
uv run xa stage apk:audit   --ws <ws> --json                         # artifacts/apk/audit.json (droidsaw/apkparser)
uv run xa stage apk:decompile --ws <ws> --param prefix=com/example --param limit=200 --param threads=4 --json

uv run xa query apk listclass  --ws <ws> --param prefix=com/example --json
uv run xa query apk getclass   --ws <ws> --param value=com/example/MainActivity --json
uv run xa query apk liststring --ws <ws> --param filter=token --json
uv run xa query apk listmethod --ws <ws> --param class=com/example/MainActivity --json
uv run xa query apk findrefs   --ws <ws> --param kind=string --param value=secret --json
uv run xa query apk findrefs   --ws <ws> --param kind=method --param value="<init>" --param class=com/example/Foo --json
uv run xa query apk export     --ws <ws> --param prefix=com/example --param out=artifacts/apk/exported --json
uv run xa query apk getmanifest --ws <ws> --json
```

MCP 等价：`xa_stage(ws_path, "apk:recon"|"apk:extract"|"apk:audit"|"apk:decompile", params={...})`；`xa_query(ws_path, domain="apk", op="listclass"|"liststring"|"listmethod"|"getclass"|"getmanifest"|"findrefs"|"export", params={...})`。

## 容器审计（apk:audit）

`apk:audit` 在 `apk:extract` 之后自动注入 APK 路由，`optional_in_chain=True`；选择逻辑走 `apk_audit` 后端注册表：

- `droidsaw`（priority 100，`apk_audit_droidsaw=true`）：`info` / `audit --mode=basic` / `inspect elf` / `inspect resources`，原始 JSON 落在 `artifacts/apk/audit/{info,audit,elf,resources}.json`，归一化写入 `artifacts/apk/audit.json`（字段 `backend/manifest/signing/elf_libs/resources/findings/taint_flows/summary_counts`）。`info`/`audit` 返回 exit 2 或非法 JSON 才算失败；`elf`/`resources` 缺失降级为 null 而不是崩溃。
- `apkparser`（priority 50，`apk_audit_apkparser=true`）：找不到 droidsaw 时兜底；解析 `--axml true --signature true --fingerprints --verbose` 输出里的 `kind/is_apk/files/manifest/uses-permission/signature` 与 v1–v3 证书 SHA-256，归一化到同一 schema；`notes` 会注明 ARSC/ELF 需要 droidsaw。
- 手动指定后端：`--param backend=droidsaw|apkparser`；两者都不可用时 `verification.gate=apk.audit_unavailable`、`result=not_run`，链继续推进。

## 从 manifest 到代码

完整方法与证据分级见 `analysis.md` §5.5；native `.so` 需外部原生工具链。

- `apk:recon` 后先读 `AndroidManifest.xml` 的包名、组件与权限；再看 `apk:audit` 的签名方案与高/危 findings；然后用 `liststring --param filter=...` / `findrefs --param kind=string` 找网络、加密、反射特征，最后 `apk:decompile --param prefix=...` 读入口类。
- `findrefs` 0 命中不等于未使用（R8/D8 常量内联）；看调用方方法体。

## 门禁

- YARA / 字符串扫描对象是**提取后的 `classes*.dex`**，不是 APK 容器；`yara:suggest` 对 APK 用 DEX 守卫（`uint32(0) == 0x0A786564`），`scan_target` 指向提取的 dex；`yara:validate` 默认取 dex。
- `apk:recon` 的 `classes > 0` 且 manifest `package` 非空才算侦察通过；`rust_ASC` 失败时 `classes.txt`/`AndroidManifest.xml` 未写出，stage 记 failed（不会因 `artifact.missing` 再抛错）。
- 单类 `getclass` 失败不中断整体；批量反编译按成功数统计，失败类要列出。
- `findrefs` 0 命中不等于“未使用”：R8/D8 常量内联会让字段/常量引用消失，需要看调用方方法体。
- `apk:audit` 的 `verification.gate=="apk.audit"` 且 `result=="pass"` 才算容器审计成功；`droidsaw`/`apkparser` 均缺失、非 APK 格式（`apk.format`）或 adapter 失败时写 `NOT_RUN`/failed，不得写成“APK 无风险”。

## 常见坑

- `rust_ASC --thread` 必须紧跟子命令；wrapper 已处理，直接调 CLI 时注意。
- `getclass -o` 会同时写 stdout；wrapper 只读文件并丢弃 stdout。
- `findrefs string` 是大小写敏感的字节子串匹配（`memchr`，不是正则）；`findrefs type` 按 type descriptor 子串匹配，习惯写完整 `Lcom/a/B;`；`--prefix` 是字面前缀。
- `findrefs type` 只覆盖 const-class/check-cast/instance-of/new-instance/new-array/filled-new-array 的类型操作数。
- 提取路径会净化 `..`、空段与 `<>:"|?*`；不要手工拼成员名。
- `droidsaw` 的 `--fail-on` 可能返回 exit 1；只要 stdout 是合法 JSON 就按成功解析，exit 2 才失败。原始 JSON 仍在 `artifacts/apk/audit/` 下，便于核对 CLI 字段漂移。

## 交付物

- `artifacts/apk/recon.json`、`AndroidManifest.xml`、`classes.txt`
- `artifacts/apk/dumped/`（dex/so/asset/res/embedded）
- `artifacts/apk/decompiled/`（单类或批量导出）
- `artifacts/apk/audit.json`（+ `artifacts/apk/audit/*.json` 原始 droidsaw 输出）
- manifest 中 `apk:recon` / `apk:extract` / `apk:decompile` / `apk:audit` 记录
