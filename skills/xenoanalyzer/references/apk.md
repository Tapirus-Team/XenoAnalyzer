# APK / DEX 分析（rust_ASC）

## 概述

`xa apk` 把 APK 复制进 workspace，用 rust_ASC 解析 DEX：类/方法/字符串清单、单类反编译（R8/D8 风格 smali 文本）、引用查询、manifest、构件提取与批量导出。

能力边界：

- 只读 DEX/APK；不解析 ELF so、资源语义与 assets 内容（只做提取）。
- `findrefs` 是**引用点**查询；`getclass` 才是定义。
- native `.so` 的逆向不在本工具范围内，交由外部原生工具链。

## 前置

```powershell
uv run xa doctor --json | jq .features.android
```

`android=false` 说明 `bin/rust_ASC.exe` 缺失或 `radguard` 子模块没初始化；此时 APK stage 必须写 NOT_RUN。

## 工作流

```powershell
uv run xa apk recon     --ws <ws> --json                     # artifacts/apk/recon.json + AndroidManifest.xml
uv run xa apk extract   --ws <ws> --categories dex,so --json  # artifacts/apk/dumped/
uv run xa apk listclass --ws <ws> --prefix com/example --json
uv run xa apk getclass  --ws <ws> --value com/example/MainActivity --json
uv run xa apk decompile --ws <ws> --prefix com/example --limit 200 --threads 4 --json
uv run xa apk liststring --ws <ws> --filter token --json
uv run xa apk listmethod --ws <ws> --class com/example/MainActivity --json
uv run xa apk findrefs  --ws <ws> --kind string --value "secret" --json
uv run xa apk findrefs  --ws <ws> --kind method --value "<init>" --class com/example/Foo --json
uv run xa apk export    --ws <ws> --prefix com/example --out artifacts/apk/exported --json
uv run xa apk getmanifest --ws <ws> --json
```

MCP 等价：`xa_apk(ws_path, op="recon"|"extract"|"decompile"|..., params={...})`。

## 从 manifest 到代码

完整方法与证据分级见 `analysis.md` §5.5；native `.so` 需外部原生工具链。

- `recon` 后先读 `AndroidManifest.xml` 的包名、组件与权限；再用 `liststring --filter` / `findrefs --kind string` 找网络、加密、反射特征，最后 `decompile --prefix` 读入口类。
- `findrefs` 0 命中不等于未使用（R8/D8 常量内联）；看调用方方法体。

## 门禁

- YARA / 字符串扫描对象是**提取后的 `classes*.dex`**，不是 APK 容器；`xa yara suggest` 对 APK 用 DEX 守卫（`uint32(0) == 0x0A786564`），`scan_target` 指向提取的 dex；`xa yara validate --sample <dex>`（pipeline 与 MCP 默认已取 dex）。
- `recon` 的 `classes > 0` 且 manifest `package` 非空才算侦察通过。
- 单类 `getclass` 失败不中断整体；批量反编译按成功数统计，失败类要列出。
- `findrefs` 0 命中不等于“未使用”：R8/D8 常量内联会让字段/常量引用消失，需要看调用方方法体。

## 常见坑

- `rust_ASC --thread` 必须紧跟子命令；wrapper 已处理，直接调 CLI 时注意。
- `getclass -o` 会同时写 stdout；wrapper 只读文件并丢弃 stdout。
- `findrefs string` 是大小写敏感的字节子串匹配（`memchr`，不是正则）；`findrefs type` 按 type descriptor 子串匹配，习惯写完整 `Lcom/a/B;`；`--prefix` 是字面前缀。
- `findrefs type` 只覆盖 const-class/check-cast/instance-of/new-instance/new-array/filled-new-array 的类型操作数。
- 提取路径会净化 `..`、空段与 `<>:"|?*`；不要手工拼成员名。

## 交付物

- `artifacts/apk/recon.json`、`AndroidManifest.xml`、`classes.txt`
- `artifacts/apk/dumped/`（dex/so/asset/res/embedded）
- `artifacts/apk/decompiled/`（单类或批量导出）
- manifest 中 `apk:recon` / `apk:extract` / `apk:decompile` 记录
