# 工具适配

所有二进制由 `scripts/build_tools.py` 构建并复制到 `bin/`；`xa doctor` 探测后再决定能力开关。路径解析顺序：环境变量 > `config/xenoanalyzer.toml` > 自动发现 > 内置默认。

```powershell
python scripts/build_tools.py                 # 构建缺失工具
python scripts/build_tools.py --check         # 只检查已存在的二进制
python scripts/build_tools.py --only fast-decomp,xa-emu
python scripts/build_tools.py --rebuild       # 强制重编 unthemidator 等
```

`uvx` 安装的包不携带 native 工具与 TVM 运行时。默认从仓库下载固定 SHA-256 的 `vendor/xenoanalyzer-tools-win64.zip`：

```powershell
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools --check
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools --from .
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools --url <zip> --sha256 <digest>
```

安装目标是 `Settings.repo/bin`（uvx 默认 `~/.xenoanalyzer/bin`）；`--from` 用离线 checkout/bundle，`--force` 覆盖已有文件，`--dry-run` 只打印计划。bundle 还含 `tvm-recover/` 源码，安装到 `$XA_HOME/3rdparty/tvm-recover`（已存在且有效时直接复用，`--force` 才替换），并创建 `$XA_HOME/.venvs/tvm`。bundle 由 `scripts/package_tools.py` 生成；默认 URL 跟随 `main`，内容由 `TOOLS_BUNDLE_SHA256` 固定；更新工具时发布新文件并同步该哈希。

| feature | 依赖 | 缺失后果 |
| --- | --- | --- |
| `native_decompile` | `bin/fast-decomp.exe` | `decompile:open` 记 NOT_RUN |
| `emu_pe` | `bin/xa-emu.exe` 且 `--capabilities --json` 返回 `pe=true` | xa-emu 的 PE 模拟不可用，code 模式仍可用 |
| `emu_unicorn` | Python 包 `unicorn` | PE32、`--bits 32` 与 xa-emu `unsupported` 回退记 NOT_RUN |
| `pe_unpack_vmp` | `vmp-unpack.exe` 同级的 `vmp-unpack/catalog/{catalog.json,ntdll.dll}`（默认 `bin/`；源码仓库回退 `3rdparty/vmp-lazy-unpack/catalog`） | `unpack.vmp_unavailable` |
| `pe_unpack_themida` | `bin/unthemidator.exe` 且其目录下有 `catalog.json`、`catalog_32.json` | `unpack.themida_unavailable` |
| `tvm_devirt` | `.venvs/tvm` 能 import `capstone`、`llvmlite` | TVM stage 记 NOT_RUN |
| `android` | `bin/rust_ASC.exe` | `apk.unavailable` |
| `yara` | Python 包 `yara-x` | `xa doctor` required 检查失败；编译阶段报 `yara_x missing` |

required：`fast-decomp`、`xa-emu`、`yara-x`、Python 依赖（`lief`、`capstone`、`mcp`、`yara_x`、`unicorn`）。optional：`rust_ASC`、`vmp-unpack`、`unthemidator`、`tvm-python`；`xa doctor --strict` 时 optional 缺失也退出 1。

## 1. fast-decomp

- 构建：`cargo build --release -p fd-cli`（`3rdparty/fast-decomp/rust-toolchain.toml` 激活 1.100.0），产物复制为 `bin/fast-decomp.exe`；探测命令 `--version`。
- 关键参数：`project init <binary> --dir <dir>`；`serve <binary> --project <dir> [--jobs N]`，stdin/stdout 一行一个 JSON 请求，`token` 是项目变更计数。
- 坑：
  - 只支持 x86-64 PE/ELF；PE32 由 Ghidra 后端处理（见 1.1），其它架构（ARM64 等）在 `decompile:open` 前报 `native.arch`，交由外部原生工具链。
  - `decompile` 文本可能超过 60,000 字节，用 `max_bytes`/`offset` 翻页；`truncated` 时看 `next_offset`。
  - `likely`、`__unknown`、`goto` 是正常输出，不是错误。
  - 大程序冷启动可达 20s+；MCP 里会话按 workspace 缓存，空闲 30 分钟后关闭，脱壳成功后旧会话失效。
  - stdout 是协议，日志只收 stderr；项目目录用 `--dir` 指到 `artifacts/decompile/<binary>.fdproj`，已存在时不重复 `project init`。
- 入口：`xa fd`（CLI 每次开关会话）、`xa_fd`（MCP 常驻会话）；`xa yara suggest` 需要 opcode 候选时会临时开会话取函数表。

## 1.1 Ghidra（PE32 后端）

- 使用：triage 为 PE32（`format=PE`、`arch=x86`）时 `xa fd` 自动分派；一次 `analyzeHeadless` 完成导入 + 分析 + 并行反编译，写 `artifacts/decompile/inventory.json`（带 `backend/threads/workers/elapsed_ms`）。项目缓存在 `artifacts/decompile/<binary>.ghidra/`，第二次起走 `-process -noanalysis`。
- 安装发现：`XA_GHIDRA` → `GHIDRA_HOME` → `GHIDRA_INSTALL_DIR` → `config/xenoanalyzer.toml` 的 `ghidra=` → 本包 `tools/ghidra/`。环境变量命中时直接用系统安装，不下载。
- `uvx` 环境执行 `xa install ghidra` 可预下载固定 release（`ghidra_12.1.2_PUBLIC_20260605.zip`，sha256 固定）到 `$XA_HOME/tools/ghidra`，并用 `xa install ghidra --check` 查看；无安装时，首次 PE32 反编译仍会自动下载。校验 sha256 后解包并去掉顶层目录。
- 依赖 JDK 21+（`application.java.min=21`）：首次 PE32 反编译优先用 `JAVA_HOME/bin/java` 或 PATH 中的 `java`（主版本 ≥21），都没有时自动下载 Temurin 21 到 `$XA_HOME/tools/jdk`。显式 `xa install ghidra` 无论系统是否已有 JDK，都会把 Temurin 21 安装到该目录；运行时仍优先用系统 JDK 21+，没有才用本地 Temurin。选中的 JDK 通过 `JAVA_HOME` 和 PATH 首位注入 headless 进程。下载失败（离线）或非 Windows 时报 `native.ghidra_java`（NOT_RUN）。`xa doctor` 的 `ghidra` 条目给出 `version`、`path` 与来源；缺 JDK 时 detail 提示首次运行会下载。
- `XaDecompileParallel.java` 随 wheel 安装到 `share/xenoanalyzer/scripts/ghidra/`；源码仓库优先用 `scripts/ghidra/`。脚本编译缓存按 JDK 大版本分目录：包级 `$XA_HOME/tools/ghidra-scripts/jdk<major>/`，每个 JDK 只编译一次且跨 workspace 复用。Ghidra 的 class 缓存按源目录哈希、不分 JDK，跨 JDK 复用会触发 `UnsupportedClassVersionError`；源文件内容未变时不重写，保留 mtime 以命中缓存。
- 并行：`xa fd open --jobs N` 设 `ParallelDecompiler` 共享池上限；`info.workers` 是实际参与的函数级线程数，`info.elapsed_ms` 只统计反编译阶段（不含导入与分析）。
- 限制：只答 `info/functions/decompile`；`disasm/xrefs/strings/annotate` 等返回 `ghidra.op`。

## 2. rust_ASC

- 构建：`git submodule update --init --recursive`（`radguard` 钉住提交）→ `cargo build --release` → `bin/rust_ASC.exe`；探测命令 `--help`，取首行做版本。
- 关键参数：`listclass|liststring|listmethod|getclass|getmanifest|findrefs|export <args>`，`--thread N` 必须紧跟子命令。
- 坑：
  - `getclass -o <file>` 会同时把源码打印到 stdout；适配器忽略 stdout、从文件读。
  - `findrefs string` 是大小写敏感的字节子串匹配（`memchr`，不是正则）；`findrefs type` 也按子串匹配 type descriptor，习惯上写完整 descriptor（`Lcom/a/B;`）；`findrefs extends/impl` 是精确 descriptor 相等；`--prefix`（`listclass`/`export`）是字面前缀；`findrefs method/field` 只报引用点，`getclass` 才是定义。
  - `findrefs type` 只覆盖 const-class、check-cast、instance-of、new-instance、new-array、filled-new-array 的类型操作数，不是类定义搜索。
  - R8/D8 常量内联会让字段/常量引用 0 命中；改查调用方法体的反编译源码，不要据此判定“未使用”。
  - 只读 DEX/APK，不解析 ELF、resources、assets；native `.so` 交接。
  - `export` 只接受 `<apk> <output_dir>`，没有过滤参数；带过滤时 XenoAnalyzer 复用 `listclass --prefix` + `getclass` 循环写到目标目录。
  - `radguard` 子模块缺失时 `features.android=false`，APK stage 记 NOT_RUN。

## 3. vmp-unpack

- 构建：脚本把 `3rdparty/vmp-lazy-unpack` 复制到 `build/vmp-lazy-unpack`，把 `project_root()` 改成 `<exe>/vmp-unpack` 后执行 `cargo build --release`，依赖 git 版 `x86rc-emu`（`Cargo.lock` 钉住 `d9f9995`）；catalog 复制到 `bin/vmp-unpack/catalog/`。这样二进制可以随 `xa install tools` 搬走，不再依赖编译期源码路径。
- 关键参数：`vmp-unpack <sample> <out> [--32bit] [--verbose]`；适配器在 PE32 时自动加 `--32bit`，`xa unpack --trace` 时加 `--verbose`，cwd 设为 `artifacts/unpack/vmp`。
- 坑：
  - 没有 `--help`/`--version`：`--help` 会被判为未知参数；`xa doctor` 只检查“文件存在且可执行”，版本记 `unknown`，不要跑 `--help` 探活。
  - `--verbose` 才会写 `scratch/trace_<millis>/`，落点由 cwd 决定。
  - 元数据固定写在 `<out>.imports.json`，顶层是 `{image_base, imports: {module: [{symbol, iat_rva, iat_va, runtime_address}]}}`；只有模块/条目统计，没有 unresolved 字段。
  - 导入模块解析只查“输入文件旁边的同名 DLL”，catalog 是快照：遇到 `module missing from catalog <dll>` 时 wrapper 把样本复制到 `artifacts/unpack/vmp/input/`，把该 DLL 从样本目录或 `System32` 放到同级后重试（≤8 个）。实测 `WINSPOOL.DRV` 不在 catalog，补上后 5s 完成 26.1 MB dump；DLL 只用于导出元数据，不执行任何代码。
  - 不 devirtualize；wrapper/encoded import 的线索在 dump 的 `.idata`/`.devirt` 节与反编译阶段。
  - `.fptable` 是 UCRT 的函数指针缓存节（Windows SDK 10.0.26100 起），**不是**保护器特征，不要加进 protector 规则；常见打包布局是原始节 `raw_size==0` + 匿名可执行节 + 入口落在匿名节（triage 记为 `generic-packer`，route 为 `unsupported`，不指家族）；入口所在节为匿名高熵节时 YARA 仅追加 `vmp`（medium）疑点，仍不改路由。
  - `vmp-unpack` 的成功判据是模拟执行进入被写过的 packed range（`EmulationReachedUnpackedEntry`），没有 VMProtect 签名检查，版本一律 `unknown`；dump 通过只表示“认领成功”。真正入口看 `--trace` 的 `trace_*/events.jsonl`，wrapper 写进 `summary.oep` 与 stage summary（`OEP 0x… (from trace)`）；dump 的 `AddressOfEntryPoint` 仍是壳 stub。
  - catalog 查找的是 exe 同级的 `vmp-unpack/catalog/`（`project_root()` 指向 `<exe>/vmp-unpack`），因此 `xa install tools` 必须把 `vmp-unpack/` 目录一起复制。

## 4. unthemidator

- 构建：`cmake -S 3rdparty/unthemidator -B 3rdparty/unthemidator/build -DCMAKE_BUILD_TYPE=Release` → `cmake --build ... --config Release`；把 exe 与 `static/*.json` 复制到 `bin/`。
- 关键参数：`unthemidator <sample> --out-file <out> --imports-file <json> --vms-file <json> [--license-file <f>] [--vm-depth N] [--no-loader] [--no-imp] [--no-startup]`。
- 坑：
  - `catalog.json`/`catalog_32.json` 与 `modules/` 相对 **CWD** 打开；适配器把 cwd 设为 exe 所在目录（`bin/`），不依赖 exe 路径。
  - 输入 `.sys` 才按内核驱动解析；其它扩展名按用户态处理。
  - WinLicense 需要 `--license-file`；没有 license 时失败是预期，不要重试。
  - `--vm-depth` 默认 0；只脱壳时不要开深 VM 探索。
  - 版本从 stdout 的 `Detected Themida version:` 解析；`imports.json`、`vms.json` 都是 JSON 数组（可为空）。
  - `vms.json` 是 VM 入口清单，不是还原后的代码；不 devirtualize。

## 5. tvm-recover

- 构建：源码仓库执行 `uv venv --python 3.13 .venvs/tvm`，再 `uv pip install -r 3rdparty/tvm-recover/requirements.txt llvmlite==0.50.0 z3-solver`；`uvx` 安装时 `xa install tools` 会把 bundle 里的 `tvm-recover/` 复制到 `$XA_HOME/3rdparty/tvm-recover`，并用同样命令创建 `$XA_HOME/.venvs/tvm`。`uv` 不在 PATH 时报 `install.tvm`，Python 3.13 由 `uv` 按需下载。
- 运行方式：`tools/tvm_bridge.py` 在 tvm venv 里执行，`PYTHONPATH` 前置 `<tvm_root>/engine`，cwd 为 `engine/`；命令 `scan <module>`、`devirt <module> --out DIR [--root 0x..] [--steps N] [--blocks N]`、`info <module>`，stdout 只输出一个 JSON。
- 坑：
  - 必须 Python 3.13；缺 venv 报 `tvm.python`。
  - `scan` 在没有 `.tvm0` 时返回 `tvm0:null, roots:[]`，不是错误；只有存在 `.tvm0` 才调用 `module_roots`。
  - `devirt` 需要 `.tvm0`，否则 `devirt.no_tvm0`；每条 listing 写 `0x<root>.txt` 与 `0x<root>.guest-state.json`。
  - `TVM_STEPS`/`TVM_BLOCKS` 只在显式 `--steps`/`--blocks` 时设置；默认沿用上游预算（1,500,000 步、512 块），不要自行压低。
  - `truncated` 的 listing 是下界，不是完整函数。
  - `write-devirt.ps1` 需要 MSVC 的 `link.exe` 且必须排在 Git 的 `link.exe` 之前；适配器用 `vswhere` 定位并验证路径含 `Microsoft Visual Studio`，失败报 `tvm.msvc`。
  - `miniload`/`diff_payload` 会运行打补丁的镜像，只能通过 `--allow-host-exec`（或 `XA_ALLOW_HOST_EXEC=1`）触发。

## 6. x86rc-emu

- 被 `vmp-unpack` 与 `tools/xa-emu` 共用；`tools/xa-emu/Cargo.toml` 用 `[patch]` 统一到 `3rdparty/x86rc-emu` 本地路径，`cargo tree` 只允许一个来源（脚本会校验）。
- 能力边界：只支持整数指令；SSE/x87/AVX 触发 `unsupported`；中断/异常转 hook；没有系统/API 语义。
- 接口：`Engine::emu_start(begin, until, timeout, count)`、`set_exits`；instrumented 路径达到 count 时返回 `StopReason::Requested`，由 `xa-emu` 规范化为 `limit`。

## 7. yara-x

- 依赖：Python 包 `yara-x==1.23.0`（`pyproject.toml` 固定）；探测用 `importlib.metadata.version("yara-x")` + `yara_x.Compiler()`，模块本身没有 `__version__`。
- 关键入口：`Compiler.add_source(text)` + `build()`；`Scanner(rules).scan_file(path)`。
- 坑：
  - 规则源必须 ASCII；中文注释/描述会导致编译失败，`description` 也只写 ASCII。
  - `add_source` 自己会抛 `CompileError`，异常与 `errors()`/`warnings()` 都要处理；错误统一成 `{title,text,line,column,code}`。
  - 单文件超过 1GB 直接跳过，记录在 scan 结果的 `skipped` 里。
  - 不扫原始 APK 判内容；扫提取后的 `classes*.dex`/`.so`。
  - YARA-X 与旧 YARA 语法有差异；`rules/protectors.yara` 用 `pe`/`math` 模块做结构校验（section 名、entry point、熵），生成模板仍只用保守语法（字符串、hex、`uint16/uint32`、`of them`）。
- 门禁：`yara.features`（draft 至少有 1 条规则且编译通过；没有独特候选时为空 draft → `partial`）、`yara.compile`、`yara.validate`（命中目标 + baseline 0 命中）。APK 工作区用 DEX 守卫，目标为提取的 `classes*.dex`。

## 8. 模拟（xa-emu / unicorn）

- 双后端：`xa-emu`（Rust/x86rc-emu，x86-64，整数指令）与 `unicorn`（Python 绑定，x86 32/64，支持 SSE 等）。`xa emu --engine auto|xa-emu|unicorn`：PE32、`--bits 32`、以及 xa-emu 报 `unsupported`/不可用时走 unicorn；其余走 xa-emu。强制 xa-emu 不回退，且 `--bits 32` 直接报 `emu.arch`；stage 的 `data.engine`/`data.fallback_from` 记录实际后端与回退来源。
- 以下 xa-emu 细节仍适用于默认后端。unicorn 的 PE 映射在 preferred image base，**已知导入**写合成 stub（`xor eax,eax` + `ret`/`ret imm16`），**未知导入**写哨兵并由 code hook 在调用点推断后直接返回调用者（不执行哨兵）：PE32 常见 stdcall API 按内置参数表清栈；**未列入参数表的 PE32 导入按调用点动态推断**，不再直接停下。推断在每次调用时进行：
  - 调用点之后同一基本块内的显式清栈（`add esp, imm`、`lea esp, [esp+imm]`、`pop reg`）视为调用方清栈，按 `ret 0` 效果返回；`pop ebx/esi/edi/ebp` 与 `popad/popal` 一律视为寄存器/帧恢复；`pop eax/ecx/edx` 若在调用前有同寄存器 `push` 也视为保存/恢复，其余才计入清栈；
  - 调用前连续 `push` 中与调用后 `pop` 配对的寄存器同样从 `argc` 中扣除；
  - 否则从执行历史看调用前的栈准备：连续 `push`（按实际 ESP 变化累计）、`sub esp, imm`、以及 `[esp+disp]` 实参槽的最大偏移，得到 `argc`，按 `ret argc*4` 效果清栈；
  - 两侧都拿到时用字节数交叉校验；不一致记 `confidence=medium`。
  每个不同的 `(name, argc, source)` 记录一次，写进 `result.inferred_imports` 与 stage `data.inferred_imports`（`name/argc/cleanup/source/stack_source/confidence/caller_cleanup/stack_argc/saved_regs/esp_*`），`source` 取 `pushes`/`esp_slots`/`sub_esp`/`caller_cleanup`/`caller_frame`/`none`，`stack_source` 记录调用前栈准备的来源，`saved_regs` 记录被配对为保存寄存器的名字。只有返回地址不可读、调用点不是 `call`（如 tail-call `jmp [IAT]`）时才以 `stop_reason=import`、`emu.import_unknown` 停下。x64 导入由调用方清栈。不处理重定位/TLS；32 位参数按 cdecl 压栈，64 位与 xa-emu 相同；32 位 trace 用 `eip` 字段，64 位用 `rip`。
  - 限制：清栈发生在更远的块、`sub esp`/`[esp+disp]` 同时用于局部变量、`push`/`pop` 配对误判（同一寄存器既当实参又当保存值）、或混淆调用点时，推断可能偏差；以 `source`/`confidence` 和最终 `exit`/ESP 行为为准。
- 构建：`cargo build --release`（`tools/xa-emu`）；`pe` 是默认 feature 并依赖 `vmp-unpack`，构建失败时回退 `cargo build --release --no-default-features`（code-only，`features.emu_pe=false`）。
- 命令面：`xa-emu run --image <pe> [...]`、`xa-emu run --code <bin> --base <addr> [...]`、`xa-emu --version`、`xa-emu --capabilities [--json]`（输出 `{"code":true,"pe":<bool>}`）。
- 选项：`--start/--until/--arg/--reg NAME=VALUE/--stack/--max-steps/--timeout-ms/--trace FILE/--dump FILE/--watch-writes/--watch-regs NAME,.../--reads FILE/--writes FILE/--json`；默认 1,000,000 步、10s、trace 上限 2,000,000 条、写记录 100,000 条、栈 dump 上限 1MB、最多 16 个 `--arg`。
- `--watch-regs r9,r10`：每条 trace 记录带上这些寄存器在该指令执行前的值（`{"seq","rip","len","bytes","regs":{...}}`）；名字来自 `BIT64.gpr`（16 个通用寄存器 + `rip`），额外支持 `eflags`/`rflags`（`Register::Eflags`，CF=bit0、ZF=bit6、SF=bit7、OF=bit11）。不带该参数时 trace 保持旧形状（不写 `regs` 字段）。用于定位 VM 解释器的 IP/SP/密钥寄存器，例如 `xa emu run --ws <ws> --mode pe --start <OEP> --watch-regs r9,r10 --json` 后按 `jmp rsi` 的下一跳取出 `regs.r9`，即 VM 字节码指针。
- `--reads FILE` / `--writes FILE`：把每次内存读/写落成 JSONL（`{"seq","address","size","value"}`，读的 `value` 是实际读出的字节（hex、空格分隔），`size` 是访问宽度、`len` 是 `value` 里实际捕获的字节数（≤ 64；两者不等即发生截断），写的 `value` 是整数；引擎对 Read 回调传的 `value` 恒为 0，故读值在 hook 内用 `mem_read` 取），读上限 2,000,000 条、写上限 100,000 条，超过静默截断；`--writes` 等价于 `--watch-writes` 并落盘。`r9`(=VM ip) 窗口内的读记录给出每条 VM 指令读取的记录字节，`r9` 到下一次分派的增量即指令长度。
- PE 模式（`xa emu --mode pe` / `xa-emu run --image`）：起始默认 `env.entry`，`--start` 小于 image_base 时按 RVA（`image_base + value`）处理；前 4 个 `--arg` 写 `Rcx/Rdx/R8/R9`，第 5+ 个写 `rsp+0x28+8*i`；`--reg` 在参数之后写入，可覆盖参数寄存器；PE32 由 unicorn 后端处理，非 x86 返回 `emu.arch`，`.sys` 返回 `emu.kernel_unsupported`；imports 映射到合成 stub，不是真实 WinAPI。
- code 模式（`xa emu --mode code` / `xa-emu run --code --base`）：`--bits` 默认 64；32 位由 unicorn 后端处理。栈基址 `0x5000_0000`，`rsp` 取栈顶下方 0x1000，`[rsp]` 写 sentinel；只接受 `--reg`，`--arg` 报用法错误。
- `stop_reason`：

| 取值 | 含义 | 退出码 | `emu:run` 门禁 |
| --- | --- | --- | --- |
| `exit` | 命中 sentinel/`--until` | 0 | `pass` |
| `halted` | 引擎停机 | 1 | `partial`（not_run） |
| `timeout` | 超时 | 1 | `partial`（not_run） |
| `limit` | 达到步数上限（含 `Requested`→count 规范化） | 1 | `partial`（not_run） |
| `requested` | 显式停止 | 1 | `partial`（not_run） |
| `unsupported` | 非整数指令（SSE/x87/AVX） | 3 | `fail` |
| `invalid` | 非法指令（如 `ud2`） | 3 | `fail` |
| `import` | 无法读取返回地址/调用点，导入清栈推不出来 | 3（仅 unicorn） | `fail` |
| `syscall`/`interrupt` | 执行到系统调用/中断 | 1 | `fail` |
| `error` | 其它错误（导入缺失、PE 不可用等） | 1；`emu.arch`/`emu.kernel_unsupported`/`emu.io`/`emu.parse` 为 2 | `fail` |

- unicorn 后端使用同一组 `stop_reason` 与退出码：`exit` 0，`invalid`/`unsupported`/`import` 3，其余 1；SSE/x87/AVX 通常可执行，不再触发 `unsupported`。PE 位数与 `--bits` 冲突报 `emu.arch`（not_run）。

包装层：`xa emu run` 记录 `emu:run`，gate 为 `emu.run`；`xa emu diff` 同样记录在 `emu:run` 下，gate 为 `emu.diff`，只有两边都 `exit` 才可能 `matches`，`--compare-stack` 时才比较栈 dump 哈希。CLI 退出码：`exit` → 0；`invalid`/`unsupported`/`import` → 3；其它失败 → 1。`diff` 的任一侧硬失败（`invalid`/`unsupported`/`syscall`/`interrupt`/`error`/`import`）记 `failed`，只有 `limit`/`timeout` 这类提前停止才记 `partial`。MCP 的 `xa_emu` 先按 `engine`/`mode` 检查后端（`auto` 下 PE 有 xa-emu 或 unicorn 即放行）；产物在 `artifacts/emu/<run-id>/{result.json,trace.jsonl,memory.bin}`，请求时另加 `reads.jsonl` / `writes.jsonl`。

## 9. 环境变量与样本门控

| 变量 | 作用 |
| --- | --- |
| `XA_HOME` | 数据根目录（源码仓库根；uvx 安装默认 `~/.xenoanalyzer`） |
| `XA_WORKSPACES` | workspace 根目录 |
| `XA_FASTDECOMP` / `XA_RUST_ASC` / `XA_VMP_UNPACK` / `XA_UNTHEMIDATOR` / `XA_EMU` | 覆盖对应工具路径 |
| `XA_GHIDRA` / `GHIDRA_HOME` / `GHIDRA_INSTALL_DIR` | Ghidra 安装目录；都未设置时 `xa install ghidra` 或首次 PE32 反编译下载到 `$XA_HOME/tools/ghidra`。无 JDK 21+ 时同样下载 Temurin 21 到 `$XA_HOME/tools/jdk` |
| `XA_TVM_ROOT` / `XA_TVM_PYTHON` / `TVM_MSVC_BIN` | tvm 仓库、Python 3.13 解释器、MSVC bin |
| `XA_TIMEOUT_SEC` / `XA_UNPACK_TIMEOUT_SEC` / `XA_DEVIRT_VERIFY_TIMEOUT_SEC` | 默认 300 / 900 / 1800 秒 |
| `XA_ALLOW_HOST_EXEC=1` | 等价 `--allow-host-exec`，允许 `devirt:verify` 运行补丁镜像 |
| `XA_SAMPLE_VMP` / `XA_SAMPLE_THEMIDA` / `XA_SAMPLE_TVM` / `XA_SAMPLE_APK` | 集成测试样本门控，缺失时 `SKIPPED ... NOT_RUN (...)` |
| `XA_SAMPLE_APK_PREFIX` | APK 集成测试里选包名的前缀 |
| `XA_VERIFY_WRITE=1` | 只有它与 `XA_ALLOW_HOST_EXEC=1` 同时存在，TVM 差分测试才运行 |

样本门控是 NOT_RUN 的来源，不是 PASS 的来源：没有真实样本、对应工具或授权时，测试跳过、stage 记 `not_run`，报告不得写成已验证。
