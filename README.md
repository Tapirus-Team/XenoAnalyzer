<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="XenoAnalyzer logo" width="420">
  </picture>
</p>

# XenoAnalyzer

<p align="center"><strong>English</strong> &nbsp;·&nbsp; <a href="#简体中文">简体中文</a></p>

## English

XenoAnalyzer is one toolflow for reverse engineering: triage → packer/protector identification → emulation-based unpacking → decompilation / devirtualization → strings and feature extraction → YARA validation → evidence-backed report.

- **Inputs:** x86 / x86-64 PE, ELF, and Android APK (DEX).
- **Single source of truth:** every stage appends to `manifest.json` in a per-sample workspace. Artifacts are recorded by relative path + SHA-256, and the report cites only registered evidence (`E-xxx`).
- **No false passes:** a missing tool, a missing gated sample, or unauthorized host execution is recorded as `NOT_RUN`, never as `PASS`.

> Analyze only samples you own or are explicitly authorized to analyze. This project claims no bypass capability against commercial protections and makes no statement about their strength.

## Pipeline

```mermaid
flowchart LR
  S[sample] --> I[init]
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
  Y --> RP[report + E-xxx evidence table]
```

## Capabilities

`uv run xa doctor --json` reports required tools and per-feature availability; `--strict` also fails when optional tools are missing.

| Feature | Backend | If missing |
|---|---|---|
| `native_decompile` | `bin/fast-decomp.exe` | native stages record `NOT_RUN` |
| `emu_pe` | `bin/xa-emu.exe` + catalog | xa-emu PE emulation unavailable (code mode still works); PE32 and unsupported cases fall back to unicorn |
| `emu_unicorn` | `unicorn` Python binding | PE32, `--bits 32`, and unsupported fallbacks record `NOT_RUN` |
| `pe_unpack_vmp` | `bin/vmp-unpack.exe` + `3rdparty/vmp-lazy-unpack/catalog/{catalog.json,ntdll.dll}` | VMP stage records `NOT_RUN` |
| `pe_unpack_themida` | `bin/unthemidator.exe` + `catalog.json` / `catalog_32.json` next to it | Themida stage records `NOT_RUN` |
| `tvm_devirt` | `.venvs/tvm` (Python 3.13) | TVM stage records `NOT_RUN` |
| `android` | `bin/rust_ASC.exe` | APK stage records `NOT_RUN` |
| `yara` | `yara-x` Python binding | YARA stage records `NOT_RUN` |

## Requirements

- Windows x64 only for now; macOS/Linux are not supported yet. Python 3.12+ and `uv`; the build scripts are Python, but the native toolchain still needs MSVC.
- Rust toolchain and CMake/MSVC to build the vendored binaries (`scripts/build_tools.py`).
- Git submodules: the APK backend pins `radguard` under `3rdparty/rust_ASC`.
- JDK 21+ for the Ghidra PE32 backend. When no suitable JDK is found, the first PE32 decompile downloads Temurin 21 into `tools/jdk/`.

## Install

```powershell
git submodule update --init --recursive   # radguard; without it the APK feature is NOT_RUN
python scripts/bootstrap.py
uv run xa doctor --json
```

`bootstrap.py` creates `.venv`, installs this package, builds missing 3rdparty tools, and copies them to `bin/`. `xa doctor --json` is the source of truth for what can actually run.

### Install with uvx

Run the CLI without a checkout:

```powershell
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa --version
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa doctor
```

For a persistent installation (required before `xa install mcp` records the interpreter), use:

```powershell
uv tool install git+https://github.com/Tapirus-Team/XenoAnalyzer
xa install mcp
```

`uvx` installs the Python CLI, bundled skills, and protector rules; the native toolchain and TVM runtime are not in the wheel. Install the pinned Windows x64 bundle into the uvx data root:

```powershell
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install ghidra
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools --check
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install ghidra --check
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa doctor --json
```

The tools installer downloads the bundle from this repository, verifies its pinned SHA-256, and copies the binaries and catalogs into `~/.xenoanalyzer/bin`. The same bundle carries the `tvm-recover` source; the installer copies it to `~/.xenoanalyzer/3rdparty/tvm-recover` and uses `uv` to create `~/.xenoanalyzer/.venvs/tvm` with Python 3.13, capstone, llvmlite, and z3-solver. `xa install ghidra` downloads the pinned Ghidra 12.1.2 and Temurin 21 releases into `~/.xenoanalyzer/tools/ghidra` and `~/.xenoanalyzer/tools/jdk` (the explicit install fetches Temurin even when a system JDK exists; at runtime a system JDK 21+ is preferred). If skipped, the first PE32 decompilation downloads them automatically. No checkout is required. For an offline install, build the tools with `python scripts/bootstrap.py` and pass `--from <checkout>`; for a mirror, pass `--url <zip> --sha256 <digest>`. Installed tools and workspaces live under `~/.xenoanalyzer` by default; `XA_HOME` overrides it. Missing tools are reported by `xa doctor` and analysis stages record `NOT_RUN`. The PyPI distribution is `xenoanalyzer`; use `uvx --from xenoanalyzer xa` (or `uvx xenoanalyzer`) after release.

## Commands

| Command | Purpose |
|---|---|
| `xa init <sample> --json` | create a workspace and a read-only sample copy |
| `xa triage --ws <ws> --json` | format / arch / protection candidates / recommended route |
| `xa route --ws <ws> --json` | next actions with reasons |
| `xa status --ws <ws> --json` | latest status and verification gate per stage |
| `xa fd open\|info\|functions\|decompile\|xrefs\|annotate\|changes_since` | native decompilation session |
| `xa unpack --ws <ws> --tool vmp\|themida` | emulation-based unpacking |
| `xa devirt scan\|run\|verify` | Tencent VM `.tvm0` devirtualization |
| `xa apk recon\|extract\|listclass\|getclass\|findrefs\|decompile\|export` | APK / DEX analysis |
| `xa emu run\|diff` | bounded x86-64 emulation |
| `xa yara suggest\|compile\|scan\|validate` | feature extraction and rule validation |
| `xa strings --ws <ws> --json` | ASCII / UTF-16 strings |
| `xa report --ws <ws>` | render `reports/report.md` with the `E-xxx` evidence table |
| `xa pipeline <sample> --profile auto\|native\|vmp\|themida\|tvm\|apk --json` | run the whole chain |

`pipeline` returns `stopped_at`. `wrong_profile` and `needs_human` are normal stops (exit code 0); only a required stage that actually ran and failed exits 1.

## Workflows

| Scenario | Command sequence |
|---|---|
| Native x86-64 PE/ELF | `xa init` → `xa triage` → `xa fd open` → `xa fd decompile --param address=0x...` → `xa strings` → `xa yara suggest/compile/validate` → `xa report` |
| VMProtect | `xa triage` → `xa unpack --tool vmp [--trace]` → `xa status` → `xa fd ...` → `xa yara ...` → `xa report` |
| Themida / WinLicense | `xa triage` → `xa unpack --tool themida [--license-file <f>]` → inspect `vms.json` → `xa fd ...` → `xa report` |
| TVM `.tvm0` | `xa devirt scan` → `xa devirt run --root 0x...` → check `truncated` / `unresolved` → optional `xa devirt verify --allow-host-exec` |
| APK | `xa apk recon` → `xa apk extract` → `xa apk decompile --prefix ...` → `xa yara ...` on the extracted `classes*.dex` |

Path resolution order is environment variable > `config/xenoanalyzer.toml` > auto-discovery > built-in default; start from `config/xenoanalyzer.example.toml`.

| Variable | Effect |
|---|---|
| `XA_HOME` | data root (checkout root; installed default: `~/.xenoanalyzer`) |
| `XA_WORKSPACES` | workspace root |
| `XA_FASTDECOMP` / `XA_RUST_ASC` / `XA_VMP_UNPACK` / `XA_UNTHEMIDATOR` / `XA_EMU` | override the corresponding tool path |
| `XA_ALLOW_HOST_EXEC=1` | equivalent to `--allow-host-exec` (runs patched images in `devirt verify`) |
| `XA_SAMPLE_VMP` / `XA_SAMPLE_THEMIDA` / `XA_SAMPLE_TVM` / `XA_SAMPLE_APK` | sample gating for integration tests; missing means `SKIPPED ... NOT_RUN` |

## MCP server

```powershell
uv run xa install mcp --dry-run   # preview the merge
uv run xa install mcp             # write ~/.omp/agent/mcp.json
```

The entry written by the installer:

```json
{"type": "stdio",
 "command": "<python>",
 "args": ["-m", "xenoanalyzer.mcp_server"],
 "env": {"XA_HOME": "<repo>"},
 "timeout": 600000}
```

The installer backs up the existing `mcp.json` as `mcp.json.bak-<timestamp>` and leaves other servers untouched. It does not delete standalone `fast-decomp` / `rust_ASC` entries, but XenoAnalyzer already proxies those capabilities, so mounting both duplicates tools.

`uvx` runs from an ephemeral environment. Install persistently with `uv tool install git+https://github.com/Tapirus-Team/XenoAnalyzer` before `xa install mcp`, or pass `--python <interpreter>` to use an existing environment.

17 tools: `xa_doctor`, `xa_init`, `xa_status`, `xa_triage`, `xa_route`, `xa_strings`, `xa_unpack`, `xa_devirt`, `xa_emu`, `xa_fd`, `xa_apk`, `xa_yara_suggest`, `xa_yara_compile`, `xa_yara_scan`, `xa_yara_validate`, `xa_report`, `xa_pipeline`.

## Skills

```powershell
uv run xa install skills --check
uv run xa install skills
```

The installer copies `skills/xenoanalyzer*`; it removes legacy top-level `xanalyzer` / `xenoanalyzer-*` skills and leaves other skills untouched.

One entry skill plus ten on-demand references (`skills/README.md`): `xenoanalyzer` is the only entry point; stage details live in `skills/xenoanalyzer/references/` and are loaded according to `stopped_at` / route.

## Safety model

- **The original sample is not executed** on the regular path; analysis is static parsing, in-process emulation, and interpretation.
- The only exception: `xa devirt verify` runs **patched images** (`miniload` / `diff_payload`) and requires `--allow-host-exec` or `XA_ALLOW_HOST_EXEC=1`. Without it the stage records `NOT_RUN`.
- Samples are untrusted input: only a read-only copy enters the workspace, subprocesses receive argv arrays (no shell), and output paths must stay inside the workspace.
- Missing tools, missing samples, or denied gates produce `NOT_RUN`; they must never be reported as `PASS`.

## Repository layout

```text
src/xenoanalyzer/     CLI, MCP server, capability modules, tool adapters
tools/             xa-emu (Rust) and the first-party adapter scripts
3rdparty/          vendored upstream projects (read-only)
rules/             protector YARA rules
config/            config example
docs/              ARCHITECTURE.md, WORKFLOW.md, TOOLS.md
skills/            agent skill and references
scripts/           bootstrap.py, build_tools.py, check_env.py
tests/             unit tests and sample-gated integration tests
```

## Third-party libraries and tools

Vendored sources are kept unmodified under `3rdparty/` and built into `bin/` by `scripts/build_tools.py`.

### Vendored sources (`3rdparty/`)

| Directory | Upstream | Used for | License |
|---|---|---|---|
| `fast-decomp` | [DimitriFourny/fast-decomp](https://github.com/DimitriFourny/fast-decomp) | x86-64 PE/ELF decompiler (`bin/fast-decomp.exe`) | MIT |
| `rust_ASC` | [MG1937/rust_ASC](https://github.com/MG1937/rust_ASC) | stateless APK/DEX decompiler and xref search (`bin/rust_ASC.exe`) | Apache-2.0 |
| `rust_ASC/radguard` | [MG1937/radguard](https://github.com/MG1937/radguard) | APK-wide DEX pseudocode export | Apache-2.0 |
| `tvm-recover` | [NeuroSaki987/tvm-recover](https://github.com/NeuroSaki987/tvm-recover) | Tencent VM `.tvm0` devirtualizer (`.venvs/tvm`) | MIT |
| `unthemidator` | [x86rc/unthemidator](https://github.com/x86rc/unthemidator) | Themida / WinLicense unpacker (`bin/unthemidator.exe`) | not declared in the vendored tree |
| `vmp-lazy-unpack` | [x86rc/vmp-lazy-unpack](https://github.com/x86rc/vmp-lazy-unpack) | VMProtect 3.x emulation unpacker (`bin/vmp-unpack.exe`) | PolyForm Noncommercial 1.0.0 |
| `x86rc-emu` | [x86rc/x86rc-emu](https://github.com/x86rc/x86rc-emu) | x86 emulator shared by `vmp-unpack` and `xa-emu` | PolyForm Noncommercial 1.0.0 |
| `yara-x` | [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x) | YARA engine source (the Python binding is also a runtime dependency) | BSD-3-Clause |

### Python dependencies

| Package | Version | Used for | License |
|---|---|---|---|
| [`mcp`](https://github.com/modelcontextprotocol/python-sdk) | `>=1.28,<2` | MCP stdio server | MIT |
| [`yara-x`](https://pypi.org/project/yara-x/) | `1.23.0` | compile and scan YARA rules | BSD-3-Clause |
| [`lief`](https://github.com/lief-project/LIEF) | `>=0.17,<0.18` | PE/ELF/APK and dump parsing | Apache-2.0 |
| [`capstone`](https://github.com/capstone-engine/capstone) | `>=5.0,<6` | instruction decoding | BSD-3-Clause |
| [`unicorn`](https://github.com/unicorn-engine/unicorn) | `>=2.1,<3` | 32-bit and fallback emulation | GPL-2.0 |
| [`pytest`](https://github.com/pytest-dev/pytest) (dev) | `>=8` | tests | MIT |

### Auto-downloaded external components

| Component | Used for | License |
|---|---|---|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) 12.1.2 | PE32 decompilation backend (`native_decompile` for PE32) | Apache-2.0 |
| [Eclipse Temurin JDK 21](https://github.com/adoptium/temurin21-binaries) | JVM for the Ghidra backend when no JDK 21+ is installed | GPL-2.0 with Classpath Exception |

### Licensing notes

- `vmp-lazy-unpack` and `x86rc-emu` are **PolyForm Noncommercial 1.0.0**: noncommercial use only. Commercial use requires a separate license from the upstream author (see `COMMERCIAL.md` in each repository).
- `unthemidator` ships no license file in the vendored tree and its README states no terms. Treat it as all rights reserved until the author publishes a license.
- `unicorn` is GPL-2.0 upstream (`COPYING`); some PyPI metadata still declares BSD. Verify the upstream terms before redistributing binaries.
- This repository has no top-level `LICENSE` file yet. Add one before distributing XenoAnalyzer or its binaries.

## Acknowledgements

XenoAnalyzer is a thin orchestration layer over other people's work. The adapters in `src/xenoanalyzer/tools/` only build argv, run subprocesses, and normalize output; the analysis logic belongs to the upstream projects.

Thanks to:

- **DimitriFourny** for `fast-decomp`, whose whole-program x86-64 pseudocode makes the native path practical.
- **MG1937** for `rust_ASC` (the Rust implementation of `MG1937/ASC`) and `radguard`, which reimplements the DAD engine design from [Androguard](https://github.com/androguard/androguard) in Rust.
- **NeuroSaki987** for `tvm-recover` and its published Tencent VM research.
- **x86rc** for `unthemidator`, `vmp-lazy-unpack`, and `x86rc-emu`, which cover the Themida and VMProtect paths.
- **VirusTotal** for YARA-X, and the YARA community for the rule language and tooling.
- The **LIEF**, **Capstone**, **Unicorn**, **MCP Python SDK**, and **pytest** maintainers and contributors.
- **Roboto** (Apache-2.0) for the outlined wordmark glyphs.
- **NSA** for Ghidra and **Adoptium** for Temurin, both used by the PE32 backend.

Upstream disclaimers apply: these are research tools intended for authorized security research, interoperability analysis, and education. Use them only in environments and on samples you are authorized to analyze.

## Documentation

- [docs/WORKFLOW.md](docs/WORKFLOW.md) — per-route command sequences and gates.
- [docs/TOOLS.md](docs/TOOLS.md) — tool adaptation, quirks, environment variables.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — layers, workspace layout, evidence model, trust boundaries.
- [skills/README.md](skills/README.md) — agent skill entry and references.

## Status

`docs/`, `skills/`, and `tests/` track the implementation. Sample-gated integration tests read `XA_SAMPLE_VMP` / `XA_SAMPLE_THEMIDA` / `XA_SAMPLE_TVM` / `XA_SAMPLE_APK`; when a variable is missing the test reports `SKIPPED ... NOT_RUN` instead of fabricating a pass.

---

## 简体中文

<p align="center"><a href="#english">English</a> &nbsp;·&nbsp; <strong>简体中文</strong></p>

XenoAnalyzer 把逆向分析收敛成一条工具流：侦察 → 壳/保护识别 → 模拟执行脱壳 → 反编译/反虚拟化 → 字符串与特征提取 → YARA 校验 → 带证据的报告。

- **输入：** x86 / x86-64 PE、ELF、Android APK（DEX）。
- **唯一事实来源：** 每个 stage 追加到 workspace 内的 `manifest.json`；artifact 以「相对路径 + SHA-256」登记，报告只引用登记过的证据（`E-xxx`）。
- **不伪造通过：** 缺工具、缺门控样本、未授权 host execution 一律记 `NOT_RUN`，不得写成 `PASS`。

> 只分析你拥有或已获授权分析的样本。本项目不提供绕过商业保护的分发能力，也不对保护强度作任何承诺。

## 流水线

```mermaid
flowchart LR
  S[sample] --> I[init]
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

## 能力开关

`uv run xa doctor --json` 报告 required 工具与各 feature 的可用性；`--strict` 在 optional 工具缺失时也退出 1。

| feature | 依赖 | 缺失时 |
|---|---|---|
| `native_decompile` | `bin/fast-decomp.exe` | 原生 stage 记 `NOT_RUN` |
| `emu_pe` | `bin/xa-emu.exe` + catalog | xa-emu 的 PE 模拟不可用（code 模式仍可用）；PE32 与 unsupported 回退到 unicorn |
| `emu_unicorn` | `unicorn` Python 绑定 | PE32、`--bits 32` 与 unsupported 回退记 `NOT_RUN` |
| `pe_unpack_vmp` | `bin/vmp-unpack.exe` + `3rdparty/vmp-lazy-unpack/catalog/{catalog.json,ntdll.dll}` | VMP stage 记 `NOT_RUN` |
| `pe_unpack_themida` | `bin/unthemidator.exe` 且同目录有 `catalog.json` / `catalog_32.json` | Themida stage 记 `NOT_RUN` |
| `tvm_devirt` | `.venvs/tvm`（Python 3.13） | TVM stage 记 `NOT_RUN` |
| `android` | `bin/rust_ASC.exe` | APK stage 记 `NOT_RUN` |
| `yara` | `yara-x` Python 绑定 | YARA stage 记 `NOT_RUN` |

## 环境要求

- 目前仅支持 Windows x64；macOS/Linux 暂不支持。Python 3.12+ 与 `uv`；构建脚本为 Python，但 native 工具链仍需要 MSVC。
- Rust 工具链与 CMake/MSVC，用于构建 3rdparty 二进制（`scripts/build_tools.py`）。
- Git 子模块：APK 后端在 `3rdparty/rust_ASC` 下钉住 `radguard`。
- Ghidra PE32 后端需要 JDK 21+；没有合适 JDK 时，首次 PE32 反编译会自动下载 Temurin 21 到 `tools/jdk/`。

## 安装

```powershell
git submodule update --init --recursive   # radguard；缺失时 APK 能力为 NOT_RUN
python scripts/bootstrap.py
uv run xa doctor --json
```

`bootstrap.py` 创建 `.venv`、安装本包、构建缺失的 3rdparty 工具并复制到 `bin/`。能否真正跑起来以 `xa doctor --json` 为准。

### 用 uvx 安装

不克隆仓库直接运行：

```powershell
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa --version
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa doctor
```

需要持久安装（`xa install mcp` 要记录解释器路径）时：

```powershell
uv tool install git+https://github.com/Tapirus-Team/XenoAnalyzer
xa install mcp
```

`uvx` 安装 Python CLI、内置 skill 与 protector 规则，native 工具链与 TVM 运行时不在 wheel 里。安装仓库中固定的 Windows x64 bundle：

```powershell
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install ghidra
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install tools --check
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa install ghidra --check
uvx --from git+https://github.com/Tapirus-Team/XenoAnalyzer xa doctor --json
```

`xa install tools` 会从本仓库下载 bundle，校验固定的 SHA-256，再把二进制与 catalog 复制到 `~/.xenoanalyzer/bin`。同一 bundle 还带 `tvm-recover` 源码：安装器复制到 `~/.xenoanalyzer/3rdparty/tvm-recover`，并用 `uv` 创建 `~/.xenoanalyzer/.venvs/tvm`（Python 3.13 + capstone + llvmlite + z3-solver）。`xa install ghidra` 下载固定的 Ghidra 12.1.2 与 Temurin 21 到 `~/.xenoanalyzer/tools/ghidra` 与 `~/.xenoanalyzer/tools/jdk`（显式安装即使系统已有 JDK 也会下载 Temurin；运行时仍优先用系统 JDK 21+）；不预装时，第一次 PE32 反编译会自动下载。不需要源码 checkout。离线安装可先执行 `python scripts/bootstrap.py` 构建，再传 `--from <checkout>`；自定义镜像用 `--url <zip> --sha256 <digest>`。安装后的工具与 workspace 默认在 `~/.xenoanalyzer`，可用 `XA_HOME` 覆盖。缺失的工具由 `xa doctor` 报告，分析 stage 记 `NOT_RUN`。PyPI 分发包名是 `xenoanalyzer`；发布后用 `uvx --from xenoanalyzer xa`（或 `uvx xenoanalyzer`）。

## 常用命令

| 命令 | 作用 |
|---|---|
| `xa init <sample> --json` | 建 workspace 与只读样本副本 |
| `xa triage --ws <ws> --json` | 格式 / 架构 / 保护候选 / 推荐路由 |
| `xa route --ws <ws> --json` | 下一步动作与原因 |
| `xa status --ws <ws> --json` | 每个 stage 的最新状态与门禁 |
| `xa fd open\|info\|functions\|decompile\|xrefs\|annotate\|changes_since` | 原生反编译会话 |
| `xa unpack --ws <ws> --tool vmp\|themida` | 模拟执行脱壳 |
| `xa devirt scan\|run\|verify` | 腾讯 VM `.tvm0` 反虚拟化 |
| `xa apk recon\|extract\|listclass\|getclass\|findrefs\|decompile\|export` | APK / DEX 分析 |
| `xa emu run\|diff` | 有界 x86-64 模拟执行 |
| `xa yara suggest\|compile\|scan\|validate` | 特征提取与规则校验 |
| `xa strings --ws <ws> --json` | ASCII / UTF-16 字符串 |
| `xa report --ws <ws>` | 渲染 `reports/report.md`（含 `E-xxx` 证据表） |
| `xa pipeline <sample> --profile auto\|native\|vmp\|themida\|tvm\|apk --json` | 一次跑完整条链 |

`pipeline` 返回 `stopped_at`：`wrong_profile` / `needs_human` 是正常停点（退出码 0）；只有实际执行过的 required stage 失败才退出 1。

## 典型场景

| 场景 | 命令序列 |
|---|---|
| 原生 x86-64 PE/ELF | `xa init` → `xa triage` → `xa fd open` → `xa fd decompile --param address=0x...` → `xa strings` → `xa yara suggest/compile/validate` → `xa report` |
| VMProtect | `xa triage` → `xa unpack --tool vmp [--trace]` → `xa status` → `xa fd ...` → `xa yara ...` → `xa report` |
| Themida / WinLicense | `xa triage` → `xa unpack --tool themida [--license-file <f>]` → 读 `vms.json` → `xa fd ...` → `xa report` |
| TVM `.tvm0` | `xa devirt scan` → `xa devirt run --root 0x...` → 检查 `truncated` / `unresolved` → 可选 `xa devirt verify --allow-host-exec` |
| APK | `xa apk recon` → `xa apk extract` → `xa apk decompile --prefix ...` → 对提取出的 `classes*.dex` 跑 `xa yara ...` |

路径解析顺序：环境变量 > `config/xenoanalyzer.toml` > 自动发现 > 内置默认；可从 `config/xenoanalyzer.example.toml` 开始。

| 变量 | 作用 |
|---|---|
| `XA_HOME` | 数据根目录（源码仓库根；安装后默认 `~/.xenoanalyzer`） |
| `XA_WORKSPACES` | workspace 根目录 |
| `XA_FASTDECOMP` / `XA_RUST_ASC` / `XA_VMP_UNPACK` / `XA_UNTHEMIDATOR` / `XA_EMU` | 覆盖对应工具路径 |
| `XA_ALLOW_HOST_EXEC=1` | 等价 `--allow-host-exec`（`devirt verify` 运行补丁镜像） |
| `XA_SAMPLE_VMP` / `XA_SAMPLE_THEMIDA` / `XA_SAMPLE_TVM` / `XA_SAMPLE_APK` | 集成测试样本门控；缺失时 `SKIPPED ... NOT_RUN` |

## MCP 服务

```powershell
uv run xa install mcp --dry-run   # 先看合并结果
uv run xa install mcp             # 写 ~/.omp/agent/mcp.json
```

安装器写入的条目：

```json
{"type": "stdio",
 "command": "<python>",
 "args": ["-m", "xenoanalyzer.mcp_server"],
 "env": {"XA_HOME": "<repo>"},
 "timeout": 600000}
```

安装器会先备份 `mcp.json` 为 `mcp.json.bak-<timestamp>`，其它 server 原样保留。它不会删除独立的 `fast-decomp` / `rust_ASC` 条目，但 XenoAnalyzer 已代理同样能力，重复挂载会得到重复工具。

`uvx` 运行在临时环境里。执行 `xa install mcp` 前请先用 `uv tool install git+https://github.com/Tapirus-Team/XenoAnalyzer` 持久安装，或用 `--python <interpreter>` 指定已有解释器。

17 个工具：`xa_doctor`、`xa_init`、`xa_status`、`xa_triage`、`xa_route`、`xa_strings`、`xa_unpack`、`xa_devirt`、`xa_emu`、`xa_fd`、`xa_apk`、`xa_yara_suggest`、`xa_yara_compile`、`xa_yara_scan`、`xa_yara_validate`、`xa_report`、`xa_pipeline`。

## Skills

```powershell
uv run xa install skills --check
uv run xa install skills
```

安装器只复制 `skills/xenoanalyzer*`；它清理目标目录里旧的顶层 `xanalyzer` / `xenoanalyzer-*` skill，不动其它 skill。

一个入口 skill 加十份按需参考手册（`skills/README.md`）：`xenoanalyzer` 是唯一入口；阶段细节在 `skills/xenoanalyzer/references/`，由 `stopped_at` / 路由决定加载哪一份。

## 安全模型

- 常规路径**不执行原始样本**：静态解析 + 进程内模拟 + 解释执行。
- 唯一例外：`xa devirt verify` 会运行**打过补丁的镜像**（`miniload` / `diff_payload`），必须显式 `--allow-host-exec` 或 `XA_ALLOW_HOST_EXEC=1`；未授权时 stage 记 `NOT_RUN`。
- 样本视为不可信输入：只有只读副本进入 workspace，子进程使用 argv 数组（不经 shell），输出路径必须留在 workspace 内。
- 缺工具、缺样本、门禁未授权 → `NOT_RUN`，不得写成 `PASS`。

## 仓库布局

```text
src/xenoanalyzer/     CLI、MCP server、能力模块、工具适配器
tools/             xa-emu（Rust）与第一方适配脚本
3rdparty/          第三方上游源码（只读）
rules/             保护器 YARA 规则
config/            配置示例
docs/              ARCHITECTURE.md、WORKFLOW.md、TOOLS.md
skills/            agent skill 与参考手册
scripts/           bootstrap.py、build_tools.py、check_env.py
tests/             单元测试与样本门控集成测试
```

## 第三方库与工具索引

`3rdparty/` 下的源码保持上游原样，由 `scripts/build_tools.py` 构建到 `bin/`。

### 第三方源码（`3rdparty/`）

| 目录 | 上游 | 用途 | 许可证 |
|---|---|---|---|
| `fast-decomp` | [DimitriFourny/fast-decomp](https://github.com/DimitriFourny/fast-decomp) | x86-64 PE/ELF 反编译器（`bin/fast-decomp.exe`） | MIT |
| `rust_ASC` | [MG1937/rust_ASC](https://github.com/MG1937/rust_ASC) | 无状态 APK/DEX 反编译与交叉引用搜索（`bin/rust_ASC.exe`） | Apache-2.0 |
| `rust_ASC/radguard` | [MG1937/radguard](https://github.com/MG1937/radguard) | 全 APK DEX 伪代码导出 | Apache-2.0 |
| `tvm-recover` | [NeuroSaki987/tvm-recover](https://github.com/NeuroSaki987/tvm-recover) | 腾讯 VM `.tvm0` 反虚拟化（`.venvs/tvm`） | MIT |
| `unthemidator` | [x86rc/unthemidator](https://github.com/x86rc/unthemidator) | Themida / WinLicense 脱壳（`bin/unthemidator.exe`） | 仓库内未声明 |
| `vmp-lazy-unpack` | [x86rc/vmp-lazy-unpack](https://github.com/x86rc/vmp-lazy-unpack) | VMProtect 3.x 模拟脱壳（`bin/vmp-unpack.exe`） | PolyForm Noncommercial 1.0.0 |
| `x86rc-emu` | [x86rc/x86rc-emu](https://github.com/x86rc/x86rc-emu) | 被 `vmp-unpack` 与 `xa-emu` 共用的 x86 模拟器 | PolyForm Noncommercial 1.0.0 |
| `yara-x` | [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x) | YARA 引擎源码（Python 绑定同时是运行时依赖） | BSD-3-Clause |

### Python 依赖

| 包 | 版本 | 用途 | 许可证 |
|---|---|---|---|
| [`mcp`](https://github.com/modelcontextprotocol/python-sdk) | `>=1.28,<2` | MCP stdio server | MIT |
| [`yara-x`](https://pypi.org/project/yara-x/) | `1.23.0` | 编译与扫描 YARA 规则 | BSD-3-Clause |
| [`lief`](https://github.com/lief-project/LIEF) | `>=0.17,<0.18` | PE/ELF/APK 与 dump 解析 | Apache-2.0 |
| [`capstone`](https://github.com/capstone-engine/capstone) | `>=5.0,<6` | 指令解码 | BSD-3-Clause |
| [`unicorn`](https://github.com/unicorn-engine/unicorn) | `>=2.1,<3` | 32 位与回退模拟执行 | GPL-2.0 |
| [`pytest`](https://github.com/pytest-dev/pytest)（开发） | `>=8` | 测试 | MIT |

### 自动下载的外部组件

| 组件 | 用途 | 许可证 |
|---|---|---|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) 12.1.2 | PE32 反编译后端（PE32 的 `native_decompile`） | Apache-2.0 |
| [Eclipse Temurin JDK 21](https://github.com/adoptium/temurin21-binaries) | 未安装 JDK 21+ 时供 Ghidra 后端使用 | GPL-2.0 with Classpath Exception |

### 许可证说明

- `vmp-lazy-unpack` 与 `x86rc-emu` 使用 **PolyForm Noncommercial 1.0.0**：仅限非商业用途。商业使用需向上游作者单独取得许可（见各仓库的 `COMMERCIAL.md`）。
- `unthemidator` 在仓库内没有 LICENSE 文件，README 也未声明条款；在作者公布许可前，按保留所有权利处理。
- `unicorn` 上游为 GPL-2.0（`COPYING`）；部分 PyPI 元数据仍标 BSD。分发二进制前请核对上游条款。
- 本仓库目前没有顶层 `LICENSE` 文件；分发 XenoAnalyzer 或其二进制前请先补上。

## 致谢

XenoAnalyzer 是在他人工作之上的编排层。`src/xenoanalyzer/tools/` 里的适配器只负责构造 argv、跑子进程、规范化输出；分析逻辑属于各上游项目。

感谢：

- **DimitriFourny** 的 `fast-decomp`：整程序 x86-64 伪代码让原生路径变得可用。
- **MG1937** 的 `rust_ASC`（`MG1937/ASC` 的 Rust 实现）与 `radguard`：后者用 Rust 复刻了 [Androguard](https://github.com/androguard/androguard) 的 DAD 引擎设计。
- **NeuroSaki987** 的 `tvm-recover` 及其公开的腾讯 VM 研究。
- **x86rc** 的 `unthemidator`、`vmp-lazy-unpack` 与 `x86rc-emu`：覆盖 Themida 与 VMProtect 路径。
- **VirusTotal** 的 YARA-X，以及 YARA 社区提供的规则语言与工具链。
- **LIEF**、**Capstone**、**Unicorn**、**MCP Python SDK**、**pytest** 的维护者与贡献者。
- **Roboto**（Apache-2.0）：字标轮廓。
- **NSA** 的 Ghidra 与 **Adoptium** 的 Temurin，二者支撑 PE32 后端。

上游免责声明同样适用：这些工具面向授权的安全研究、互操作分析与教育；只在你有权分析的环境和样本上使用。

## 文档

- [docs/WORKFLOW.md](docs/WORKFLOW.md) — 各路由的命令序列与门禁。
- [docs/TOOLS.md](docs/TOOLS.md) — 工具适配、坑点、环境变量。
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 分层、workspace 布局、证据模型、信任边界。
- [skills/README.md](skills/README.md) — agent skill 入口与参考手册。

## 状态

`docs/`、`skills/`、`tests/` 与实现同步。样本门控集成测试读取 `XA_SAMPLE_VMP` / `XA_SAMPLE_THEMIDA` / `XA_SAMPLE_TVM` / `XA_SAMPLE_APK`；变量缺失时测试报 `SKIPPED ... NOT_RUN`，不得伪造 PASS。
