# Repository Guidelines

XenoAnalyzer 是本地、只读的逆向工程工具流：triage → 识别加壳（VMP/Themida/TVM）→ 解包/反虚拟化 → 反编译 → 字符串 → YARA → 证据报告。输入为 x86/x86-64 PE、ELF、Android APK(DEX)，以及 `.tvm0` 模块。所有分析都在 workspace 副本（默认 `workspaces/`，可用 `XA_WORKSPACES` 覆盖）上进行，原始样本默认不执行。

> **硬性约束（不可协商）**
> - `3rdparty/` 只读，不修改上游源码。
> - 默认不执行原始样本。唯一例外：`xa devirt verify --allow-host-exec`（或 `XA_ALLOW_HOST_EXEC=1`），执行的是打过补丁的镜像。
> - 一切产物路径必须在 workspace 内；拒绝绝对路径、`..` 与 Windows ADS 名称。越界由 `util.ensure_under` 抛 `path.escape`。
> - 没有实际运行就没有 PASS。缺样本/缺工具一律记 `not_run`；测试 skip 原因必须以 `NOT_RUN (...)` 开头。
> - 报告不得把「能跑」写成「语义等价」；`truncated` / `likely` / `unsupported` 必须原样传递。

## Project Overview · 项目概览

- 包名 `xenoanalyzer`（版本见 `src/xenoanalyzer/__init__.py`），Python 包布局 `src/`，单一 CLI 入口加一个 MCP server。
- 一个调用 = 一次工作流：`Workspace` 创建/复用 → `triage.run` 产出事实与推荐 → `route.recommend` 生成下一步 → `pipeline` 执行阶段 → 每阶段写 manifest + 产物哈希 → `report` 渲染 `reports/report.md`。
- `--json` 是机器接口；MCP server 把同样的阶段暴露为工具。人类报告与技能文档为中文，标识符/命令保持英文。

## Architecture & Data Flow · 架构与数据流

```mermaid
flowchart LR
  CLI["xa CLI (argparse) / xa-mcp"] --> P["pipeline.run"]
  P --> W["Workspace.create/open<br/>manifest.json"]
  P --> T["triage.run<br/>facts + route"]
  T --> R["route.recommend<br/>(pure)"]
  R --> P
  P --> D["stage dispatch<br/>unpack / devirt / decompile /<br/>emulate / apk / strings / yara"]
  D --> A["tools/* adapters"]
  A --> X["bin/*.exe · Ghidra · 3rdparty"]
  D --> M["manifest stages + artifact sha256"]
  M --> REP["report.render"]
  REP --> OUT["reports/report.md"]
```

分层：

- **入口层**：`cli.py`（argparse 子命令，`set_defaults(func=cmd_*)`）、`mcp_server.py`（FastMCP，stdio）。
- **编排层**：`pipeline.py` 是唯一编排器。`PROFILES = ("auto", "native", "vmp", "themida", "tvm", "apk")`；阶段分派是 `_execute` 里的显式 `if/elif` 链，**没有插件注册表**。`auto` 按 `manifest["next"]` 推进（上限 40 步）。`GateError` 会落成 `not_run` 阶段，`XaError` 落成失败阶段。
- **决策层**：`route.recommend(manifest)` 是纯函数；`triage.py` 负责格式嗅探、protector 检测与路线选择。新增路线逻辑放这里，不要塞进 CLI。
- **阶段层**：`unpack.py`、`devirt.py`、`decompile.py`、`emulate.py` + `unicorn_engine.py`、`apk.py`、`strings.py`、`yara_rules.py`、`report.py`。
- **适配层**：`src/xenoanalyzer/tools/`（`fastdecomp`、`ghidra`、`rustasc`、`vmpunpack`、`unthemidator`、`tvm`、`tvm_bridge`、`yara_tool`）负责拼 argv、解析工具输出，不承担业务流程。
- **状态**：每个 workspace 的 `manifest.json`（`schema=1`）是唯一真相：`{id,status,tool,tool_version,started_at,duration_ms,argv,exit_code,summary,artifacts[{path,sha256,size}],verification,error}`，原子写入。workspace 名为 `<safe-stem>-<sha[:8]>`，目录固定 `sample/ active/ artifacts/ reports/ logs/`。产物路径是字面量，例如 `artifacts/triage.json`、`artifacts/decompile/inventory.json`、`artifacts/yara/{features.json,draft.yara,compile.json,validation.json}`、`reports/report.md`。

## Key Directories · 关键目录

| 路径 | 用途 |
|---|---|
| `src/xenoanalyzer/` | 主包：CLI、pipeline、workspace、router、各阶段实现 |
| `src/xenoanalyzer/tools/` | 外部工具适配器（argv 构造 + 输出解析） |
| `tests/` | pytest 单元测试与样本门控集成测试 |
| `tests/fixtures/` | 由 `tests/make_fixtures.py` 生成，gitignored，可随时重建 |
| `scripts/` | bootstrap、构建 3rdparty、环境检查、打包离线工具、Ghidra 后脚本 |
| `skills/xenoanalyzer/` | 技能入口 `SKILL.md` + 10 个阶段手册（随包发布） |
| `docs/` | `ARCHITECTURE.md`（workspace/证据模型）、`WORKFLOW.md`（阶段门禁）、`TOOLS.md`、`PUBLISHING.md` |
| `rules/` | `protectors.yara`，随包发布到 `share/xenoanalyzer/rules` |
| `config/` | `xenoanalyzer.example.toml`（repo/workspaces/tool 路径/超时） |
| `tools/xa-emu/` | 受版本管理的 Rust crate，构建产物落到 `bin/xa-emu.exe` |
| `vendor/` | 离线工具包 zip，SHA-256 在 `install.py` 中固定 |
| `bin/` `3rdparty/` `build/` `workspaces/` `tools/ghidra|jdk/` | 构建输出或本地克隆，全部 gitignored |

## Development Commands · 开发命令

原生工具链只在 **Windows x64** 上构建（脚本对非 Windows 直接报错退出）。

| 目的 | 命令 |
|---|---|
| 一次性初始化（venv + editable + 工具 + doctor） | `python scripts/bootstrap.py`（`--skip-tools`、`--strict`） |
| 环境体检 | `uv run xa doctor --json`；`python scripts/check_env.py`（不 ok 则退出 1） |
| 构建/校验 3rdparty 工具到 `bin/` | `python scripts/build_tools.py`；`--check`；`--only fast-decomp,xa-emu`；`--rebuild`；`--strict` |
| 生成测试 fixture | `python tests/make_fixtures.py` |
| 跑测试 | `uv run pytest -q` |
| 运行工具流 | `uv run xa pipeline <sample> --profile auto --json` |
| 启动 MCP server | `uv run xa-mcp` |
| 安装 MCP/skills/tools/Ghidra | `uv run xa install mcp --dry-run`；`xa install skills --check`；`xa install tools`；`xa install ghidra` |
| 打包 wheel / 校验发布 | `uv build`；`uv publish --dry-run dist/*.whl dist/*.tar.gz` |
| 重新打包离线工具 bundle | `python scripts/package_tools.py --out <new-path>`（拒绝覆盖默认发布路径） |

仓库**没有** lint / format / type-check / pre-commit 配置（无 ruff、black、mypy、pyright），CI 里**没有**测试或 lint job。不要凭空写一个不存在的命令。

## Code Conventions & Common Patterns · 代码规范与模式

- Python ≥3.12；每个模块都写 `from __future__ import annotations`，类型注解普遍存在但**不做静态检查**。
- 子命令模式：`argparse` 子解析器 + `set_defaults(func=cmd_*)`；`--json` 用 `default=argparse.SUPPRESS` 以免覆盖全局 flag；统一走 `emit`（`json.dumps(..., indent=2)`）。
- 错误：只用 `errors.py` 的 `XaError` / `ToolError` / `GateError`；在 CLI/pipeline 边界捕获，`to_dict()` 输出 `{ok:false, code, message, ...}`。缺前置条件用 `GateError`（转成 `not_run`），不要自己拼 skip 逻辑。
- 子进程只经 `util.run_process(argv, ...)`：argv 数组、无 shell、捕获输出、超时转 `ToolError`。不要在阶段代码里直接 `subprocess`。
- 文件 IO 经 `util`（`ensure_under`、`write_json_atomic`、哈希）；路径一律 workspace 相对字面量，不拼绝对路径。
- manifest 只追加阶段记录，不改历史记录；产物登记时必须带 sha256。
- 状态词表固定：`STATUSES = ok|partial|failed|skipped|not_run`，`RESULTS = pass|fail|not_run`（`stages.py`）。渲染层显示 `NOT_RUN` / `FAIL`，代码里没有 `PASS` 这个状态值。
- 配置解析顺序（`config.py`）：环境变量（`XA_FASTDECOMP` / `XA_RUST_ASC` / `XA_VMP_UNPACK` / `XA_UNTHEMIDATOR` / `XA_EMU`；Ghidra 用 `XA_GHIDRA` → `GHIDRA_HOME` → `GHIDRA_INSTALL_DIR`）> `config/xenoanalyzer.toml` > `repo/bin/*.exe` > `3rdparty` 构建产物。
- 状态/配置用 frozen dataclass（`Settings`、`Tool`、`Toolchain`、`Workspace`、`ToolRun`）；可选 `toolchain` 参数与 `pipeline.Context` 就是依赖注入方式，测试里传 `FakeToolchain`。
- 没有 stdlib `logging`：诊断写 stderr，阶段摘要与日志落到 workspace 内的文件。
- 文档语言：中文叙述 + 英文标识符/命令；报告模板引用体系 `E-xxx`（manifest 产物）/ `S-x` / `F-x`，见 `skills/xenoanalyzer/references/report.md`。`reports/report.md` 由代码生成，禁止手改；深入分析写 `reports/analysis.md`。

## Important Files · 关键文件

| 文件 | 作用 |
|---|---|
| `src/xenoanalyzer/cli.py` | `xa` 入口，全部子命令与 `--json` 输出 |
| `src/xenoanalyzer/pipeline.py` | 唯一编排器、profile 计划、阶段分派、退出码 |
| `src/xenoanalyzer/workspace.py` | workspace 生命周期、manifest schema/哈希校验、原子保存 |
| `src/xenoanalyzer/stages.py` | 阶段 ID、工具标签、状态词表 |
| `src/xenoanalyzer/route.py` | 纯函数下一步推荐 |
| `src/xenoanalyzer/triage.py` | 格式嗅探、protector 检测、路线选择 |
| `src/xenoanalyzer/config.py` / `toolchain.py` | 设置解析与工具探测/`doctor` |
| `src/xenoanalyzer/util.py` / `errors.py` | 路径沙箱、原子 JSON、哈希、子进程；异常层级 |
| `src/xenoanalyzer/report.py` | Markdown 报告与证据哈希复核 |
| `src/xenoanalyzer/mcp_server.py` | FastMCP 工具面，镜像阶段语义 |
| `src/xenoanalyzer/install.py` | tools bundle / Ghidra / skills / MCP 安装与校验 |
| `rules/protectors.yara` | protector 规则，命名 `XA_Protector_<Family>[_Qualifier]`，纯 ASCII |
| `config/xenoanalyzer.example.toml` | 配置键与默认值示例 |
| `skills/xenoanalyzer/SKILL.md` | 技能入口（前置 `name` + `description`） |
| `tests/conftest.py` | fixture 自动生成、`FakeToolchain`、共享 helper |

## Runtime/Tooling Preferences · 运行时与工具链

- 包管理/解释器：`uv`（`uv.lock`、`uv venv --python 3.12`）；`requires-python = ">=3.12"`，构建后端 `setuptools.build_meta`。
- 运行时依赖：`mcp`、`yara-x==1.23.0`、`lief`、`capstone`、`unicorn`；dev extra 只有 `pytest>=8`。不要为几行逻辑加新依赖。
- `3rdparty/` 是本地克隆（gitignored，根目录没有 `.gitmodules`）；`scripts/build_tools.py` 会在 `rust_ASC` 内执行 `git submodule update --init --recursive`，并构建 `fast-decomp`、`xa-emu`、`yara-x`、`rust_ASC`、`vmp-unpack`、`unthemidator` 与 TVM venv（Python 3.13、`llvmlite==0.50.0`），产物进 `bin/`。
- 版本固定点：Ghidra `12.1.2`（`src/xenoanalyzer/tools/ghidra.py`），tools bundle URL + SHA-256（`install.py`），改包必须同步 `vendor/` 与 `MANIFEST.in`/`pyproject.toml` 的 data-files。
- 随包数据：`rules/protectors.yara`、`scripts/ghidra/XaDecompileParallel.java`、`skills/xenoanalyzer/SKILL.md` 与 10 个 references；新增/重命名阶段手册要同时更新 `pyproject.toml` data-files、`MANIFEST.in`、`skills/README.md`。
- `python -m xenoanalyzer.cli` 可用（模块自带 `__main__` 分支）；`bin/`、`tools/ghidra|jdk/`、`3rdparty/` 都是本地状态，不要提交，也不要在这些目录上跑构建覆盖别人环境。

## Testing & QA · 测试与质量

- 只有一个 runner：pytest。配置仅 `pyproject.toml` 的 `[tool.pytest.ini_options]`（`testpaths=["tests"]`、`addopts="-ra"`、忽略重复 ZIP 警告）；**没有注册 marker**，用 `skipif` 或函数内 skip。
- `tests/fixtures/` 不提交：`tests/conftest.py` 的 session 级 autouse fixture 会在缺失时调用 `make_fixtures` 重建；fixture 使用固定常量，给定同一上游 `pe-gnu.exe` 时字节确定。上游缺失时 `make_fixtures` 报 `missing upstream fixture:` 并退出 1。
- 样本门控（未设置时该测试必须 skip，原因以 `NOT_RUN (...)` 开头）：

| 环境变量 | 覆盖的集成测试 |
|---|---|
| `XA_SAMPLE_VMP` | `test_integration_vmp.py` |
| `XA_SAMPLE_THEMIDA`（+ `XA_LICENSE_THEMIDA`） | `test_integration_themida.py` |
| `XA_SAMPLE_TVM`（verify 另需 `XA_VERIFY_WRITE=1` + `XA_ALLOW_HOST_EXEC=1`） | `test_integration_tvm.py` |
| `XA_SAMPLE_APK`（+ `XA_SAMPLE_APK_PREFIX`） | `test_integration_apk.py` |

- 工具能力门用 `toolchain.probe()` 判定并同样 skip 为 `NOT_RUN (...)`；不要用「命令存在」代替真实探测。
- 测试风格：`tmp_path` + `Workspace.create`；monkeypatch 模块级被调用符号（`ghidra.run_process`、`decompile.open`、`pipeline._run_auto`）与 `XA_*` 环境变量；CLI 直接调 `xenoanalyzer.cli.main(argv)` 断言退出码与 `capsys` 文本。没有 golden/snapshot 文件。
- YARA 变更必须走 `yara_rules.validate`：命中目标且零 baseline 命中才算通过；规则保持 ASCII。
- **无覆盖率工具、无覆盖率阈值、无测试 CI**：`.github/workflows/publish.yml` 只在 `v*` tag 或手动 `workflow_dispatch` 时执行 `uv build` + PyPI OIDC 发布，跑在 `ubuntu-latest`。质量门槛靠本地 `uv run pytest -q` 与 `xa doctor` / `build_tools.py --check`。
- 不伪造通过：没有样本或工具就写 `not_run` 并保留原始 skip 文本。
