# XenoAnalyzer skills

一个 `xenoanalyzer` skill + 9 份阶段手册 + 2 份方法与报告手册（共 11 份 references），以及 4 个独立脱壳/反虚拟化专项 skill：

- `vmprotect_devirt`：VMProtect 3.12 静态反虚拟化（含 `vmp_discover.py` / `vmp312_check.py`）
- `virbox_devirt`：Virbox Protector x64 脱壳与混合反虚拟化（含 `virbox_discover.py`）
- `themida_devirt`：Oreans Themida x64 3.2.4 脱壳与反虚拟化（含 `themida_discover.py`）
- `code_virtualizer_devirt`：Oreans Code Virtualizer 4.0 脱壳与反虚拟化（含 `cv_discover.py`）

工具描述负责单阶段怎么调，skill 只负责顺序、判读与交付：`xa-mcp` 的 server instructions 与每个 `xa_*` 工具的 docstring 已给出参数和门禁；`SKILL.md` 只保留入口、`stopped_at` 分支与跨阶段口径，参考手册放进 `references/`，由路由决定加载哪一份。内部 harness 通过 `load_skill` 工具选择调用：不带参数返回 `skills` 列表（名称、描述、references/scripts 元数据）；`skill=<name>` 加载对应 `SKILL.md`，`reference=<name>` 加载该 skill 的单份参考手册。外部 harness 可通过 `xa catalog --json`、`xa skill --list --json` 与 `xa skill --route <route> --json` 动态发现阶段、专项 skill 与手册。

4 个专项 skill 是步骤、方法与验证口径指导，不绑定也不探测 IDA/Triton/Unicorn 等外部工具；harness 按样本、路由、任务目标和 skill description 中的触发词自行选择，实际执行某步骤缺少条件时在分析记录中写 `NOT_RUN`。

## 结构

```text
skills/
  xenoanalyzer/
    SKILL.md                  # 唯一入口：pipeline、路由分支、报告口径、交付
    references/
      triage.md               # 侦察、route 判读、§0 能力面读法
      analysis.md             # 详细分析回路、证据分级、停止/交接
      report.md               # 技术报告模板、E/S 引用、质量检查
      unpack-vmp.md           # vmp-unpack
      unpack-themida.md       # unthemidator
      devirt-tvm.md           # tvm-recover
      native-decompile.md     # mashbox-decomp 原生反编译
      capabilities.md         # capa-rs 能力与安全检查
      emulation.md            # xa-emu / unicorn
      apk.md                  # rust_ASC + droidsaw/apkparser 容器审计
      yara.md                 # yara-x
  vmprotect_devirt/
    SKILL.md
    references/{discovery,architecture,unpack-and-dump,static-devirt,rebuild-and-verify}.md
    vmp_discover.py
    vmp312_check.py
  virbox_devirt/
    SKILL.md
    references/{discovery,architecture,unpack-and-lift,rebuild-and-verify}.md
    virbox_discover.py
  themida_devirt/
    SKILL.md
    references/{discovery,architecture,unpack-and-lift,rebuild-and-verify}.md
    themida_discover.py
  code_virtualizer_devirt/
    SKILL.md
    references/{discovery,architecture,trace-and-lift,rebuild-and-verify}.md
    cv_discover.py
```

| 参考手册 | 何时加载 | 主要命令 |
|---|---|---|
| `SKILL.md` | 任何样本，入口 | `xa pipeline` → 读 `stopped_at` → `xa report` |
| `triage.md` | 新样本、判断格式/架构/是否加壳、读 §0 | `xa init`、`xa stage triage`、`xa route`、`xa stage strings` |
| `analysis.md` | 需要回答机制/调用链/检测面，而不只是跑阶段 | `xa query decompile functions/xrefs/decompile`、`xa query emu run`、按问题升级 |
| `report.md` | 写 `reports/analysis.md` 或交付技术报告 | 模板 A/B、E/S 引用、质量检查 |
| `unpack-vmp.md` | 路由 VMP 或 `generic-packer` 试用 | `xa stage unpack:vmp` → `xa query decompile` |
| `unpack-themida.md` | 路由 Themida/WinLicense | `xa stage unpack:themida` → `vms.json` |
| `devirt-tvm.md` | 样本含 `.tvm0` | `xa stage devirt:scan/run/verify` |
| `native-decompile.md` | 已脱壳 PE/ELF/Mach-O：统一走 mashbox-decomp（x86-64/x86/aarch64） | `xa stage decompile:open`、`xa query decompile ...` |
| `capabilities.md` | 需要 ATT&CK/MBC/security checks/PDB 静态能力映射 | `xa stage capabilities` |
| `emulation.md` | 观察函数行为或做 oracle 对比 | `xa query emu run/diff` |
| `apk.md` | APK/DEX 目标与容器审计 | `xa stage apk:*`、`xa query apk ...` |
| `yara.md` | 固化并校验打击特征 | `xa stage yara:*`、`xa query yara scan` |

## 安装

```powershell
uv run xa install skills --check   # 列出现状与待清理的旧 skill
uv run xa install skills           # 安装到 ~/.omp/agent/skills
uv run xa install skills --force   # 覆盖已存在目录
```

当前仅支持 Windows x64；macOS/Linux 暂不支持。

复制 `skills/` 下所有包含 `SKILL.md` 的 skill（`xenoanalyzer` + 4 个专项 skill）；安装时清理目标目录里旧的顶层 `xenoanalyzer-*` skill，不动其它 skill。

## 读报告 §0 的口径

`reports/report.md` §0 有两块能力面：`imports by module`（来自 `artifacts/triage.json` 的 PE 导入表，证明镜像声明依赖哪些 API）和 `string surface`（来自 `artifacts/strings.json`，证据编号见 report §10 的 `E-xxx`，补充协议字段、路径、端点与工具名单）。§9 是自动生成的逆向/安全评估（布局、导入风险桶、字符串指标、ATT&CK/MBC/缓解检查、反编译覆盖与模拟/YARA 观察）。两块都是静态证据：导入表不证明函数被调用，字符串不证明字面量被使用。`E-xxx` 按 `(stage, path)` 动态排序，引用时写 `report §10 的 E-xxx`，不要硬编码编号。

权威读法与桶表写在 `skills/xenoanalyzer/references/triage.md` 的「读 §0 的能力面（导入表为主，字符串补充）」；实际输出以 `xa report` 为准。

## 写报告

详细分析按 `skills/xenoanalyzer/references/analysis.md` 的回路；报告模板、E/S 引用和质量检查见 `skills/xenoanalyzer/references/report.md`。默认写 `reports/analysis.md`，不要改机器生成的 `reports/report.md`。

## 共同前提

1. `uv run xa doctor --json` 的 `ok=true`，且目标能力的 `features.*=true`；
2. 所有分析都在 workspace 的样本副本上做，原始样本只读；
3. 缺工具/缺样本/门禁未授权 → 写 `NOT_RUN`，不得写成 PASS；
4. 只有 `status=ok` 且 `verification.result=pass` 的 stage 才能写“已验证”；
5. 新插件/外部工具流可通过 `config/xenoanalyzer.toml` 的 `[[toolflows]]` 或 Python entry points 注入，先用 `xa catalog --json` 查看当前注册表。
