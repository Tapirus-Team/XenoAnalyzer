# XenoAnalyzer skills

一个 `xenoanalyzer` skill + 8 份阶段手册 + 2 份方法与报告手册，对应 `xa` CLI 与 `xa-mcp` 的 17 个工具。

工具描述负责单阶段怎么调，skill 只负责顺序、判读与交付：`xa-mcp` 的 server instructions 与每个 `xa_*` 工具的 docstring 已给出参数和门禁；`SKILL.md` 只保留入口、`stopped_at` 分支与跨阶段口径，参考手册放进 `references/`，由路由决定加载哪一份。

## 结构

```text
skills/xenoanalyzer/
  SKILL.md                    # 唯一入口：pipeline、路由分支、报告口径、交付
  references/
    triage.md                 # 侦察、route 判读、§0 能力面读法
    analysis.md               # 详细分析回路、证据分级、停止/交接
    report.md                 # 技术报告模板、E/S 引用、质量检查
    unpack-vmp.md             # vmp-unpack
    unpack-themida.md         # unthemidator
    devirt-tvm.md             # tvm-recover
    native-decompile.md       # fast-decomp / PE32 Ghidra
    emulation.md              # xa-emu / unicorn
    apk.md                    # rust_ASC
    yara.md                   # yara-x
```

| 参考手册 | 何时加载 | 主要命令 |
|---|---|---|
| `SKILL.md` | 任何样本，入口 | `xa pipeline` → 读 `stopped_at` → `xa report` |
| `triage.md` | 新样本、判断格式/架构/是否加壳、读 §0 | `xa init/triage/route/strings` |
| `analysis.md` | 需要回答机制/调用链/检测面，而不只是跑阶段 | `xa fd xrefs/decompile/callers`、`xa emu`、按问题升级 |
| `report.md` | 写 `reports/analysis.md` 或交付技术报告 | 模板 A/B、E/S 引用、质量检查 |
| `unpack-vmp.md` | 路由 VMP 或 `generic-packer` 试用 | `xa unpack --tool vmp` → `xa fd` |
| `unpack-themida.md` | 路由 Themida/WinLicense | `xa unpack --tool themida` → `vms.json` |
| `devirt-tvm.md` | 样本含 `.tvm0` | `xa devirt scan/run/verify` |
| `native-decompile.md` | 已脱壳 PE/ELF：x86-64 走 fast-decomp，PE32 走 Ghidra | `xa fd open/info/decompile/xrefs` |
| `emulation.md` | 观察函数行为或做 oracle 对比 | `xa emu run/diff` |
| `apk.md` | APK/DEX 目标 | `xa apk recon/extract/decompile/findrefs` |
| `yara.md` | 固化并校验打击特征 | `xa yara suggest/compile/scan/validate` |

## 安装

```powershell
uv run xa install skills --check   # 列出现状与待清理的旧 skill
uv run xa install skills           # 安装到 ~/.omp/agent/skills
uv run xa install skills --force   # 覆盖已存在目录
```

当前仅支持 Windows x64；macOS/Linux 暂不支持。

只复制 `skills/xenoanalyzer*`；安装时清理目标目录里旧的顶层 `xenoanalyzer-*` skill，不动其它 skill。

## 读报告 §0 的口径

`reports/report.md` §0 有两块能力面：`imports by module`（来自 `artifacts/triage.json` 的 PE 导入表，证明镜像声明依赖哪些 API）和 `string surface`（来自 `artifacts/strings.json`，证据编号见 report §8 的 `E-xxx`，补充协议字段、路径、端点与工具名单）。两块都是静态证据：导入表不证明函数被调用，字符串不证明字面量被使用。`E-xxx` 按 `(stage, path)` 动态排序，引用时写 `report §8 的 E-xxx`，不要硬编码编号。

权威读法与桶表写在 `skills/xenoanalyzer/references/triage.md` 的「读 §0 的能力面（导入表为主，字符串补充）」；实际输出以 `xa report` 为准。

## 写报告

详细分析按 `skills/xenoanalyzer/references/analysis.md` 的回路；报告模板、E/S 引用和质量检查见 `skills/xenoanalyzer/references/report.md`。默认写 `reports/analysis.md`，不要改机器生成的 `reports/report.md`。

## 共同前提

1. `uv run xa doctor --json` 的 `ok=true`，且目标能力的 `features.*=true`；
2. 所有分析都在 workspace 的样本副本上做，原始样本只读；
3. 缺工具/缺样本/门禁未授权 → 写 `NOT_RUN`，不得写成 PASS；
4. 只有 `status=ok` 且 `verification.result=pass` 的 stage 才能写“已验证”。
