# 技术报告模板与写作口径

`reports/report.md` 是 `xa report` 生成的证据台账，不要手改。详细分析写在 `reports/analysis.md`（或 `reports/<topic>.md`），本手册给出模板、证据写法和质量检查。

报告的目标不是“把工具输出搬过来”，而是让读者能回答：

1. 这是什么，保护/虚拟化到了什么程度；
2. 它实际做了什么，关键机制在哪个函数、哪条调用链；
3. 每条结论的证据是什么，覆盖到哪里，哪里没跑；
4. 对防御/检测/后续分析有什么可操作结论。

## 1. 产出与命名

| 文件 | 谁写 | 用途 |
|---|---|---|
| `reports/report.md` | `xa report` | 机器生成的 §0 摘要、§1–§8 阶段结论、§9 逆向/安全评估、§10 E-xxx 证据表、§11 限制、§12 工具流 |
| `reports/analysis.md` | 分析者 | 默认详细报告；按本模板写 |
| `reports/<topic>.md` | 分析者 | 多个专题（如 `vm-bytecode.md`、`protocol.md`）；report §0 会列出并标注“非 E-xxx 锚定” |
| `reports/annex-<topic>.md` | 分析者 | 长表、命令日志、反汇编附录；正文只放结论和链接 |

不要修改 `reports/report.md`；下一次 `xa report` 会覆盖。详细报告写完后可再跑一次 `xa report`，让 §0 列出这些文件。

深度基准（仓库内已有报告，路径存在时对照）：

- `workspaces/*/reports/vm-bytecode.md`：逐条验证计数、方法、未解项；
- `workspaces/*/reports/report.zh.md`：摘要、覆盖度、NOT_RUN 清单、附录；
- 新报告至少要有“结论 + 覆盖度 + 未做项 + 证据 locator”，否则只是基线摘要。

## 2. 写作顺序

先写结论，再写过程：

1. **一句话答案**：样本是什么、做了什么、保护到什么程度；
2. **范围**：样本 hash/版本、工作区、问题、未覆盖部分；
3. **机制**：关键函数、调用链、数据流、触发条件；
4. **证据**：E-xxx / S-x，精确到地址/偏移/JSON key/日志行；
5. **限制**：截断、未解析、未运行、空 baseline、版本差异；
6. **下一步**：具体命令/判别器，或明确的交接对象。

三条硬规则：

- 一段只写一个 claim；并行的能力/函数用表格，因果链用散文。
- 只贴决定性的伪代码/反汇编片段（通常 5–15 行），长 listing 放附录或 artifact。
- 先写“观察到什么”，再写“因此推断什么”；不要把推断写成观察。

## 3. 证据引用

### 3.1 三种编号

| 编号 | 含义 | 写法 |
|---|---|---|
| `E-xxx` | manifest 中的 stage artifact | `E-012` + `artifacts/...` + `sha256:<16位>` + locator |
| `S-x` | 带外证据（外部反编译器/调试器、手工 dump、外部模拟器、抓包） | `S-3` + 工具/版本 + 命令 + 时间 + 输出路径；注明“非 manifest 锚定” |
| `F-x` | 报告内的 finding | 只用于组织结论；每个 F 引用 E/S，不单独作为证据 |

`E-xxx` 由 `(stage, path)` 动态排序，编号会随工作区变化。**不要硬编码 E 号**；从 `reports/report.md` §10 取当前编号。

### 3.2 locator 要精确

只写“见 artifacts/xxx.json”不够。至少写到以下一种：

- 函数地址/符号：`0x140001050`、`module!name`；
- 文件偏移/节：`.text+0x1a20`、`file offset 0x...`；
- JSON key/数组下标：`candidates[2].evidence[0]`；
- 日志行/run id：`logs/fd-open-*.log:37`、`artifacts/emu/<run-id>/reads.jsonl:120`；
- 反编译片段：函数名 + 行号/地址 + 粘贴的 5–15 行；
- 运行事件：run id + `stop_reason` + 关键寄存器/内存。

### 3.3 手工输出怎么引用

手动 `xa query decompile ...` 的输出不在 manifest：

- 需要锚定：先用 `xa query decompile annotate --records notes.jsonl` 写入 `artifacts/decompile/annotations.jsonl`（`decompile:annotate` 的 E-xxx），再引用该 E；`annotate` 需要 mashbox-decomp 常驻会话，手工输出只能记为 S-x；
- 不需要锚定：作为 `S-x`，写命令、输出路径、函数地址和关键片段；
- 不要把手工结论写成 `E-xxx`，也不要给手写报告编 E 号。

### 3.4 示例

```markdown
- **E-012** `artifacts/decompile/inventory.json` (`sha256:9f3c...`)：
  `0x140021300` 的伪代码在 `0x14002136a` 调用 `ReadProcessMemory`；
  `xrefs address=0x14002a1b0` 返回该调用点。
- **S-2** IDA 9.4，`ida-mcp` 会话 `2026-...`：
  `0x18000a1c0` 的 `DriverEntry` 注册 `PsSetCreateProcessNotifyRoutine`；
  输出见 `reports/annex-driver.md`（非 manifest 锚定）。
```

## 4. 状态词

| 词 | 含义 | 使用条件 |
|---|---|---|
| `verified` | 某 stage 门禁通过，且结论在该阶段覆盖范围内 | `status=ok` 且 `verification.result=pass`；不表示全程序已验证 |
| `OBSERVED` | 直接读到/运行到的事实 | 有 artifact locator 或 run id |
| `DERIVED` | 由观察确定性推导 | 写出依赖和算法/前置条件 |
| `INFERRED` | 解释性结论 | 写出替代解释和限制 |
| `likely` | 静态上很强但无直接调用/运行证据 | 只能用于“可能/很可能”，不能写“已验证” |
| `NOT_RUN` | 门禁拒绝/缺工具/未授权/未尝试 | 不能写成 PASS 或“未发现” |
| `UNKNOWN` | 问题未回答 | 放在“未解决”里，不写成否定事实 |

置信度单独写：`high` / `medium` / `low`。不要把“stage pass”自动升级成“行为已验证”。

`OBSERVED/DERIVED/INFERRED` 只是写作标签，不是仓库状态；不要新建 claim ID 或 `INVESTIGATION.json`。状态以 manifest 和 stage gate 为准，`F-x` 只是报告内编号。

## 5. 模板 A：短报告

适用于一个具体问题、1–2 页。

```markdown
# <样本>：<一句话结论>

## 结论
- <样本是什么/保护是什么/关键机制是什么>
- 置信度：<high|medium|low>（依据：<E/S>）
- 未解决：<...>

## 范围
- 样本：`<name>`，SHA-256 `<hash>`，<format>/<arch>
- 工作区/profile：`<ws>` / `<profile>`；`stopped_at=<...>`
- 问题：<Q1>；未覆盖：<...>

## 机制与证据
- **F-1 <claim>**：<OBSERVED|DERIVED|INFERRED>/<confidence>
  - 证据：<E-xxx locator / S-x>
  - 推理：<1–3 步>
  - 限制：<...>

## 限制与 NOT_RUN
- <truncated/unresolved/未授权/空 baseline/未运行>

## 下一步
1. <具体命令或判别器>
2. <交接对象/文件>
```

## 6. 模板 B：完整技术报告

条件章节（§8 游戏/反作弊、§9 APK、§10 网络/协议）不适用时删除，并在 §12 说明“未涉及”。

````markdown
# <样本名> 技术分析报告：<主题>

## 0. 元数据

| 字段 | 值 |
|---|---|
| 样本 | `<original_name>` |
| SHA-256 | `<full>` |
| 格式/架构 | `<PE32+/x86-64>`，`<size>` bytes |
| 工作区 | `<ws>` |
| profile / stopped_at | `<profile>` / `<null 或 stage>` |
| 样本版本/构建 | `<game/anticheat/protector version>` |
| 分析日期 | `<YYYY-MM-DD>` |
| 分析范围 | `<问题、模块、函数范围>` |
| 授权/用途 | `<授权环境；防御/取证/研究>` |
| 报告版本 | `<v1>` |

## 1. 结论

- **一句话**：<样本是什么、做了什么、保护/虚拟化到什么程度>。
- **保护**：<protector/unpack/dump 状态；E-xxx>。
- **关键机制**：<2–4 条，带函数/调用链>。
- **证据强度**：<哪些 verified/OBSERVED；哪些 INFERRED/NOT_RUN>。
- **未解决**：<最重要的 1–3 个问题>。

## 2. 样本与环境

| 项 | 值 |
|---|---|
| 文件类型/架构 | `<...>` |
| 入口 / OEP | `<entry>` / `<OEP or 未确定>` |
| 节表/导入 | `<sections/imports 概况；E-xxx>` |
| 保护候选 | `<name (confidence); evidence>` |
| 运行环境 | `<OS/build/VM/隔离/无网络>` |
| 工具版本 | `<xa/mashbox-decomp/IDA/...>` |
| 执行策略 | `<未执行原始样本；仅 emu/devirt verify>` |

## 3. 分析路径与证据索引

- `pipeline`：`profile=<...>`，`stopped_at=<...>`，`next=<...>`。
- 已跑阶段：<stage: gate 表>。
- 引用的 E-xxx：<只列正文实际引用的；完整表见 `reports/report.md` §10>。
- 带外证据 S-x：<工具/命令/输出路径>。
- 手写报告/附件：<`reports/...`>。
- 未跑/失败：<stage + 原因>。

## 4. 保护与脱壳

| 候选 | 置信 | 结构证据 | 处理 |
|---|---|---|---|
| `<VMP/Themida/...>` | `<high/medium>` | `<section/entry/imports>` | `<unpack tool/result>` |

- dump：<路径、hash、格式/架构、是否可加载>。
- OEP/IAT：<OEP 是否在可执行节；IAT 是否可解析；证据>。
- 验证：<`xa query decompile` 打开 dump 的结果；关键函数可反编译>。
- 限制：<残余保护、IAT 未修、OEP 不确定、未运行>。

## 5. 虚拟化/反混淆

- TVM/VM：<`.tvm0`/root/listing；E-xxx>。
- 覆盖：<listing 数；`truncated` / `unresolved` 统计>。
- 模型：<fetch/decode/dispatch；handler 表；操作数编码>。
- 数据流：<`--watch-regs`/`--reads`/`--writes` 的关键发现>。
- 验证：<verify 状态；授权/隔离>。
- 未解：<handler/记录/字段；下一步>。

## 6. 代码行为

### 6.1 模块与入口

| 模块/地址 | 作用 | 证据 |
|---|---|---|
| `<module>` | `<loader/game/anticheat>` | `<E-xxx>` |
| `<entry/OEP>` | `<初始化/主循环>` | `<E-xxx>` |

### 6.2 关键函数

| 地址 | 名称/角色 | 调用方 | 关键行为 | 证据 |
|---|---|---|---|---|
| `<addr>` | `<name>` | `<caller>` | `<...>` | `<E-xxx>` |

### 6.3 Findings

#### F-1 <finding 标题>

- **结论**：<精确命题；OBSERVED/DERIVED/INFERRED；confidence>。
- **证据**：<E-xxx + locator；S-x>。
- **推理**：<从证据到结论的 1–3 步；依赖/前置条件>。
- **限制**：<覆盖范围、截断、替代解释、版本>。

```c
// 只贴决定性片段；标注函数/地址
```

<重复 F-2...；只写回答问题的 findings，不写完整函数清单。>

## 7. 能力矩阵

| 能力 | 实现位置 | 触发条件 | 证据 | 状态 | 置信 |
|---|---|---|---|---|---|
| 跨进程读内存 | `<addr/module!func>` | `<...>` | `<E-xxx>` | `<OBSERVED/DERIVED/INFERRED/NOT_RUN>` | `<high/medium/low>` |
| 网络请求 | `<...>` | `<...>` | `<...>` | `<...>` | `<...>` |
| 文件/注册表写入 | `<...>` | `<...>` | `<...>` | `<...>` | `<...>` |
| 反调试/反 VM | `<...>` | `<...>` | `<...>` | `<...>` | `<...>` |
| 游戏内存/模块交互 | `<...>` | `<...>` | `<...>` | `<...>` | `<...>` |

状态不要写“支持/具备”而不给证据；没有调用/运行证据就写 `INFERRED` 或 `likely`。如果行为属于恶意软件范畴，可追加 ATT&CK 表（tactic/technique/evidence/confidence）；游戏作弊优先用 §8 的检测面表，不要硬套 ATT&CK。

## 8. 游戏/反作弊（条件）

- 目标/引擎/版本：<...>；受保护模块：<...>。
- 组件：<驱动/服务/loader/更新器；版本/哈希>。
**检测面**

| 检测面 | 触发点 | 校验内容 | 处置 | 证据 |
|---|---|---|---|---|
| 完整性校验 | `<...>` | `<...>` | `<...>` | `<E/S>` |
| 内存扫描 | `<...>` | `<...>` | `<...>` | `<...>` |
| 进程/模块回调 | `<...>` | `<...>` | `<...>` | `<...>` |
| 调试/时序检测 | `<...>` | `<...>` | `<...>` | `<...>` |
- 信任边界：<用户态/内核/游戏进程/服务端>。
- 版本锚定：<hash/版本/日期；地址是否跨版本失效>。
- 防御结论：<检测改进/误报/覆盖>；不写可操作绕过步骤。

## 9. APK（条件）

- 包名/版本/签名：<...>；组件/权限：<...>。
- 入口：<Activity/Service/Receiver；E-xxx>。
- Java/Kotlin 层：<网络/加密/反射/动态加载>。
- native 层：<`.so`/JNI 映射；是否交接>。
- 资源/配置：<DEX/资源/资产>。
- 限制：<R8 内联、未提取、未动态运行>。

## 10. 网络/协议（条件）

| 项 | 值 | 证据 |
|---|---|---|
| 端点/传输 | `<url/host/port/tcp/udp>` | `<E/S>` |
| 请求构造 | `<function/addr>` | `<...>` |
| 帧/字段 | `<len/opcode/seq/payload>` | `<...>` |
| 编码/加密 | `<algorithm/constant>` | `<...>` |
| 校验/握手 | `<crc/hmac/state machine>` | `<...>` |
| 样例 | `<request/response>` | `<...>` |

结论要区分“静态推断的字段顺序”和“抓包验证的字段顺序”。

## 11. 检测与 YARA

- 规则文件：`artifacts/yara/draft.yara`；编译：<ok/fail>。
- 验证：目标命中 `<N>`；baseline `<M>` 个；`validation.json` 的 `baseline` 是否非空。
- 候选审查：`unique_count` / `occurrences`；是否有单字符串规则。
- 误报风险：<短字符串、编译器版本、packer 共性>。
- 检测价值：<哪些规则适合投放；哪些只适合 triage>。
- 不要用“20 条自动规则”推导家族归属。

### 检测特征（可选）

| 类型 | 值 | 说明 | 置信 |
|---|---|---|---|
| 文件/路径/注册表/服务/驱动/端点/互斥体 | `<...>` | `<...>` | `<high/medium/low>` |

网络指标在对外分享时做 defang；不要把未验证的字符串写成 IOC。

## 12. 限制与 NOT_RUN

先填覆盖度，再写结论；否则报告很容易只剩 `report.md` 的 8 个函数体。

### 12.1 覆盖度

| 范围 | 指标 | 值 | 证据 |
|---|---|---|---|
| 反编译 | `inventory.total` / `inventory.decompiled` | `<N>/<M>` | `<E-xxx>` |
| 注释 | annotate 记录数 | `<N>` | `<E-xxx>` |
| 模拟 | run-id / `stop_reason` / steps | `<...>` | `<E-xxx 或 S-x>` |
| TVM | listing 数 / `truncated` / `unresolved` | `<...>` | `<E-xxx>` |
| YARA | 目标命中 / baseline 数 | `<...>` | `<E-xxx>` |
| 保护 | dump hash / OEP / IAT | `<...>` | `<E-xxx>` |

`report.md` 默认最多只带 8 个函数体；手动 `xa query decompile decompile` 的输出不会进 inventory。只有 8 个函数体时写“基线摘要”，不要写成完整分析。

停止条件：问题已回答、主要替代解释已排除、继续搜索收益低于成本；未达到就把具体 NEXT 写到 §13，不要用“待办”藏在正文。

### 12.2 未做项

| 范围 | 状态 | 原因 | 影响 |
|---|---|---|---|
| `<stage/函数/模块>` | `<NOT_RUN/truncated/unresolved/partial>` | `<缺工具/未授权/步数上限>` | `<下界/未覆盖>` |

必须列：未跑的 stage、截断的 listing、未解析的调用、空 baseline、未执行的动态验证、版本不确定性。

沙箱、PCAP、内存镜像、外部反编译器/调试器结果等没有 XenoAnalyzer stage 产物时，放 S-x 附录并标 out-of-band；不要设为必填，也不要写成 stage pass。

## 13. 建议与下一步

### 分析下一步

1. <具体命令/函数/判别器；期望结果>。
2. <交接对象；需要带的文件/地址>。

### 防御/检测建议

1. <检测面/规则/监控点；证据依据>。
2. <误报/覆盖限制>。

### 披露/授权

- <授权范围；是否可公开；敏感材料处理>。

## 14. 附录

### A. 复现命令

```powershell
# 只列实际跑过的命令；不要复制未执行命令
uv run xa status --ws <ws> --json
uv run xa query decompile decompile --ws <ws> --param function=<addr> --json
```

### B. E/S 索引

| 编号 | 类型 | 路径/工具 | locator | 用途 |
|---|---|---|---|---|
| E-012 | manifest | `artifacts/...` | `0x...` | F-1 |

### C. 术语与地址约定

- VA/RVA/file offset：<本报告统一用哪种>；image base：<...>。
- 版本：<hash/构建号>；地址只在该版本有效。
````

## 7. 章节写法

### 7.1 结论

先给答案，不先讲工具。写“样本是 X，保护是 Y，关键机制是 Z，证据强度是 W，未解决是 V”。如果只能给推测，明确写 `INFERRED` 和替代解释。

### 7.2 保护/脱壳

把“工具成功”和“dump 可信”分开：

- 工具成功：stage `ok`，有 dump 产物；
- dump 可信：OEP 在可执行节、IAT 可解析、至少一个关键函数可反编译、入口不是 packer stub；
- 仍有限制：残余保护、间接跳转、未修复 IAT。

### 7.3 代码行为

每个 F 只回答一个问题。写法固定为“结论 → 证据 → 推理 → 限制”。只贴决定性片段；完整函数放附录。地址统一写 VA 或 RVA，并在元数据里声明 image base。

### 7.4 能力矩阵

用 `OBSERVED` / `DERIVED` / `INFERRED` / `NOT_RUN`，不要用模糊的“支持”。同一行可以既有静态证据又有运行证据，在“证据”列分别标 E/S。

### 7.5 游戏/反作弊

以“检测面”组织，不以“绕过步骤”组织。记录组件版本/哈希、触发点、校验内容、处置动作、误报/覆盖。跨版本只复用方法，不复用地址。

### 7.6 YARA

先写目标/基线，再写规则。规则数量不是质量；`baseline` 为空时不能写“已验证”。自动 `suggest` 的规则只当候选，除非做了唯一性和多基线审查。

## 8. 质量检查

- [ ] 第一段直接回答用户问题，并写明样本 hash/版本/范围。
- [ ] 每条结论有 E-xxx/S-x + 精确 locator，或明确标 `INFERRED`。
- [ ] 没有给手写结论编 E 号；手工输出用 annotate（mashbox-decomp）或 S-x。
- [ ] 没有把 imports/strings 写成“已调用/已具备”。
- [ ] `truncated` / `unresolved` / `NOT_RUN` / 空 baseline 已披露。
- [ ] §12 覆盖度已填：反编译 N/M、annotate 数、emu run-id/stop_reason、TVM truncated/unresolved、YARA baseline。
- [ ] 否定结论带搜索范围和工具，不写“绝对没有”。
- [ ] 地址绑定样本 hash/版本；跨版本结论标 `stale`。
- [ ] YARA 有目标、非空 baseline、唯一性/误报审查。
- [ ] 只贴决定性片段；长输出在附件/artifact。
- [ ] 没有原始样本、live 凭据、未授权环境信息。

## 9. 反模式

| 反模式 | 问题 | 改法 |
|---|---|---|
| 报告是工具日志 | 读者看不到结论和机制 | 先写结论，工具输出放附录 |
| `pipeline ok` → “分析完成” | 只表示没有阶段失败 | 看 `stopped_at`、gate、覆盖 |
| 只用 `report.md` 的 8 个函数体当完整分析 | 默认最多只带 8 个函数体，覆盖率可能极低 | 用 §12 覆盖度表；手动 fd decompile/annotate 或明确写“基线摘要” |
| imports → “具备能力” | 只证明声明依赖 | 找 xref/调用点/参数 |
| strings → “会做某事” | 只证明字面量存在 | 找引用和可达路径 |
| 一次 emu → “总是” | 单次运行覆盖有限 | 固定变量对照，写 stop_reason |
| 自动 YARA → 家族特征 | 单字符串规则常不唯一 | 多 baseline + 唯一性审查 |
| 手工结论编 E 号 | 不在 manifest | annotate 或 S-x |
| 反作弊地址跨版本复用 | 构建变化导致失效 | 绑定 hash/版本，复用方法 |
| 隐藏 NOT_RUN | 读者高估覆盖 | 单列限制表 |

## 10. 参考

- t-rex：`references/reporting.md` 的三层报告（short answer / findings with evidence / investigation files），以及 `templates/REPORT.md` 的结论-证据-推理-限制结构：<https://github.com/xxmisaoxx/t-rex>
- ThreatBytes Malware Analysis Report Template：元数据、样本、分类、静态/动态、IOC、ATT&CK、检测、建议的字段划分：<https://github.com/THREATBYTES/Malware-Analysis-Report-Template>
- juank115 reverse-engineerskill：六阶段工作流与报告模板（摘要/静态/动态/IOC/ATT&CK/建议/附录）：<https://github.com/juank115/reverse-engineerskill>
- x64dbg-skills report_template：目标信息、recon、triage 表、确认/未确认、注释、限制：<https://github.com/dariushoule/x64dbg-skills>
- awesome-reverse-engineering：按分析面分类（triage、native、dynamic、deobfuscation、game RE、diffing）：<https://github.com/morluto/awesome-reverse-engineering>
- awesome-game-security：游戏/反作弊分析面与保护分类：<https://github.com/gmh5225/awesome-game-security>

只参考结构和字段，不复制上游文本；报告以 XenoAnalyzer 的 E-xxx、stage gate 与证据口径为准。
