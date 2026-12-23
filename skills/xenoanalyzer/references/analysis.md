# 详细分析回路

这份手册解决“基线报告之后怎么继续回答机制问题”。阶段手册（`native-decompile.md`、`emulation.md`、`apk.md` 等）管某个工具怎么跑；这里管：

- 问题怎么拆，什么算回答完成；
- 先看什么、后看什么，什么时候停；
- 什么算证据，什么只能算推测；
- 什么时候停止，哪些问题需要交给外部工具链。

不替代阶段手册的参数与门禁。动态实验必须先读 `emulation.md` 的边界；默认不执行原始样本。

## 1. 先写问题

一次只追一个可判定的问题。好问题有明确的成功判据和停止条件：

| 类型 | 例子 | 成功判据 |
|---|---|---|
| 能力是否真的存在 | 样本是否真的调用 `ReadProcessMemory` 读取游戏进程？ | 找到调用点、参数来源和至少一条调用链 |
| 数据来源 | 某个配置字段由哪个函数写入？ | 找到写入点、调用方和初始化路径 |
| 分派 | 某个 handler 由哪张表或哪个 switch 选择？ | 找到索引来源、表地址和边界检查 |
| 保护 | dump 的 OEP/IAT 是否可信？ | OEP 落在可执行节且 IAT 可解析；有验证记录 |
| 协议 | 握手字段的编码和校验顺序是什么？ | 字段顺序、变换函数、校验函数和至少一组样例 |
| 检测面 | 反作弊驱动在哪些回调里校验什么？ | 回调注册点、校验对象、触发条件和处置动作 |
| 版本差异 | 两个版本之间哪个校验变了？ | 函数/数据差异 + 至少一条行为差异 |

坏问题：“分析一下这个样本”“它安全吗”“看看有没有外挂功能”。先拆成上表中的具体问题，再动手。

每个问题记录四件事：

```text
Q1: <一句话问题>
范围: <sample hash / module / version / function range>
成功判据: <什么证据出现就算回答>
停止条件: <何时不再扩大搜索>
```

## 2. 证据模型

### 2.1 四类结论

| 类别 | 含义 | 示例 | 能怎么写 |
|---|---|---|---|
| `OBSERVED` | 直接读到的字节、反编译文本、工具产物或运行事件 | `xrefs address=0x...` 返回一个调用点；`decompile` 里出现 `ReadProcessMemory` 调用 | “在地址 X 观察到调用” |
| `DERIVED` | 由观察结果确定性推导，依赖和算法可复核 | 由 `OpenProcess` 的 `dwDesiredAccess` 立即数推出请求了 `PROCESS_VM_READ` | “按参数 X 推导出请求了读权限” |
| `INFERRED` | 解释性结论，存在替代假设 | “该函数用于扫描游戏内存” | “最可能用于……；替代解释是……” |
| `UNKNOWN` | 问题尚未回答 | 没有找到初始化路径 | “未回答/未覆盖”，不要写成否定事实 |

这四类是写作标签，不是持久状态：不要新建 `INVESTIGATION.json`、第二套 claim ID 或状态机。仓库的唯一状态源是 `manifest.json` 和 stage 记录；`F-x` 只是报告内编号，不参与门禁。

`verified` 不是第四类之外的新等级：它只表示**某个 stage 的 `verification.result=pass`，且结论没有超出该阶段的覆盖范围**。stage 通过不等于全程序行为已验证。

置信度与类别分开写：

- `high`：直接证据，且排除了主要替代解释；
- `medium`：有直接证据但覆盖不完整，或只有强静态指示；
- `low`：仅有字符串、导入表、命名或间接推断。

### 2.2 证据编号

| 编号 | 来源 | 规则 |
|---|---|---|
| `E-xxx` | `reports/report.md` §10 的 manifest artifact | 引用时带 artifact 路径、sha256 前缀和精确 locator；编号按 `(stage, path)` 动态生成，不要硬编码 |
| `S-x` | 带外证据：外部反编译器/调试器、手工 dump、外部模拟器、运行时抓包 | 标注工具/版本/命令/时间；明确“非 manifest 锚定” |
| `F-x` | 报告内的 finding 标签 | 只用于组织结论，不是证据；一个 F 可以引用多个 E/S |

手动 `xa query decompile ...` 的输出**不会自动进入 manifest**。需要锚定时：

1. 用 `xa query decompile annotate` 把命名/注释写入 `artifacts/decompile/annotations.jsonl`，它会成为 `decompile:annotate` 的 E-xxx；mashbox-decomp 的常驻会话在所有支持的原生架构上都能 annotate；或
2. 把它作为 `S-x` 带外证据，写清命令与输出路径。

不要给手工结论编一个不存在的 E 号。

### 2.3 否定结论

“没找到”必须带边界：

- 写“在 `<module>` 的 `0x...`–`0x...` 范围内，用 `xrefs address=<addr>` 未发现直接引用”；
- 写“在当前 `mashbox-decomp` 的函数清单里，用 `regex=<pattern>` 未匹配到”；
- 不要写“样本不会调用 X”“没有网络功能”，除非覆盖范围足以支持。

`truncated=true`、`unresolved>0`、`limit`/`timeout` 停止、空 baseline 的 YARA 验证，都只能支持下界结论。

门禁未授权、缺工具或缺样本时写 `NOT_RUN`，不要写成否定结论或 PASS。

## 3. 升级阶梯

按信息增益选择，不要从最大输出开始。可以直接从已知 sink、注册点或桥接层进入。

| 级 | 动作 | 典型命令/位置 | 产出 | 常见误判 |
|---|---|---|---|---|
| 1 | 样本与加载信息 | `xa status --ws <ws> --json`、`artifacts/triage.json` | hash、格式、架构、入口、节表、导入 | 把入口当 OEP |
| 2 | 字符串与导入候选 | `xa stage strings`、`artifacts/triage.json` | 候选能力、端点、路径、工具名单 | 字符串/导入 = 已调用 |
| 3 | 精确查找 | `xa query decompile functions --param regex=...`、`xa query decompile xrefs --param string=...` / `--param global=...` | 函数清单、引用点 | 只查一处就下否定结论 |
| 4 | 读实现 | `decompile`、`disasm` | 调用点、参数、分支 | 把伪代码当原始语义 |
| 5 | 调用链 | `callers`、`callees --param depth=2`、`common_refs` | 上下游、共享数据 | 把间接调用当已解析 |
| 6 | 数据与分派 | `globals`、`classes`、`vtables`、结构体/全局引用 | 配置来源、虚表、对象布局 | 把地址当固定偏移 |
| 7 | 初始化/注册 | `callers` 向上追、入口/OEP、回调注册点 | 谁在何时写入/注册 | 把初始化值当运行值 |
| 8 | 行为验证 | `xa query emu run/diff`、`--watch-regs`、`--reads/--writes` | 寄存器/内存/分支的可复核差异 | 一次运行 = 全行为 |
| 9 | 运行时/外部 | 隔离环境调试、抓包、外部反编译器/调试器 | 真机/外部证据 | 把外部结果写成 XenoAnalyzer stage pass |

停止条件：问题已有直接证据，且主要替代解释已被排除；或继续搜索的信息增益低于成本。不要为了“完整”把整个函数清单搬进报告。

## 4. 标准回路

### 4.1 锁定版本与地址域

先记录：

- 样本 SHA-256、工作区、profile、`stopped_at`；
- 模块名、image base、入口/OEP；
- 函数地址是 VA、RVA 还是 file offset；
- 反作弊/保护器版本、驱动文件版本号、分析日期。

同一个样本的不同 dump、不同游戏版本、不同反作弊构建，地址不可互换。报告里的每个地址都要能回到这个版本锚点。

### 4.2 生成候选，不生成结论

从 §0 的 imports/string surface 出发，写下候选能力及其证据：

```text
候选: 进程内存读取
证据: KERNEL32.dll!OpenProcess, KERNEL32.dll!ReadProcessMemory
状态: 声明依赖，未证明调用
下一步: xrefs 到 IAT 槽，找调用点
```

候选表可以并排写，但每个候选必须有下一步判别器。

### 4.3 找实现

优先查 IAT/字符串引用，而不是按名字猜函数：

```powershell
uv run xa query decompile xrefs --ws <ws> --param string=<unique-text> --json
uv run xa query decompile xrefs --ws <ws> --param address=<iat-or-global-address> --json
uv run xa query decompile functions --ws <ws> --param regex=<name-pattern> --param limit=50 --json
```

拿到调用点后：

```powershell
uv run xa query decompile decompile --ws <ws> --param function=<addr> --json
uv run xa query decompile callees --ws <ws> --param function=<addr> --param depth=2 --json
uv run xa query decompile callers --ws <ws> --param function=<addr> --json
```

记录：调用点地址、函数地址、参数表达式、返回值用途、失败分支。不要只写“调用了 `ReadProcessMemory`”。

### 4.4 建立调用链

沿“谁调用它”和“它调用谁”两侧走，直到碰到：

- 输入源（命令行、配置文件、网络包、游戏内存）；
- 输出/sink（写内存、发网络、写文件、注册回调）；
- 保护层边界（VM 入口、反调试检查、完整性校验）；
- 无法解析的间接调用（记 `unresolved`，不要猜目标）。

`common_refs` 适合找两个函数共享的全局对象/结构；它需要 `refs` 列表，MCP 直接传数组，CLI 的 `--param` 只适合标量。`globals` / `classes` / `vtables` 用来定位配置对象和分派表：

```powershell
uv run xa query decompile globals --ws <ws> --param name=<pattern> --json
uv run xa query decompile classes --ws <ws> --param name=<pattern> --json
uv run xa query decompile vtables --ws <ws> --param class=<class-name> --json
```

### 4.5 验证行为

静态路径只说明“可能这样走”。需要行为结论时：

1. 固定 `--start`、`--max-steps`、输入和内存初值；
2. 只改一个变量（寄存器、内存、参数、输入）；
3. 用 `--watch-regs` 看关键寄存器，用 `--reads/--writes` 看内存读写；
4. 用 `xa query emu diff` 做 oracle 对比，记录差异和停止原因；
5. 一次运行只能支持该次运行的路径，不能写成“总是”。

示例：

```powershell
uv run xa query emu run --ws <ws> --param mode=pe --param start=<OEP> --param max_steps=200000 `
  --param watch_regs=r9,r10,rbp --param reads=true --param writes=true --json
```

`stop_reason != exit`、`truncated`、`unresolved` 都要在结论旁写明。

### 4.6 记录并决定下一步

每个问题结束时写：

```text
Q1 结论: <一句话>
类别/置信: OBSERVED / high
证据: E-xxx <locator>; S-x <tool/command>
推理: <从证据到结论的 1-3 步>
反证/替代: <已排除什么；还剩下什么>
限制: <覆盖范围、截断、未运行、版本>
下一步: <具体命令/判别器，或 null>
```

## 5. 按目标类型的分析模板

### 5.1 原生能力：从导入到实际调用

1. 候选：`模块!函数`，标“声明依赖”；
2. 定位：`xrefs` 到 IAT/字符串，找调用点；
3. 读实现：`decompile`，记录参数和分支；
4. 追来源：`callers` 向上找到输入源/配置；
5. 验证：必要时 `xa query emu` 或隔离环境观察；
6. 结论：写“在地址 X、条件 Y 下调用”，不写“具备某能力”除非有调用证据。

常见误判：

- 导入表里有 `WINHTTP.dll!WinHttpOpen`，不等于有网络功能；
- 字符串里有 `http://`，不等于会发起请求；
- 反编译里出现 API 名字，不等于该分支可达。

### 5.2 保护与脱壳：从候选到可信 dump

1. 结构证据：节名、入口是否在可执行节、`.text` raw size、熵；
2. 候选：`triage.candidates[]`，看 `confidence` 和 `evidence[]`；
3. 脱壳：按 `unpack-vmp.md` / `unpack-themida.md`；`recommended_route=needs_human` 按提示显式选，`unsupported` + `generic-packer` 按 `triage.md` 显式试 vmp 再 themida；
4. dump triage：格式、架构、入口、导入、节表；
5. OEP/IAT：OEP 是否落在可执行节；IAT 是否能解析到模块/函数；
6. 验证：用 `xa query decompile` 打开 dump，确认入口和至少一个关键函数可反编译；
7. 结论：写“dump 可加载/可反编译”，不要写“已完全脱壳”或“保护已移除”。

`unpack` stage 成功只证明工具流程完成；dump 可能仍有残余保护、IAT 未完全修复、OEP 不准。

### 5.3 TVM：从 listing 到语义

1. `xa stage devirt:scan`：确认 `.tvm0`、root 列表；
2. `xa stage devirt:run`：生成 listing，逐项记录 `truncated` / `unresolved`；
3. 建模：识别 fetch/decode/dispatch、handler 表、操作数编码；
4. 数据流：用 `watch_regs` 和 `reads=true`/`writes=true` 归因每条记录的读写；
5. 验证：`xa stage devirt:verify --allow-host-exec` 只对打过补丁的镜像，且必须在授权/隔离环境；
6. 结论：只有 listing 未截断、`unresolved == 0`、verify `VERIFIED` 才能写“该函数已还原”；否则写 partial。

不要把“listing 能生成”写成“VM 已还原”。不要把 handler 的局部语义外推到整个 VM。

### 5.4 网络与协议

1. 端点/字段：从字符串和导入表找 `WinHttp*`、`socket`、URL、User-Agent；
2. 发送方：`xrefs` 到字符串/导入，找构造请求的函数；
3. 编码：找长度字段、序列化、压缩、加密常量；
4. 接收方：找解析函数、状态机、校验分支；
5. 验证：用 `xa query emu` 跑构造/解析路径，或隔离环境抓包；
6. 结论：写清“字段顺序、编码、校验”，不要写“协议已完全还原”除非有双向样例。

### 5.5 APK

1. `xa stage apk:recon`：包名、版本、组件、权限；`xa stage apk:audit` 看签名与容器发现；
2. 入口：`xa stage apk:decompile --param prefix=...` 读启动 Activity/Service/Receiver；
3. 字符串/引用：`xa query apk liststring --param filter=...`、`xa query apk findrefs --param kind=string --param value=...` 找网络、加密、反射、动态加载；
4. native：`.so` 交给原生工具链；DEX 侧用 `liststring` / `findrefs` 找加载器字符串或调用点，native 方法声明/定义用 `xa query apk listmethod --param class=...` / `xa query apk getclass --param value=...` 查，不在本 skill 里解析 ELF；
5. 结论：区分 Java/Kotlin 层、native 层、资源/配置层；`findrefs` 0 命中不等于未使用（R8/D8 会内联常量）。

### 5.6 反作弊与游戏检测面

按“组件 → 检测面 → 触发条件 → 处置动作”组织，不按“怎么绕过”组织：

1. 组件：驱动、服务、用户态 loader、更新器；记录版本/哈希；
2. 驱动入口：`DriverEntry`、IRP 分发表、`IRP_MJ_DEVICE_CONTROL`；
3. 监控：`PsSetCreateProcessNotifyRoutine`、`PsSetLoadImageNotifyRoutine`、对象回调、文件过滤；
4. 校验：代码段/数据段哈希、内存扫描、模块枚举、调试器/时序检测；
5. 处置：踢出、封禁、上报、蓝屏/自保护；
6. 版本：反作弊更新频繁，地址/偏移必须绑定构建；跨版本只保留方法。

报告以防御视角写检测条件、覆盖和误报，不写可操作的绕过步骤。

### 5.7 版本差异

1. 绑定两个版本的 hash、版本号、分析日期；
2. 对比函数/字符串/导入/节表，先找“新增/删除/改变”的候选；
3. 对候选函数做 `decompile` 并排比较，记录调用链差异；
4. 用 `xa query emu diff` 或隔离环境行为对比验证；
5. 旧版本的结论标 `stale`，不要直接复用地址。

## 6. 记录与交接

### 6.1 问题/假设表

```markdown
| # | 问题/假设 | 支持证据 | 反证 | 状态 | 下一个判别器 |
|---|---|---|---|---|---|
| Q1 | 是否调用 RPM 读游戏内存 | E-012 xref @0x... | 未找到第二调用点 | SUPPORTED | 追 hProcess 来源 |
| Q2 | 是否走 VM 分派 | E-020 listing | handler 未解码 | ACTIVE | 跑 `--reads/--writes` |
```

状态只用 `ACTIVE` / `SUPPORTED` / `REJECTED` / `UNTESTED` / `UNKNOWN`。被拒绝的假设保留原因，避免下一轮重复。

### 6.2 覆盖表

```markdown
| 范围 | 方法 | 覆盖 | 限制 |
|---|---|---|---|
| 函数清单 | `xa query decompile functions` | 218422 个函数 | 仅发现，不代表全部可达 |
| 反编译 | `decompile` | 3 个函数 | 手读，未验证运行时 |
| TVM listing | `devirt run --steps 200000` | 1 个 root | `truncated=true`，下界 |
```

### 6.3 交接包

交给外部反编译器/调试器或运行时分析时，至少带：

- 样本 hash、工作区、版本/构建；
- 已确认的模块、image base、OEP、关键函数地址；
- 已确认的 E-xxx / S-x 和精确 locator；
- 未解决问题、已排除假设、下一步判别器；
- 不要带原始样本到未授权环境；不要带 live 凭据。

## 7. 常见错误

| 错误 | 为什么错 | 改法 |
|---|---|---|
| `pipeline ok=true` → “分析完成” | 只表示没有阶段失败 | 看 `stopped_at`、各 stage gate、覆盖范围 |
| 导入表 → “具备某能力” | 导入只证明声明依赖 | 找 xref/调用点/参数 |
| 字符串 → “会做某事” | 字符串只证明字面量存在 | 找引用和可达路径 |
| 一次 `emu run` → “总是这样” | 单次运行只覆盖该输入/路径 | 固定变量做对照，写停止原因 |
| `truncated` 当完整 | 截断是下界 | 提高预算或写 partial |
| 自动 YARA 规则 → 家族特征 | 单字符串规则通常不唯一 | 多 baseline、唯一性审查 |
| 手写结论编 E 号 | 手工输出不在 manifest | 用 annotate 或 S-x |
| 反作弊地址跨版本复用 | 构建变化导致偏移失效 | 绑定 hash/版本，只复用方法 |

## 8. 参考

- t-rex 的 evidence-state / investigation-strategy / REPORT 模板：<https://github.com/xxmisaoxx/t-rex>
- ThreatBytes 的 malware report schema/template（MITRE 映射与 evidence 字段）：<https://github.com/THREATBYTES/Malware-Analysis-Report-Template>
- juank115 的 reverse-engineerskill（六阶段工作流与报告模板）：<https://github.com/juank115/reverse-engineerskill>
- x64dbg-skills 的 report_template（目标/调查/证据/限制字段）：<https://github.com/dariushoule/x64dbg-skills>
- awesome-reverse-engineering（分析面分类）：<https://github.com/morluto/awesome-reverse-engineering>
- awesome-game-security（游戏/反作弊分析面）：<https://github.com/gmh5225/awesome-game-security>

只参考结构和字段，不复制上游文本。
