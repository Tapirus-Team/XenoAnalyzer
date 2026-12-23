# 分析报告: pe-gnu-marker.exe

中文叙述 + 英文标识符；顺序遵循 机制 → 证据 → 局限。

| 字段 | 值 |
| --- | --- |
| session_id | `ses-20261222-205447-5c0cd2` |
| sample_sha256 | `85f846ad0637f89111b288617065e8e9c48a74ba53e5ff2c7f1b884385a0279d` |
| format / arch / size | PE / x86-64 / 5145 bytes |
| goal | 分析样本入口点并总结机制、证据与局限 |
| route | native-x64 |
| playbook | native |
| generated | 2026-12-22T20:55:48+08:00 |

## 0. 主模型分析总结

## 机制

样本 `sample/pe-gnu-marker.exe`（sha256 `85f846ad0637f89111b288617065e8e9c48a74ba53e5ff2c7f1b884385a0279d`，5145 字节）是一个**最小 PE32+ 夹具/标记体，而不是带载荷的恶意程序**。其入口点就是全部逻辑：

- 入口 RVA `0x1000`，VA `0x140001000`（ImageBase `0x140000000`），位于可执行的 `.text` 节内（`artifacts/triage.json`: `entry_in_exec=true`）。
- `.text` 原始数据（文件偏移 1024，RVA 0x1000）前 11 字节为 `48 83 ec 28 31 c0 48 83 c4 28 c3`，之后直到节区末尾**全为 0x00**（十六进制直读 `sample/pe-gnu-marker.exe` offset 1024..1535）。
- 指令语义：`sub rsp,0x28`（Win64 影子空间对齐）→ `xor eax,eax`（返回值 0）→ `add rsp,0x28` → `ret`。即 `int32_t sub_140001000(void) { return 0; }`，无 call、无间接跳转、无内存解引用、无全局数据访问、无导入调用。
- 因此“运行时行为”= 立即以 `rax=0` 返回。映像其余部分同样空：8 个节区（`.text/.data/.rdata/.pdata/.xdata/.idata/.reloc/.bss`）raw_size 各 512，除 `.text` 前 11 字节外熵为 0；导入 0、导出 0、无 TLS/回调、无资源（`artifacts/triage.json`）。
- 文件唯一非零内容是 25 字节 overlay（offset 5120..5144）：ASCII `XA_UNIQUE_MARKER_7f3c9a1e`，即测试/去重标记；`overlay_size=25` 与文件长度 5120+25 完全吻合（`artifacts/triage.json`、`artifacts/strings.json`、`artifacts/yara/validation.json` offset 5120 len 25 命中）。
- 关于 triage 给出的 `iat-obfuscation(medium)` 候选：其唯一证据是“no imports”，属**启发式产物而非实证**——入口代码不存在任何需要解析的间接引用，也没有导入目录可被混淆（见 Finding F-4）。

## 证据

| 结论 | 证据（工作区实际产物） |
| --- | --- |
| 入口为 11 字节桩，反编译等价 `return 0;`，4 条指令 1 个基本块，由 EntryPoint 高置信发现 | `artifacts/decompile/inventory.json`（`sub_140001000`, size 11, 4 instructions）；`decompile_query op=decompile va=0x140001000`（`signature: int32_t sub_140001000(void)`，`callees/callers = []`，`structure: 0 ifs/switches/loops`） |
| 入口机器码逐字节 | `read_artifact sample/pe-gnu-marker.exe mode=hex offset=1024` → `48 83 ec 28 31 c0 48 83 c4 28 c3` |
| 运行时行为：4 步后 exit，`rax=0`，rsp 复原 0x601ff000，0 次内存写、1 次读（ret 弹出返回地址 0x601feff8），`non_deterministic=false` | 本次查询 `emu_query op=run` → `artifacts/emu/run-20261222-205515/{result.json,trace.jsonl,reads.jsonl,writes.jsonl}`；trace 逐条为 `48 83 ec 28` / `31 c0` / `48 83 c4 28` / `c3` |
| 可复现性（多次运行 trace 逐字节一致） | 本次 run-20261222-205515 的 `trace.jsonl` sha256 `cf23ad70f5a8…` 与 run-20261222-204155、run-20261222-201951 相同；且 manifest 阶段 `emu:run` 门 `emu.diff` 记录 `run-20261222-204156 vs run-20261222-204156-2: identical` |
| 入口之后无第二段代码/数据 | `.text` hex 直读；从 `0x14000100b` 起仿真第 1 步即 `read from unmapped memory at 0x0`（`artifacts/emu/run-20261222-202001/result.json`，`00 00`=`add [rax],al`, `rax=0`），记为带边界的否定结果 |
| 映像为最小夹具：0 导入/导出/TLS/资源，8 节区，overlay 25 | `artifacts/triage.json`（阶段 `triage`）、`artifacts/strings.json`（7 条 ascii，其中 6 条为节区名） |
| 能力画像：capa 33 特征但 `rules/attacks/mbc` 全空；安全项 ASLR=Expensive、DEP=Fail、CHECKSUM=Fail、CDC=Unsupported、模拟与签名 Fail | `artifacts/capabilities/capa.json` |
| 唯一可落地的检测签名：marker 字符串 | `artifacts/yara/draft.yara`（`XA_pe_gnu_marker_str_1`, `$s1 = "XA_UNIQUE_MARKER_7f3c9a1e" ascii` + `uint16(0)==0x5A4D`），阶段 `yara:compile` / `yara:validate` 均 pass，`artifacts/yara/validation.json` 命中 offset 5120 |

Notebook 记录：Q1（入口点机制）已填答案；F-1（入口桩 `return 0`）、F-2（4 步 exit 确定性复现）、F-3（最小夹具 + overlay 标记）、F-4（iat-obfuscation 无实证）为 OBSERVED/DERIVED；H1 已确认；1 条带边界否定结果（`.text` 无第二段逻辑）。

## 局限

- **盲验证未执行**：F-1..F-4 在 notebook 中状态为 `unverified`——我没有调用 `verify_findings`（soft budget 已超，且每条 finding 均直接锚定已读产物/阶段记录）；读者应把“已核验”理解为本轮自查而非独立验证者结论。
- **仿真是非 OS 模型**：`xa-emu` 的 `imports_emulated=true` 仅表示合成桩，不体现真实 WinAPI 行为；`stop_reason=exit` 是触及哨兵 `0x7ff900001000` 的受控停止（`gate emu.run: stopped at the sentinel / --until address`），不能推广为“真实 Windows 上同行为”。样本无导入，这个限制对本例影响为零，但仍属范围限定。
- **未运行的分支**：`unpack:vmp`、`unpack:themida`、`devirt:scan/run/verify`、`decompile:annotate`、`apk:*` 均为 NOT_RUN（非 APK 工作区 / 无 `.tvm0` / 无壳特征）。因此本报告不声称“已穷尽排除加壳或虚拟化”，只声称在 0 导入、8 节区全零、入口 11 字节的直接证据下没有任何加壳/虚拟化痕迹。
- **无基线对照**：YARA `validation.json` 的 `baseline: []`，唯一规则只是 marker 字符串命中，不能作为恶意家族判定依据；capa 无规则/ATT&CK/MBC 命中，亦不支持任何行为归因。
- **静态读数的边界**：`.text` 之外各节区我只做了抽样十六进制直读（各 64–384 字节）而非全量 dump；“全零”结论主要依据 `artifacts/triage.json` 报出的各节区 entropy = 0 / -0.0 与被抽样内容一致，未做全 8 节区逐字节遍历。
- **结论强度**：本样本的“机制”是被构造出来的最小可复现入口桩（H1：夹具而非真实载荷）。这解释了为何全流程（triage → decompile → strings → capa → emu → yara）都能 pass 却毫无恶意特征——是夹具的预期结果，不是分析漏判。

## 1. 问题与机制摘要

### 问题

| # | 问题 | 范围 | 成功判据 | 停止条件 | 状态 | 回答 |
| --- | --- | --- | --- | --- | --- | --- |
| Q1 | 样本入口点 0x140001000 实际做什么？机制、证据与局限是什么？ | sample/pe-gnu-marker.exe (sha256 85f846ad...), entry VA 0x140001000 / RVA 0x1000 | 入口路径的指令级证据 + 反编译文本 + 可复现的仿真结果相互一致；并说明未覆盖的部分 | 入口路径完全追踪且复现（或记录仿真/静态局限） | open | 入口是 11 字节桩：48 83 ec 28 / 31 c0 / 48 83 c4 28 / c3，即 `return 0;`；仿真 4 步 exit、rax=0、无写内存、多次 trace 一致；入口之后 .text 全零；映像为最小夹具 PE，唯一标识 XA_UNIQUE_MARKER_7f3c9a1e 位于 25 字节 overlay。 |

### 机制摘要

- F-1 [OBSERVED / high / unverified]: 入口桩 `return 0`（4 条指令，11 字节）
- F-2 [OBSERVED / high / unverified]: 仿真 4 步 exit，rax=0，确定性可复现
- F-3 [OBSERVED / high / unverified]: 映像为最小 PE 夹具，唯一标识在 25 字节 overlay
- F-4 [DERIVED / medium / unverified]: iat-obfuscation 候选无实证支持（仅“无导入”启发式）

## 2. 经核验 Findings

| ID | 结论 | 分类 | 置信度 | 盲审状态 | 地址 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| F-1 | 入口桩 `return 0`（4 条指令，11 字节） | OBSERVED | high | unverified |  | artifact:artifacts/decompile/inventory.json (sub_140001000, 11 bytes, 4 instructions, decompiled to `return 0;`); artifact:sample/pe-gnu-marker.exe (hex at raw 1024 (RVA 0x1000): 48 83 ec 28 31 c0 48 83 c4 28 c3); stage:decompile:open (1 function, 1 decompiled, EntryPoint (High confidence)) |
| F-2 | 仿真 4 步 exit，rax=0，确定性可复现 | OBSERVED | high | unverified |  | artifact:artifacts/emu/run-20261222-205515/result.json (steps=4, stop_reason=exit, return_value=0x0, writes=0, read_entries=1, non_deterministic=false); artifact:artifacts/emu/run-20261222-205515/trace.jsonl (4 条 trace，sha256 cf23ad70... 与 run-20261222-204156 一致); stage:emu:run (diff run-20261222-204156 vs -2 identical; 本次查询 run-20261222-205515 再次复现) |
| F-3 | 映像为最小 PE 夹具，唯一标识在 25 字节 overlay | OBSERVED | high | unverified |  | artifact:artifacts/strings.json (7 条 ascii 字符串，其中 1 条 unique marker); artifact:artifacts/yara/validation.json (XA_pe_gnu_marker_str_1 命中 offset 5120 len 25); artifact:artifacts/triage.json (0 imports, 0 exports, no TLS, no resources, overlay_size 25, 8 sections); stage:triage (PE x86-64, 8 sections, 0 imports) |
| F-4 | iat-obfuscation 候选无实证支持（仅“无导入”启发式） | DERIVED | medium | unverified |  | artifact:artifacts/triage.json (candidate iat-obfuscation(medium) 证据仅为 'no imports'); artifact:artifacts/emu/run-20261222-205515/trace.jsonl (trace 中无间接调用/内存解引用); artifact:artifacts/capabilities/capa.json (rules/attacks/mbc 均为空；未通过 DEP/ASLR/签名检查) |

## 3. 假设与否定边界

### 假设

| ID | 假设 | 状态 | 备注 |
| --- | --- | --- | --- |
| H1 | 该样本是测试/标记类夹具 PE，而非具有真实载荷的恶意软件；入口桩的存在意义是提供可确定复现的仿真/反编译基线。 | confirmed |  |

### 否定结果（带边界）

| 范围 | 查询 | 结果 | 作者 |
| --- | --- | --- | --- |
| .text 512 字节原始数据（sample/pe-gnu-marker.exe raw 1024..1535）+ xa-emu 单步仿真 artifacts/emu/run-20261222-202001/result.json | 从 0x14000100b 起是否还存在代码/数据？.text 是否存在第二段逻辑？ | .text 入口之后为全零填充；从 0x14000100b 仿真第 1 步访问 0x0 失败（no further code） | freehand |

### 开放线索（非证据）

- 无线索记录。

## 4. 阶段与 NOT_RUN / 局限

| Stage | Status | Gate | Verification | Summary |
| --- | --- | --- | --- | --- |
| triage | ok | triage.parse | pass | PE x86-64, 8 sections, 0 imports; candidates: iat-obfuscation(medium); route: native-x64 |
| decompile:open | ok | decompile.session | pass | mashbox-decomp session open: 1 functions, 1 decompiled, format Pe, token 0 |
| strings | ok | strings.extract | pass | 7 strings (ascii 7, utf16 0) |
| capabilities | ok | capa.analyze | pass | 33 feature(s), 0 ATT&CK, 0 MBC, 9 security check(s) |
| emu:run | ok | emu.run | pass | xa-emu pe emulation stopped: exit after 4 steps, ret=0x0; imports are emulated stubs |
| yara:suggest | ok | yara.features | pass | 1 rule(s); 6 rejected |
| report | ok | report.evidence | pass | report written (11638 bytes) |
| yara:compile | ok | yara.compile | pass | compiled draft.yara |
| yara:validate | ok | yara.validate | pass | validate draft.yara: pass (1 rule(s) hit the target) |

- 当前记录中没有 NOT_RUN / failed 阶段；结论仍受工具覆盖范围与样本版本限制。

## 5. 角色预算与工具使用统计

| Role | Model | Steps | Tool calls | Input tokens | Output tokens | Stop reason | Budget mode | Soft notices |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| freehand | deepseek-flash | 19/40 | 57/120 | 437788 | 13324 | completed | soft_only | 2 |
