---
name: code_virtualizer_devirt
description: 对 Oreans Code Virtualizer 4.0（EAGLE64 黑/白 tier）保护的 Windows x64 PE 做脱壳与静态反虚拟化：识别 .cvc1/.rtcod/.rtdat/.ehx/.rtreloc 附加节，绕过加密 call-site 校验与 12 核 LZMA 壳，阻塞 stdin 被动快照，改写 .rtdat Outer 指针表做原生速度追踪，利用 MSVC /Od 明文栈帧与 12 段快照重放（Unicorn + 范围过滤钩子）恢复 25-byte CISC / rolling-key / native-call 逃逸，重建零保护 PE 并做 15/15 分支等价验证。触发词：Code Virtualizer、CodeVirtualizer、EAGLE64、EAGLE64 Black、.cvc1、.rtcod、.rtdat、.ehx、.rtreloc、Outer VM、Inner VM、CV devirt、Oreans VM。前置：Windows x64 PE、可脚本化反汇编器（IDA/Binary Ninja/Ghidra）、Unicorn 与 Triton（或等价符号执行/表达式化简）Python 环境、一次运行时快照。禁止替代路径：不要 inline hook/INT3 虚化入口（call-site 校验直接触发 int3）；不要静态提升 Inner VM（每 Outer 指令最多 5,094 次 Inner dispatch）；不要全量 18 亿指令逐步模拟或未过滤内存 hook；不要用 SMT 硬折整段 Outer 表达式。
---

# Code Virtualizer 4.0 Devirtualization

基准：swapgs64《Code Virtualizer 4.0 Devirtualization》(<https://swapgs64.github.io/#p=code-virtualizer-devirt>)，样本 `CodeVirtualizerEagleBlack.exe`（2,086,912 B / `SizeOfImage 0x6BE000`，10 节）。核心结构：**Outer VM（144 handler，`off_14000E000`）+ Inner VM（774 handler，`off_14000E490`）双层 EAGLE64**；虚化点只有 `start`（`0x140002CF0`）和 `sub_140001030`。破局点有两个：`.rtdat` 可写函数指针表 + `/Od` 明文栈帧。

**通用化用法（profile-driven）**：不要直接把本文件/参考中的地址当目标常量。先按 `references/discovery.md` 做指纹识别与定位器，产出 `target_profile.json`（section/header/虚化点/双表/pool/帧/重建参数），后续阶段只引用 profile 键；缺字段或校验失败写 `NOT_RUN`，禁止用校准样本值兜底。文中具体数值均为 `CodeVirtualizerEagleBlack.exe` 回归基准，仅用于验证定位器。

## 执行流程总览

```mermaid
flowchart LR
  P["-1 指纹 + profile<br/>discovery.md 定位器"] --> A["0 静态侦察<br/>5 附加节 / .cvc1 头 / call-site 表"]
  A --> B["1 被动快照<br/>stdin 阻塞后 ReadProcessMemory 0x6BE000"]
  B --> C["2 Cut #1 指针表追踪<br/>off_14000E000 换 160B 日志 stub"]
  C --> D["3 Cut #2 /Od 栈帧<br/>12 段快照 + Unicorn 范围重放"]
  D --> E["4 方程求解 + CFG<br/>25B CISC / rolling key / call 逃逸"]
  E --> F["5 重建 + 验证<br/>patch 2 函数 + SEH/reloc + 15/15 分支"]
```

## 硬性门禁

- **先产出 `target_profile.json`**：按 `references/discovery.md` 提取 section 角色、`.cvc1` 头/LZMA chunk、虚化点与函数槽、Outer/Inner 表与 64 页 pool、trace 段、栈帧变量、重建参数；之后所有地址/数量/常量只从 profile 取。定位器自测用校准样本回归值，绝不把回归值写死进目标流程。
- **先确认双 VM 结构**：`.rtdat` 里两张表，Outer 146 槽（144 非空，`0x1401C4298..0x1403EBEEC`，索引 `0x26/0x27` 为空）、Inner 787 槽（774 唯一 handler，`0x140133480..0x1401BC4DA`，13 空槽）；Outer 每一条 handler 自身都在 Inner VM 内执行。统计不出两张表就停下，别按普通单层 VM 处理。
- **虚化入口零改动**：`sub_140001030` / `start` 的 live bytes 受 `unk_14051B0C8` 加密表校验（`sub_14051A0FC` 验证 byte0=`E8` 指向 `sub_140516000`、byte5=`E9` 且 `rel32_live == rel32_expected - 5`）。写 `E9`/`FF 25`/`CC` 一律 `__debugbreak()`。要拿 `.rtcod` 用**被动快照**：等 stdin 阻塞后只读 `ReadProcessMemory`。
- **Outer 追踪不用单步**：把 `.rtdat` 的 144 个函数指针替换为 160 B 环形日志 stub，直接调用 `loc_1404ADED0`，以原生 CPU 速度拿到完整 Outer trace（校准：25,756 次 dispatch、2,859 个唯一 VIP、28 个活跃 opcode、3 个循环、7 个真实 if/else 菱形）。
- **求解靠 /Od 栈帧 + 12 段重放**：每个架构写最终都明文落到 `[rsp+disp]`。在 12 个非重复控制流段抓 `(GPRs, RFLAGS, ctx_10000, ctx_31000, stack)` 快照，Unicorn 加范围过滤钩子 `[FRAME_RSP, FRAME_RSP+0x370]` 重放；未访问分支在 `0x1404C447F` 清 `ctx+0x10`（`v_RFLAGS`）的 SF 强制走另一臂。
- **不做全量模拟/SMT**：整函数 ~18 亿条 x86-64 指令、单输入 45 分钟；整段符号表达式会让 SMT 挂死。288 个原子操作里 261 个由多轮循环直接解出，7 个结构固定，剩 13 条单次语句 + 7 个谓词用 basis 输入（`0`, `1<<b`, `0x11111111`, `0x12345678`）隔离重放。
- **完成判据**：重建 exe 与原始 VM 在 10 个输入上 15/15 分支结果一致、PE 校验和正确、ASLR 生效、`RtlLookupFunctionEntry` 可查 `start` 与 `sub_140001030`、IDA FLIRT 命中 `start`/`_security_init_cookie`/`__scrt_common_main_seh`/`main`。缺一项即未完成。

## 前置与工具

| 项 | 要求 |
|---|---|
| 样本 | Windows PE32+ x64；本配方对应 Code Virtualizer 4.0（Black tier 校准样本） |
| 反汇编 | IDA Pro / Binary Ninja / Ghidra；地址从目标二进制提取 |
| 运行时 | Windows x64 宿主机；`ReadProcessMemory` 被动快照（不需要调试器）；可选 Unicorn 运行 stub 追踪 |
| 符号/重放 | Unicorn（x86-64）+ 表达式化简（Triton 或自写 AST）；Python 3.10+ |
| 基线 | 原 exe 输出：`Input = 0x5a17c3e9`、`Result = 0x3a051072`；计算约 `2,830 ms`，随后阻塞 `std::cin.get()` |

校准样本前/后二进制未随文章仓库分发；文中结构、地址、数字均为该样本值，换样本重新提取。

自动提取目标 profile（Python 3.10+，仅标准库）：

```bash
python cv_discover.py target.exe -o target_profile.json
python cv_discover.py target.exe --dump snapshot_flat_image.bin -o target_profile.json
```

`cv_discover.py` 自动定位 `loader` 节、校验 64B 头与 Stafford32 `hdr_tag`、解析 32B chunk 描述符/14B LZMA 帧/`probs_size`、分类 5 类保护节、扫描 `E8 loader; E9 vmcode` 10B 虚化 stub、解析 `.ehx`/`.pdata` 函数、从可读 `.rtdat` 聚类 Outer/Inner 指针表（支持 VA/RVA），并从 vmcode 提取 `lock cmpxchg` 偏移候选与 `.rtreloc` 保留块。无 `--dump` 时 zero-raw `.text/.rtcod` 下的字段写 `not_run`；`--strict` 仅在 `status == "ok"` 时返回 0。

## 阶段 0：静态侦察

1. 读 PE 节表：5 个正常节（`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`）+ 5 个 Oreans 节：
   - `.rtdat` `0x14000A000`（VSize `0xF0000` / Raw `0x50000`，RW）：运行时表与 VM 线程上下文；
   - `.rtcod` `0x1400FA000`（VSize `0x41A000` / **Raw 0**，RX）：解压前 4.10 MiB 不存在于磁盘；
   - `.ehx` `0x140514000`（0x1DC，R--）：替换 EXCEPTION 目录（RVA `0x514010`）；
   - `.rtreloc` `0x140515000`（0xB88，R--）：替换 BASERELOC，1,132 个 DIR64 / 69 块；
   - `.cvc1` `0x140516000`（VSize `0x1A7F80` / Raw `0x1A8000`，RX）：runtime loader、加密 call-site 元数据、4 段压缩流、`0x3F80` 临时区 `unk_1406BA000`。
2. 定位虚化点：只有 `start`（`0x140002CF0`）和 `sub_140001030`（跨度 `0x140001030..0x14000277F`，`0x103A` 起 5,958 B 随机垃圾覆盖）；两者都是 `call sub_140516000; jmp loc_1404ADxxx`。
3. 反向 `.cvc1` 关键常量：`unk_14051B000` 64 B 头、`0x4B33FA12` 完整性 tag、`unk_14051B0C0` 加密 call-site 表（2 条）、4 段 14 字节帧 LZMA、`ntdll` 导出 FNV-1a 解析。细节见 `references/architecture.md`。

## 阶段 1：被动快照拿 `.rtcod`

- 启动 `CodeVirtualizerEagleBlack.exe`，保持 stdin 管道打开。程序解压 `.rtcod`、执行 `sub_140001030(0x5A17C3E9)`、打印 `Input`/`Result`，随后阻塞在 `std::istream::get(std::cin)`，所有 VM spinlock 归零。
- 立刻 `OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)`，按页 `ReadProcessMemory` 全量读 `0x6BE000` 字节（1,726 页）落盘；全程不改任何代码字节、不挂调试器、不设 `INT3`。
- 校验落盘镜像：`.rtcod` 已完整（`0x1400FA000..0x140514000`，4,300,800 B）、`dword_14051B008 == 2`（unpacked 状态）、`.rtdat` 两张表可读。
- 备选：Unicorn 模拟 `sub_140516000`/`sub_140518FC0` 解 4 个 LZMA chunk，但必须正确处理 `ntdll` 解析、14 字节帧、概率表 `0x3F80` 与 `NtProtectVirtualMemory`/`NtFlushInstructionCache`。

LZMA 细节、`unk_14051B000` 字段、call-site 校验公式见 `references/architecture.md`。

## 阶段 2：Cut #1 — `.rtdat` 指针表原生追踪

1. 用 `VirtualAlloc` 把被动 dump 映射回原基址 `0x140000000`（保持所有 RVA/指针有效）。
2. 把 `off_14000E000` 的 144 个 qword 函数指针逐个换成 160 字节日志 stub（保存现场、把当前 `op`/`VIP` 与关键寄存器写入环形缓冲、跳回原 handler 或直接记录后返回追踪循环；不改 `.rtcod`/`.cvc1` 任何字节）。
3. 直接调用 `loc_1404ADED0`（`ECX = 输入`），以原生速度运行（校准约 2.83 s），dump 完整 Outer dispatch trace。
4. 归纳指标：25,756 次 dispatch、2,859 个唯一 Outer `VIP`（`0x1404B352C..0x1404C4D44`）、28 个活跃 Outer opcode、3 个循环、7 个数据相关菱形（其余 26 个条件分支在 trace 里恒成立/恒不成立）。

实现细节、环形缓冲格式与陷阱见 `references/trace-and-lift.md`。

## 阶段 3：Cut #2 — `/Od` 明文栈帧 + 12 段快照重放

- `sub_140001030` 由 MSVC `/Od` 编译（见无意义的 `sub_140001020` spill/reload），所有源码变量与中间结果明文躺在 `[rsp+0x00..0x360]`：`[rsp+0x360]` = `arg_0 (x)`，`s0..s7` 在 `+0x20/34/28/24/2C/30/38/40`，`i/j/k` 在 `+0x170/16C/178`，`b1/b0` 在 `+0x49/48`，`h` 在 `+0x168`，`t` 在 `+0x33C`，`a/b` 在 `+0x44/58`，返回 `EAX` 在 `+0x340`。
- 从 Outer trace 取 **12 个非重复控制流段** 的完整快照（GPRs、RFLAGS、`ctx_10000`、`ctx_31000`、栈），在 Unicorn 中只重放这 12 段；内存钩子范围限制 `begin = FRAME_RSP, end = FRAME_RSP + 0x370`。
- 强制翻转未访问分支：最终分支 `0x1404C447F` 在输入 `0x5A17C3E9` 下只走 `< 0` 臂；克隆快照并清 `ctx+0x10`（`v_RFLAGS`）的 SF，重放得到 `BB_FIN_EL`（`0x1404C46F0..0x1404C494E`）。
- 两个重放修正：① 每个 25 字节 CISC 栈写（`op=0x1E, 0x65..0x69`）在写 `[rsp+disp]` 前有 **两次 dummy 32-bit 读**，剥离尾部最多两条自读才拿到真源操作数；② `if` 臂的停止条件用 `vip >= merge_vip`，不用 `vip == start_of_else`。
- 求解：12 段共捕获 288 个原子读写/分支操作，覆盖 100% 可达字节码。多轮循环直接解 261/288，7 个无条件/管家转换结构固定；剩余 13 条单次语句 + 7 个分支谓词，对每块 ~15 op 用 basis 输入（`0`, `1<<b`, `0x11111111`, `0x12345678`）隔离重放反推常数/掩码/移位，不用 SMT。

细节见 `references/trace-and-lift.md`。

## 阶段 4：Outer 语义与 CFG 重建

- **25 字节多态 CISC（`op=0x1E, 0x65..0x69`，占动态 trace 88.1%）**：六个 handler 共享同一 CISC ALU/内存核心，只在 13 字节加密头 `bc[0..12]` 的字段排列不同；trailer `bc[13..24]` 统一为 `has_imm32 / 加密 imm32 / 0x0010 v_RFLAGS / sub-op / 0x00000019 step`。每个架构 32-bit 栈写由 6–7 条 25 字节 op 链组成（地址在 `ctx+0xF8`、值在 `ctx+0x38` 各加密计算，store op 解密后先两次 dummy 读再写）。
- **rolling-key ratchet**：`op 0x17 + 0x18`（909 对相邻）折叠 `ctx+0x1B0/0x198` 到 `ctx+0x280/0x254`，不动架构 GPR/栈槽。
- **分支**：有符号幅值偏移，`op 0x0D/0x3D/0x3E`（17 B）与 `op 0x0F/0x42`（8 B），bit31 表方向（1=后跳），如 `op 0x0F @ 0x1404BDD98` 的 `A8 9F 00 80` = `-0x9FA8` → `0x1404B3DF0`。
- **原生调用逃逸**：`op 0x02 @ 0x1404C42B4`（11 B）内嵌目标 RVA（如 `0x1020` = `sub_140001020`）；VM 退出上下文、marshaling `v_RCX -> ECX`、原生调用、捕获 `EAX` 后从 `0x1404C42BF` 恢复。
- 汇总 12 段得到 CFG：8 个 32-bit 状态字 `s0..s7`、7 轮外循环（含 4 轮内循环）、10 轮倒计时循环、一次原生调用 `sub_140001020`、7 个条件菱形。block 列表与每块公式在 `references/architecture.md`。

## 阶段 5：零保护重建与验证

1. 把恢复后的 `sub_140001030` 编译为 freestanding x64（`0x416` B，零 `.rdata`/常量池引用，唯一 rel32 调用 `sub_140001020`：`E8 28 FC FF FF` @ `0x1400013F3`）；写入原槽 `0x140001030`，余下到 `0x14000277F` 用 `0xCC` 填满。
2. 恢复 `start` 18 字节：`48 83 EC 28 E8 C7 03 00 00 48 83 C4 28 E9 72 FE FF FF`（`call _security_init_cookie` `0x1400030C0` + tail jmp `__scrt_common_main_seh` `0x140002B74`；由 `.pdata`/`0x4934` UNWIND_INFO 与 `loc_1404ADE60` 轨迹唯一确定）。
3. 修 SEH：在 `.rdata` 尾部 `0x140005440` 写新 24 字节 `UNWIND_INFO`（`01 14 0A 00 14 34 0E 00 14 32 10 F0 0E E0 0C D0 0A C0 08 70 07 60 06 50`，`.rdata` VSize `0x143C -> 0x1458`），把 `RUNTIME_FUNCTION[0]` @ `0x140007000` 改为 `{0x1030, 0x1446, 0x5440}`，EXCEPTION 目录指回 `.pdata` (`0x7000`)。
4. 搬 reloc：`.rtreloc` 块 0（`0x140515000`，`0x30` B，PageRVA `0x4000` 的 20 个 DIR64）切到新 `.reloc` @ `0x14000A000`；块 1–68 只重定位 `.rtdat`，丢弃。
5. 删 5 个 VM 节（`.rtdat/.rtcod/.ehx/.rtreloc/.cvc1`）；`NumberOfSections = 6`、`SizeOfImage = 0xB000`，重算 `OptionalHeader.CheckSum`。
6. 验证：重建 exe `19,456 B`（原 `2,086,912 B`）；10 个输入 15/15 分支等价；Windows loader ASLR 下 `RtlLookupFunctionEntry` 对 `start`/`sub_140001030` 均有效；IDA FLIRT 命中 `start`/`_security_init_cookie`/`__scrt_common_main_seh`/`main`。

具体字节、UNWIND_INFO、reloc 与 10 输入表见 `references/rebuild-and-verify.md`。

## 常见坑

| 陷阱 | 症状 | 规避 |
|---|---|---|
| inline hook `sub_140001030`/`sub_140516000` | 进程收到未处理 `STATUS_BREAKPOINT`（`int 3`） | `sub_14051A0FC` 校验 live bytes；改走被动快照/指针表 |
| 静态 lift Outer handler | 卡在 Inner 表；路径爆炸（VIP 由 `[rbp+260h]`/rolling key/缓存状态决定） | 用 Cut #1 + Cut #2，不静态进入 Inner |
| 整函数符号执行 + SMT | `BB_INIT` 即失败，AST 数 MB | 分段快照 + 方程求解 + basis 探测 |
| 全量 Unicorn 模拟 | 单输入 ~18 亿指令，约 45 分钟；未过滤内存 hook ~5000 万次 | 只重放 12 段 + 范围过滤 `[FRAME_RSP, FRAME_RSP+0x370]` |
| 忘记 `mov rsp` / 栈帧偏移 | 变量读错 | `/Od` 栈帧明文 `[rsp+0..0x360]`，快照用 `FRAME_RSP` 固定 |
| 把 dummy 预读当真操作数 | def-use 错乱 | CISC 栈写前剥离最多 2 条自读 |
| `if` 停止条件用 `vip == else_start` | 漏掉跳过 else 的跳转 | 改用 `vip >= merge_vip` |
| 未访问分支拿不到 | 布尔覆盖不全 | 在 `0x1404C447F` 克隆快照清 SF，强制 `BB_FIN_EL` |
| 直接删节不修 SEH/reloc | 异常展开/ASLR 崩 | 新 UNWIND_INFO + 块 0 `.reloc` + 重算 checksum |
| 改 handler 机器码 | 常数字节/校验失效 | handler 与 `.cvc1` 代码零改动，只改 `.rtdat` 指针 |

## Path Selection

| 问题 | 文件 |
|---|---|
| 目标指纹、profile schema、各字段不变量定位器、校准样本回归自测、失败降级 | `references/discovery.md` |
| 10 节布局、`.cvc1` 头/LZMA chunk/call-site 表、双 VM 表、context pools、micro-VM、lazy cache、Outer opcode map、VM_CTX、BB 公式 | `references/architecture.md` |
| 被动快照、Cut #1 指针表追踪、Cut #2 `/Od` 栈帧/12 段重放、dummy 读、强制分支、方程求解 | `references/trace-and-lift.md` |
| `sub_140001030` patch、`start` 恢复、SEH/reloc、删节、checksum、15/15 分支验证矩阵与交付清单 | `references/rebuild-and-verify.md` |
| 自动生成 target_profile.json（header/chunks/sites/.pdata/双表/lock/reloc） | `cv_discover.py` |
