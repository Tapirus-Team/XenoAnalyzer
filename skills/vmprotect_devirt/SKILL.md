---
name: vmprotect_devirt
description: 对 Windows x64 PE 上的 VMProtect 3.12（3.x 同类布局）做静态反虚拟化：剥离 .80R 打包壳、捕获 OEP 并重定位 VMP_CORE、解密 .oPe VM 的 VIP 与 259 个 handler、按后向活跃度切片做 100% handler 分类、静态折叠 salted CRC32/RDTSC/反断点/VMP_CORE 完整性循环、恢复 CFG/SSA 并交给 LLVM -O3 化简、拼接单指令 SSE2 岛与虚化 CALL 续体、重建零 VMP 的 .devirt/.idata2 并用 0xCC 擦除验证。触发词：VMProtect、VMP、VMP 3.12、vmp312、vmp devirt、反虚拟化、devirtualization、.80R、.oPe、VM_ENTER、DISPATCH、VMP_CORE、VIP 解密、salted CRC32、handler 分类、SSE2 island、零 VMP 重建。前置：目标为 Windows x64 PE，具备可脚本化反汇编器（IDA Pro 9.x / Binary Ninja / Ghidra）、一次运行时 OEP 转储手段（调试器或 API hook，Windows x64 宿主）与 Python 3.10+；LLVM opt 可选。禁止替代路径：不做原始 LZMA 离线解压（流密码在虚拟化 packer 内）、不靠助记符启发式分类 handler、不在 devirtualize 完成前改 .text、不用离线 CPU 模拟器硬啃反仿真。
---

# VMProtect Devirtualization

以 swapgs64《VMProtect 3.12 Devirtualization》为基准的完整配方：`.80R` 壳只做一次运行时 OEP 转储剥离；`.oPe` 的 App VM 100% 静态恢复。文中地址、salt、opcode 是校准样本的值，换样本必须从目标二进制重新提取，不得照抄。

**通用化用法（profile-driven）**：先按 `references/discovery.md` 做指纹识别与定位器，产出 `target_profile.json`（packer/App VM 入口、handler 表、VIP 解密参数、CRC 表/key/salt、`VMP_CORE` 布局、函数清单、import 站点、重建参数），后续阶段只引用 profile 键；缺字段或校验失败写 `NOT_RUN`，禁止用校准样本值兜底。文中具体数值均为 `crackme.vmp.exe` 回归基准，仅用于验证定位器；`vmp312_check.py` 的默认参数也只是该样本值。

## 执行流程总览

```mermaid
flowchart LR
  P["-1 指纹 + profile<br/>discovery.md 定位器"] --> A["0 原生基线<br/>stdout / exit code / 耗时"]
  A --> B["1 .80R 侦察<br/>熵分区 + 双 VM 镜像"]
  B --> C["2 运行时 OEP dump<br/>PAGE_READONLY 守卫"]
  C --> D[".vmpctx + VMP_CORE<br/>自 XOR 重编码"]
  D --> E["3 .oPe VM 静态分析<br/>VIP / handler / CRC"]
  E --> F["4 CFG/SSA + LLVM -O3<br/>SSE2 岛 / CALL 续体"]
  F --> G["5 零 VMP 重建 + 验证<br/>.devirt + .idata2 + 0xCC"]
```

## 硬性门禁

- **先产出 `target_profile.json`**：按 `references/discovery.md` 提取 packer 入口/zone map、packer 与 App VM 的 `VM_ENTER`/`DISPATCH`/handler 表、VIP 解密参数、CRC 引擎表/key/salt、`VMP_CORE` 布局与 magic、函数清单与 wrapper/real VIP、import 站点模板、重建参数；之后所有地址/数量/常量只从 profile 取。校准样本数值只用于定位器回归自测，不得硬编码进目标流程。
- **先拿原生基线**：在 Windows 上完整运行原 exe，录制 stdout、退出码、耗时。先看 `main` 尾部是否有 `Sleep`（案例是 `Sleep(7000)`，全流程 8.82 s 里 7 s 是睡眠），别用 5 秒超时误判 VM 慢。
- **拆分两个问题**：`.80R` 打包层用一次运行时 dump 解决；`.oPe` App VM 用纯静态恢复。不要试图离线解压 Zone 3（压缩流在 packer VM 内被流密码加密，raw LZMA 扫描 0 命中）。
- **`.text` 在 devirt 前保持原样**：全局 CRC 表覆盖 `.text`，`RDTSC` 取模随机抽块校验；提前改导入调用点会随机毒化 `VM_EXIT`。只在零 VMP 重建阶段统一切换 `.text` 的 162 个导入点。
- **handler 分类只用后向活跃度切片**：精确 x86-64 读写集与 RFLAGS 依赖，支持 8/16 位 VREGS 索引与复合槽；未知 handler 必须为 0。禁止助记符匹配（死 `shld/shrd` 诱饵会误判 3 个 ALU op）。
- **静态折叠优先于模拟执行**：`RDTSC=0`（先扫全表证明所有索引同归一处）、salted CRC32、三连反断点、`VMP_CORE` 自校验循环全部静态折叠；离线 CPU 模拟会卡在 `gs:[0x60]`/PEB/`OSBuildNumber` 与伪造 CPUID。
- **完成判据要可观测**：重建 exe 的 stdout 与 golden 逐字节一致、退出码一致、`.oPe`+`.80R` 全量 `0xCC` 后无 `STATUS_BREAKPOINT`。缺一项即未完成，写 `NOT_RUN` / 失败原因，不写“已还原”。

## 前置与工具

| 项 | 要求 |
|---|---|
| 样本 | Windows PE32+ x64；本配方只验证 3.12 x64；32 位/ARM64 写 `NOT_RUN` |
| 反汇编 | IDA Pro 9.x（脚本改库/反编译）、Binary Ninja 或 Ghidra；地址一律从目标二进制提取 |
| 运行时转储 | Windows x64 宿主 + 调试器或 hook（x64dbg/Frida/自写 DLL）；也可 `CreateProcessW(CREATE_SUSPENDED)` + `VirtualQueryEx` 无 hook 转储 |
| 静态提升 | Python 3.10+；LLVM `opt`/`clang`（文章用 22.1 `-O3`，其他版本的同一优化管线可达同等化简） |
| 自动提取 / 校验 | `vmp_discover.py`（生成 `target_profile.json`）+ `vmp312_check.py`（校准门禁） |

校准样本（文章配套，可作回归基准）：<https://github.com/swapgs64/swapgs64.github.io/tree/main/vmp3.12>，含 `crackme.vmp.exe`、`crackme.unpacked.exe`、`crackme.devirt.exe`、`ida_db.zip`。

自动提取目标 profile（Python 3.10+，仅标准库；Capstone 仅增强 CRC handler/可达性）：

```bash
python vmp_discover.py crackme.unpacked.exe -o target_profile.json
python vmp_discover.py crackme.vmp.exe -o target_profile.json
python vmp_discover.py target.exe --dump target_snapshot.bin -o target_profile.json
```

`vmp_discover.py` 自动定位 256 槽相对 handler 表、VM_ENTER/DISPATCH、VIP 解密参数、wrapper VIP（按 `.pdata`/调用引用过滤 12 类函数入口）、`.vmpctx` 自 XOR core、12B 全局 CRC 描述符表（含 XOR key 穷举校验）、4 个 salted CRC handler、导入 trampoline 模板与高熵 zone；失败字段与下游 trace/golden 明确列入 `not_run`，不套样本地址。`--strict` 仅在 profile `status == "ok"` 时返回 0。

辅助校验脚本（仅标准库）：

```bash
python vmp312_check.py vip 0xA165469D 0x6C737A9D      # 0x140368127 / 0x14002735C
python vmp312_check.py crc crackme.unpacked.exe --table-rva 0x22B7E8 --count 3251
python vmp312_check.py vmpcore crackme.unpacked.exe --rva 0x37D000
```

`vmp312_check.py` 是校准门禁：`vip` 验证 VIP 解密链；`crc` 解析 PE 并把 CRC 表描述符逐条与块内容的 CRC-32 变体（init=0、反射多项式 `0xEDB88320`、末尾取反）对照，遇到首个零槽即视为表尾，后续槽只统计不校验；`vmpcore` 验证 `+0x90/+0x98` 的自 XOR magic。换样本用 `--table-rva` / `--xor-key` / `--crc-salt` / `--rva` 指向实际值，先 `--count` 覆盖到表尾。

## 阶段 0：原生基线

1. 在 Windows x64 上运行原 exe，超时给足，保存完整 stdout、退出码、wall time。
2. 在反汇编器里看 `main` 尾部与可疑大延时（`Sleep` 等），把计算时间与墙钟分开记。
3. 记录样本 SHA-256；基线不可复现就停。

校准值：`crackme.vmp.exe` → `8.82 s` 墙钟（`~1.82 s` VM + `Sleep(7000)` @ `0x14000167E`），`Composite fingerprint : 886051529.999462`，`Exit code : 201`，10 项数学基准输出。

## 阶段 1：`.80R` 静态侦察

- 对 `.80R` 做 128 KiB 窗熵扫描，按文章四区定位：Packer VM engine（`PACKER_VM_ENTER`、`DISPATCH`、256 handler 表、4 张 salted CRC 查找表）、Packer helper bytecode、密文+压缩节 blob（熵 7.998+）、主 packer bytecode + PE 元数据（Packer EP、主 `VIP0`、Mini Import Dir、LoadConfig、VMP 异常 `.pdata`）。
- 记录 Packer EP → `push imm32; call PACKER_VM_ENTER`，用 `vip` 解密 `VIP0`。对 Zone 3 不要尝试 raw LZMA 雕刻。
- 可选但推荐：对 `.80R` 与 `.oPe` 做 handler 表镜像比对（256/256 槽、259/259 变体、live 指令数、VIP cipher、4 个 salt、CRC XOR key），确认是同一 VM 的 relocation 克隆。
- **门禁**：四区范围、Packer EP、`VIP0`、handler 表、4 个 CRC 表地址与 salt 全部落表；无法定位时不得进入 handler 语义恢复。

细节与四区表见 `references/architecture.md`。

## 阶段 2：运行时 OEP 转储（剥离 `.80R`）

1. hook `NtProtectVirtualMemory`：**忽略** `.text` 变成 `0x40 (RWX)` 的时刻（此时还没解压完）；只在 `.text` 变回 `0x20 (PAGE_EXECUTE_READ)` 时布 `PAGE_READONLY` 守卫。
2. 守卫触发后确认 RIP 落在 OEP（校准样本 `0x1400120C8`，`mainCRTStartup`）。
3. 转储完整内存镜像（按 RVA 1:1 落盘、`AddressOfEntryPoint` 设为 OEP）；同时转储 `VMP_CORE`（`0x198` B，全局 `0x140060900` 指向它）与其 `+0x08` 指向的 `STARTUPINFOA`（`0x68` B）。
4. 新建 `.vmpctx` 节（校准样本 `0x14037D000`，RW）放这两块；改 `0x140060900 -> 0x14037D000`，`ctx+0x08 -> 0x14037D1A0`；再把 `+0x90` 与 `+0x98` 按 `old_p60900 ^ new_base` 重编码（保留 `p ^ 0x81B2D129C45DA18E` / `(p^0x10) ^ 0x81B2D129C45DA18E`）。
5. 运行 `vmp312_check.py vmpcore <unpacked> --rva 0x37D000` 验证；独立运行 unpacked（不跑 `.80R`）应 bit-exact 复现 golden。
6. 无 hook 备选：`CreateProcessW(CREATE_SUSPENDED)` + `VirtualQueryEx` 转储同两段数据。

校准值：unpacked 独立运行 `rc = 201`、计算耗时 `460.4 ms`（另加 7 s Sleep）、stdout 与 golden 逐字节一致。

详细脚本片段、守卫时序、`.vmpctx` 重编码与导入 stub 结构见 `references/unpack-and-dump.md`。

## 阶段 3：`.oPe` VM 静态分析

- 定位虚化函数入口 trampoline（`jmp` 到 `push imm32; call VM_ENTER`），`vip` 解密得到 wrapper `VIP0`；定位 `VM_ENTER`、`DISPATCH`（`movzx edx, byte [rsi]; inc rsi; jmp [r11 + rdx*4]`）与 256 项 handler 表（校准样本 `0x14006B480`）。
- 寄存器约定：`RSI = VIP`、`RBP = VSP`、`RSP = VREGS`（`(VSP - 0x200) & ~0xF` 的 512 B 虚拟寄存器堆）、`R11 = handler 表基址`；`[VSP+0x00..0x88]` 是 18 槽原生帧（含 RFLAGS、RET_ADDR）。
- **handler 分类**：对每个 handler 从架构根做后向活跃度切片，剥离纯死指令后按语义归入 13 类（`VM_PUSH/POP_REG`、`VM_READ/WRITE_MEM`、`VM_ADD/SUB`、`VM_NOR/NAND`、`VM_SHL/SHR/SHLD/SHRD`、`VM_MUL/IMUL/DIV/IDIV`、`VM_GET/SET_VSP`、`VM_PUSH_IMM`、`VM_POP_FLAGS`、`VM_CRC32`、`VM_RDTSC/CPUID`、`VM_CALL_NATIVE`、`VM_JMP/EXIT`）。必须同时处理 8 位与 16 位 VREGS 索引、复合槽双语义，以及 `VM_JMP` 无分支条件跳转、`CQO` 的 `-(x>>63)` 模拟。
- **完整性模型**：4 个 `VM_CRC32` handler（`0x3A/0x68/0x8C/0xF7`，各自 1 KB 表 + per-byte salt）、全图 12 字节 CRC 描述符表（`enc_rva/enc_len/neg_crc`，XOR key `0x3B377D0B`）、`VM_EXIT` 前三连反断点（`0xCC` / `CD 03` / `0F 0B`）、函数体内联 `VMP_CORE` 自 XOR 完整性循环（`^ 0x81B2D129C5262E9E` 与 `PEB.OSBuildNumber`）。
- **门禁**：handler 分类覆盖 100%（校准样本 259/259 变体、0 未知）；`vmp312_check.py crc` 通过；记录每个函数 wrapper `VIP0` → 真实 `VIP0`。

细节见 `references/architecture.md` 与 `references/static-devirt.md`。

## 阶段 4：CFG / SSA 恢复与 lifting

- 只读镜像范围开到**完整 PE**（`0x140000000..` 全图，包含 `.pdata` slack 与 `MZ` 头）：VIP 可能落在 `.pdata` slack（如 `0x14002735C`），常数可从 MZ 头读取。
- 静态折叠：`RDTSC = 0`（先用 helper/脚本遍历全部 CRC 表索引，证明所有索引都落到同一 exit，才允许折叠）、salted CRC32 校验、三连反断点、`VMP_CORE` 自校验循环。
- 处理控制流：`[VSP+0x90]` 是 `VM_EXIT` 下、`RET_ADDR` 之上的返回 VM 续体 stub，用于虚化 `CALL`（含 `calloc/free` 与间接回调）；单条 SSE2 指令通过 `.oPe` 1-insn native island 执行后 `push imm32; call VM_ENTER` 回到 VM，静态拼接这些岛。
- 把 VM BB 提升到 SSA / LLVM IR：`VREGS` 用 `alloca`、`NAND/NOR` 保留、双 `NOR` 去重，交给 `opt -O3`（文章 LLVM 22.1）折叠为 PHI，再回到 IDA 生成 C 与原生 x64 ASM。
- 遵守 ABI：Win64 `sret` 返回 16 B 结构体必须在返回时 `rax = rcx`（否则调用方 `movsd xmm9,[rax]` 崩）；浮点尾调用保留二进制自带 CRT `exp`（`sub_140003FB0`）以保持 IEEE-754 bit-exact，不换 libm。
- **门禁**：动态跳转未解析数 = 0；每个函数 CFG 闭合、BB/CRC/island/CALL 计数可报告。校准样本：12/12 函数、657 VM BB、306 CRC 检查、270 SSE2 岛、7 个 CALL 续体、0 未解析 DynJMP。

详细算法、逐函数清单与 LLVM 前后示例见 `references/static-devirt.md`。

## 阶段 5：零 VMP 重建与验证

1. 新建 `.devirt`（RX，校准样本 `0x14037D000`，`0x870` B）：放 12 个恢复后的原生函数与只读 IEEE-754 常量。
2. 新建 `.idata2`（RW，校准样本 `0x14037E000`）：重建 Import Dir / ILT / IAT（`kernel32.dll` + `ntdll.dll`，78 个 API）。
3. 此时 CRC 已全被折叠，才修改 `.text` 的全部导入点（校准样本 162 处；4 种模板：`E8; C3` → `FF 15`、`5x; E8` → `FF 15`、尾 `E8; C3` → `FF 25`、尾 `5x; E8` → `FF 25`；跳过 `.text` 空洞里的 8 个死 stub `jmp`）。
4. 修 PE 数据目录：`DD[1]` Import → `.idata2`、`DD[12]` IAT → `.idata2`、`DD[3]` Exception → 原 MSVC `.pdata`、`DD[10]` LoadConfig → 清零。
5. 把 `.oPe` 与 `.80R` 全量覆盖 `0xCC`（校准样本 `3,485,696` B），用于捕获任何遗漏的跳转。
6. 原生运行重建 exe：stdout 与 golden 逐字节一致、退出码一致、耗时下降；出现 `STATUS_BREAKPOINT (0x80000003)` 即仍有代码跳进 VMP 区。

校准结果：`crackme.devirt.exe`（`3,665,920` B）零 VMP 字节、`Exit code 201`、`20.9 ms` 计算耗时（约 87x 提速）、stdout 100% bit-exact；重扫 `.text` 得 162 个干净 IAT 点（141 `FF 15` + 21 `FF 25`），`.oPe`/`.80R` 均为 `0xCC`。

Dump/重建脚本模板、PE 数据目录前后对照与完整 golden stdout 见 `references/unpack-and-dump.md`、`references/rebuild-and-verify.md`。

## 常见坑（死路复盘）

| 陷阱 | 症状 | 规避 |
|---|---|---|
| 用 5 秒超时跑原 exe | 误以为 VM 慢；实际卡在 `Sleep(7000)` | 先读 `main` 尾部，超时给足 |
| 对 Zone 3 做 raw LZMA 雕刻 | 0 命中 | 流密码在 packer VM 内；走运行时 OEP dump |
| 在 `.text` 第一次变 RWX（`0x40`）就布守卫 | 解压到一半就 trap | 忽略 `0x40`，只在变回 `0x20` 时布 `PAGE_READONLY` |
| 直接 dump 镜像就跑 | `0x140060900` 指向死堆，首个虚化函数 AV | 转储 `VMP_CORE` 到 `.vmpctx` 并修指针 |
| 搬移 `VMP_CORE` 不重编码 `+0x90/+0x98` | 每个虚化函数都触发内联完整性失败 | 按 `old_p60900 ^ new_base` XOR 两项 |
| devirt 前 patch `.text` 导入点 | 某些函数偶发跳进未映射内存（CRC 抽中 `.text` 块） | devirt 全部完成后再统一打补丁 |
| 助记符匹配 / 假设 1 字节 VREGS | 26 个 handler 分类错误（`0x43/0x4A/0x4D` 等） | 后向活跃度切片 + 支持 `idx16` + 复合槽 |
| 把 VIP 范围限制在 `.oPe` | `sub_1400016F0` 的 VIP 在 `.pdata` slack 被断言拦下 | 只读范围开到完整 PE（含 MZ 头） |
| 保持 `RDTSC` 符号 | 每个函数 4–6 个 BB 后就停在 CRC/anti-BP 公式 | 扫全表验证后折叠 `RDTSC=0` |
| 遇到 `CALL` 就停 | 回调/CRT 调用处 CFG 中断 | 读取 `[VSP+0x90]` 的返回 VM 续体 stub |
| 用离线 CPU 模拟器 fuzzing | 卡在 `gs:[0x60]`/PEB/`OSBuildNumber`/伪造 CPUID | 纯静态折叠，不碰宿主状态 |
| 忽略 Win64 `sret` | 重建后调用方解引用 `rax` 崩溃 | `rax = rcx`；CRT `exp` 保持原实现 bit-exact |
| 改助记符/插入 NOP 到 handler | 字节码常数池从 live handler 机器码取 imm64 | handler 严禁改动，常数池从活指令读 |

## Path Selection

| 问题 | 文件 |
|---|---|
| 目标指纹、profile schema、不变量定位器（packer/VM/表/VIP/CRC/VMP_CORE/import）、校准回归与降级 | `references/discovery.md` |
| 3.12 架构常量、双 VM 镜像、VIP cipher、259 handler 分类表、CRC/反断点/VMP_CORE 模型、12 函数清单 | `references/architecture.md` |
| 运行时 OEP 转储、`PAGE_READONLY` 守卫、VMP_CORE 重定位与导入 stub 4 模板 | `references/unpack-and-dump.md` |
| 后向活跃度切片细节、CFG 折叠、SSE2 岛/CALL 续体、LLVM -O3 提升、ABI 坑 | `references/static-devirt.md` |
| `.devirt`/`.idata2` 布局、PE 数据目录修改、`0xCC` 擦除、golden 校验矩阵与交付清单 | `references/rebuild-and-verify.md` |
| 自动生成 target_profile.json（VM/表/VIP/CRC/core/import 站点） | `vmp_discover.py` |
| 自动校验 VIP / CRC 表 / VMP_CORE | `vmp312_check.py` |
