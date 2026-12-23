---
name: themida_devirt
description: 对 Oreans Themida x64 3.2.4（TIGER64 Red/White + Internal Lightning）保护的 Windows x64 PE 做脱壳与反虚拟化：用 Unicorn 离线解 .boot 的 12 核 aPLib stub、阻塞 ReadFile 时被动 ReadProcessMemory 快照、sentinel 注入恢复每 VM 随机化 VM_CONTEXT、逐 handler 的 Unicorn→Triton concolic 切片提升、还原 VM_COND_EXIT 投机 spill 与 linked-list rolling-key 字节码、去混淆 FLAT-1、修复 IAT/ExitProcess 与 CRT .bss、重建零保护 PE64 并做 5/5 真机验证。触发词：Themida、Themida 3.2.4、TIGER64、TIGER64 Red、TIGER64 White、.themida、.boot、aPLib、VM_COND_EXIT、FLAT-1、Oreans、Themida devirt。前置：Windows x64 样本、IDA/Binary Ninja/Ghidra、Unicorn（Win64 模拟）、Triton 或等价符号执行、Python 3.10+、被动进程快照。禁止替代路径：不要附着实时调试器或 patch 内存里的 ANTI/反调试检查；不要全程序符号执行（rolling key + 间接跳会爆炸）；不要跳过 gs:[0x30]/随机化 context 直接硬编码偏移；不要把 FLAT-1 当普通 VM 处理。
---

# Themida x64 Devirtualization

基准：swapgs64《Themida 3.2.4 Devirtualization》(<https://swapgs64.github.io/#p=themida-devirt>)。输入 `app_x64_protected.exe`（4,214,784 B / `SizeOfImage 0xAED000`，MSVC 14.44，Themida x64 3.2.4.52）→ 输出 `app_x64_devirt.exe`（119,808 B，`SizeOfImage 0x20000`，7 节，无 `.themida`/`.boot`）。保护配置含 3 个 VM（`TIGER64 (Red)` 2,342 KB、`TIGER64 (White)` 1,139 KB、`Internal (Lightning)` 281 KB）、5 个 ANTI 块、`STR-DEC`、`FLAT-1`（扁平化 x64）。

**通用化用法（profile-driven）**：先按 `references/discovery.md` 对目标二进制做指纹与定位器，产出 `target_profile.json`（`.boot` chunk/SecureEngine EP、快照/函数表、macro→VM 映射、sentinel 实测 context 偏移与 handler 表、linked-list/rolling key、条件 exit、IAT/`.data`/补丁参数），后续阶段只引用 profile 键；缺字段或校验失败写 `NOT_RUN`，禁止用校准样本地址兜底。文中具体数值均为 `app_x64_protected.exe` 回归基准，仅用于验证定位器。

## 执行流程总览

```mermaid
flowchart LR
  P["-1 指纹 + profile<br/>discovery.md 定位器"] --> A["0 .boot aPLib 离线解包<br/>Unicorn 模拟 12 段 chunk"]
  A --> B["1 被动快照<br/>ReadFile 阻塞时读 0x140000000..0xAED000"]
  B --> C["2 上下文/VM 映射<br/>gs:[0x30] + 15 sentinel 注入口恢复偏移"]
  C --> D["3 逐 handler concolic 提升<br/>Unicorn 界标 + Triton 符号化 VM-IL"]
  D --> E["4 FLAT-1 + 重建<br/>IAT 76 / .bss / 9 macro 补丁"]
  E --> F["5 验证<br/>5/5 真机 + PE64 审计"]
```

## 硬性门禁

- **先产出 `target_profile.json`**：按 `references/discovery.md` 提取 `.boot` 解包 chunk/SecureEngine EP、被动快照范围与函数表、macro 分类与 VM 映射、sentinel 实测 per-VM context 偏移与 handler 表、linked-list/rolling key/条件 exit、IAT 与 `.data` 修复参数；之后所有地址/偏移/常量只从 profile 取。校准样本数值只用于定位器回归自测，不得硬编码进目标流程。
- **不附着调试器、不 patch 内存反调试**：隔离最小执行面。`.boot` 用 Unicorn 离线模拟（`0x1406F6058 -> 0x1406F6246`）；应用解密用**被动快照**（让 SecureEngine 自己跑完，在 `kernel32!ReadFile` 阻塞时 `OpenProcess(PROCESS_VM_READ|QUERY_INFORMATION)` 只读全镜像）。
- **先解 `.boot` 再谈 `.themida`**：EP `0x1406F6058` 自包含 aPLib depacker；12 个 chunk（首字节 `0x0C`）解出 7,168,000 B 到 `0x140020000`，然后跳 SecureEngine EP `0x140320FCC`。不跑这步 `.themida` 磁盘上 raw size = 0。
- **每 VM 的 `VM_CONTEXT` 偏移独立随机化**：Red 与 White 没有一个偏移相同。用 15 个不同 64-bit sentinel 注入非 RSP GPR，再记录写入 `[RBP..RBP+0x200]` 的 8 字节槽来恢复（不要硬编码文章偏移，给出校验基准）。
- **`gs:[0x30]` 必须存在**：White 入口 `0x1404621B6` `movabs rax, gs:[0x30]` 读 TEB.NtTib.Self 做线程上下文哈希并 `[RBP+0xE7]` 加锁。Unicorn 需映射合成 TEB/PEB（如 `0x7FF00000`：`+0x08 StackBase`, `+0x10 StackLimit`, `+0x30=0x7FF00000`, `+0x48=0x1234`, `+0x60=0x7FF02000`）并设 `GS_BASE`。
- **逐 handler concolic 切片**：整程序符号执行在 rolling key/间接跳转下爆炸。Unicorn 先具体执行并以“相邻 `jmp reg` dispatch（`RBP == ctx_rbp`）”切 handler；每个 handler slice 在干净 Triton 上下文重放，字节码/rolling-key/handler-table 读保持具体，只符号化架构 VM 状态（`reg_map`、`VSP`、虚拟栈槽、`run_auth` 栈帧读），再 `ctx.simplify(ast, solver=True)` 得到 VM-IL。
- **`VM_COND_EXIT` 是唯一条件分支**：TIGER64 没有条件 `VIP` 分支。条件 exit 先投机 spill 17 个 QWORD（vRFLAGS + 15 GPR），在 `[RBP+0x174]` 上按 `jcc_sel` 求值，`r10b==1` 时把 `ctx.image_base + exit_target_rva` 写到 `ret_slot`、释放锁、恢复全部寄存器并 `ret`；`r10b==0` 时丢弃 `0x88` B spill 继续。
- **完成判据**：`app_x64_devirt.exe` 在 Windows x64 上 5/5 输入通过（stdout + rc 与保护样本一致）、PE 校验和有效、`.themida`+`.boot` 完全移除、`RtlLookupFunctionEntry`/SEH 有效、`ExitProcess` 等 76 个 `kernel32` 导入解析正确。缺一项即未完成。

## 前置与工具

| 项 | 要求 |
|---|---|
| 样本 | Windows PE32+ x64；本配方对应 Themida x64 3.2.4.52（TIGER64 Red/White + Lightning） |
| 解包 | Unicorn x64 模拟 `.boot`（离线，无 Win32 API） |
| 快照 | Windows x64 宿主机 + `OpenProcess`/`ReadProcessMemory`；标准输入管道使其停在 `ReadFile` |
| 反汇编 | IDA Pro / Binary Ninja / Ghidra；用于确认函数、`.pdata`、PE 重建结果 |
| 符号提升 | Unicorn + Triton（`ARCH.X86_64`、`ALIGNED_MEMORY`、`CONSTANT_FOLDING`、`AST_OPTIMIZATIONS`）或等价工具；Python 3.10+ |
| 基线 | `AAAA-BBBB-CCCC-DDDD\n` → `U: P: ERR\n`，rc=0，约 0.104 s；`admin`/`1234` → `U: P: OK\n`，rc=0；其余 → `ERR` |

校准样本配套：<https://github.com/swapgs64/swapgs64.github.io/tree/main/themida>（`app_x64_protected.exe`、`app_x64_devirt.exe`）。

自动提取目标 profile（Python 3.10+；`.boot` 解包依赖 Unicorn，缺失时相关字段写 `not_run`）：

```bash
python themida_discover.py app_x64_protected.exe -o target_profile.json
python themida_discover.py app_x64_protected.exe --boot-out unpacked_flat_image.bin -o target_profile.json
python themida_discover.py app_x64_protected.exe --dump runtime_flat_image.bin -o target_profile.json
```

`themida_discover.py` 自动定位 `.boot`/零 raw `.themida`、用 Unicorn 离线跑 aPLib 12 段 driver 捕获每个 chunk 的 `src/packed/dst/unpacked` 与 SecureEngine EP、扫描解包镜像中的 handler trampoline 偏移表候选（VA/RVA/偏移校验），并在 `--dump` 时解析运行时 `.pdata`/macro 站点。多 VM 角色归属、sentinel context 偏移、条件 exit、重建与 golden 写 `not_run`；`--strict` 仅在 `status == "ok"` 时返回 0。

## 阶段 0：离线解 `.boot`（aPLib 12 核 stub）

1. 读 EP `0x1406F6058`：`call 0x1406F61DF`；内联 x64 aPLib depacker 在 `0x1406F605D..0x1406F61DE`，多 chunk driver 在 `0x1406F61DF..0x1406F6246`，零 Win32 API。
2. 关键寄存器：`rbx = 0x140020000`（`.themida` 基址）、SecureEngine EP `0x140320FCC = rbx + 0x300FCC`；若 `[EP] != 0` 已解压直接跳到 SecureEngine；否则 compressed payload `0x1406F6248`，首字节 `0x0C`（12 chunk），从 `0x1406F6249` 起循环 `aP_depack(rsi, rdi)`。
3. Unicorn 模拟 `0x1406F6058 -> 0x1406F6246`，在 `0x1406F622B`（`call rax`）与 `0x1406F622D`（`add rdi,rax`）设 hook 捕获 12 段 `(src, packed_size, dst, unpacked_size)`；总解压 7,168,000 B，压缩 4,152,814 B（57.94%）。
4. 落盘 `themida_unpacked.bin`：校验 343 条 `RUNTIME_FUNCTION`（异常目录 `0x1406C1AD8`）、字符串 `Software\WinLicense`/`WinLicenseInstance`/`WinLicenseDriverVersion`/`Exception Information`、`[0x140320FCC]` 已非 0。

12 chunk 表、aPLib 细节见 `references/architecture.md` / `references/unpack-and-lift.md`。

## 阶段 1：被动快照拿解压后应用镜像

1. 启动 `app_x64_protected.exe`，带打开的 stdin 管道；等 SecureEngine 解压 6 个保护节（`.text/.rdata/.data/.pdata/_RDATA/小 RO 节`）、解析 IAT、跑完 5 个 `ANTI-*`、解密 `STR-DEC`、打印 `U: ` 并阻塞在 `kernel32!ReadFile`。
2. 约 500 ms 后 `OpenProcess(PROCESS_VM_READ|QUERY_INFORMATION)`，按页 `ReadProcessMemory` 读满 `0x140000000..0x140AED000`（11,456,512 B）；再喂 dummy stdin 让进程干净退出 rc=0。
3. 校验节熵下降（`.text 7.96->6.47`, `.rdata 7.89->4.56`, `.data 6.50->1.76`, `.pdata 7.27->4.88`）；解析 `.pdata`（`0x14001C000`，`0xFE4` B）得 **339** 条 `RUNTIME_FUNCTION`；识别 5 个用户函数 + 虚化 OEP：
   - `mem_eq` `0x140001000..0x14000105B`（91 B）
   - `write_str` `0x140001070..0x1400010B4`（68 B，`WriteFile [0x140010010]`）
   - `read_line` `0x1400010C0..0x140001162`（162 B，1 字节 `ReadFile [0x140010008]`）
   - `run_auth` `0x140001170..0x140001469`（761 B，含 Macro #1..#8）
   - `main` `0x140001470..0x140001480`（16 B：`call run_auth; xor eax,eax; ret`）
   - `mainCRTStartup` OEP `0x1400022B0..0x1400022C2`（18 B，Macro #9 TIGER64 Red）
4. 记录 `run_auth` 栈帧（`sub rsp,0xD0`，base=`RSP@0x140001179`）：`+0x24 "U: "`、`+0x28 "P: "`、`+0x2C "OK\n"`、`+0x30 expected_pass "1234"`、`+0x34 "ERR\n"`、`+0x38 auth_ok`、`+0x40 hOut`、`+0x48..0x5C ANTI-1..5 输出`、`+0x5C ulen`、`+0x60 plen`、`+0x68 hIn`、`+0x80 expected_user "admin"`、`+0x88 user[32]`、`+0xA8 pass[32]`、`+0xC8 cookie^RSP`。`STR-DEC` 已在阻塞前执行，dump 中 `0x14000121E..0x140001264` 已是解密后的 13 条 `mov byte [rsp+off],imm8`。

细节见 `references/unpack-and-lift.md`。

## 阶段 2：VM 分配、上下文与 handler 表

1. **三 VM 分配**：在 Unicorn 对各 macro 入口 trampoline 模拟 3,000 步，记录间接跳转时的 `RBP`，得到 macro → VM 映射：#1..#6（ANTI-1..5 + STR-DEC 尾）与 #9（OEP）用 `TIGER64 (Red)`（ctx `0x140033C48`）；#7 `FLAT-1` 无 VM；#8 `TIGER64 (White)`（ctx `0x1402DFFA2`）；SecureEngine loader `0x140320FCC` 用 Internal Lightning。
2. **`gs:[0x30]`**：White/Red 入口读 `TEB.NtTib.Self`，哈希后取线程上下文并递增 `[RBP+0xE7]` 锁引用；退出 `lock sub dword [rbp+0xE7],1`。映射合成 TEB/PEB（`0x7FF00000`）并设 GS base。
3. **Sentinel 恢复 `VM_CONTEXT`**：进入 VM 前把 15 个不同 sentinel 装入非 RSP GPR（`RAX=0x1111111111110001` .. `R15=0xFFFFFFFFFFFF000F`），记录 `[RBP..RBP+0x200]` 的每个 8 字节写；首轮映射全部 15 个原生 GPR 槽，频次/单调性识别 VIP、VSP、rolling key、handler 表指针。校准布局：
   - White（`RBP=0x1402DFFA2`，sizeof `0x178`）：`handler_table_base +0x004=0x140435C29`、`rolling_handler_key +0x01D`、`decoded_dst_slot +0x031`、`image_base +0x037`、`next_handler_va +0x067`、`VSP +0x06F`、`VIP +0x08F`（start `0x1406EC8EB`）、`cond_exit_flag +0x0DE`、`rolling_bytecode_key +0x0DF`（`K_df`）、`key_modifier_b +0x0E3`、`vm_lock_refcount +0x0E7`、`decoded_src_slot +0x0FE`、`vRFLAGS +0x174`。
   - Red（`RBP=0x140033C48`，sizeof `0x17C`）：`decoded_slot_or_op +0x053`、`rolling_bytecode_key +0x0B2`、`VSP +0x0E2`、`rolling_handler_key +0x0F7`、`VIP +0x11F`（start `0x1406A19C1`）、`handler_table_base +0x15C=0x1403018C2`。
4. **Handler trampoline 表**：White 启动 `0x1404626A7` 遍历 **1,158** 个连续 64 位偏移，基址 `0x140435C29`；每项指向 `.themida` 里的 5 字节 `E9 rel32` trampoline（常成对相差 +5）。入口时原地重定位；运行时 `0x1402F853E..0x1402F8566` 算 `handler_table[idx]` 存入 `ctx.next_handler_va`（`[RBP+0x67]`）。
5. **Blue/White/Red 分层**：White 快、Red 死代码多；handler 有多态克隆（White `VM_PUSH_VREG` 3 个 clone：trampoline `0x140040EFD`/`0x1401A9290`/`0x1402BDF5E`，VIP offset/rolling key 方程不同；Red `H=0x140038029` 372 条指令里最终 25 条有 17 条纯死垃圾）。按语义提升，不按 handler 地址/序列匹配。

上下文结构与完整偏移见 `references/architecture.md`。

## 阶段 3：字节码、VM_COND_EXIT、concolic 提升

- **Fragmented linked-list bytecode**：每包自带 `int32` 相对下一包偏移；包内字段加密依赖 rolling key `K_df`（`[RBP+0xDF]`）与 modifier（`K_3f`/`K_e3`）。校准 White H[51] @ `VIP 0x1406ED427`：`[7c 20]`=enc_dst_u16、`[3c 32]`=next_op_enc、`[9f d6]`=enc_src_u16、`[91 00 00 00]`=next delta `+0x91` → `0x1406ED4B8`。解密公式与逐字节走查见 `references/architecture.md` §3。
- **多态克隆/Red junk**：先做具体 Unicorn 执行/动态切片得到每 handler 的真实语义（源/目标 vreg、宽度、flag 输出），不要把固定字节序列当签名。
- **`VM_COND_EXIT`（`0x1401000D9` H[75]）**：9 字节头 `[u32 exit_target_rva][u16 ret_slot][u16 vflags_off][u8 jcc_sel]`；计算 `vRFLAGS & jcc_sel` 结果到 `r10b`；`r10b==0` 丢弃 0x88 spill 继续，`r10b==1` 将 `image_base + target_rva` 写 `[rsp+ret_slot]`、`lock sub [rbp+e7],1`、pop 15 GPR + `popfq` + `ret`。White 的 267 次 handler 执行中 162 次（60.7%）是上下文 spill/reload，只有 19 次真实计算。
- **Concolic per-handler slicing**：
  1. Unicorn 具体执行，记录相邻间接 dispatch（`jmp reg` 且 `RBP==ctx_rbp`）之间的 `(va, raw_bytes)` 与内存读；
  2. 每个 slice 在干净 `TritonContext(ARCH.X86_64)` 重放（`ALIGNED_MEMORY`、`CONSTANT_FOLDING`、`AST_OPTIMIZATIONS`）；`ctx.symbolizeMemory` 仅符号化 `reg_map`（`v{name}`）、`VSP`、虚拟栈 `vSTK_±`、`run_auth` 帧读 `FRAME_0x...`；bytecode/rolling-key/handler-table 保持具体；
  3. `ctx.simplify(ast, solver=True)` 消死代码/寄存器搬运/MBA，输出每 handler 规范化 VM-IL。
- **校准结果**：
  - Red OEP（Macro #9，`0x1406C975E`）：21 唯一 handler、89 次执行、22,169 条原生指令 → 4 条原生指令（18 B，与原 MSVC `mainCRTStartup` 相同）：`sub rsp,0x28; call __security_init_cookie 0x140002504; add rsp,0x28; jmp __scrt_common_main_seh 0x140002134`（~5,542x 指令膨胀）。
  - White（Macro #8，`0x1406F3AAE`）：33 唯一 handler、269 次执行、77,315 条原生指令 → VM-IL：`admin`/`1234` 写入帧、`auth_ok=0`、`ulen==5`、`plen==4`、`mem_eq(user,admin,5)`、`mem_eq(pass,1234,4)`、`auth_ok=1`、退出到 `0x140001395`。

## 阶段 4：FLAT-1 与重建

1. **FLAT-1**（Macro #7，`0x1400445AB`）：非 VM，指令被 `E9` 跳转打散到 `.themida`，夹杂垃圾栈槽分配 + `pop qword [rsp]` 折叠 + 自消 XOR。在 Triton 符号化 `auth_ok`（`[rsp+0x38]`）与 `hOut`（`[rsp+0x40]`）折叠两条路径（424/438 条指令）：`auth_ok==0` → `RCX=hOut, RDX=frame+0x34 "ERR\n", R8=4, call write_str 0x140001070`；`auth_ok==1` → `RDX=frame+0x2C "OK\n", R8=3`；返回 `0x1400013D4`。
2. **IAT 恢复（76 项）**：扫 `.text` 的 RIP-relative `FF 15`/`FF 25` 指向 `.rdata` `0x140010000..0x140010800`；在 `0x140010000..0x140010258` 解析 76 个连续槽（`0x140010260` 以 NULL 结尾），全属单一 `kernel32.dll` descriptor：67 个直接导出、8 个指向 `ntdll` 的转发导出重映射回 `kernel32` 名（`RtlAllocateHeap→HeapAlloc` 等 8 个）、第 76 个 `0x140010130` 被 Themida 重定向到 `.themida!STUB_0x1400B3CE8`，其唯一调用者 `0x140005E76` 是 `ExitProcess` → 重绑 `kernel32!ExitProcess`。全 `.pdata` 339 函数交叉扫描：9 个 macro 点之外无 `call/jmp` 进 `0x140020000..0x1406F6000`。
3. **CRT `.data`/`.bss` 修复**：`.data` `0x14001A000..0x14001BB50`（VSize `0x1B50`）：
   - `+0x00` `__security_cookie` 重置 `0x00002B992DDFA232`，`+0x40` 补码重置 `0xFFFFD466D2205DCD`；
   - `+0x048..+0xAFF` 静态 MSVC `.data`（ctype、locale、RTTI ... `.?AVtype_info@@` @ `+0xAA8`）**保留**；
   - `+0xB00..+0x1B50` 脏运行时 `.bss`（startup_state=2 @ `+0x1020`、argv[0] @ `+0x11C0`、CRITICAL_SECTION spin=0xFA0 @ `+0x13A0..+0x15F0`）**清零**。
   - 否则 UCRT locale 初始化在 `0x1400081EA cmp dword [rax+0xC], r9d`（`rax==0`）AV `0xC0000005`。
4. **9 个 macro 原位补丁**：ANTI-1..5（5×`89 11 90 90 90`）、`STR-DEC` 边界（`0x14000121E`、`0x140001264` NOP）、White 槽 `0x1400012F3..0x140001399` 167 B → 149 B 原生 + NOP、FLAT-1 槽 `0x14000139A..0x1400013DD` 68 B → 53 B 原生 + NOP、OEP 槽 `0x1400022B0..0x1400022C1` → 精确 18 B `mainCRTStartup`。
5. **PE 重建**：新 `.idata`（RVA `0x1F000`，FirstThunk `0x10000`）；`AddressOfEntryPoint=0x22B0`；`EXCEPTION=(0x1C000,0xFE4)`；`IAT=(0x10000,0x268)`；重算校验和；删除 `.themida`/`.boot`，最终 7 节（`.text`, `.rdata`, `.data`, `.pdata`, `_RDATA`, `.rsrc`, `.idata`）。

详细字节、宏补丁、PE 表见 `references/rebuild-and-verify.md`。

## 阶段 5：验证

1. **真机 5/5**：
   - `admin` / `1234` → `U: P: OK\n`，rc=0；
   - `admin` / `wrong`、`wrong` / `1234`、`admix` / `1234`、`admin` / `12345` → `U: P: ERR\n`，rc=0。
2. **PE64 审计**：文件 119,808 B（`-97.16%`）；`SizeOfImage 0x20000`；7 节；EP `0x1400022B0`；1 个 `kernel32.dll` descriptor / 76 导入（`ExitProcess` 未 hook）；校验和有效；`.themida`/`.boot` 零字节；ENTROPY 5.6871。
3. **动态边界**：`RtlLookupFunctionEntry` 对 `run_auth`/`main`/`mainCRTStartup` 有效；`ANTI-*` 全部已被 patch 成无副作用写；`STR-DEC` 已是原生明文初始化。
4. **记录**：5 组测试结果与 PE 审计表进交付物；未跑到的路径写 `NOT_RUN`。

## 常见坑

| 陷阱 | 症状 | 规避 |
|---|---|---|
| 实时调试器/内存 patch 反调试 | 触发 ANTI-2/4/5 或反调试检测 | 不附着调试器；`.boot` 离线 Unicorn；应用被动快照 |
| Unicorn 不解 `.boot` 就怕 `.themida` | 读到 0 raw size 卡死 | 先模拟 `0x1406F6058..0x1406F6246`，hook `0x1406F622B`/`0x1406F622D` 抓 12 chunk |
| Unicorn 直接跑 White/Red VM | 第 477 条 `0x1404621B6` 读 `gs:[0x30]` `UC_ERR_READ_UNMAPPED`（地址 0x30） | 映射 TEB/PEB `0x7FF00000`，设 `GS_BASE` |
| 硬编码 VM_CONTEXT 偏移 | Red/White 全对不上 | sentinel 注入自动恢复 15 GPR + VIP/VSP/key/表 |
| 整函数符号执行 | rolling key + 间接跳导致 AST 爆炸/挂起 | 逐 handler concolic slice，只符号化架构状态 |
| 把 handler 字节序列当签名 | 多态 clone/Red 死代码误判 | 动态具体执行切片 + 语义归纳（如 `VM_PUSH_VREG` 3 clones） |
| 把条件分支当 VM Jcc | 找不到 `VM_JMP`，分支计数对不上 | TIGER64 用 `VM_COND_EXIT` 投机 spill + ret_slot 改写 |
| 忽略 `ANTI-*` 输出 | 误以为 `auth_ok` 依赖 anti 结果 | 文章验证 5 个 ANTI 栈槽全 0 时仍 `auth_ok=1`；重建直接 NOP 掉 |
| 重建 `.data` 从 +0x600 清零 | UCRT locale `0x1400081EA` AV（rax=0） | cookie 默认值 + 保留 `+0x048..+0xAFF` + 清零 `+0xB00..+0x1B50` |
| 忘记 `ExitProcess` 重定向 | 最后一个 import 仍指向 `.themida!STUB_0x1400B3CE8` | 扫 IAT 解析全部 76 槽 + 全 `.text` 交叉检查无 `.themida` 引用 |
| 重建 EP/校验和/节表没改 | 加载失败/审计失败 | EP `0x22B0`、7 节、`.idata@0x1F000`、重算 checksum、删 `.themida/.boot` |

## Path Selection

| 问题 | 文件 |
|---|---|
| 目标指纹、profile schema、不变量定位器（`.boot`/快照/macro/context/handler/条件 exit/重建）、校准回归、失败降级 | `references/discovery.md` |
| 保护配置、`.boot` 12 chunk 表、TIGER64 三 VM/上下文/handler 表/字节码加密/克隆/VM_COND_EXIT/开销、`run_auth` 栈帧、context 结构 | `references/architecture.md` |
| `.boot` Unicorn 模拟、被动快照、sentinel 恢复、逐 handler concolic 提升（Unicorn→Triton）、Red/White VM-IL、FLAT-1 | `references/unpack-and-lift.md` |
| IAT 76 / ExitProcess、CRT `.data/.bss` 修复、9 macro 补丁 bytes、最终 PE、验证矩阵与交付清单 | `references/rebuild-and-verify.md` |
| 自动生成 target_profile.json（boot chunk/SecureEngine EP、handler 表候选、`--dump` snapshot/宏站点） | `themida_discover.py` |
