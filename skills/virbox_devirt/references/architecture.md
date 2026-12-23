# Virbox Protector x64 架构与常量（校准样本 `loginvirbox.exe`）

来源：swapgs64《Virbox Protector 4.0 Devirtualization》(<https://swapgs64.github.io/#p=virbox-devirt>)。PE 头/节表/导入数已对配套 `loginvirbox.exe` 与 `loginvirbox_devirt.exe` 复核；运行时地址为文章校准值。

## 1. 目标与磁盘/解压布局

`loginvirbox.exe`：644,608 B，`SizeOfImage 0x18c000`，PE32+ x64，控制台凭据校验程序（用户名 `admin`，PBKDF2-HMAC-SHA256 120,000 轮，32 B 输出，常量时间比较）。`loginvirbox_devirt.exe`：13,312 B，`SizeOfImage 0x6000`，14/14 函数恢复、99 hook 清零、14 imports、零 RWX。

磁盘 9 节；前 6 节 raw size 全 0，需外层 loader 解压到 `OEP = 0x14000100a`：

| # | 磁盘节名 | VA | VSize | Raw Offset / Size | 权限 | 解压后作用 |
|---:|---|---|---:|---|---|---|
| 0 | `.text` | `0x140001000` | `0x1c37` | 0 / 0 | R-X | 原 14 函数（`sub_140001050..sub_140001a80`）+ 99 个 `e9` hook + 14 个 IAT thunk |
| 1 | `.rdata` | `0x140003000` | `0x6de` | 0 / 0 | R-- | 提示串、`admin`、salt、摘要、`L"SHA256"`、16 个 `UNWIND_INFO` |
| 2 | `.pdata` | `0x140004000` | `0x1f8` | 0 / 0 | R-- | 16 个 `RUNTIME_FUNCTION`（`0x4000..0x40bf`）+ 尾部空间 |
| 3 | `.idata` | `0x140005000` | `0x600` | 0 / 0 | R-- | 6 个 KERNEL32 槽 + 8 个 bcrypt 槽；重建时 0x5100 放描述符 |
| 4 | `.text` | `0x140006000` | `0xd8558` | 0 / 0 | R-X | VM handlers、`VMENTER`/`VMEXIT`、直连 syscall stub、IAT 包装 stub（886,104 B） |
| 5 | `.data` | `0x1400df000` | `0xd268` | 0 / 0 | RW- | VM bytecode（`0xdf000..0xec267`）+ 116 项 handler 表 @ `0x1400e4050` |
| 6 | `.text` | `0x1400ed000` | `0x9cac8` | `0x400` / `0x9cc00` | R-X | 压缩 payload + 外层 unpacker EP `sub_14014cbc8`（→ `sub_140183d70`） |
| 7 | `.data` | `0x14018a000` | `0x3d0` | `0x9d000` / `0x400` | RW- | 外层 loader 状态全局 |
| 8 | `.reloc` | `0x14018b000` | `0x40` | `0x9d400` / `0x200` | R-- | 外层 base relocation |

磁盘静态导入：2 个诱饵（`bcrypt.dll!BCryptDeriveKeyPBKDF2`、`KERNEL32.dll!GetStdHandle`）通过 `GetProcAddress` 解析；`DD[1] = 0x189a20`、`DD[3] = 0x154890`（`0xc0`）、`DD[12] = 0`。

### 1.1 外层 loader 与反分析（跑 OEP 必须知道）

- **W^X 解压**：`VirtualAlloc(0, 0x5ab27, MEM_COMMIT, PAGE_READWRITE)` 分配字典/输出 workspace 到 `0x10000000000`，每节 `0x25dd0` B scratch；逐段 `VirtualProtect -> 0x40` 写入后立即恢复最终权限（`.text` RX、`.rdata/.pdata/.idata` R、`.data@df000` RW）。事件 `#001..#026`。
- **诱导 hook 探测**：bootstrapping 解析可执行导出/前向器期间，对 `KERNEL32.dll` 查询不存在的 `free`、`malloc`、`NtSetContextThread`、`NtClose`（事件 `#116..#248`）；必须返回 `NULL`，且转发导出（如 `HeapAlloc -> ntdll.RtlAllocateHeap`）解析到真实函数。否则 loader 判定被 hook，`ExitProcess(0x0a)`。
- **反射试用 DLL**：映射 64-bit PE 到 `0x100002e5000`，从 `0x14001177c` 调 `RtlAddFunctionTable(0x10000302000, 0x148, 0x100002e5000)`。函数 `0x100002e6000` 读 license 时间戳 `[rax+4]=start_epoch`、`[rax+8]=expiration_epoch`，用 `GetSystemTimeAsFileTime` 转 Unix 秒检查 `start <= now < expiration`（`0x100002e6062..0x100002e6077`）；越界则用 16 字节周期 XOR key 解密 78 字节 `"This application is protected with unregistered version..."` + caption，`MessageBoxA` + `ExitProcess(0x58)`。模拟时回试用窗口内 `FILETIME`；重建直接消掉该 DLL。
- **直连 syscall + 干净 ntdll**：`sub_14008b068` 把 `rcx` 经双 `xchg r10,rax` + `push/pop` 换到 `r10`，检测 `byte [0x7ffe0308] & 1`（`KUSER_SHARED_DATA+0x308`）决定 `int 0x2e` 回退或 `syscall`（`0x14008b087`），返回路径带成对 `lea rsi,[rsi+0x6e]` / `[rsi-0x6e]` 噪声。它用 `NtOpenFile -> NtCreateSection -> NtMapViewOfSection` 映射磁盘 `\??\C:\Windows\System32\ntdll.dll`（vsize `0x1f0e30`，如 `0x7ff900000000`），`sub_1400143e2` 校验 `e_lfanew`、`Machine=0x8664/0xaa64` 并提取未 hook SSN。
- **异常/调试查询**（事件 `#765..#798`）：`AddVectoredExceptionHandler(1, sub_1400865f0)`/`RemoveVectoredExceptionHandler`、`NtQueryInformationProcess(ProcessDebugPort=7, ProcessDebugFlags=31)`、`NtSetInformationThread(ThreadHideFromDebugger=0x11)`、`NtQuerySystemInformation(SystemKernelDebuggerInformation=35)`、`NtGetContextThread`、`timeSetEvent`。
- 模拟地址图：栈 `0x100000..0x2fffff`（OEP 时 `RSP=0x2f0000`）；`KUSER_SHARED_DATA 0x7ffe0000`；镜像 `0x140000000..0x14018bfff`；heap arena `0x10000000000..0x100003fffff`；TEB/PEB `0x7ff700000000`；宿主 DLL `0x7ff800000000..`；干净 ntdll `0x7ff900000000..`。

## 2. 两层 IAT（14 个 API）

`.idata` 槽在 OEP 时不存 DLL 地址，而是指向 `.text@0x6000` 的混淆包装 stub，运行时算真实地址再跳转。thunk 本身是标准 6 字节 `ff 25 disp32`，重建时可原样保留。

| Thunk | `.idata` 槽 | 包装 stub | 目标 DLL | API |
|---|---|---|---|---|
| `sub_140001b95` | `0x140005028` | `sub_14001f2c0` | KERNEL32 | `GetStdHandle` |
| `sub_140001b9b` | `0x140005000` | `sub_14008fd38` | KERNEL32 | `ReadFile` |
| `sub_140001ba1` | `0x140005008` | `sub_14005e688` | KERNEL32 | `WriteFile` |
| `sub_140001ba7` | `0x140005010` | `sub_14006f478` | KERNEL32 | `ExitProcess` |
| `sub_140001bad` | `0x140005018` | `sub_1400c1a88` | KERNEL32 | `GetConsoleMode` |
| `sub_140001bb3` | `0x140005020` | `sub_1400a7400` | KERNEL32 | `SetConsoleMode` |
| `sub_140001bb9` | `0x140005090` | `sub_14005a088` | bcrypt | `BCryptOpenAlgorithmProvider` |
| `sub_140001bbf` | `0x140005098` | `sub_1400bb5f8` | bcrypt | `BCryptCloseAlgorithmProvider` |
| `sub_140001bc5` | `0x1400050a0` | `sub_14000f578` | bcrypt | `BCryptCreateHash` |
| `sub_140001bcb` | `0x1400050a8` | `sub_140056840` | bcrypt | `BCryptHashData` |
| `sub_140001bd1` | `0x1400050b0` | `sub_14000dbd8` | bcrypt | `BCryptFinishHash` |
| `sub_140001bd7` | `0x1400050b8` | `sub_1400bc238` | bcrypt | `BCryptDestroyHash` |
| `sub_140001bdd` | `0x1400050c0` | `sub_14005fdc0` | bcrypt | `BCryptGenRandom` |
| `sub_140001be3` | `0x1400050c8` | `sub_1400064c8` | bcrypt | `BCryptDeriveKeyPBKDF2` |

## 3. 统一 `0xc0` 字节 VM 上下文帧

Virbox 把寄存器文件与虚拟栈统一在硬件 `RSP` 上。`VMENTER` 在调用者 `RSP` 下方构建 24-QWORD（192 B）帧；虚拟压栈在 `+0x00` 以下按 1/2/4/8 B 向下增长：

| 偏移 | 内容 | 偏移 | 内容 |
|---:|---|---:|---|
| `+0x00/+0x08/+0x10/+0x18` | 完整性 cookie #3/#2/#1/#0（#0 复用为 scratch/call-target） | `+0x80` | RDI |
| `+0x20` | 0（保留） | `+0x88` | RSI（成为 VIP 前的原生 RSI） |
| `+0x28` | ASLR slide（`runtime_base - 0x140000000`） | `+0x90` | RBP |
| `+0x30` | ImageBase `0x140000000` | `+0x98` | `RSP_caller`（`+0xe8` 修正后精确值） |
| `+0x38` | RFLAGS（`pushfq`） | `+0xa0` | RBX |
| `+0x40` | R15 | `+0xa8` | RDX |
| `+0x48` | R14 | `+0xb0` | RCX |
| `+0x50` | R13 | `+0xb8` | RAX |
| `+0x58` | R12 | `+0xc0` | 被消费的 VIP 槽（`RSP_caller - 8`） |
| `+0x60` | R11 | `+0xc8` | `RSP_caller` |
| `+0x68` | R10 | | |
| `+0x70` | R9 | | |
| `+0x78` | R8 | | |

子寄存器直接映射：EAX 读 `+0xb8`（4 B）；清 RAX 高 32 位写 0 到 `+0xbc`；AL/CL 读 `+0xb8/+0xb0`；ZF 取 `+0x38` 的 16 位右移 6；CF 掩 `+0x38` 字节 bit0。

### 3.1 寄存器绑定与字节码编码

- `RSI = VIP`：明文 bytecode 指针（`.data@0xdf000..0xec267`），单调前进或加有符号分支增量。
- `RSP = VSP`：字节对齐，1/2/4 B 操作数常导致 `RSP % 8 != 0`。
- `RAX`：分发时保存 opcode 索引 `0..115`；`EBX`：预取 `dword [rsi+1]`；`RDX`：分发时指向 handler 表 `0x1400e4050`；其余寄存器 handler scratch。

| 编码类 | 长度 | 布局 | 适用 opcode |
|---|---:|---|---|
| 隐式栈 op | 1 | `[op]` | 12..14, 16..18, 21..99, 103, 105, 109..114 |
| imm8 | 2 | `[op][imm8]` | 8 |
| u16 栈偏移 / imm16 / guard | 3 | `[op][u16 LE]` | 0..7, 9, 106, 115 |
| imm32 / rel32 | 5 | `[op][i32 LE]` | 10, 102, 107 |
| imm64 | 9 | `[op][i64 LE]` | 11 |
| 变长位移 | 5+disp32 | `[0x68][disp32][inline bytes]` | 104 |

## 4. VMENTER / 分发 / VMEXIT

### 4.1 VMENTER

- `.text@0x1000` 的每个 5 字节 `e9` hook 跳到 `.text@0x6000` 的 per-hook stub：保存寄存器、以位置无关算术算 `VIP = RIP_anchor + sext32(imm32) - 0xb`（例：`0x1400a5abf + 0x3ab9c - 0xb = 0x1400e0650`），把 VIP 换到 `[RSP]`，跳 `sub_140060d60`。
- `sub_140060d60`：`lea rsp,[rsp-0xc0]`；经 5 指令 `xchg+lea` 宏 push RAX/RCX/RDX/RBX；`push rsp`；push RBP..R15；`pushfq`；`add dword [rsp+0x60], 0xe8` 修正保存的 RSP。原因是已消耗 `0x08`（VIP 槽）+ `0xc0`（gap）+ `0x20`（4 个 GPR）= `0xe8`，再 12 次 push（`0x60`）后保存 RSP 在 `[rsp+0x60]`。随后 push ImageBase（`+0x30`）、slide（`+0x28`）、0（`+0x20`）与 4 个 cookie，加载 `[rsp+0x180]` 到 RSI（VIP），跳 `0x140021048` → 分发器。
- 每个函数入口块开头 24 条 `POP_STK_8 0xc0`（`07 c0 00`）把 24 QWORD 上下文整体上移 `0xc0`：`mov rbx,[rsp]; mov [rsp+0xc0],rbx; add rsp,8` ×24，最终 `RSP+0xc0` 是消费的 VIP 槽、`RSP+0xc8` 是 `RSP_caller`。

### 4.2 中央分发器与返回 stub

```asm
0x1400a88b0: movzx rax, byte ptr [rsi]     ; opcode
0x1400a88c1: mov eax, dword ptr [rsi+1]   ; prefetch operand bytes
...                                        ; flag-safe junk RBP add/popfq
0x14002104f: lea rdx, [rip]; add rdx, 0xc2ffa ; rdx = 0x1400e4050
0x14002105d: jmp qword ptr [rdx + rax*8]
```

非退出 handler 在推进 RSI（按指令长度 1/2/3/5/9）后跳共享返回 `sub_140021048` → `0x1400b98a8` → `0x1400d7010` → `jmp 0x1400a88b0`。

### 4.3 三类 VMEXIT

- **`op=105` 无条件原生跳/返回**（`sub_1400a61e0` → `sub_14001da18`）：bytecode 先把 8 字节目标 VA 压到 `[RSP]`（上下文在 `[RSP+8..0xc0]`）。`sub_14001da18` 恢复 `RAX..R15` 与 `RFLAGS`，把目标写到 `[RSP_caller - 8]`，`lea rsp,[rsp+8]` 回 `RSP_caller`（不改 flags），`jmp qword ptr [rsp-8]` 零寄存器破坏跳转。实现 `ret` 时 bytecode 先 `LOAD_8` 取 `[RSP_caller]`，`SP_ADJ` 加 8 + frame size，再交 `sub_14001da18`。
- **`op=103` 条件原生退出**（`sub_14000e190`）：bytecode 压 8 字节目标 VA + 1 字节 bool；弹条件字节，`cond & 1 == 1` 走 `sub_14001da18` 退出到目标；否则丢弃目标 VA、`VIP += 1` 继续 fall-through（fall-through 侧会压自己的目标并走 `op=105`）。
- **`op=114` 调用并恢复**（`sub_1400c4778` → `sub_140015e68`）：压 callee VA；`sub_140015e68` 复制 `0x110` B（34 QWORD，`RSP_caller+0x20` 起的第 5..N 个 Win64 栈参数）到活动栈底；用 `push 0x20; not; inc; add rsp,[rsp]; lea rsp,[rsp+8]` 分配 0x20 shadow space；`call qword ptr [rbp]`（`0x140015f0b`）；返回落 `0x140015f0e`，写回 VM 上下文 RAX，`VIP += 1`。作用：VM 帧在 `RSP_caller` 下方，直接 call 会让栈参数错位。

## 5. 116 项 handler 表（`0x1400e4050..0x1400e43ef`）

所有 handler 都在表内；按语义分组（完整逐项见原文表，换样本时从 `0x1400e4050` 重读）：

| Opcode | 语义类 | 关键行为 |
|---|---|---|
| `0..3` | `PUSH_STK_1/2/4/8` | `u16 off = [rsi+1]; SP -= w; [SP] = M_w[SP_before + off]` |
| `4..7` | `POP_STK_1/2/4/8` | `v = M_w[SP]; M_w[SP_before + u16] = v; SP += w`（写发生在 SP 增量前） |
| `8..11` | `PUSH_IMM_1/2/4/8` | `SP -= w; [SP] = imm`（len 2/3/5/9） |
| `12..14`, `16..18` | `SEXT_1_2/2_4/4_8`, `ZEXT_*` | 栈顶有符号/零扩展 |
| `15, 19, 20, 100, 101, 108` | `TRAP_*` | 保留槽，命中即故障 |
| `21..23` | `NIP_1/2/4` | 丢弃栈顶下的第二项（`M8[SP+1]=M8[SP]; SP+=1` 等） |
| `24..27` | `DUP_1/2/4/8` | 复制栈顶 |
| `28..31` | `LOAD_1/2/4/8` | 弹 u64 addr，压 `M_w[addr]` |
| `32..35` | `STORE_1/2/4/8` | 弹 addr（`[SP]`）与值（`[SP+8]`），写 `M_w[addr]` |
| `36..39` | `ADD_1/2/4/8` | 加减布尔/指针，**不压 flags**（纯地址运算） |
| `40..43` | `ADD_F_1/2/4/8` | 加后压 8 字节 RFLAGS |
| `44..47` | `SUB_F_*` | 减 + RFLAGS |
| `48..51` | `NAND_*` | `~(a&b)`，不压 flags（`NOT` 用 `DUP; NAND`） |
| `52..59` | `AND_F_*`, `OR_F_*` | 逻辑 + RFLAGS |
| `60..63` | `NOT_F_*` | 原地取反 + RFLAGS |
| `64..67` | `XOR_F_*` | 异或 + RFLAGS |
| `68..71` / `72..75` | `SHL_*` / `SHL_F_*` | 弹 u8 cnt 左移（F 版压 flags） |
| `76..79` | `SHR_*` | 逻辑右移（提取 ZF/SF 用） |
| `80..83` | `SAR_F_*` | 算术右移 + RFLAGS |
| `84..87` / `88..91` | `IMUL_*` / `MUL_F_*` | 有符号乘 / 无符号乘 + flags |
| `92..95` / `96..99` | `DIV_*` / `DIV_F_*` | 无符号除 / 除 + flags |
| `102` | `JNZ_REL32` | pop u8 cond；`cond&1` 则 `VIP = VIP+5+i32`，否则 `VIP += 5` |
| `103` | `VMEXIT_COND` | 弹 cond 与 u64 va；`cond&1` 退出到 va，否则 `SP+=8; VIP+=1` |
| `104` | `JMP_REL32_SKIP` | `VIP = VIP + 5 + sext32(M32[VIP+1])`，跳过 inline 元数据 |
| `105` | `VMEXIT_JMP` | 弹 u64 va，恢复上下文并跳转 |
| `106` | `SP_ADJ` | 弹 u64 new_rsp，写保存的 `[SP+u16]` RSP 槽 |
| `107` | `CHECK_107` | 5 字节 cookie/对齐检查 no-op |
| `109` | `VMENTER_REINIT` | 上下文重建入口（`sub_140010240` → `sub_140060d60`） |
| `110/112/113` | `VMEXIT_CALL_110` / `VMEXIT_IND` / `VMEXIT_113` | 其他退出变体 |
| `111` | `VM_NOP` | 分发循环 trampoline `sub_140021048` |
| `114` | `VMEXIT_CALL` | 调 callee 并返回 VM 续体 |
| `115` | `VM_GUARD_PREFIX` | `73 01 00`：反篡改 guard（见下） |

### 5.1 `op=104` 与 `op=115`

- `op=104`：`mov ecx,[rsi+1]; xchg ecx,eax; cdqe; add rsi,rax; add rsi,5; jmp sub_140021048`。在每次 `VMEXIT_CALL` 前发 `68 00 00 00 00`，后发 `68 01 00 00 00 00`（跳过 inline 调用标签 1 字节）。
- `op=115`（`sub_1400d58b8`，`73 01 00`）：只出现在 14 个函数入口 bytecode 块第一条。读 `u16 guard_idx=[rsi+1]`，`and rsp,-16`，做三段校验：
  1. 混入 loader 全局 `[0x1400e7e18]` / `[0x1400e7e10]` 与 golden-ratio `0x9e3779b97f4a7c15`；
  2. `cpuid` leaf 0（常量 `0x5d600125`/`0x5d600124`；`and ecx,0xff0; cmp ecx,0xfe0; cmovne`）；
  3. 读 loader 堆 `[0x10000167000+4]`（`mov eax,[r9+4]`）。
  正常解压后仅 `RSI += 3` 前进到 24 条 `POP_STK_8 0xc0`。冷 dump 中 `[r9+4]` 为 0/未初始化时，`RSI` 被改到 decoy 字节码 `0x1400dfc98..0x1400dfe20`（循环 `PUSH_STK_8 0xb8; LOAD_8; POP_STK_8 0xb8`）等待 AV。

## 6. 字节码轨迹示例

- `sub_140001050` hook #1（`VIP=0x1400e0650`）：`op115` → 24×`POP_STK_8 0xc0` → `PUSH_STK_8 0x98`(RSP_caller) → `PUSH_IMM_8 0x28` → `SUB_F_8` → `POP_STK_8 0x48`（写 flags 到 `+0x38`）→ `SP_ADJ 0xa0` → `JMP_REL32_SKIP` → `PUSH_IMM_8 0x140001330` → `VMEXIT_CALL`（调用 `sub_140001330`，返回 RAX）→ `PUSH_IMM_8 0x140001059` → `VMEXIT_JMP`。Hook #2（`VIP=0x1400e8830`）：把 EAX 零扩展进 RCX（`PUSH_STK_4 0xb8; PUSH_IMM_8 0; POP_STK_8 0xbc; POP_STK_4 0xb4`，即 `mov ecx,eax`）→ 算 `0x140001061+0x3faf=0x140005010` ExitProcess IAT → `LOAD_8` → `VMEXIT_CALL` → `VMEXIT_JMP 0x140001061`。
- `sub_140001880`（`ct_memcmp`，`VIP 0x1400e8168..0x1400e82ff`，408 B、142 虚拟指令，含完整内部 `JNZ_REL32` 循环）：`R9=RDX; test R8; je epilogue`；循环体 `acc |= M8[RCX+R9]^M8[RCX]; RCX++; R8--`；`je/jne` 用 `(RFLAGS >> 6) & 1` 提取 ZF，`NOT` 用 `DUP_1; NAND_1`。

## 7. Handler 变异惯用法（6 种）

1. `push reg` 展开为 5 指令 `xchg/lea rsp,[rsp-8]/mov [rsp],reg/...`。
2. 位置无关 `call $+0x11` 分发：`mov rbx,[rsp]; ret` 取返回地址，加 imm32 偏移，换到 `[rsp]` 后 `jmp rcx/rbx/rdx`。
3. 成对逆 `lea` 死代码：`lea rax,[rax+K]; lea rax,[rax-K]`。
4. 标志包裹的 RBP 扰动：`pushfq; add rbp,K; popfq; lea rbp,[rbp-K]`。
5. 空帧循环：`push rbp; mov rbp,rsp; leave`。
6. 二补码栈分配：`push N; not qword [rsp]; inc qword [rsp]; add rsp,[rsp]; lea rsp,[rsp+8]`（不用 `sub rsp,N`，避开签名）。

## 8. 14 函数 / 99 钩子 / `.rdata` / `.pdata`

| 函数 | 角色 | RVA 槽 | 槽预算 | 生成字节/指令 | 移除 hooks |
|---|---|---|---:|---:|---:|
| `sub_140001050` | `mainCRTStartup`（入口 thunk `sub_14000100a`） | `0x1050..0x1062` | 18 B | 17 B / 5 | 2 (#1..#2) |
| `sub_140001070` | `prompt_and_read` | `0x1070..0x1100` | 144 B | 122 B / 30 | 5 (#3..#7) |
| `sub_140001100` | `prompt_and_read_no_echo` | `0x1100..0x1250` | 336 B | 264 B / 69 | 14 (#8..#21) |
| `sub_140001250` | `read_line` | `0x1250..0x1330` | 224 B | 175 B / 48 | 7 (#22..#28) |
| `sub_140001330` | `main` 交互登录 | `0x1330..0x17b0` | 1,152 B | 1,012 B / 214 | 42 (#29..#70) |
| `sub_1400017b0` | `strcmp_eq` | `0x17b0..0x17f0` | 64 B | 53 B / 16 | 3 (#71..#73) |
| `sub_1400017f0` | `strlen` | `0x17f0..0x1810` | 32 B | 25 B / 7 | 2 (#74..#75) |
| `sub_140001810` | `write_cstr` | `0x1810..0x1880` | 112 B | 86 B / 22 | 5 (#76..#80) |
| `sub_140001880` | `ct_memcmp`（整函数单 VM） | `0x1880..0x18d0` | 80 B | 67 B / 19 | 1 (#81) |
| `sub_1400018d0` | `hmac_sha256`（flags=8） | `0x18d0..0x1920` | 80 B | 52 B / 12 | 2 (#82..#83) |
| `sub_140001920` | `pbkdf2_sha256` | `0x1920..0x1a10` | 240 B | 194 B / 45 | 4 (#84..#87) |
| `sub_140001a10` | `random_bytes` | `0x1a10..0x1a40` | 48 B | 33 B / 10 | 2 (#88..#89) |
| `sub_140001a40` | `sha256_hash`（flags=0） | `0x1a40..0x1a80` | 64 B | 44 B / 11 | 2 (#90..#91) |
| `sub_140001a80` | `bcrypt_hash_helper` | `0x1a80..0x1b95` | 277 B | 231 B / 54 | 8 (#92..#99) |
| **合计** | | | **2,871 B** | **2,375 B / 562** | **99** |

`.rdata` 关键常量（`0x140003000..0x1400036dd`）：

| VA | 大小 | 内容 |
|---|---:|---|
| `0x140003000` | 6 | `"admin\0"` |
| `0x140003008` | 16 | salt `e4 ea cc b0 19 8d 5f f0 f1 58 3d 9c 5b d5 82 b6` |
| `0x140003018` | 32 | PBKDF2 digest `e4 2d 8f d7 1a 2b 34 28 46 81 97 b1 e8 4d 25 e3 39 7e 70 4f ba ef ac 6d cc fc e6 69 f1 36 9d d7`；`PBKDF2-HMAC-SHA256("admin123", salt, 120000, 32)` 逐字节匹配 |
| `0x140003048` | 11 | `"Username: \0"` |
| `0x140003058` | 17 | `"Empty username.\n\0"` |
| `0x140003070` | 11 | `"Password: \0"` |
| `0x140003080` | 17 | `"Empty password.\n\0"` |
| `0x140003098` | 31 | `"Invalid username or password.\n\0"` |
| `0x1400030c0` | 17 | `"Access granted.\n\0"` |
| `0x1400030d8` | 14 | `L"SHA256\0"` |
| `0x1400033a8` | 312 | 16 个 `UNWIND_INFO` |

`.pdata`：16 条 `RUNTIME_FUNCTION`（`0x140004000..0x1400040bf`，192 B）：0=`1050..1062`, 1=`1070..10e3`, 2=`1100..1202`, 3=`1250..127c`, 4=`127c..12ea`(CHAININFO), 5=`12ea..12fa`(CHAININFO), 6=`1330..1415`, 7=`1415..152b`(CHAININFO), 8=`152b..1550`(CHAININFO), 9=`1550..16c2`(CHAININFO), 10=`1810..185f`, 11=`18d0..1904`, 12=`1920..19db`, 13=`1a10..1a31`, 14=`1a40..1a6c`, 15=`1a80..1b5e`。叶函数 `sub_1400017b0/17f0/1880` 无 `.pdata` 条目（不分配栈、不改非易失寄存器）。`.pdata` 条目 #4 证实 `sub_140001250` 在 `[rsp+0x70]` 晚保存 rbx；#7 证实 `sub_140001330` 在用户名非空路径把 r12/r14/r15 存到 `[rsp+0x1f8/1a8/1a0]`。
