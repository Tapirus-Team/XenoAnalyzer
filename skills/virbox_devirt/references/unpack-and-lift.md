# 解包、符号栈提升与混合 CFG 合并

前置：已拿到 `loginvirbox.exe` 与基线行为；下文地址为校准样本值。

## 1. 解包到 OEP（`0x14000100a`）

### 1.1 执行路径

`EP = sub_14014cbc8`（`e9 a3 71 03 00` → `sub_140183d70`）→ 解压 6 个零 raw 节、W^X 保护 → 反射试用 DLL 映射/检查 → 反调试查询 → 跳 `OEP = 0x14000100a`（`sub_14000100a`: `jmp sub_140001050`）。完整模拟记录约 798 次 Windows API/`syscall` 调用；OEP 时 `RSP = 0x2f0000`。

### 1.2 分阶段事项

1. **Workspace 与零 raw 节解压（事件 `#001..#026`）**：`VirtualAlloc(0, 0x5ab27, MEM_COMMIT, PAGE_READWRITE)`（workspace 基址如 `0x10000000000`），每节 `0x25dd0` scratch；每个目标节 `VirtualProtect -> 0x40`（RWX）写入后立刻恢复最终权限（`.text@0x1000`/`0x6000` → `0x20` RX；`.rdata`/`.pdata`/`.idata` → `0x02` R；`.data@0xdf000` → `0x04` RW），释放 scratch。不要留整段 RWX。
2. **Bootstrapping 导入与诱饵（`#027..#248`）**：
   - 解析两个静态诱饵：`GetModuleHandleA("bcrypt.dll")` + `GetProcAddress("BCryptDeriveKeyPBKDF2")`；`GetModuleHandleA("KERNEL32.dll")` + `GetProcAddress("GetStdHandle")`；期间在 `0x1400ec000` 切 RWX/RX。
   - 走 `PEB->Ldr`（`InMemoryOrderModuleList`）加载 `USER32/SHELL32/ADVAPI32/SHLWAPI/winmm/WS2_32/OLEAUT32`。
   - **诱饵探针**：对 `KERNEL32.dll` 查询不存在的 `free`、`malloc`、`NtSetContextThread`、`NtClose`。模拟器必须按真实模块导出表返回 `NULL`（否则 `ExitProcess(0x0a)`）；对 `KERNEL32` 转发到 `ntdll` 的导出，要解析到真实函数地址，不能返回转发器字符串。
3. **试用 DLL（映射到 `0x100002e5000`）**：
   - `RtlAddFunctionTable(0x10000302000, 0x148, 0x100002e5000)` 从 `0x14001177c` 注册折叠/展开表；
   - `0x100002e6000` 用 `GetSystemTimeAsFileTime` 转 Unix 秒，检查 `[rax+4]` start_epoch、`[rax+8]` expiration_epoch：`now < start` 或 `now >= expiration` 时解密 78 字节警告（16 字节周期 XOR key）并 `MessageBoxA` + `ExitProcess(0x58)`。模拟中返回落在 `[start, expiration)` 的 FILETIME；最终重建删除此 DLL。
4. **直连 syscall 与干净 ntdll**：`sub_14008b068` 中 `test byte [0x7ffe0308],1` 选择 `int 0x2e` 或 `syscall`（`0x14008b087`）；`NtOpenFile -> NtCreateSection -> NtMapViewOfSection` 映射磁盘 `ntdll.dll` 到只读视图（`vsize 0x1f0e30`，如 `0x7ff900000000`）。模拟器必须提供真实磁盘文件字节映射；否则 `sub_1400143e2` 读 `[rax+0x3c]` AV。该函数校验 `Machine=0x8664/0xaa64` 并解析未 hook 的 SSN。
5. **异常/调试查询（`#765..#798`）**：`AddVectoredExceptionHandler(1, sub_1400865f0)`/`Remove...`、`NtQueryInformationProcess(ProcessDebugPort=7, ProcessDebugFlags=31)`、`NtSetInformationThread(ThreadHideFromDebugger=0x11)`、`NtQuerySystemInformation(SystemKernelDebuggerInformation=35)`、`NtGetContextThread`、`timeSetEvent`；按无调试器状态应答。

### 1.3 模拟地址布局（Unicorn 参考）

| 范围 | 大小 | 权限 | 内容 |
|---|---|---|---|
| `0x100000..0x2fffff` | 2 MB | RW- | 原生栈（OEP 时 `RSP=0x2f0000`，与 VM 栈统一） |
| `0x7ffe0000..0x7ffe0fff` | 4 KB | R-- | `KUSER_SHARED_DATA`（`+0x308=0` 走 `syscall`） |
| `0x140000000..0x14018bfff` | 1,584 KB | 按节 | 镜像（目标 `0x1000..0x5fff`，VM `0x6000..0xecfff`，loader `0xed000..`） |
| `0x10000000000..0x100003fffff` | 4 MB | 动态 | `VirtualAlloc`/`RtlAllocateHeap` arena（`0x10000167000` guard block；`0x100002e5000` 试用 DLL） |
| `0x7ff700000000..0x7ff70002ffff` | 192 KB | RW- | `GS` 的 TEB（`0x7ff700000000`）、PEB（`+0x60`）、`PEB_LDR_DATA` |
| `0x7ff800000000..0x7ff87fffffff` | 映射 DLL | R-X/R-- | ntdll/KERNEL32/KERNELBASE/bcrypt/USER32/winmm |
| `0x7ff900000000..0x7ff9001f0fff` | 1,988 KB | R-- | 磁盘 `ntdll.dll` 干净视图 |

OEP 落盘后校验：`.text@0x1000` 14 函数与 99 `e9` 钩子可读、`.rdata` 常量完整、`.pdata` 16 条、`.idata` 14 槽指向 `.text@0x6000` 包装 stub、`.data@0xdf000` chunk 与 `0x1400e4050` 116 项表完整。

## 2. 从 hook 到字节码

- 扫描 `.text@0x1000` 的 5 字节 `e9 disp32`（99 处），按目标解析到 per-hook `VMENTER` stub（在 `.text@0x6000`）；每个 stub 的位置无关算术给出该 hook 的入口 `VIP`（例：`sub_1400a5aa8` → `0x1400d02dd` `VIP = 0x1400e0650`）。
- 14 个函数入口 thunk（`sub_140001005..0x14000101e`）和 IAT thunk（`sub_140001b95..0x140001be3`，14 个）保留为原生；82 个非入口 hook 的入口块以 `op=115 (73 01 00)` 开头，隔离运行单个函数时需要在分发器 `0x1400a88b0` 拦 `mem[RSI]==0x73` 做 `RSI += 3`（或模拟 loader 堆 `0x10000167000` 的正常初始化），否则 `0x1400dd063` AV 或进 decoy `0x1400dfdd3`。
- 原生残片（如 `sub_1400017f0` 的 `48 ff c0 inc rax` 在 hook #74/#75 之间）必须按 hook 退出目标/入口地址串起来，不能丢弃。

## 3. 符号栈提升

### 3.1 抽象状态

- `SP_0 = 0x1000`；初始上下文 `R15..RAX` 映射到 `0x1040..0x10b8`（步长 8），`RFLAGS` 在 `0x1038`。
- 每条 handler 在符号栈上求值：`PUSH_STK_w off` 读 `M_w[SP_before + off]` 并 `SP -= w`；`POP_STK_w off` 写 `M_w[SP_before + off]` 并 `SP += w`；`SP_ADJ` 写保存的 `RSP_caller` 槽。
- 常量折叠：`ADD_8(0x140001xxx, disp)` → `.rdata`/`.idata` 虚拟地址（如 `0x140001061 + 0x3faf = 0x140005010` = ExitProcess IAT）；`ADD_8(RSP_0, disp)` / `ADD_8(RBP_0, disp)` → 局部帧操作数（`[rsp+0x60]` 用户名、`[rbp-0x60]` 密码等）。
- 布尔化简：`NAND_w(x,x) → ~x`；De Morgan `NAND` 链还原 `AND/OR/NOT`；`ADD_F`/`SUB_F`/`AND_F`/`OR_F`/`XOR_F` 在栈顶生成合成 `FLAGS(op, width, lhs, rhs)` 令牌（占 8 字节槽）。

### 3.2 RFLAGS 谓词恢复

`op=102`（`JNZ_REL32`）与 `op=103`（`VMEXIT_COND`）前，字节码从 `+0x38` 的 RFLAGS 槽按位提取：

| 位 | 提取序列 | 恢复的条件 |
|---:|---|---|
| CF bit0 | `(RFLAGS_byte0 & 1)` | `SUB_F_8(rbx, limit)` → `jb`（`rbx < limit`，`0x1400012d0/13e8/1508`）；`jbe` 用 `1 < rbp` 反转（`0x14000126d`） |
| ZF bit6 | `SHR_2(RFLAGS_u16, 6) & 1`；取反用 `DUP_1; NAND_1` 再 `& 1` | `je` / `jne`（21 处字符串/字节/指针检查） |
| SF bit7 | `SHR_2(RFLAGS_u16, 7) & 1`，在 `AND_F_4(eax, eax)` 后 | `js`（`status < 0`，`0x140001aec/1b0d`）与 `jns`（`0x140001963/1ab4`） |

### 3.3 典型字节码模式

- `sub_140001050` hook #2 的 `mov ecx, eax` 由 4 条 op 实现：`PUSH_STK_4 0xb8`（EAX）→ `PUSH_IMM_8 0` → `POP_STK_8 0xbc`（零扩展清 RCX 高 32 位）→ `POP_STK_4 0xb4`（`SP=-4` 时 `-4+0xb4=+0xb0` 写 ECX）。
- `sub_140001880` 完整 VM 循环：`9bit`... 用 `ZEXT_1_2 + ZEXT_2_4 + PUSH_IMM_8 0 + POP_STK_8 0xb4 + POP_STK_4 0xac` 将 `M8[RSP_caller+0x18]` 零扩展到 RDX；循环条件 `R8--` 后用 `SHR_2(RFLAGS_u16,6) & 1` 得 ZF，`DUP_1; NAND_1` 取反后 `AND_F_1 1` 驱动 `JNZ_REL32 -161` 回 `0x1400e81f5`。
- `sub_140001050`/`sub_140001330` 的 `VMEXIT_CALL` 前都有 `JMP_REL32_SKIP`（`68 00..`）与调用后 `68 01 00 00 00 00` 跳过 1 字节调用标签。

### 3.4 混合 CFG 合并

把每个 hook 的 VM 字节码块按退出语义接边：
- `op=105`/`op=112`：边到弹出/立即数目标原生地址（下一条 native 岛或函数 thunk）。
- `op=103`：两条边：`cond&1` → 目标原生地址；否则回落到 `VIP+1` 的 fall-through 字节码（通常再 `op=105` 退出到另一原生地址）。
- `op=102`：`cond&1` → `VIP+5+i32`；否则 `VIP+5`。
- `op=114`：调用边到 callee（内部子函数或 IAT thunk），返回续体 `VIP+1`。
- 原生残片（不含 `e9` hook 的字节区间）按顺序接上一条边、终止于 `ret`/`jmp`/下一 hook 入口。

### 3.5 两遍 x86-64 lowering

- Pass 1：按原函数槽 `[fn_rva, limit_rva)` 生成指令，计算精确长度/标签地址；RIP-relative `lea` 用 `disp32 = target_va - next_rip`；内部调用 `call rel32`；条件跳转用 6 字节 near `0f 8x rel32`，无条件用 5 字节 `e9 rel32`。
- Pass 2：回填所有分支与 RIP 位移；验证不跨越 `limit_rva`；尾部填 `0xCC`。

**两个真实 case 的 ABI 坑**（见 `rebuild-and-verify.md`）：
1. `sub_140001920`：`rbx/rbp/rsi` 存在 caller shadow space `[rsp+8..0x18]`，仅 `push rdi`，`sub rsp,0x60`，总帧 `0x68`；5..7 个栈参数在 `[rsp+0x90/+0x98/+0xa0]`（不是按普通 prologue 推算的 +0x88..）。
2. `sub_140001330`：`r12/r14/r15` 在 `0x140001426` 空用户名检查通过后才保存；空用户名出口不恢复，其余三个出口（空密码 `0x1400015ac`、失败 `0x1400016be`、成功 `0x14000169f`）必须恢复，匹配 `.pdata` 条目 #6..#9 的 CHAININFO。

## 4. 验证门禁

- 99/99 hook 被 lift 并合并进混合 CFG；
- 14 函数生成字节不越原槽（2,375 B / 562 insn，0 溢出）；
- 每个 `VMEXIT` 目标与 `JNZ_REL32` 回边闭合；
- 重建后 5 类输入与原程序一致，`.pdata` 16 条边界有效（7 个函数需延长 5–98 B）。
