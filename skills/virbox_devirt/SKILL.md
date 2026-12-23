---
name: virbox_devirt
description: 对 Virbox Protector x64（含未注册试用版）保护的 Windows x64 PE 做脱壳与混合反虚拟化：还原零 raw 节与 W^X 解压、处理反射式试用 DLL/直连 syscall 干净 ntdll 映射/诱饵 GetProcAddress、解析 99 个 5-byte e9 钩子与 116 项字节粒度栈 VM handler、利用 0xc0 统一上下文帧做符号栈提升与 RFLAGS(CF/ZF/SF) 谓词恢复、合并原生残片与虚化块、两遍 x86-64 lowering 进原槽并重建干净 IAT/.pdata/PE。触发词：Virbox、Virbox Protector、virbox devirt、loginvirbox、VMENTER、VMEXIT、0xc0 context frame、op=115、e9 hooks、混合虚拟化、byte-granular stack VM。前置：Windows x64 PE、可控模拟/沙箱（Unicorn 或等价 Win64 API 模拟）跑到 OEP、可脚本化反汇编器（IDA/Binary Ninja/Ghidra）、Python 3.10+；符号栈提升可自写或 Triton。禁止替代路径：不要直接跑 IDA 静态反编译零 raw 节；不要为过反调试去 patch 内存里的 ANTI 检查；不要漏掉原生残片只还原 VM 块；不要保留 .text@0x6000 的 14 个 IAT 包装 stub。
---

# Virbox Protector x64 Devirtualization

基准：swapgs64《Virbox Protector 4.0 Devirtualization》(<https://swapgs64.github.io/#p=virbox-devirt>)，样本 `loginvirbox.exe`（644,608 B）→ `loginvirbox_devirt.exe`（13,312 B）。核心特征：**混合虚拟化**——99 个 5 字节 `e9` 钩子散布在 14 个函数的 prologue/basic-block 头/call/条件分支/epilogue，原生 x86-64 残片与虚化块交替；VM 是 **116 handler 的字节粒度栈机**，用统一的 `0xc0` 字节上下文帧钉在 `RSP` 上。

**通用化用法（profile-driven）**：先按 `references/discovery.md` 对目标二进制做指纹与定位器，产出 `target_profile.json`（解包 OEP、IAT/包装 stub 解析、hook/函数表、每 hook VIP、dispatcher/handler 表、sentinel 上下文偏移、guard、重建参数），后续阶段只引用 profile 键；缺字段/校验失败写 `NOT_RUN`，禁止用校准样本地址兜底。文中具体数值均为 `loginvirbox.exe` 回归基准，仅用于验证定位器。

## 执行流程总览

```mermaid
flowchart LR
  P["-1 指纹 + profile<br/>discovery.md 定位器"] --> A["0 解包到 OEP<br/>零 raw 节 / W^X / 试用 DLL / syscall"]
  A --> B["1 静态布局<br/>99 hooks / .idata 14 槽 / .rdata / .pdata"]
  B --> C["2 VM 架构<br/>0xc0 帧 / 116 handler / VMENTER/EXIT"]
  C --> D["3 符号栈提升<br/>hook 字节码 + 原生残片合并"]
  D --> E["4 两遍 lowering<br/>14 函数回原槽 + RFLAGS 谓词"]
  E --> F["5 重建 + 验证<br/>IAT/.pdata/PE + 5 组登录用例"]
```

## 硬性门禁

- **先产出 `target_profile.json`**：按 `references/discovery.md` 提取解包 OEP、IAT 包装 stub 解析、hook/函数表与每 hook VIP、dispatcher/handler 表及项数、sentinel 实测上下文帧偏移、guard 跳过长度、重建参数；之后所有地址/数量从 profile 取。校准样本数值只用于定位器回归自测，不得硬编码进目标流程。
- **先解包到 OEP 再谈反编译**：磁盘上 0..5 号节（`.text@0x1000`、`.rdata`、`.pdata`、`.idata`、`.text@0x6000`、`.data@0xdf000`）raw size 全为 0；要在受控环境里跑过外层 loader 到 `OEP = 0x14000100a`，落盘完整镜像。loader 有 W^X 包裹、反射试用 DLL、诱饵 `GetProcAddress`、直连 syscall 映射干净 `ntdll` 四个坑，全部按环境侧修，**不要**在目标进程里 patch anti-debug。
- **99 个 `e9` 钩子一个不漏**：`sub_140001050..sub_140001a80` 共 99 处 5-byte `e9 disp32` 跳到 `.text@0x6000` 的 `VMENTER` stub；原生 x86-64 残片夹在钩子之间。只还原 VM 块、丢弃原生残片会得到破碎 CFG。
- **按 0xc0 上下文帧解字节码**：`RSI=VIP`（`.data@0xdf000..0xec267` 明文）、`RSP=VSP`（字节对齐，允许非 8 对齐）、handler 表 `0x1400e4050`（116 项）；`RFLAGS`/16 GPR 在 `RSP+0x38..0xb8`，`PUSH_STK_w`/`POP_STK_w` 的 u16 位移相对**操作前 SP**。每个函数入口块以 `op=115`（`73 01 00`）开头，隔离跑函数时必须拦它或跳过 `RSI+=3`。
- **标志位必须逐位恢复**：`CF=bit0`、`ZF=bit6`、`SF=bit7`，从 `RFLAGS` 槽 `+0x38` 用 `SHR_2; NIP_1; AND_F_1`（ZF 取反用 `DUP_1; NAND_1`）恢复；`NTSTATUS` 检查用 `SF`（`js/jns`）。别把 `NAND(x,x)` 当普通运算丢掉，它是 `NOT`。
- **重建不改 14 个 thunk 字节**：保留 `sub_140001b95..sub_140001be3` 的 `ff 25 disp32`，在 `0x140005100` 建新 `IMAGE_IMPORT_DESCRIPTOR` 数组，`FirstThunk` 仍指向 `0x140005000`（6 个 KERNEL32）/ `0x140005090`（8 个 bcrypt）。
- **更新 `.pdata` 边界**：7 个重建函数因近跳转编码比原 `EndAddress` 多 5–98 字节，必须更新 `RUNTIME_FUNCTION` 边界，否则 SEH 展开不完整。
- **完成判据**：重建 exe 5 组登录输入与原程序 stdout/退出码一致；`PBKDF2-HMAC-SHA256("admin123", salt, 120000, 32)` 与 `.rdata` 摘要逐字节一致；`RtlLookupFunctionEntry` 对所有非叶函数返回有效条目；IDA/Ghidra 能直接反编译 14 个函数。缺一项即未完成。

## 前置与工具

| 项 | 要求 |
|---|---|
| 样本 | Windows PE32+ x64；本配方对应未注册版 Virbox Protector（`loginvirbox.exe` 校准样本） |
| 解包环境 | Unicorn/Qiling 等 Win64 API 模拟器，或可快照的 Windows 沙箱；目标能跑到 `OEP = 0x14000100a` |
| 反汇编 | IDA Pro / Binary Ninja / Ghidra；用于验证重建 exe 可反编译 |
| 提升 | Python 3.10+；符号栈/表达式化简（自写或 Triton）用于 99 个 hook 的字节码 lifting |
| 基线 | 原程序是控制台凭据校验：`admin` / `admin123` → `Access granted.\n` rc=0；其余 → `Invalid username or password.\n` rc=1 |

自动提取目标 profile（Python 3.10+，仅标准库）：

```bash
python virbox_discover.py loginvirbox.exe -o target_profile.json
python virbox_discover.py loginvirbox.exe --dump unpacked_flat_image.bin --oep 0x100a -o target_profile.json
```

`virbox_discover.py` 对受保护 PE 自动解析节角色（original/vm/unpacker/reloc/loader_state）、零 raw 模式与 2 个诱饵导入；给定 `--dump`（ImageBase 处 flat 镜像）后扫描原始 `.pdata` 函数与 5 字节 `e9` hook（限定在函数范围内）、聚类 VM 数据节里的 qword handler 表、定位表引用/dispatcher 与 VMENTER `lea rsp,[rsp-imm]` 帧大小、提取 `ff 25` thunk 槽。VIP/上下文 sentinel 偏移/API 解析/语义提升保持 `not_run`；`--strict` 仅在 `status == "ok"` 时返回 0。

## 阶段 0：解包到 OEP

1. **磁盘布局**：9 节；0..5 号节 raw=0（`.text` `0x1000`/`0x1c37`、`.rdata` `0x3000`/`0x6de`、`.pdata` `0x4000`/`0x1f8`、`.idata` `0x5000`/`0x600`、`.text@0x6000` `0xd8558`、`.data@0xdf000` `0xd268`）；6 号 `.text@0xed000`（压缩 payload + 外层 unpacker EP `sub_14014cbc8` → `sub_140183d70`）；7 号 `.data@0x18a000`；8 号 `.reloc@0x18b000`。
2. **W^X 解压**：loader `VirtualAlloc(0, 0x5ab27, MEM_COMMIT, PAGE_READWRITE)` 作字典/输出，`0x25dd0` B scratch；每节临时 `PAGE_EXECUTE_READWRITE` 写入后立即恢复最终权限（`.text` RX，`.rdata/.pdata/.idata` R，`.data@df000` RW）。
3. **必须处理的四个环境坑**：
   - 诱饵 `GetProcAddress`：loader 会对 `KERNEL32` 查询不存在的 `free`/`malloc`/`NtSetContextThread`/`NtClose`，必须返回 `NULL`，转发导出要解析到真实地址；否则 `ExitProcess(0x0a)`。
   - 反射试用 DLL：映射 `0x100002e5000`、`RtlAddFunctionTable(0x10000302000, 0x148, 0x100002e5000)`；`0x100002e6000` 用 `GetSystemTimeAsFileTime` 检查 `[start_epoch, expiration_epoch)`，越界解密 `"This application is protected with unregistered version..."` 并 `ExitProcess(0x58)`。模拟时返回试用窗口内的时间；最终重建直接消除它。
   - 干净 `ntdll` 映射：`sub_14008b068` 直连 `syscall`（检测 `[0x7ffe0308]&1` 走 `int 0x2e`），`NtOpenFile → NtCreateSection → NtMapViewOfSection` 映射磁盘 `\??\C:\Windows\System32\ntdll.dll`（`vsize 0x1f0e30`，地址如 `0x7ff900000000`），`sub_1400143e2` 校验 `Machine=0x8664/0xaa64` 并提取未 hook 的 SSN。模拟器必须提供真实磁盘字节映射。
   - 反调试查询：`AddVectoredExceptionHandler`/`Remove...`、`NtQueryInformationProcess(ProcessDebugPort=7, ProcessDebugFlags=31)`、`NtSetInformationThread(ThreadHideFromDebugger=0x11)`、`NtQuerySystemInformation(SystemKernelDebuggerInformation=35)`、`NtGetContextThread`、`timeSetEvent`；按正常值应答。
4. 落盘 `OEP = 0x14000100a` 的完整镜像（`RSP=0x2f0000`），校验 6 个零 raw 节已解压、`.rdata`/`.pdata`/`.idata` 可读。事件顺序、地址映射表见 `references/unpack-and-lift.md`。

## 阶段 1：静态布局

- **函数与钩子**：14 个函数 `sub_140001050..sub_140001a80`，99 个 `e9` 钩子；每个钩子跳到 `.text@0x6000` 的独立 `VMENTER` stub，stub 以位置无关算术算出 `VIP`（`.data@0xdf000..0xec267`）后跳共享 `sub_140060d60`。
- **IAT**：`.idata` 14 个槽（`0x140005000..0x1400050c8`）在 OEP 时指向 `.text@0x6000` 的 14 个混淆包装 stub（`sub_14008fd38..sub_1400064c8`），每个包装 stub 运行时解密真实 API 并跳过去。14 个 API：KERNEL32 `GetStdHandle/ReadFile/WriteFile/ExitProcess/GetConsoleMode/SetConsoleMode`；bcrypt `BCryptOpenAlgorithmProvider/BCryptCloseAlgorithmProvider/BCryptCreateHash/BCryptHashData/BCryptFinishHash/BCryptDestroyHash/BCryptGenRandom/BCryptDeriveKeyPBKDF2`。
- **`.rdata`**：`0x140003000 "admin"`、`0x3008` 16B salt、`0x3018` 32B 期望摘要、提示串、`0x30d8 L"SHA256"`、16 个 `UNWIND_INFO` @ `0x33a8`。
- **`.pdata`**：16 个 `RUNTIME_FUNCTION`（`0x140004000..0x1400040bf`）；`sub_140001250` 与 `sub_140001330` 含 `CHAININFO`（flags=4）。

详见 `references/architecture.md`。

## 阶段 2：VM 架构

- **统一上下文帧**：进入 VM 时 `sub_140060d60` 在 `RSP` 下方建 `0xc0` B（24 qword）帧：`+0x00..+0x18` 4 个完整性 cookie，`+0x20` 0，`+0x28` ASLR slide，`+0x30` image base，`+0x38` RFLAGS，`+0x40..+0xb8` 依次 R15,R14,R13,R12,R11,R10,R9,R8,RDI,RSI,RBP,RSP_caller,RBX,RDX,RCX,RAX，`+0xc0` 是被消费的 VIP 槽，`+0xc8` 是 `RSP_caller`。虚拟操作数栈在 `+0x00` 下方按 1/2/4/8 B 向下增长。
- **入口**：每函数/块入口字节码第一条是 `op=115`（`73 01 00` guard），紧接着 24 条 `POP_STK_8 0xc0` 把上下文整体上移 `0xc0`。
- **分发**：`0x1400a88b0` 取 1 字节 opcode（0..115），预取 `[rsi+1]` 到 EBX，跳 `0x14002104f` 查 `0x1400e4050` 的 116 项函数表；非退出 handler 跳到共享返回 `sub_140021048`。
- **编码**：1B 隐式栈 op；2B imm8；3B u16（ops 0..7, 9, 106, 115）；5B imm32/rel32（10, 102, 107）；9B imm64（11）；5+disp32 变长（104）。
- **三类退出**：`op=105` 无条件原生跳/返回（`sub_14001da18` 在 `[RSP_caller-8]` 放目标、恢复全部 GPR+RFLAGS 后 `jmp [rsp-8]`）；`op=103` 条件原生退出（弹条件字节+目标 VA，`cond&1` 走 `sub_14001da18`，否则丢弃目标继续）；`op=114` 调用并恢复（`sub_140015e68` 复制 `0x110` B 调用者栈参数到活动栈底部、分配 0x20 shadow space、`call [rbp]`，返回后写 `RAX` 并 `VIP+=1`）。
- **116 handler 语义**：详见 `references/architecture.md` §5（push/pop/imm/extends/nip/dup/load/store、ADD/SUB/AND/OR/XOR/NAND_F、SHL/SHR/SAR、IMUL/MUL/DIV、JNZ_REL32、VMEXIT_*、SP_ADJ、CHECK_107、VMENTER_REINIT、op115）。`op=50` 用 De Morgan `(~a)|(~b) == ~(a&b)`。

## 阶段 3：符号栈提升与混合 CFG 合并

1. **按 hook 切分**：每个 5-byte `e9` hook 对应一段字节码（起始 `VIP` 来自 VMENTER stub）；原生残片（如 `strlen` 的 `inc rax`）夹在 hook 之间。
2. **符号栈模型**：`SP_0 = 0x1000`，初始上下文寄存器 `R15..RAX` 映射到 `0x1040..0x10b8`，`RFLAGS` 在 `0x1038`；按 handler 语义更新符号栈/上下文，提取：
   - `ADD_8(0x140001xxx, disp)` 折叠为 `.rdata`/`.idata` 全局地址；
   - `ADD_8(RSP_0/RBP_0, disp)` 折叠为局部帧操作数；
   - `NAND_w(x,x) → ~x`，De Morgan 链还原 `NOT/AND/OR`；
   - 标志谓词：`FLAGS(op,width,lhs,rhs)` 令牌在 `[SP]`，`VMEXIT_COND`/`JNZ_REL32` 前从 `+0x38` 提取 `CF`（`byte0 & 1`）、`ZF`（`(u16 >> 6) & 1`，取反用 `DUP_1; NAND_1`）、`SF`（`(u16 >> 7) & 1`）。
3. **合并 CFG**：把每个 hook 的 VM 块终止（`VMEXIT_JMP`/`VMEXIT_COND`/`JNZ_REL32`）与原生残片/相邻 hook 连接，得到每个函数的完整原生+VF 混合 CFG。
4. **门禁**：99/99 hook 都被 lift；每个 `VMEXIT_JMP` 目标、`VMEXIT_COND` 两臂、`JNZ_REL32` 回边都有落点；无未解析原生残片。

详见 `references/unpack-and-lift.md`。

## 阶段 4：14 函数两遍 x86-64 lowering 与重建

- 对 14 个函数按原 RVA 槽 `[fn_rva, limit_rva)` 生成原生 x64：Pass 1 估算指令长度、标签与 RIP-relative `lea`/direct `call rel32`/6 字节 near jcc/5 字节 jmp；Pass 2 回填位移并校验不越界（总 2,375 B / 562 insn，0 溢出），尾部 `0xCC` 填充。
- **必须对齐的 ABI/栈细节**：
  - `sub_140001920` 把 `rbx/rbp/rsi` 存进调用者 shadow space（`[rsp+8..0x18]`），仅 push `rdi` 8 B，再 `sub rsp,0x60`（总帧 `0x68`），5..7 个参数在 `[rsp+0x90/+0x98/+0xa0]`；
  - `sub_140001330` 的 `r12/r14/r15` 在空用户名检查（`0x140001426`）之后才保存；空密码/失败/成功三个出口必须恢复，空用户名分支必须跳过恢复（匹配 `.pdata` #6..#9）。
- **重建 IAT**：不动 14 个 `ff 25` thunk；在 `.idata` 内 `0x140005100` 建 2 个 descriptor 数组，`FirstThunk` 指向 `0x140005000`（KERNEL32）/`0x140005090`（bcrypt）。
- **更新 `.pdata`**：16 条 `RUNTIME_FUNCTION` 启用；7 个函数新代码比原 `EndAddress` 多 5–98 B，更新边界；`.pdata` 目录 RVA `0x4000`。
- **删节**：去掉 5 个保护节 `.text@0x6000`（0xd8558）与 `.data@0xdf000`（0xd268）等（镜像 `0x6000..0x18bfff`），输出 `loginvirbox_devirt.exe`（13,312 B，`SizeOfImage 0x6000`，4 节 `.text/.rdata/.pdata/.idata`），入口 `0x14000100a`。

详细字节/槽表/验证见 `references/rebuild-and-verify.md`。

## 阶段 5：验证

1. **登录用例**（与原程序对比 stdout + rc）：
   - `admin` / `admin123` → `Access granted.\n`，rc=0（密码正确性由 `.rdata` 摘要反推并已知答案验证）。
   - `admin` / `wrong`、`wrong` / `admin123`、`admin` / `admin12`、`admin` / `admin1234` → `Invalid username or password.\n`，rc=1。
   - 空用户名 → `Empty username.\n`，rc=1；空密码 → `Empty password.\n`，rc=1。
   - 已知答案：`PBKDF2-HMAC-SHA256("admin123", e4eaccb0198d5ff0f1583d9c5bd582b6, 120000, 32) == e42d8fd71a2b3428468197b1e84d25e3397e704fbaefac6dccfce669f1369dd7`（与 `0x140003018` 一致）。
2. **PE 检查**：原 14 个 `ff 25` thunk 字节未变；IAT 14 项解析到 KERNEL32/bcrypt；`.pdata` 16 条且 `RtlLookupFunctionEntry` 对每个非叶函数有效；无 `RWX` 节；无 `e9` 指向已删除的 `0x6000..0x18bfff`。
3. **静态可读性**：IDA/Ghidra 直接反编译 14 个函数；入口/调用关系清晰。
4. **边界**：未模拟/未跑到的环境路径（如试用 DLL 过期分支）写 `NOT_RUN`。

## 常见坑（按根因）

| 陷阱 | 症状 | 根因 / 修复 |
|---|---|---|
| 模拟器对不存在导出返回假地址 | 解包早期 `ExitProcess(0x0a)` | loader 用 `free/malloc/NtSetContextThread/NtClose` 探针检测 hook；不存在返回 `NULL`，转发导出解析到底 |
| 模拟器时间为 0 或过期 | 进入 heap DLL 后 `ExitProcess(0x58)` | 试用 DLL 检查 `[start_epoch, expiration_epoch)`；提供窗口内 `FILETIME` |
| 直接 syscall 后读 `[rax+0x3c]` AV | `sub_1400143e2` 读干净 ntdll PE 头失败 | 按真实磁盘字节映射 `ntdll.dll`（`0x1f0e30` B）到 `0x7ff900000000` 等地址 |
| 冷 dump 直接调函数 | `0x1400dd063` AV 或 decoy loop `0x1400dfdd3` | 函数入口 `op=115` 校验 loader 堆 `[0x10000167000+4]`；在 dispatcher 拦 `mem[RSI]==0x73` 跳过 3 字节，代码生成时删除 op115 |
| hook 之间原生残片丢失 | CFG 断裂/语义错 | 99 hook + 原生岛合并，不要只替换 VM 块 |
| `POP_STK` 偏移按 SP_after 算 | 写错上下文槽 | `POP_STK_w` 写 `[SP_before + u16]` 后才 `SP += w` |
| 把 `NAND(x,x)` 当 NAND 保留 | 控制流/取反语义错 | 化简为 `NOT`；`NOT_F` 与 `NAND` De Morgan |
| `.pdata` 沿用旧 EndAddress | 7 个函数 SEH 展开失败 | 按新代码边界更新 16 条记录 |
| `sub_140001920` 栈参数偏移差 8/16 B | PBKDF2 参数错 | shadow space 保存 + push rdi + sub rsp,0x60 → 5..7 参数在 `+0x90/+0x98/+0xa0` |
| 忘记 late callee-saved 恢复 | 非空用户名失败路径 r12/r14/r15 未恢复 | 仅 `0x140001426` 之后出口恢复，空用户名分支跳过 |
| 原程序快速连续启动偶发 0xC0000005 | `timeSetEvent` 线程退出竞态 | 重建去掉整个 Virbox runtime 后消失 |

## Path Selection

| 问题 | 文件 |
|---|---|
| 目标指纹、profile schema、不变量定位器（OEP/IAT/hook/VIP/表/上下文/guard）、校准回归、失败降级 | `references/discovery.md` |
| 9 节布局、loader/W^X/试用 DLL/直连 syscall、0xc0 帧、116 handler 表、VMENTER/VMEXIT、op104/115、99 hook 摘要、14 函数/`.rdata`/`.pdata` | `references/architecture.md` |
| 解包事件顺序与四个环境坑、符号栈提升、RFLAGS 谓词、混合 CFG 合并、两遍 lowering | `references/unpack-and-lift.md` |
| 14 函数槽预算与重建、IAT 重建、`.pdata` 更新、PE 清理、验证用例与交付清单 | `references/rebuild-and-verify.md` |
| 自动生成 target_profile.json（节角色/导入/`--dump` 下 hook、函数、handler 表、dispatcher、帧、thunk） | `virbox_discover.py` |
