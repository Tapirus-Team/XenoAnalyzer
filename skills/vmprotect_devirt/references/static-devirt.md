# `.oPe` VM 静态恢复：handler 切片、CFG/SSA、SSE2 岛与 LLVM -O3

目标：在**零模拟执行**下恢复全部虚化函数。输入：阶段 1/2 的 unpacked 镜像（`.oPe` 完整、`.vmpctx` 可用）；输出：每个函数的完整 CFG / SSA、lifed native 代码与 role 说明。

## 1. Handler 分类：后向活跃度切片

### 1.1 不要用助记符匹配

Dead End #6：线性反汇编后按 `shld/shrd/imul/div` 等助记符分类，并假设 `VREGS` 索引都是 1 字节，在 26 个 handler 上翻车：

- VMP 同时发射 1 字节与 2 字节 `VREGS` 索引：`movzx eax, byte ptr [rsi]` 与 `movzx eax, word ptr [rsi]`。只认 1 字节会导致 8 个 `VM_POP_REG` 未知、15 个 `VM_PUSH_REG` 被误标成 broken `VM_PUSH_IMM`。
- VMP 大量撒死 `shld`/`shrd`/`bts`/`rcl` 垃圾。3 个真实 ALU op 被诱饵骗过：
  - `Op 0x43` 看似 `VM_SHRD_64`，实际 **`VM_ADD_32`**
  - `Op 0x4A` 看似 `VM_SHLD_32`（`shld eax, r14d, 0x95` 在 `mov rax,[rbp+8]` 前），实际 **`VM_NAND_64`**
  - `Op 0x4D` 看似 `VM_SHLD_64`，实际 **`VM_SHR_16`**

### 1.2 切片算法

对每个 handler（从 handler 表偏移 `r11 + int32[table + op*4]` 取入口）：

1. 线性反汇编到该 handler 的 `jmp`/`ret`（handler 通常是一段基本块）。
2. 为每条指令建精确的 x86-64 读写集：读/写寄存器（含子寄存器与隐式 `rax/rdx`、`rsp`）、读/写内存、`RFLAGS` 读/写（`pushfq` 读，`popfq` 写，算术/`cmp/test` 写，`adc/sbb/rcl/rcr` 等读写）。
3. 架构根（live-out）固定为：
   - `[rbp]`、`[rbp + disp]`（VSP 输出）
   - `[rsp + idx]`（VREGS 输出）
   - `rbp`、`rsi`（VM 栈/字节码推进）
   - `[mem]` 写（内存副作用）
   - `pushfq`、`popfq`、`ret`、`call`、`cpuid`、`rdtsc`、`jcc`（控制/隐式状态）
   - `call rax`（native call 副作用）
4. 从根反向遍历：某指令写入的位置若被更晚的 live-in 读取，则该指令 live，并把其读集加入 live-in；否则为死指令丢弃。遇到 call/jmp/ret 停。
5. 对切片后指令做语义归一化（如 `not a; not b; or` → `NAND`），归入 13 类。复合槽需要拆成两个变体（文章：3 个复合槽各承载两类，总 259 变体）。

效果：`2,703 -> 1,681` 条指令（去掉 **37.8%** 死代码）；`.80R` 与 `.oPe` 两套 VM 都达到 **259/259（100%）** 分类，0 未知，零模拟。

### 1.3 切片示例：`Op 0x4A @ 0x140069A63`（`VM_NAND_64`）

```asm
; BEFORE (18 raw insns)
  0x140069A63: mov r9,[rbp]
  0x140069A68: bts rax,r12
  0x140069A6C: shld eax,r14d,95h   ; 诱饵
  0x140069A71: mov rax,[rbp+8]
  0x140069A75: cmc
  0x140069A76: cmp r14b,13h
  0x140069A7A: not r9
  0x140069A7D: clc
  0x140069A7E: not rax
  0x140069A81: cmc
  0x140069A82: or r9,rax
  0x140069A85: movzx ax,bl
  0x140069A89: setb al
  0x140069A8C: pushfq
  0x140069A8D: setl al
  0x140069A90: pop rax
  0x14006BC51: mov [rbp+8],r9
  0x140068F51: mov [rbp],rax

; AFTER (9 live insns -> ~A | ~B = NAND64)
  0x140069A63: mov r9,[rbp]
  0x140069A71: mov rax,[rbp+8]
  0x140069A7A: not r9
  0x140069A7E: not rax
  0x140069A82: or r9,rax
  0x140069A8C: pushfq
  0x140069A90: pop rax
  0x14006BC51: mov [rbp+8],r9
  0x140068F51: mov [rbp],rax
```

### 1.4 分类表与典型 handler

13 类与 259 变体计数见 `architecture.md` §2.4。补充要点：

- `VM_CRC32`（4 个 opcode `0x3A/0x68/0x8C/0xF7`）是完整 CRC 引擎，按 `architecture.md` §3 处理。
- `VM_CALL_NATIVE`（`0x08/0x84/0xBE`）语义是 `nargs = imm8` 的 Win64 ABI 调用：把 `VSP` 后若干槽映射到 `rcx/rdx/r8/r9` 与栈，`call rax`。
- `VM_GET_VSP`/`VM_SET_VSP` 用于分支表/栈切换，别当普通寄存器搬运。
- `VM_POP_FLAGS` 写硬件 RFLAGS；`VM_ADD/SUB/NOR/NAND/SHL/...` 通过 `pushfq; pop` 把结果 flags 写入 VSP 槽。

## 2. CFG 恢复：从 wrapper `VIP0` 到闭合图

### 2.1 工作项

从每个函数的 wrapper `VIP0` 开始（`decrypt_vip` 解密入口 imm32）；一个工作项 = `(VIP, 入口时抽象状态)`，其中状态含 VSP 布局（18 槽原生帧 + VM 局部槽）与 VREGS 槽映射。

每步：
1. 读 `op = byte[VIP]`，查 handler 表；`VIP += 1`（立即数按 handler 宽度继续消耗字节）。
2. 用切片后的 handler 语义更新抽象栈/虚拟寄存器，或生成 SSA 表达式。
3. 控制流：
   - `VM_JMP (0x04)`：目标 = `VSP[offset]`（offset 由 RFLAGS mask 得 0 或 8，见 §2.4 无分支跳转）；两个候选目标都入队，条件可折叠时剪枝。
   - `VM_EXIT (0x4B/0xC3/0xFE)`：见 §2.3（函数返回 / 虚化 CALL 续体 / SSE2 岛）。
4. 汇合点用 PHI（或后续 LLVM 阶段生成）。

### 2.2 必须做的静态折叠

| 对象 | 做法 | 备注 |
|---|---|---|
| 只读镜像范围 | 开到**整个 PE**（基址 `0x140000000` 到镜像末 `0x14037D000`，含 `MZ` 头） | `sub_1400016F0` 的 `VIP0` 在 `.pdata` slack `0x14002735C`；常数可从 MZ 头读取。只限 `.oPe` 会断言失败 |
| `RDTSC` | 折叠为 0 | 必须先用 helper 对 CRC 表全部索引扫一遍，证明每个 `(RDTSC_HI+RDTSC_LO)%N` 都落到同一 exit；文章全 3,251 条 100% 同归 `0x14004301D`（`sub_1400017E0`） |
| salted CRC32 | 校验当前块内容 → delta 0 → 走正常分支 | `vmp312_check.py crc` 先确保全表匹配；patched 镜像的 delta≠0 用于解释毒化 |
| 三连反断点 | 目标字节匹配 `0xCC`/`CD 03`/`0F 0B` 时，把比较折叠为“通过” | 表达式：`byte[target]+0x34`、`word[target]+0xFC33`、`word[target]+0xF4F1` |
| 内联 `VMP_CORE` 循环 | 折叠为通过，并删除循环对 VSP 的暂存写 | 检查 `M64[p60900+...] ^ 0x81B2D129C5262E9E` 与 `PEB.OSBuildNumber(+0x120)`；失败目标 `0x1401F534D`/`0x1400AB692` 为 poison exit |
| 常数池 | 从 live handler 机器码读 `imm64 + *(u64*)addr` | 不要修改 handler 字节；不要用 NOP patch |

Dead End #7 的三个拦路石：`.pdata` VIP 断言、每个函数 4–6 个 BB 即卡在 `EXIT -> CRC/RDTSC` 公式、`CALL` 后停住——分别由全 PE 范围、折叠 RDTSC/CRC、`[VSP+0x90]` 续体解决。

### 2.3 `[VSP+0x90]` 与 SSE2 岛拼接

- **虚化 CALL**：`VM_EXIT` 栈帧里 `[VSP+0x90]` 位于 `RET_ADDR` 之下，是返回 VM 的 continuation stub（`push imm32; call VM_ENTER`）。静态读取它 → 解密下一段 `VIP`，把 native `call` 目标（如 `sub_140003F90`=calloc、`sub_140003FA0`=free、间接 `f(x)`）作为调用边，续体作为返回块。
- 校准样本 7 个续体：见 `architecture.md` §5。
- **SSE2 岛**：VMP 没有 XMM handler；每个浮点操作走 `VM_EXIT` → `.oPe` 的 1-insn native island → `push imm32; call VM_ENTER`。静态遍历时把 island 的 1 条指令（`movsd/mulsd/divsd/comisd/addsd/subsd/movaps/...`）收入 CFG 节点，再把尾部的 `push imm32` 解密为目标 `VIP` 继续。
- 结果：全部 12 函数共 270 个 island；`sub_140001150` 的 26 个岛直接拼出 3x3 行列式。
- 尾调用（如 `sub_140001200` 调 `sub_140003FB0`=CRT exp）按 native tail-call 处理，不额外建续体。

### 2.4 无分支 `VM_JMP` 与 `CQO`

- 条件跳转形如：压入 `[vip_false, vip_true]`，用 `NOR`/`NAND` 把目标 RFLAGS 位掩成 offset 0 或 8，`*(u64*)(VSP+offset)` 读目标，`VM_JMP 0x04`。CFG 建两条边；SSA/LLVM 阶段交给 `select`/`br`。
- 除法前无 `CQO` handler：`ADD64(NOT(SHR64(x, 0x3F)), 1)` 即 `-(x>>63)`，提升为 `sext` 到 `i128` / `sdiv`/`srem` 的符号扩展部分。

### 2.5 门禁（阶段 4）

- 动态跳转未解析数 = **0**。
- 所有函数都有完整 CFG、BB 数、CRC 检查数、island 数、CALL 续体数（校准：12/12 函数，657 BB，306 CRC，270 island，7 CALL，`0/657` unresolved）。
- 每个函数能给出角色（见 `architecture.md` §4 清单）；没有“只还原一半”的函数。

## 3. LLVM IR 提升与 -O3 化简

把 VM BB 直接翻成 LLVM IR（比手写模式匹配可靠）：

- 入口按 Win64 fastcall 接收 `rcx/rdx/r8/r9`（+ 栈参数）；`VREGS` 用 `alloca i64`；`VSP` 槽用 `alloca`/`[N x i64]`；每个 VM BB 一个 label。
- 语义直接映射：`VM_ADD/SUB/MUL` → `add/sub/mul`，`NAND/NOR` 保留为 `and`/`or`/`xor -1`，`SHL/SHR` → `shl/lshr/ashr`，`VM_CRC32`/anti-BP/`VMP_CORE` 折叠为常量，条件 `VM_JMP` → `br i1`，`CALL` → `call` + 续体 label。
- SSE2 island 如果 LLVM 有对应类型（`double`）就直接生成 `fadd/fmul/fdiv/fcmp`；CRT `exp` 等保留为 `call @sub_140003FB0`（保持 bit-exact）。
- 运行 LLVM 22.1 `opt -O3 -S`（或 `clang -O3`）：

Calibration（`sub_1400011D0` 欧几里得 GCD）化简后只剩 6 行 PHI IR、`memory(none)`：

```llvm
define i64 @sub_14037D0C0(i64 %rcx_a, i64 %rdx_b) local_unnamed_addr #0 {
vm_enter_0x1401240CF:
  %zf_entry = icmp eq i64 %rdx_b, 0
  br i1 %zf_entry, label %vm_exit_ret, label %vm_bb_0x14021471E
vm_bb_0x14021471E:
  %vreg_0x78_b.0 = phi i64 [ %vm_idiv64_rem, %vm_bb_0x14021471E ], [ %rdx_b, %vm_enter_0x1401240CF ]
  %vreg_0x70_a.1 = phi i64 [ %vreg_0x78_b.0, %vm_bb_0x14021471E ], [ %rcx_a, %vm_enter_0x1401240CF ]
  %vm_idiv64_rem = srem i64 %vreg_0x70_a.1, %vreg_0x78_b.0
  %zf_loop.not = icmp eq i64 %vm_idiv64_rem, 0
  br i1 %zf_loop.not, label %vm_exit_ret, label %vm_bb_0x14021471E
vm_exit_ret:
  %vreg_0x70_a.0 = phi i64 [ %rcx_a, %vm_enter_0x1401240CF ], [ %vreg_0x78_b.0, %vm_bb_0x14021471E ]
  ret i64 %vreg_0x70_a.0
}
attributes #0 = { nofree norecurse nosync nounwind memory(none) }
```

- 把优化后的 IR 反写回 IDA（或手动对应的 C + 汇编）并落到 `.devirt` 函数区；保留原地址映射表。

### 3.1 `sub_1400017E0` 恢复轨迹（示例）

```text
Entry VIP0 0x140107303 (CRC wrapper)
  -> 0x140214F60: Salted CRC32 (Op 0xF7) + 三连反断点
  -> 真实 stub 0x14004301D -> 真实 VIP0 0x14008A29E
  -> 内联 VMP_CORE 循环（通过）
  -> 0x14012DDE9: base %= mod；CQO 模拟 + IDIV64；检查 exp > 0
     exp <= 0 -> 0x1401E9F06 -> 0x1400D09FF: exit CRC + anti-BP -> VM_EXIT(rax=res)
     exp >  0 -> 0x1400CB7CF 循环头；奇偶分支各做 IMUL64 + CQO + IDIV64
  -> exp == 0 -> EXIT
```

恢复出的算法（`sub_14037D000`）：二进制模幂 `res=1; base%=mod; while(exp) { if(exp&1) res=res*base%mod; base=base*base%mod; exp>>=1; }`。

## 4. ABI 与位精确陷阱

| 陷阱 | 现象 | 处理 |
|---|---|---|
| Win64 `sret` | `sub_1400010F0` 仅看 SSE2 岛像 `void` 写 `[rcx]`/`[rcx+8]`；但 `main` 在调用后解引用 `rax`（`v11=sub_1400010F0(...); v12=*v11; v13=v11[1];`） | 16 B 结构体返回：隐藏 out 指针在 `rcx`，返回时 **`rax = rcx`**；漏掉会在 `movsd xmm9,[rax]` 崩 |
| 浮点 libm 差异 | 用别的 libm 重写 `exp()` 可能差 1 ULP，破坏 bit-exact | `sub_140001200` 尾调用二进制自带 MSVC CRT `exp` @ `sub_140003FB0`，直接保留调用 |
| 常数池被改 | 往 handler 插 `NOP` 或改指令字节 | 常数从 live handler 机器码读；handler 只读不改 |
| `.text` 提前 patch | CRC 随机命中 `.text` chunk，`VM_EXIT` 跳飞 | devirt 阶段保持 `.text` 原样；重建时再统一替换 162 个导入点 |

## 5. 恢复结果核对清单

- [ ] 每个函数的 wrapper `VIP0`、真实 stub、真实 `VIP0`、VM BB 数、CRC 检查数、island 数、CALL 续体数落表（对照 `architecture.md` §4）。
- [ ] `0` 未知 handler、`0` 未解析动态跳转。
- [ ] 每个函数有角色与核对过的伪代码/汇编；数值函数与 golden stdout 对上（如 `3^100 mod 1000000007 = 886041711`、`sqrt(2)=1.414213562373095`、`gcd(1071,462)=21`）。
- [ ] 未运行/无法确认的结论写 `NOT_RUN`；不要把静态推断写成已验证行为。
