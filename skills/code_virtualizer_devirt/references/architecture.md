# Code Virtualizer 4.0 架构与常量（校准样本 `CodeVirtualizerEagleBlack.exe`）

来源：swapgs64《Code Virtualizer 4.0 Devirtualization》(<https://swapgs64.github.io/#p=code-virtualizer-devirt>)。地址/大小均为校准样本值；换样本重新提取。

## 1. PE 布局

`2,086,912 B`（2,038.0 KiB），`SizeOfImage 0x6BE000`（6,904 KiB），10 节。除 5 个正常 MSVC 节（`.text`、`.rdata`、`.data`、`.pdata`、`.rsrc`）外，附加 5 节：

| 节 | VA | VSize | RawSize | 权限 | 作用 |
|---|---|---:|---:|---|---|
| `.rtdat` | `0x14000A000` | `0x0F0000` | `0x050000` | RW- | 运行时表、Outer/Inner handler 表、64 个 4 KB VM 线程上下文页 |
| `.rtcod` | `0x1400FA000` | `0x41A000` | **`0x000000`** | R-X | 磁盘上为空的 4.10 MiB（4,300,800 B）可执行虚拟空间；解压后放 VM handler 与 bytecode |
| `.ehx` | `0x140514000` | `0x1DC` | `0x1DC` | R-- | 替换 `IMAGE_DIRECTORY_ENTRY_EXCEPTION`（RVA `0x514010`）；原 `.pdata`（`0x140007000`）被孤立在磁盘上 |
| `.rtreloc` | `0x140515000` | `0xB88` | `0xB88` | R-- | 替换 `IMAGE_DIRECTORY_ENTRY_BASERELOC`：69 块、1,132 个 `IMAGE_REL_BASED_DIR64` |
| `.cvc1` | `0x140516000` | `0x1A7F80` | `0x1A8000` | R-X | runtime loader（45 个函数）、加密 call-site 元数据、4 段压缩流、`0x3F80` 临时区 `unk_1406BA000` |

`.text`（`0x140001000..0x1400038D9`）大部分是未虚化的原生 MSVC 代码：

- `main` `sub_140002780`：`mov ecx, 0x5A17C3E9; call sub_140001030`，打印 `Input`/`Result`，随后阻塞在 `std::istream::get(std::cin)`。
- `sub_140001020`：`mov [rsp+8], ecx; mov eax, [rsp+8]; xor eax, 0x80F2; ret`——无意义的 spill/reload，说明主函数编译选项是 **MSVC `/Od`**（后续破局关键）。
- 仅两处虚化：`start`（`0x140002CF0`）和 `sub_140001030`（`0x140001030`；原 `RUNTIME_FUNCTION` 跨度 `0x1030..0x2774` `0x1744` B + 12 B 对齐到 `0x277F`，`0x14000103A` 起 5,958 B 随机垃圾覆盖）。两处入口均为 10 字节 stub：
  - `start`：`0x140002CF0: E8 0B 33 51 00 (call sub_140516000); E9 66 B1 4A 00 (jmp loc_1404ADE60)`
  - `sub_140001030`：`E8 CB 4F 51 00; E9 96 CE 4A 00 (jmp loc_1404ADED0)`

## 2. `.cvc1` 壳与完整性校验

### 2.1 主头 `unk_14051B000`（64 B）

```text
0x14051B000: 59 E0 D8 2D 04 00 40 00 00 00 00 00 00 E0 6B 00
0x14051B010: 00 00 00 40 01 00 00 00 04 00 00 00 00 00 00 00
0x14051B020: 40 B0 51 00 C0 B0 51 00 00 A0 6B 00 80 3F 00 00
0x14051B030: 00 60 51 00 80 7F 1A 00 01 00 00 00 12 FA 33 4B
```

| 偏移 | 字段 | 校准值 / 说明 |
|---|---|---|
| `+0x00` | `hdr_seed` | `0x2DD8E059` |
| `+0x04` / `+0x06` | 版本 / 目标 | `4` / `64` 位（`0x0040`） |
| `+0x08` | 原子解压状态 | `0` 冷、`1` 解压中、`2` 已解压、`3` 损坏；`lock cmpxchg` 迁移；并发线程自旋等 `2` |
| `+0x0C` | `SizeOfImage` | `0x006BE000` |
| `+0x10` | 首选 `ImageBase` | `0x140000000` |
| `+0x18` / `+0x1C` | `chunk_count` / `reloc_count` | `4` / `0` |
| `+0x20` / `+0x24` | chunk 表 RVA / call-site 表 RVA | `0x51B040` / `0x51B0C0` |
| `+0x28` / `+0x2C` | LZMA 概率临时页 RVA / 精确大小 | `0x6BA000` / `0x3F80`（16,256 B） |
| `+0x30` / `+0x34` | `.cvc1` 边界 RVA / 长度 | `0x516000` / `0x1A7F80`；拒绝任何与 `.cvc1` 重叠的 call site |
| `+0x3C` | `hdr_tag` | `0x4B33FA12`；每次调用在 `sub_140518FC0`（`0x14051903D..0x140519075`）校验 |

`hdr_tag` 校验（Murmur3/Stafford32 finalizer）：

```text
x = hdr_seed ^ ror32(hdr_rva=0x51B000, 21) ^ 0xA7D39E51
x ^= x >> 16
x *= 0x7FEB352D
x ^= x >> 15
x *= 0x846CA68B
x ^= x >> 16
assert x == dword[hdr+0x3C] == 0x4B33FA12
```

### 2.2 入口门 `sub_140516000` 与 call-site 表 `unk_14051B0C0`

`sub_140516000`（`0x12D` B）保存 `RFLAGS`、易失 GPR 与向量状态（`cpuid` leaf 1 `OSXSAVE` → `xgetbv` + leaf `0Dh` → `_xsave`，回退 `_fxsave64`），然后调用：

```text
sub_140518FC0(ImageBase, &unk_14051B000, 0, 0, &caller_retaddr)
```

返回 `0` 直接落入 `int 3`。`sub_140518FC0` 取返回地址槽，计算 `caller_rva = (*retaddr_slot - ImageBase) - 5`（`0x1030` 或 `0x2CF0`），在 `unk_14051B0C0` 中按排序记录二分查找：

```text
0x14051B0C0 (hdr):   02 00 00 00  20 34 0D AC
0x14051B0C8 (rec 0): 9A C4 CF B2 ...   (32 B)
0x14051B0E8 (rec 1): B6 2D 40 99 ...   (32 B)
```

- 表头校验 `sub_14051A598`：`count = 2`；`MAC 0xAC0D3420 == mix32(count ^ hdr_seed ^ ror32(hdr_rva, 25) ^ ror32(table_rva, 15) ^ 0x6C8E9CF5)`。
- 每条记录用 Weyl 密钥 `k = hdr_seed ^ (idx * 0x9E3779B9)` 与 32 位 Stafford32 mix 解密到栈上（`sub_14051A2A0`，不写回 `.cvc1`）；域常数包括 `0xD1B54A35`、`0x545E805E`、`0xDA62DEE3`、`0x40761574`、`(0x17AF29AC - i*0x7A143595) ^ 0xD1B54A35`、MAC 用 `0x78C7C2D8`（`sub_14051A46C` 校验）。离线解密结果：

| 记录 | 地址 | `site_rva` | `jmp_len` | `flags` | `mode` | `expected_stub` | 目标 |
|---|---|---|---|---:|---:|---|---|
| 0 | `0x14051B0C8` | `0x1030` | 5 | `0x0D` | 0 | `E9 9B CE 4A 00` | `0x1404ADED0` |
| 1 | `0x14051B0E8` | `0x2CF0` | 5 | `0x0D` | 0 | `E9 6B B1 4A 00` | `0x1404ADE60` |

`sub_14051A0FC` 校验 `.text` live bytes：`mode 0` 要求 byte0 = `E8` 指向 `sub_140516000`、byte5 = `E9`、`rel32_live == rel32_expected - 5`；`mode 1` 用于 5 字节纯 `E8` stub，`sub_140518FC0` 会把返回地址槽改写成直接跳 `.rtcod`。写 `E9`/`FF 25`/`CC` 都会触发 `__debugbreak()`。

### 2.3 `ntdll` FNV-1a 解析与 4 段 LZMA

冷启动（状态 0）时 `sub_140519A44` 先校验所有头边界、chunk 目标不重叠与两条 call-site 记录，再触碰内存保护。`sub_1405196C8` → `sub_140518A58`：

1. `sub_140518C70` 走 `PEB->Ldr->InMemoryOrderModuleList`（上限 128 模块）；`sub_140518B0C` 用 `BaseDllName.Length == 18`（9 个 UTF-16LE 字符）+ ASCII 大小写折叠找 `ntdll.dll`。
2. `sub_140518D60` 遍历 `ntdll` 导出，丢弃转发导出（`func_rva` 落在 `[ExportRVA, ExportRVA+ExportSize)`）；`sub_140518CE8` 用 32 位 FNV-1a（basis `0x811C9DC5`，prime `0x01000193`）解析：`NtProtectVirtualMemory`（hash `0xBD799926`，len 22）、`NtFlushInstructionCache`（hash `0x24F8DD09`，len 23）。

`sub_14051A080` 把 `unk_1406BA000`（`0x3F80` B）设为 `PAGE_READWRITE`；`sub_140519EE8` 遍历 `unk_14051B040` 的 4 个 32 字节 chunk 描述符（`dest_rva, dest_vsize, unpacked_size, src_rva, packed_size, flags=0x05, hdr_tag=0x0D, reserved=0`；flags bit1 = `memcpy` 直通，bit2 = 解压后 `NtFlushInstructionCache`）：

| Chunk | `.rtcod` 目标 VA | 解压大小 | `.cvc1` 源 VA | 压缩大小 | 比例 | 内容 |
|---:|---:|---:|---:|---:|---:|---|
| 0 | `0x1400FA000` | `1,073,152` B (`0x106000`) | `0x14051B110` | `357,156` B | 33.28% | 774 个 Inner handler + Outer stub 开头 |
| 1 | `0x140200000` | `1,077,248` B (`0x107000`) | `0x140572440` | `398,597` B | 37.00% | Outer handler stub + Inner bytecode |
| 2 | `0x140307000` | `1,073,152` B (`0x106000`) | `0x1405D3950` | `414,741` B | 38.65% | Outer handler stub + Inner bytecode |
| 3 | `0x14040D000` | `1,077,248` B (`0x107000`) | `0x140638D70` | `527,994` B | 49.01% | Inner bytecode、pool gates、Outer bytecode |

- **14 字节流帧**：`[0x00 版本][5B LZMA props][8B unpacked_size (high32 必须 0)]`；props 首字节 `0x5D` 解出 `lc=3, lp=0, pb=2`，`dictSize=0x00800000`；压缩 bitstream 从 `src+14` 开始。
- **零堆分配**：概率表 `1984 + (768 << (lc+lp)) = 8,128` 项 = **16,256 B (`0x3F80`)**，正好对应 `unk_14051B000[+0x2C]`。`sub_140518814` 在栈上放 `CLzmaDec`：`probs = unk_1406BA000`、`probs_1664 = unk_1406BA000+3328`、`dic` 直接指向 `.rtcod` 目标页。
- `sub_14051655C` 重置 8,128 个概率为 `0x400`；`sub_140516BCC`（`LzmaDec_DecodeReal`，5,278 B，`kTopValue=0x01000000`，`kBitModelTotal=0x800`，12-state literal/match/rep）把 1,698,488 B 解为 4,300,800 B（39.49%）。
- `sub_140519E60` 应用 `HIGHLOW/DIR64` 重定位（本样本 0 个），恢复 `PAGE_EXECUTE_READ`，`NtFlushInstructionCache(-1)`，原子置状态 `2`。

**被动绕过**：不用碰上面任何校验。把 exe 带一个打开的 stdin 启动，等它完成解压、执行 `sub_140001030`、打印结果并阻塞在 `std::cin.get`；此时 `dword_14051B008 == 2`、所有 VM spinlock 归零（`dword_140010170 == 0`、`dword_14003125C == 0`），`ReadProcessMemory` 全量读 `0x6BE000` 字节即可得到未修改代码字节的完整镜像。

## 3. 双层 EAGLE64（Black）VM

### 3.1 两张 handler 表与 64 页上下文池

| 层 | 表位置 | 槽数 | 非空 | Handler 范围 | 上下文页 | 池基指针全局 | 锁偏移 |
|---|---|---:|---:|---|---|---|---|---|
| Outer | `off_14000E000..0x14000E490` | 146 | 144（`0x26/0x27` 空） | `0x1401C4298..0x1403EBEEC` | 32 × 4 KB `0x140010000..0x14002F000` | `qword_140030000` | `[rbp+0x170]` |
| Inner | `off_14000E490..0x14000FD28` | 787 | 774 唯一（13 空） | `0x140133480..0x1401BC4DA` | 32 × 4 KB `0x140031000..0x140050000` | `qword_140051000` | `[rbp+0x25C]` |

- **每个 Outer handler 自身都被 Inner EAGLE64 VM 虚拟化**。例：`op=0x65` 的 Outer handler `sub_1402CF810` 只压入 inner 初始化 opcode `0x33` 与自己的 inner bytecode 偏移 `0x266280`（→ `0x140360280`，126 KB inner bytecode），跳 `sub_1401C0338` → `loc_1404AFF06`。一条 25 字节 Outer 指令最多退休 5,094 次 Inner handler dispatch（约 80,000 条 x86-64 指令）。
- **无 OS TLS / 堆分配**：`.rtreloc` 预重定位 64 个冷 `VM_CTX` 页里的三个 qword（Outer：`+0x160`、`+0x178`=`.rtcod`、`+0x200`=`off_14000E000`；Inner：`+0x188`=`.rtcod`、`+0x218`=`off_14000E490`、`+0x260`）以及两个池基指针（各 1 条重定位）。两个入口门以位置无关方式计算 `ImageBase`（`0x1404AFF3F: call $+5; mov r15,[rsp]; add rsp,8; sub r15,0x4AFF44`），`rbp` 按 `+0x1000` 步进 32 页，用 `lock cmpxchg dword ptr [rbx+rbp], ecx`（Outer `rbx=0x170`、Inner `rbx=0x25C`）抢第一个空闲页；退出时 `op=0x7C`（`sub_1403EBEEC`）清 `[rbp+0x170]`，Inner exit `sub_1401642E2` 执行 `lock sub dword ptr [rbp+0x25C], 1`。

### 3.2 Inner micro-VM（无中央循环）

`0x140031000` 内每个 handler 直接读下一跳：16 位 handler index `[inner_VIP+2]`、有符号 int32 `inner_VIP` 增量 `[inner_VIP+4]` 或 `[inner_VIP+5]`，推进 `[rbp+0x260]`，混入死 `and/or/xor`，`jmp reg`（如 `sub_14013A311` @ `0x14013A340..0x14013A375`）。一个 Inner bytecode 流（`op=0x00` 692 次 dispatch；`op=0x65` 5,094 次）固定以 3 个 handler 初始化（`0x33 -> 0x18 -> 0x13`），随后循环 4 步微指令：

1. `DECODE_A`（`0x1FB..0x202`，如 `sub_1401893AC`）/ `DECODE_B`（`0x203..0x20E`）：修改 32 位 rolling inner offset key `[rbp+0x254]`（`if (key & 2) key ^= 0x60932782; key |= 0x87F53A57`）；XOR 从 `[inner_VIP]` 取的 16 位 vreg 偏移与 `[rbp+0x254]`；查 2-way lazy cache；按 `cl=(off&7)*8` 用 `ror rdi, cl` 提取字节/字子寄存器；把 bus 加密操作数写入 `[rbp+0x238]`（Operand A）或 `[rbp+0x1B8]`（Operand B）。
2. `MICRO_ALU`（`0x21C..0x221` 和 `0x000` @ `0x140133480`）：用每边加法 key 解两操作数；按 `[rbp+0x1A0]`（`0=8b, 1=16b, 2=32b, 3=64b`）执行原生 x86-64 ALU；`pushfq; pop r14` 捕获 RFLAGS；结果重新 mask 写 `[rbp+0x160]`（如 `0x140133571: add rax, 0x5825DED4`）。
3. `COMMIT`（`0x1AF..0x1C4`，如 `sub_14017C91F`）：flush 冲突 cache way，把结果提交回 Inner `VM_CTX` 或 Outer 内存。

### 3.3 2-Way Lazy Slot Encryption Cache

Inner 虚拟寄存器槽 `[rbp+0x00..0x15F]` 不会每步全量加密；最多两个最近写过的 8 字节槽以密文存在 RAM：

| Way | tag | slot offset | key32 |
|---|---|---|---|
| Way 0 | `[rbp+0x253]` | `[rbp+0x180]` | `[rbp+0x228]` |
| Way 1 | `[rbp+0x1A9]` | `[rbp+0x1A4]` | `[rbp+0x20C]` |

`k64 = (k32 << 32) | k32`；`tag == 0xFF` 表示 miss，直接读明文 RAM。

```text
写路径（0x140140BD3）:
  Mode 0: ct = pt - k64
  Mode 1: ct = rol64(pt - k64, 0xD7)     ; 0xD7 & 0x3F = 23
  store ct -> [rbp+slot]; 更新 Way tag(slot, k32, mode)

读路径（sub_1401893AC @ 0x14018953A）:
  命中 Way 0/1:
    Mode 0: pt = ct + k64
    Mode 1: pt = ror64(ct, 0xD7) + k64
  miss: pt = [rbp+slot]

flush（0x140133698 / sub_140195BCD）:
  解密写回 RAM，tag = 0xFF
```

## 4. Outer Macro-VM 编码

### 4.1 25 字节多态 CISC（`op=0x1E, 0x65..0x69`，88.1% 动态 trace）

6 个 handler 共享 CISC ALU/内存核心，仅 13 字节加密头 `bc[0..12]` 的字段宽度/位置不同（例：`0x65` 把 `(1,1,4,2,1,4)` 放在 `{0,1,2,6,8,9}`；`0x66` 把 `(1,4,1,1,4,2)` 放在 `{0,1,5,6,7,11}`）。尾部 `bc[13..24]` 统一：

```text
0x65 @ 0x1404B365E: 78 D8 23 A8 C1 10 3A A5 61 2A DF 6B 2B | 01 | DE 20 94 D4 | 10 00 | 00 | 19 00 00 00
0x66 @ 0x1404B36E3: 1B 56 6D 18 0C 5B 27 C9 8E D6 9B 68 79 | 00 | 8A BC 43 20 | 10 00 | 00 | 19 00 00 00
0x1E @ 0x1404B3760: 4D C3 FC 30 1B 30 1F 94 D2 98 01 46 40 | 00 | 5E C9 FE DB | 10 00 | 00 | 19 00 00 00
```

每个架构 32-bit 栈写编译为 6–7 条 25 字节 op（约 450,000 条退休 x86-64 指令）：两条算加密的 `RSP+disp`（`ctx+0xF8`），两条算加密的 `val`（`ctx+0x38`），store op 解密两者、发两次 dummy 读、再写明文到 `[rsp+disp]`。

### 4.2 其他 Outer 指令

- **Rolling-key ratchet**：`op=0x17`（6 B，`sub_1401F2034`）+ `op=0x18`（10 B，`sub_1401D97D0`），909 对相邻；折叠 `ctx+0x1B0/0x198` 到 `ctx+0x280/0x254`，不触碰架构 GPR/栈槽。
- **有符号幅值分支**：`op=0x0D/0x3D/0x3E`（17 B）、`op=0x0F/0x42`（8 B）；32 位偏移的 bit31 表方向（1=后跳）。例：`op=0x0F @ 0x1404BDD98` 携带 `A8 9F 00 80` = `-0x9FA8` → `0x1404B3DF0`。
- **原生调用逃逸**：`op=0x02 @ 0x1404C42B4`（11 B），字节 `E0 28 4B 00 80 00 20 10 00 00 31` 内嵌 RVA `0x00001020`（`sub_140001020`）；VM 退出上下文、`v_RCX -> ECX`、原生调用、捕获 `EAX`、从 `0x1404C42BF` 恢复。

### 4.3 Outer Opcode Map（`off_14000E000`，28 个活跃）

| Op | Outer Handler | Len | 语义 |
|---:|---|---:|---|
| `0x00` | `sub_1401C4298` | 8 | `VM_ALLOC_FREE_FRAME`：`RSP/v_RSP ∓= 0x358` |
| `0x02` | `sub_1401CA410` | 11 | `VM_CALL_NATIVE`：`v_RCX -> ECX`，调用 `ImageBase+bc[6..9]`，捕获返回 |
| `0x0A` | `sub_1401F142C` | 8 | `VM_SYNC_INIT`：重置 `ctx` scratch keys（`+0x148,+0x150,+0x198,+0x1B0..+0x250`） |
| `0x0B` | `sub_1401F11A4` | 6 | `VM_BRANCH_TARGET`：基本块入口标签 / rolling-key 重同步 |
| `0x0D` | `sub_1401DF840` | 17 | `VM_JCC_A`：按 `v_RFLAGS`（`ctx+0x10`）条件相对分支 |
| `0x0F` | `sub_140201348` | 8 | `VM_JMP_A`：无条件有符号幅值相对跳转 |
| `0x17` | `sub_1401F2034` | 6 | `VM_KEY_RATCHET_A`：折叠 `ctx+0x1B0/+0x198` 到 `+0x280` |
| `0x18` | `sub_1401D97D0` | 10 | `VM_KEY_RATCHET_B`：更新 `+0x254,+0x18D,+0x280` |
| `0x1D` | `sub_14021D8B8` | 8 | `VM_ENTRY_BOOTSTRAP`：`0x1404B352C` 初始 opcode |
| `0x1E` | `sub_14020A4C8` | 25 | `VM_CISC_OP_F`：25B CISC ALU/内存（perm F） |
| `0x23` | `sub_1401D34BC` | 15 | `VM_PUSH_GPR_EXIT`：解密 `v_GPR` 压原生栈（`RSP -= 8`） |
| `0x2D` | `sub_1401E51DC` | 9 | `VM_ADD_RSP_18`：丢弃 24 B 入口 scratch（`RSP += 0x18`） |
| `0x3D` | `sub_1402AAD4C` | 17 | `VM_JCC_B`（多态变体） |
| `0x3E` | `sub_1402B17B8` | 17 | `VM_JCC_C`（多态变体） |
| `0x42` | `sub_140200DD4` | 8 | `VM_JMP_B`（多态变体） |
| `0x65` | `sub_1402CF810` | 25 | `VM_CISC_OP_A`（perm A） |
| `0x66` | `sub_1401F8294` | 25 | `VM_CISC_OP_B`（perm B） |
| `0x67` | `sub_1401EA708` | 25 | `VM_CISC_OP_C`（perm C） |
| `0x68` | `sub_140262744` | 25 | `VM_CISC_OP_D`（perm D） |
| `0x69` | `sub_140316A84` | 25 | `VM_CISC_OP_E`（perm E） |
| `0x6A` | `sub_14034EC80` | 15 | `VM_LOOP1_IDX`：Loop 1 索引更新（`0x1404B3F4C`） |
| `0x6B` | `sub_1403EB4C8` | 15 | `VM_DEC_SETFLAGS`：倒计时递减 + 更新 `v_RFLAGS`（`0x1404C2593`） |
| `0x6C` | `sub_1402A1410` | 15 | `VM_INC_SETFLAGS_A`：内循环递增 + flags（`0x1404BC06A`） |
| `0x6D` | `sub_140212A84` | 15 | `VM_INC_SETFLAGS_B`：循环递增（`0x1404B929C`,`0x1404BDD3E`） |
| `0x6E` | `sub_1401F20BC` | 10 | `VM_POPFQ`：`pop` 原生栈 qword 到 `v_RFLAGS`（`RSP += 8`） |
| `0x73` | `sub_1401F4CE0` | 10 | `VM_PUSHFQ`：`v_RFLAGS` 压原生栈（`RSP -= 8`） |
| `0x76` | `sub_14022136C` | 15 | `VM_POP_PUSH_GPR`：GPR 在原生栈与 `VM_CTX` 间搬运（`RSP ±= 8`） |
| `0x7C` | `sub_1403EBEEC` | 16 | `VM_EXIT`：释放 `ctx+0x170` 锁，恢复 16 GPR + RFLAGS，`ret` |

### 4.4 VM_CTX 布局（关键字段）

| Outer `VM_CTX` (`0x140010000`) | 字段 | Inner `VM_CTX` (`0x140031000`) | 字段 |
|---:|---|---:|---|
| `+0x00/+0x08` | `v_R8` / `v_RDX` | `+0x00..+0x15F` | Inner 虚拟寄存器区（8B 槽，2-way lazy 加密） |
| `+0x10/+0x18` | `v_RFLAGS` / `v_R11` | `+0x160` | bus 加密 ALU 结果累加器 |
| `+0x20/+0x28` | `v_RCX` (arg_0) / `v_R12` | `+0x180/+0x228/+0x253` | Way 0：slot_off u16 / key32 / mode u8 |
| `+0x30/+0x38` | `v_R9` / `v_RAX` | `+0x188` | 预重定位 `.rtcod` 基址 `0x1400FA000` |
| `+0x40/+0x48` | `v_RSP` / `v_RDI` | `+0x1A0` | ALU 宽度选择（0=8b,1=16b,2=32b,3=64b） |
| `+0x58/+0x60` | `v_R13` / `v_RBX` | `+0x1A4/+0x20C/+0x1A9` | Way 1：slot_off u16 / key32 / mode u8 |
| `+0x68/+0x70` | `v_R14` / `v_R10` | `+0x1B8/+0x238` | Operand B / Operand A bus 槽 |
| `+0x78/+0x80/+0x88` | `v_RBP` / `v_R15` / `v_RSI` | `+0x1D0/+0x240` | 辅助 opaque 状态 / 死路径源 |
| `+0xF8` | `v_TMP`（加密地址/值 bus） | `+0x1F8/+0x1FC` | cache hit way 选择（0,1,0xFF）/ operand-ready |
| `+0x14C/+0x198/+0x1B0` | rolling keys `K_op/K_imm/K_bc` | `+0x218` | 预重定位 Inner handler 表 `off_14000E490` |
| `+0x160/+0x170` | `v_VIP` / `in_use` spinlock | `+0x254` | Inner rolling bytecode offset key u32 |
| `+0x178/+0x200` | `.rtcod` base / `off_14000E000` | `+0x25C/+0x260` | 原子 `in_use` 锁 / `inner_VIP` 指针 |
| `+0x254/+0x280` | ratcheted key state u32/u64 | | |

## 5. 恢复的 CFG 与验证数据

`sub_140001030`：8 个 32-bit 状态字 `s0..s7`；7 轮外循环（`i < 7`）内嵌 4 轮内循环（`j < 4`）；10 轮倒计时（`k = 9..0`）；一次原生调用 `sub_140001020(h)`；7 个条件菱形；`BB_RET` 返回 `EAX = a + b + s0 + s2 + s4 + s6`。Outer `VIP` 范围 `0x1404B352C..0x1404C4D44`（2,859 个唯一 VIP）。

关键块：

| Block | Outer VIP 范围 | 终止 op | 关键恢复操作 |
|---|---|---:|---|
| `BB_PROLOG` | `0x1404B352C..0x1404B36A9` | `0x00` | pop 16 GPR + RFLAGS，`mov [rsp+8],ecx`，`sub rsp,0x358` |
| `BB_INIT` | `0x1404B36B1..0x1404B3DD7` | `0x68` | `s0=x^0xC73A91E5`, `s1=x+0x51D8B327`, `s2=x^0x8E2647B9`, `s3=x+0x3B719ACD`, `s4=s0^s2`, `s5=s1+s3`, `s6=s4+s5`, `s7=s0^s3`, `i=0` |
| `BB_L1_HDR` | `0x1404B3DF0..0x1404B3E5A` | `0x3E` | `i < 7 ?` |
| `BB_L1_BODY` | `0x1404B3E6B..0x1404B712A` | `0x3E` | ARX 轮常数 `0x19A72C35/0x63D8E147/0xB4172F69`；`test s6,0x4000` 分叉 |
| `BB_L1_IF` / `ELSE` | `0x1404B713B..0x1404B90C6` | `0x0F/0x1E` | 两类 ARX 更新，汇合到 `0x1404B90DF` |
| `BB_L2_HDR` / `MIX` / `BYTE` | `0x1404B9130..0x1404BC06A` | `0x3D` | `j < 4`；`(m2 & 0x3F) == 0x2A`；`b0 = (u8)s0, b1 = (u8)s4, cmp b0,b1` |
| `BB_L1_TAIL` | `0x1404BC0CC..0x1404BD566` | `0x0D` | `w0 = rol(s0+s2+s4, i+5)`, `w1 = ror(s1^s3^s5, i+15)`, `w2=(s6+s7)^(w0+w1)`；`(w2 & 7)==5 ?` |
| `BB_L3_HDR` / `BODY` / `Z` | `0x1404BDDF1..0x1404C2529` | `0x3D/0x3E/0x0D` | `k=9..0`；`test s0` 分叉；`(z0 & 0x1F)==0x11 ?` |
| `BB_FINAL` / `FIN_IF` / `FIN_EL` | `0x1404C2605..0x1404C4935` | `0x3E/0x42/0x68` | `h=(a+b)^0x91E7C35D`, `t=sub_140001020(h)`, `test t` 分叉；`a+=(h^0xD3714A85)`, `b^=(a+0x52C89E17)` 或 `a^=(h+0x47A1D93B)`, `b+=(a^0xB635E271)` |
| `BB_RET` | `0x1404C494E..0x1404C4D44` | `0x7C` | `EAX = a+b+s0+s2+s4+s6`，`add rsp,0x358`，恢复 GPR，`ret` |

每块完整公式见原文 Basic-Block Table；重放时按块验证操作数来源与目标。

### 5.1 10 输入 / 15 个分支结果等价表

| 输入 `x` | 原始 VM (`loc_1404ADED0`) | 重建 `sub_140001030` | 覆盖的稀有/边界路径 |
|---:|---:|---:|---|
| `0x5A17C3E9` | `0x3A051072` | `0x3A051072` | `b0==b1`（`0x1404BBC24`），`(z0&0x1F)==17` |
| `0x00000000` | `0x8A48B701` | `0x8A48B701` | `(m2&0x3F)==42`（`0x1404BAE0C`） |
| `0x00000001` | `0xEA5A4798` | `0xEA5A4798` | `(w2&7)==5`（`0x1404BD566`），`0x1404C2053` |
| `0xFFFFFFFF` | `0x1CDA0689` | `0x1CDA0689` | `(w2&7)==5` |
| `0x80000000` | `0x2AF0B1ED` | `0x2AF0B1ED` | `t >= 0`（`0x1404C447F`），`b0==b1`，`(w2&7)==5` |
| `0x7FFFFFFF` | `0x300BDC04` | `0x300BDC04` | `0x1404BAE0C`，`0x1404C2053` |
| `0x12345678` | `0xD1284C34` | `0xD1284C34` | `b0==b1` |
| `0xDEADBEEF` | `0xBD926D43` | `0xBD926D43` | `t >= 0`，`0x1404BAE0C`，`0x1404BD566` |
| `0xCAFEBABE` | `0xEDDEA50A` | `0xEDDEA50A` | 普通 ARX 路径 |
| `0x01020304` | `0xE68610C5` | `0xE68610C5` | `t >= 0`，`0x1404C2053` |
