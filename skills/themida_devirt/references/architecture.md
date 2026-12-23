# Themida 3.2.4 x64（TIGER64）架构与常量（校准样本）

来源：swapgs64《Themida 3.2.4 Devirtualization》(<https://swapgs64.github.io/#p=themida-devirt>)。PE 节表/导入/`.pdata` 数已对配套 `app_x64_protected.exe` / `app_x64_devirt.exe` 复核。

## 1. 保护配置与宏布局

- 输入：`app_x64_protected.exe` 4,214,784 B，`SizeOfImage 0xAED000`，9 节（含 `.themida`、`.boot`），EP `0x1406F6058`，静态导入 1 个（`kernel32.dll!GetModuleHandleA`），校验和 `0x411AF7`。
- 输出：`app_x64_devirt.exe` 119,808 B（`-97.16%`），`SizeOfImage 0x20000`，7 节，EP `0x1400022B0`（`mainCRTStartup` OEP），76 个 `kernel32.dll` 导入，校验和有效，无 `.themida`/`.boot`。
- 3 个 VM：`TIGER64 (Red)` 2,342 KB、`TIGER64 (White)` 1,139 KB、`Internal (Lightning)` 281 KB（SecureEngine loader）。
- 5 个未配对 ANTI 块：`ANTI-1` `0x1400011A2` 1,473 B（保护状态）、`ANTI-2` `0x1400011B9` 4,050 B（调试器存在）、`ANTI-3` `0x1400011D0` 2,482 B（注册状态）、`ANTI-4` `0x1400011E7` 3,109 B（代码完整性）、`ANTI-5` `0x1400011FE` 3,597 B（虚拟 PC）。
- Type I：`STR-DEC` `0x140001223..0x140001264`（原地字符串解密）、`FLAT-1` `0x14000139F..0x1400013D4`（1,436 B 扁平化/mutated）。
- Type II：`TIGER64 (White)` `0x1400012F8..0x140001395`（3,932 B）、`TIGER64 (Red)` `0x1400022B0..0x1400022C2`（1,622 B）。
- 压缩：应用/资源 108 KB → 56 KB（52%），SecureEngine 7,000 KB → 4,055 KB（57%）；构建 12 核 12 s。

### 1.1 解压后应用函数与 `run_auth` 栈帧

被动快照解析 `.pdata`（`0x14001C000`，`0xFE4` B）得 **339** 条 `RUNTIME_FUNCTION`，用户函数 5 个 + 虚化 OEP：

| VA 范围 | 大小 | 签名 / 角色 |
|---|---:|---|
| `0x140001000..0x14000105B` | 91 B | `int mem_eq(const char *a, const char *b, int len)`：逐字节循环，返回 1/0 |
| `0x140001070..0x1400010B4` | 68 B | `void write_str(HANDLE hOut, const char *buf, int len)`：封装 `WriteFile [0x140010010]` |
| `0x1400010C0..0x140001162` | 162 B | `int read_line(HANDLE hIn, char *buf, int maxLen)`：1 字节 `ReadFile [0x140010008]` 循环，跳过 `\r`，遇 `\n` 停 |
| `0x140001170..0x140001469` | 761 B | `void run_auth(void)`：Macro #1..#8、控制台 I/O、末尾 32 B buffer 清零 |
| `0x140001470..0x140001480` | 16 B | `int main(void)`：`call 0x140001170; xor eax,eax; ret` |
| `0x1400022B0..0x1400022C2` | 18 B | `mainCRTStartup`（OEP）：Macro #9（TIGER64 Red，`jmp 0x1406C975E`） |

`run_auth()` 栈帧（`sub rsp, 0xD0`，frame base = `RSP @ 0x140001179`）：

| 偏移 | 大小 | 角色 / 证据 |
|---|---:|---|
| `+0x20` | 4 B | 循环索引 `i`（0..31），尾部 buffer 清零（`0x1400013DE`） |
| `+0x24` | 3 B | `"U: "`（`55 3a 20`），由 `STR-DEC` (#6) 原地解密 |
| `+0x28` | 3 B | `"P: "`（`50 3a 20`），`STR-DEC` |
| `+0x2C` | 3 B | `"OK\n"`（`4f 4b 0a`），`STR-DEC` |
| `+0x30` | 4 B | `expected_pass[4]`（`"1234"`），TIGER64 White 运行时写入 |
| `+0x34` | 4 B | `"ERR\n"`（`45 52 52 0a`），`STR-DEC` |
| `+0x38` | 4 B | `auth_ok`（0/1），White 写、FLAT-1 读 |
| `+0x40` | 8 B | `hOut = GetStdHandle(STD_OUTPUT_HANDLE = -11)` |
| `+0x48` | 20 B | 5×DWORD ANTI-1..ANTI-5 输出变量 |
| `+0x5C` | 4 B | `ulen = read_line(hIn, user, 32)` |
| `+0x60` | 4 B | `plen = read_line(hIn, pass, 32)` |
| `+0x68` | 8 B | `hIn = GetStdHandle(STD_INPUT_HANDLE = -10)` |
| `+0x80` | 5 B | `expected_user[5]`（`"admin"`），White 运行时写入 |
| `+0x88` | 32 B | `char user[32]`（`rep stosb` 清零，`read_line` 读） |
| `+0xA8` | 32 B | `char pass[32]`（同上） |
| `+0xC8` | 8 B | `__security_cookie ^ RSP` |

`STR-DEC` 在阻塞 `ReadFile` 前已执行，所以快照中 `0x14000121E..0x140001264` 是已解密的 13 条 `mov byte ptr [rsp+off], imm8`。

## 2. `.boot` 12 核 aPLib stub

EP `0x1406F6058`：`call 0x1406F61DF`（压 `RAX=0x1406F605D`）；内联 x64 aPLib depacker `0x1406F605D..0x1406F61DE`；多 chunk driver `0x1406F61DF..0x1406F6246`，零 Win32 API：

- `rbx = 0x140020000`（`.themida` base）；`SecureEngine EP = rbx + 0x300FCC = 0x140320FCC`；若 `[rax] != 0` 已解压直接跳 SecureEngine。
- 压缩 payload `0x1406F6248`；首字节 `cl = 0x0C`（12 chunk）；数据从 `0x1406F6249` 起；循环 `call rax`（aP_depack(rsi, rdi)）→ 返回解压长度 → `rdi += rax`。
- Unicorn 模拟 `0x1406F6058 -> 0x1406F6246`；hook `0x1406F622B`（`call rax`）与 `0x1406F622D`（`add rdi,rax`）捕获 12 个 chunk。

| Chunk | 压缩 src VA | Packed | 解压 dst VA | Unpacked | 比例 | 内容 |
|---:|---|---:|---|---:|---:|---|
| 1 | `0x1406F6249` | 325,145 B | `0x140020000` | 597,333 B | 54.4% | SecureEngine init + TIGER64 Red 起始 |
| 2 | `0x140745862` | 306,701 B | `0x1400B1D55` | 597,333 B | 51.3% | TIGER64 Red handlers |
| 3 | `0x14079066F` | 306,861 B | `0x140143AAA` | 597,333 B | 51.4% | TIGER64 Red handlers |
| 4 | `0x1407DB51C` | 304,978 B | `0x1401D57FF` | 597,333 B | 51.1% | TIGER64 Red handlers |
| 5 | `0x140825C6E` | 313,761 B | `0x140267554` | 597,333 B | 52.5% | Red 尾 + White 起始 |
| 6 | `0x14087260F` | 299,424 B | `0x1402F92A9` | 597,333 B | 50.1% | White handlers（`0x140320FCC` EP） |
| 7 | `0x1408BB7AF` | 308,817 B | `0x14038AFFE` | 597,333 B | 51.7% | White handlers + handler 表（`0x140435C29`） |
| 8 | `0x140906E00` | 291,217 B | `0x14041CD53` | 597,333 B | 48.8% | handler 表 + 稀疏元数据 |
| 9 | `0x14094DF91` | 402,591 B | `0x1404AEAA8` | 597,333 B | 67.4% | mutated code + SecureEngine loader |
| 10 | `0x1409B0430` | 396,357 B | `0x1405407FD` | 597,333 B | 66.4% | loader + ANTI-* |
| 11 | `0x140A11075` | 412,374 B | `0x1405D2552` | 597,333 B | 69.0% | loader + ANTI-* |
| 12 | `0x140A75B4B` | 484,588 B | `0x1406642A7` | 597,337 B | 81.1% | 加密 VM bytecode 池（Red `0x1406A1600..0x1406A1C60`、White `0x1406EC777..0x1406ED6C5`）+ `.pdata` |
| **合计** | | **4,152,814 B** | | **7,168,000 B** | **57.94%** | 与构建日志 7,000 KB 一致 |

解压产物 `themida_unpacked.bin`：5,377,947 非零字节，熵 6.0374；异常目录 `0x1406C1AD8` 有 343 条 `RUNTIME_FUNCTION`；字符串含 `Software\WinLicense`、`WinLicenseInstance`、`WinLicenseDriverVersion`、`Exception Information`。

## 3. TIGER64 VM

### 3.1 三 VM 分配

在 Unicorn 对每个 macro 入口 trampoline 模拟 3,000 步，记录间接跳转时 `RBP`：

| Macro | 类型 | `.text` 入口 | `.themida` 链 | 执行 VM | Context RBP |
|---|---|---|---|---|---|
| #1..5 | `ANTI-1..5` | `0x14000119D/11B4/11CB/11E2/11F9` | 各自链 | `TIGER64 (Red)` | `0x140033C48` |
| #6 | `STR-DEC`（尾） | `0x140001264` | `0x1402012AF -> 0x14044CFD2 -> 0x140693B93` | `TIGER64 (Red)` | `0x140033C48` |
| #7 | `FLAT-1` | `0x14000139A` | `0x1400445AB -> 0x14033E2B4 -> 0x1404540D4` | Flat mutated x64 | 无 |
| #8 | `TIGER64 (White)` | `0x1400012F3` | `0x1406F3AAE` | `TIGER64 (White)` | `0x1402DFFA2` |
| #9 | `TIGER64 (Red)` OEP | `0x1400022B0` | `0x1406C975E` | `TIGER64 (Red)` | `0x140033C48` |
| — | SecureEngine loader | `0x140320FCC` | `.boot` handoff | `Internal (Lightning)` | 内部 |

### 3.2 `gs:[0x30]` 与随机化 `VM_CONTEXT`

- 入口 `0x1404621B6`: `movabs rax, qword ptr gs:[0x30]`（TEB.NtTib.Self）；`cmp rbp,rsi`（White `0x1402DFFA2`）；`shl rax, 0x20` 哈希出线程上下文；`[RBP+0xE7]` 加锁引用，VM exit 用 `lock sub dword [rbp+0xE7], 1` 释放。
- **偏移恢复**：进入 VM 前向所有非 RSP GPR 装 15 个不同 64 位 sentinel（`RAX=0x1111111111110001` .. `R15=0xFFFFFFFFFFFF000F`），记录 `[RBP..RBP+0x200]` 每个 8 字节写；首轮映射 15 GPR 槽，频次/单调性识别 VIP、VSP、rolling key、handler 表指针。
- 文章完整结构（关键字段）：

| 字段 | White 偏移（`RBP=0x1402DFFA2`，size `0x178`） | Red 偏移（`RBP=0x140033C48`，size `0x17C`） |
|---|---|---|
| `handler_table_base` | `+0x004` = `0x140435C29` | `+0x15C` = `0x1403018C2` |
| `rolling_handler_key` | `+0x01D` | `+0x0F7` |
| `ea_scratch_ptr` | `+0x029` | — |
| `decoded_dst_slot` / `decoded_slot_or_op` | `+0x031` | `+0x053` |
| `image_base` | `+0x037` = `0x140000000` | — |
| `key_modifier_a` | `+0x03F` | — |
| `next_handler_va` | `+0x067` | — |
| `VSP` | `+0x06F` | `+0x0E2` |
| `VIP` | `+0x08F`（start `0x1406EC8EB`） | `+0x11F`（start `0x1406A19C1`） |
| `cond_exit_flag` | `+0x0DE` | — |
| `rolling_bytecode_key` (`K_df`) | `+0x0DF` | `+0x0B2` |
| `key_modifier_b` | `+0x0E3` | — |
| `vm_lock_refcount` | `+0x0E7` | — |
| `decoded_src_slot` | `+0x0FE` | — |
| `vRFLAGS` | `+0x174` | — |
| 原生 GPR 槽 | R8 `+0x057`, R15 `+0x05F`, R13 `+0x09F`, RDX `+0x0A7`, R14 `+0x0AF`, R11 `+0x0C2`, RBP `+0x100`, R12 `+0x10E`, RDI `+0x120`, RBX `+0x128`, R10 `+0x130`, R9 `+0x142`, RSI `+0x152`, RCX `+0x15E`, RAX `+0x166` | RDX `+0x130`, RCX `+0x140`, R10 `+0x16C`, RDI `+0x174`, 等 |

两结构没有任何偏移相同——必须按 sentinel 结果动态读取，不得跨样本硬套。

### 3.3 1,158 项 handler trampoline 表

White 启动 `0x1404626A7` 遍历 `0x140435C29` 起 **1,158** 个连续 64 位偏移（每个指向 `.themida` 中 5 字节 `E9 rel32` trampoline，成对相差 +5）；初始化时原地重定位。运行时下一 handler 预解析写 `ctx.next_handler_va`（`[RBP+0x67]`）：

```asm
0x1402F853E: shl r10, 3                 ; idx * 8
0x1402F8543: add rcx, r10               ; &handler_table[idx]
0x1402F854D: mov r8, qword ptr [rcx]    ; trampoline VA
0x1402F8550: mov rax, rbp
0x1402F8560: add rax, 0x67
0x1402F8566: mov qword ptr [rax], r8    ; ctx.next_handler_va
```

### 3.4 Fragmented linked-list bytecode 与 rolling-key 解密

字节码不连续；每个包带 `int32` 相对下一包偏移。包示例（H[51] `VM_MOVSXD` @ White `VIP=0x1406ED427`）：

```text
+0x00  [7c 20]        enc_dst_u16 = 0x207C
+0x02  [3c 32]        next_op_enc
+0x04  [9f d6]        enc_src_u16 = 0xD69F
+0x06  [91 00 00 00]  next_vip_delta = +0x91 -> 0x1406ED427 + 0x91 = 0x1406ED4B8
```

7 个真实包示例（White/Red）：

| VM & Handler | VIP VA | 首 12 字节 | Linked-list int32 |
|---|---|---|---|
| White H[23] `VM_STORE_MEM8 ('a')` | `0x1406ED5D6` | `20 f6 ff ff 35 01 74 01 af c2 00 8d` | `[+0]=-2528 -> 0x1406ECBF6` |
| White H[51] `VM_MOVSXD (ulen)` | `0x1406ED427` | `7c 20 3c 32 9f d6 91 00 00 00 45 33` | `[+6]=+145 -> 0x1406ED4B8` |
| White H[78] `VM_MOVSXD (plen)` | `0x1406ECCF2` | `5f 92 a0 bf 49 94 31 08 00 00 66 f4` | `[+6]=+2097 -> 0x1406ED523` |
| White H[103] `VM_MOV_IMM (5)` | `0x1406EC92F` | `17 23 ae 05 00 00 17 2b 52 c7 cb 6b` | `[+2]=+1454` |
| White H[249] `VM_STORE_MEM32 (1)` | `0x1406ED150` | `11 01 00 00 fd e9 38 73 a6 74 fd dc` | `[+0]=+273 -> 0x1406ED261` |
| Red H[21] `SUB VSP,0x28` | `0x1406A1944` | `62 fe ff ff 4b 14 df bd 63 84 06 5a` | `[+0]=-414 -> 0x1406A17A6` |
| Red H[65] `ADD VSP,0x28` | `0x1406A1C18` | `d8 00 0e 3e 81 31 89 55 9e ff ff ff` | `[+8]=-98 -> 0x1406A1BB6` |

#### 逐字节解密走查（White H[51] = `0x140040741`，body `0x1403FB9CE`）

初态：`VIP=0x1406ED427`，`K_df([RBP+0xDF])=0xEEBFD42B`，`K_3f([RBP+0x3F])=0x224460C8`，`K_e3([RBP+0xE3])=0`，`slot_fe([RBP+0xFE])=0xD5F3`，`slot_31([RBP+0x31])=0x5949`。

1. **源操作数** `[VIP+4]=0xD69F`：
   - `edx = 0xD69F + K_df + K_3f = 0x11050B92`
   - `K_df -= edx` → `0xEEBFD42B - 0x11050B92 = 0xDDBAC899`
   - `slot_fe ^= low16(edx)` → `0xD5F3 ^ 0x0B92 = 0xDE61`
2. **目标操作数** `[VIP+0]=0x207C`：
   - `r10d = 0x207C - K_df + K_e3 = 0x224557E3`
   - `K_df |= r10d` → `0xFFFFDFFB`
   - 中间指令解出 `slot_31 = 0x0166`（`&ctx.vRAX`）与 `next_handler_va = 0x140047725`
3. **静态 per-handler 解掩码**（100 条中仅 6 条真计算）：
   - `r12 = word[RBP+0x31] = 0x0166`
   - `r11 = word[RBP+0xFE] ^ 0xDE48 = 0xDE61 ^ 0xDE48 = 0x0029`（`&ctx.ea_scratch_ptr`）
   - `r11 += RBP` → 读 `[r11] = 0x30005C` → 再读 `[0x30005C] = 0x0000000400000005`（`plen=4 | ulen=5`）
   - `r12 += RBP` → `ctx.vRAX`；`movsxd rax, r11d`（低 32 位 5）；写 `ctx.vRAX = 5`
4. **链表推进**：`movsxd rbx, dword[VIP+6] = 0x91`；`rcx = next_handler_va`；加/减 opaque mask `0x3A128601` 后 `VIP += rbx`；`jmp r9`。

### 3.5 多态克隆与 Red 死代码

- White `VM_PUSH_VREG` 3 clone：

| Trampoline | Body | Execs | Insns | VIP offset | Rolling-key 方程 | 特征 |
|---|---|---:|---:|---|---|---|
| `0x140040EFD` | `0x14037A0DF` | 48 | 177 | `[VIP+0]` | `add r15d,[rbp+0xdf]` | scratch r12/rdi/r15/rbx/rsi |
| `0x1401A9290` | `0x140396821` | 35 | 180 | `[VIP+0]` | `sub ebx,[rbp+0xdf]; add ebx,[rbp+0xe3]` | 死 ALU on rdx/rdi/r14/r11 |
| `0x1402BDF5E` | `0x1402CA6CC` | 31 | 171 | `[VIP+4]` | `xor r8d,[rbp+0xe3]` | 入口 key parity 分支 |

- Red `H=0x140038029`（`sub rsp,0x28`，372 条指令）最后 25 条中 17 条为纯死垃圾；6 条 live 分发指令：`mov r11,[rsi]`、`r15=[rbp+0x11f]`、`movsxd rsi,[r15]`、`add [rbp+0x11f],rsi`、`jmp r11`。

### 3.6 Speculative-spill `VM_COND_EXIT`（H[75] `0x1401000D9`）

TIGER64 **没有** VM 内条件 `VIP` 分支：White 分支路径的 handler 计数固定为 74/101/172/243/267。`VM_COND_EXIT` 9 字节头 @ `VIP=0x1406ED5EF`：

```text
[95 13 00 00]  exit_target_rva = 0x00001395 -> 0x140001395（+ image_base）
[80 00]        ret_slot = 0x0080（stack 返回槽偏移）
[74 01]        vflags_off = 0x0174（[RBP+0x174] = vRFLAGS）
[50]           jcc_sel = 0x50（JNE，测 ZF==0）
```

流程：

1. **投机 spill（H[55..69]）**：先压 `vRFLAGS` + 15 个 GPR 到 VSP（17 QWORD = `0x88` B）。
2. **虚拟 RFLAGS 求值**：`0x1401000D9` 读 `[RBP+0x174]`，按 `[VIP+8]` 的 `jcc_sel` 求值写 `r10b`。`ulen==5` → `vRFLAGS=0x46`（ZF=1）→ `r10b=0`（留 VM）；`ulen==8` → `vRFLAGS=0x06`（ZF=0）→ `r10b=1`（退出）。
3. **提交/丢弃**：
   - `r10b==0`（`0x1402FD4F3`）：`VSP += 0x88` 丢弃 spill，解密下一链接 `xor r9d,[rbp+0xdf]; xor r9d,0x612b453b`，继续 `H[76]=0x140272C7C`。
   - `r10b==1`：`esi=dword[VIP+0] + [RBP+0x37]`（`0x140001395`）；`r10w=word[VIP+4]=0x80`；`[rsp+r10]=rsi` 改写返回槽；`lock sub dword [rbp+0xe7],1`；pop 15 GPR + `popfq` + `ret` → `0x140001395`。

每个条件分支和 native call 都触发完整 16 寄存器 spill/reload：White 267 次 handler 执行中 **162 次（60.7%）** 是上下文搬运，只有 19 次真实计算。

### 3.7 定量开销

| 层 | 原大小 | 保护后 | VM 引擎 | 执行原生指令 | 间接 JMP | 唯一 handler | 平均 insn/handler | Context base |
|---|---:|---:|---|---:|---:|---:|---:|---|
| `FLAT-1` (#7) | 53 B | 1,436 B（27.1x） | 无 | 467–474 | 0 | — | — | 无 |
| `TIGER64 (White)` (#8) | 157 B | 3,932 B（25.0x） | 1,139 KB | 77,315 | 268 | 33 | 288.5 | `0x1402DFFA2` |
| `TIGER64 (Red)` (#9) | 18 B | 1,622 B（90.1x） | 2,342 KB | 22,169 | 89 | 21 | 249.1 | `0x140033C48` |
| `Internal (Lightning)` | SecureEngine | loader/init | 281 KB | loader init | — | — | — | 内部 |
