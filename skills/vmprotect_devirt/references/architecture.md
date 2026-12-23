# VMProtect 3.12 架构与常量（校准样本）

来源：swapgs64《VMProtect 3.12 Devirtualization》(<https://swapgs64.github.io/#p=vmp312>)。所有地址、salt、opcode 是 `crackme.vmp.exe` / `crackme.unpacked.exe` 校准样本值；换样本必须从目标二进制重新提取。3.10.4 的 handler map/salt 不同，不要混用。

## 1. 保护后布局（`.80R` 四区）

校准样本 `.80R` 范围 `0x140237000..0x14037C208`。128 KiB 窗熵扫描结果：

| 区 | VA 范围 | 大小 | 熵 (bits/B) | 内容 |
|---|---|---:|---:|---|
| Zone 1 | `0x140237000..0x14023E800` | 30,720 B | 6.41..6.96 | Packer VM 引擎：`PACKER_VM_ENTER` `0x14023DFC9`、`DISPATCH` `0x14023E0C2`、`REBAL` `0x14023CE77`、256 槽 handler 表 `0x14023C5C8`、4 张 salted CRC 查找表（`0x140239D78`、`0x14023B7C8`、`0x14023BD20`、`0x14023CF00`） |
| Zone 2 | `0x14023E800..0x14024A4F0` | 48,368 B | 4.85..6.11 | Packer helper bytecode：明文 VMP 字节码（流解密、LZMA 解压、导入 stub 修补、`VMP_CORE` 初始化） |
| Zone 3 | `0x14024A500..0x140327000` | 903,936 B | **7.9984..7.9988** | 密文 + 压缩节 blob（6 个零 raw size 节 `.text`..`.oPe`，页面跨度 2,314,240 B / raw 2,297,998 B，压缩比约 2.54x）；前置 16 B 对齐填充 `0x14024A4F0..0x14024A500` |
| Zone 4 | `0x140327000..0x14037C208` | 348,680 B | 5.97..7.23 | 主 packer bytecode + PE 元数据：Packer EP `0x14032EAE4`、主 `VIP0` `0x140368127`、Mini Import Dir `0x14032C7C0`、VMP LoadConfig `0x140377DC0`、VMP 异常 `.pdata` `0x140377F00`（`0x4308` B） |

raw LZMA 雕刻（`5D 00` 等）在 Zone 3 上 **0 命中**：压缩流在 `.80R` packer VM 内被流密码即时解密后再 LZMA range decode。不要试图离线复刻这段流密码；用阶段 2 的运行时 OEP dump 剥离 `.80R`。

### 1.1 双 VM 镜像

`.80R` 内置一份与 `.oPe` App VM 逐指令等价的 relocation 克隆（因为 `.oPe` 在启动时仍是压缩态）：

| 特征 | `.80R` Packer VM（磁盘） | `.oPe` App VM（解压后） | 差异 |
|---|---|---|---|
| `VM_ENTER` VA | `0x14023DFC9` | `0x140068E39` | 逐指令克隆 |
| `DISPATCH` VA | `0x14023E0C2` | `0x140068F32` | 相同（无 rolling key） |
| `REBAL_DISPATCH` VA | `0x14023CE77` | `0x14006721A` | 相同（`lea rcx,[rsp+0x180]`） |
| Handler 表（`R11`） | `0x14023C5C8`（256 槽） | `0x14006B480`（256 槽） | **256/256 槽、259/259 变体 100% 同 opcode 映射** |
| Raw → Live Handler 指令 | `2,703 -> 1,681`（37.8% 死指令） | `2,703 -> 1,681` | 计数 1:1 |
| VIP cipher | `~imm32 - 0x36198322 -> bswap -> dec` | 同左 | 相同 |
| 4 个 CRC salt | `0xD5B2EBA6` / `0x0D2A34AB` / `0x4C1FCF0F` / `0xFA393A37` | 同左 | 4/4 相同 |
| CRC RVA/Len XOR key | `0x3B377D0B` | `0x3B377D0B` | 相同 |

### 1.2 Packer 主流程（Stage 1 静态跟踪）

```text
Packer EP 0x14032EAE4: push 0xA165469D ; call PACKER_VM_ENTER 0x14023DFC9
  -> decrypt_vip(0xA165469D) = Packer VIP0 0x140368127
  -> Packer Self-CRC #1: Op 0x8C @ 0x14034626A，salt 0x4C1FCF0F，
     XOR key 0x3B377D0B 解出 (rva,len) = (0x23DE10, 0x49C)
     （哈希 PACKER_VM_ENTER + DISPATCH 自身；patch packer VM 会毒化后续 API 指针）
  -> VM_CALL_NATIVE(3) @ 0x14034628D:
     gs:[0x60] -> PEB；*(PEB+0x30)=ProcessHeap；
     IAT[0x140236038]=KERNEL32!HeapAlloc；分配 0x198 B -> p60900
     存入 .oPe 全局 0x140060900（静态引用点 0x14032BDFE）
  -> Packer Self-CRC #2: Op 0x68 @ 0x14035219C，salt 0x0D2A34AB，
     哈希 0x14023BD20（0x8A7 B）；随后 IAT[0x140236020]=KERNEL32!GetModuleHandleA
  -> NtProtectVirtualMemory: .text..oPe -> PAGE_EXECUTE_READWRITE (0x40)
  -> 解密 + LZMA 解压 Zone 3，填充 .text/.rdata/.data/.pdata/.fptable/.oPe
  -> 初始化 VMP_CORE (0x198 B) + STARTUPINFOA (0x68 B)：
       *(p+0x90) = p ^ 0x81B2D129C45DA18E
       *(p+0x98) = (p ^ 0x10) ^ 0x81B2D129C45DA18E
  -> 解析 78 个 Win32/NTDLL API，写 .oPe 偏移编码槽
  -> NtProtectVirtualMemory: .text -> PAGE_EXECUTE_READ (0x20)
  -> 尾跳 OEP sub_1400120C8 (mainCRTStartup)
```

## 2. `.oPe` App VM

`main`（`0x140001220..0x1400016E9`）是普通原生 x64；12 个用户函数 `sub_140001010..sub_140001AF0` 全部进入 `.oPe` VM（`VM_ENTER = 0x140068E39`）。

### 2.1 入口与 VIP 解密

函数入口 trampoline 形式：`jmp` 到 `push imm32; call VM_ENTER`（校准样本的 12 个函数从 `0x140001xxx` 起有 `e9` 跳转与 `68 imm32 e8 rel32` 序列）。`VM_ENTER` 压入 18 槽原生帧后解密 `VIP`：

```c
uint64_t decrypt_vip(uint32_t imm32) {
    uint32_t esi = ~imm32;                  // not esi
    esi -= 0x36198322u;                     // sub esi, 0x36198322
    esi  = __builtin_bswap32(esi);          // bswap esi
    esi -= 1u;                              // dec esi
    return 0x100000000ULL + (uint64_t)esi;  // movabs rax,0x100000000; add rsi,rax
}
```

实测（`python vmp312_check.py vip 0xA165469D 0x6C737A9D`）：
- `0xA165469D` → `0x140368127`（`.80R` 主 packer `VIP0`）
- `0x6C737A9D` → `0x14002735C`（`sub_1400016F0` 的 wrapper `VIP0`，位于 `.pdata` slack）

### 2.2 寄存器与栈约定

- **`RSI` = `VIP`**：明文前向字节码指针；**零 rolling key、零 opcode 加密**。
- **`RBP` = `VSP`**：VM 操作数栈；`[VSP+0x00..0x88]` 是进入 `DISPATCH` 时的 18 槽原生帧，顺序为：
  `r12, rbp, r11, r10, rax, rdi, r8, 0, RFLAGS, r14, rsi, r13, r9, r15, rcx, rdx, rbx, RET_ADDR`
- **`RSP` = `VREGS`**：`(VSP - 0x200) & ~0xF` 处的 512 B 虚拟寄存器堆；索引可为 8 位或 16 位（`movzx eax, byte ptr [rsi]` 与 `movzx eax, word ptr [rsi]` 两种都有）。
- **`R11` 指向 handler 表基址**（校准样本 `0x14006B480`，256 项有符号 `int32` 相对偏移表）。

### 2.3 `DISPATCH` 与 `VM_EXIT`

```asm
; DISPATCH @ 0x140068F32
movzx edx, byte ptr [rsi]
; ... dead junk on r9 ...
add   rsi, 1
; ...
movsxd r9, dword ptr [r11 + rdx*4]
add    r9, r11
jmp    r9
```

三个等价 `VM_EXIT` handler（`Op 0x4B @ 0x14006BB5B`、`Op 0xC3 @ 0x14006AA6A`、`Op 0xFE @ 0x140069D4E`）：`mov rsp, rbp` 后按反向顺序 pop 15 个 GPR + `popfq` + `ret`。

### 2.4 Handler 分类（256 槽 / 259 变体 / 13 类）

分类方法：**后向活跃度切片**（见 `static-devirt.md`），不要看助记符。校准样本分类结果：

| 类别 | 宽度 / 变体 | 槽数 | 语义 |
|---|---|---:|---|
| `VM_PUSH_REG` / `VM_POP_REG` | 8/16/32/64（`idx8` 与 `idx16`） | 46 | `VREGS[rsp+idx]` ↔ `VSP` 传递 |
| `VM_READ_MEM` / `VM_WRITE_MEM` | 8/16/32/64（`DS`/`SS`/`GS`） | 67 | 内存/栈/`gs:[0x60]` PEB 读写 |
| `VM_ADD` / `VM_SUB` | 8/16/32/64（含 `pushfq`） | 25 | 整数加减 + 64 位 RFLAGS 入栈 |
| `VM_NOR` / `VM_NAND` | 8/16/32/64（含 `pushfq`） | 16 | 位运算完备基（`NOT`/`AND`/`OR`/`XOR`） |
| `VM_SHL` / `VM_SHR` / `VM_SHLD` / `VM_SHRD` | 8/16/32/64（含 `pushfq`） | 34 | 单/双精度移位 |
| `VM_MUL` / `VM_IMUL` / `VM_DIV` / `VM_IDIV` | 16/32/64 | 23 | 有符号/无符号乘除 |
| `VM_GET_VSP` / `VM_SET_VSP` | 16/32/64 | 17 | VSP 读写与分支表选择 |
| `VM_PUSH_IMM` | 8→16 ZX, 16, 32, 64 | 8 | 立即数常量入栈 |
| `VM_POP_FLAGS` | 64（`popfq`） | 5 | RFLAGS 恢复 |
| `VM_CRC32` (`0x3A, 0x68, 0x8C, 0xF7`) | 32 位 salted CRC32 | 4 | 运行时内存完整性哈希 |
| `VM_RDTSC` / `VM_CPUID` | 32 位 | 7 | 随机 CRC 表索引 / CPU 特性 |
| `VM_CALL_NATIVE` (`0x08, 0x84, 0xBE`) | `imm8 = nargs`（Win64 ABI） | 3 | VM 内直接 `call rax` |
| `VM_JMP` (`0x04`) / `VM_EXIT` (`0x4B, 0xC3, 0xFE`) | 64 位 | 4 | 控制转移 / VM 退出 |
| **合计** | **0/259 Unknown** | **259**（256 槽，3 个复合槽各承载两类语义） | **100% 静态验证** |

> 文章表写“合计槽数 259 / 256 dispatch slots”，因为 3 个槽每个实现两个语义类。统计时按变体计 259，按表槽计 256。

典型 handler（原文）：
- `VM_ADD_64`（`Op 0x23 @ 0x14006851C`）：读 `[rbp]` 与 `[rbp+8]`，`add`，`pushfq; pop rcx`，写回 `[rbp+8]` 与 `[rbp]`。
- `VM_CRC32`（`Op 0x3A @ 0x1400694A0`）：`rdi=[rbp]`, `r10=[rbp+8]`, `add rbp,0xC`；按 `r10` 长度循环读字节、查 1 KB 表 `0x14006AE90`、每字节 `xor r8d, 0xD5B2EBA6`，最后 `not r8d; mov [rbp], r8d`。
- `VM_CALL_NATIVE`（`Op 0xBE @ 0x14006A82C`）：`movzx ebx, byte [rsi]`（`nargs`），按 Win64 ABI 在 `VSP` 上构造参数区并 `call rax`。

### 2.5 四个代码生成怪癖

1. **Handler 机器码就是常数池**：字节码里几乎不放明文 imm64，常数通过 `imm64 + *(uint64_t*)0x140067xxx` 从 live handler 指令字节读取。往 handler 插一个 `NOP` 会让全二进制的常数静默出错。
2. **字节码塞进 `.pdata` 与 `.rdata` slack**：`decrypt_vip(0x6C737A9D)=0x14002735C` 落在 `.pdata` 里；原 `.rdata` IAT 区域（`0x140018000` 起）也被回收为字节码。
3. **无 `CQO` handler**：每次 `VM_IDIV_64` 前用 `ADD64(NOT(SHR64(x, 0x3F)), 1)` 即 `-(x >> 63)` 把 `RAX` 符号扩展到 `RDX:RAX`。
4. **无分支条件 `VM_JMP`（`Op 0x04`）**：把 `[vip_false, vip_true]` 压栈，用 `NOR`/`NAND` 把目标 RFLAGS 位掩成偏移 0 或 8，读 `*(uint64_t*)(VSP + offset)` 后 `VM_JMP`。

## 3. 完整性引擎与反断点

### 3.1 四个 `VM_CRC32` handler 与表

| Opcode | `.oPe` handler VA | `.oPe` 1 KB 表 VA | `.80R` handler VA | `.80R` 1 KB 表 VA | Per-byte XOR salt |
|---|---|---|---|---|---|
| `0x3A` | `0x1400694A0` | `0x14006AE90` | `0x140238F08` | `0x14023B7C8` | `0xD5B2EBA6` |
| `0x68` | `0x140066970` | `0x1400687B0` | `0x14023B447` | `0x14023BD20` | `0x0D2A34AB` |
| `0x8C` | `0x1400678D8` | `0x140069090` | `0x1402395AA` | `0x14023CF00` | `0x4C1FCF0F` |
| `0xF7` | `0x140067070` | `0x1400679C0` | `0x14023DE5F` | `0x140239D78` | `0xFA393A37` |

文章给出的 handler 侧公式（以目标反汇编为准）：

```c
uint32_t vmp_salted_crc32(const uint32_t tbl[256], uint32_t salt, const uint8_t* data, size_t len) {
    uint32_t h = 0;
    for (size_t i = 0; i < len; i++)
        h = (h >> 8) ^ tbl[data[i] ^ (h & 0xFF)] ^ salt;
    return ~h;
}
```

### 3.2 全局 CRC 描述符表

- 基址以 `vmp_discover.py` 自动扫描为准；配套 `crackme.unpacked.exe` 实际为 `0x14022B7E8`（3,251 条连续记录），每项 12 字节：

```c
struct VmpCrcEntry {
    uint32_t enc_rva;   // real_rva = enc_rva ^ 0x3B377D0B
    uint32_t enc_len;   // real_len = enc_len ^ 0x3B377D0B
    uint32_t neg_crc;   // expected_crc = (~neg_crc + 1) = -neg_crc
};
```

- `RDTSC` 取 `(RDTSC_HI + RDTSC_LO) % 0xCB3`（文章计数 3,251）索引 `base + idx*12`；`Exit poison delta = crc32(ImageBase + real_rva, real_len) + neg_crc`。完整镜像下全部 delta=0；改任一覆盖字节则 `VM_EXIT` 跳飞。
- 文章覆盖统计：3,251 条 / 1,410,065 B（`.oPe` 3,052 条 / 1,403,300 B；`.text` 183 条 / 2,129 B；`.rdata` 10 条 / 2,039 B；`.pdata` 6 条 / 2,597 B）。
- **实测（`vmp312_check.py` 对配套 `crackme.unpacked.exe`，基址 `0x22B7E8`）**：3,251 条描述符全部与块内容的 CRC-32 变体（init=0、反射多项式 `0xEDB88320`、末尾取反，`--crc-salt 0`）一致，覆盖 1,410,065 B（`.oPe` 3,052 / 1,403,300 B、`.text` 183 / 2,129 B、`.rdata` 10 / 2,039 B、`.pdata` 6 / 2,597 B）；表后为 335 个零槽。换样本时不要硬编码条数，用 helper 输出实际计数，并且**所有描述符必须全部匹配**才允许折叠。

### 3.3 三连反断点与内联 `VMP_CORE` 自校验

`VM_EXIT` 前读取目标 VA 的前 16 位做三项检查（校准样本 `0x140214FB2..0x140215032`、`0x1400D18CC`、`0x1400D09FF`）：

| 检查 | Lifted 表达式 | 触发字节 | 捕获 |
|---|---|---|---|
| BP #1 | `(uint8_t)(byte[target] + 0x34) == 0` | `0xCC` | 1 字节 `INT3` |
| BP #2 | `(uint16_t)(word[target] + 0xFC33) == 0` | `0xCD 0x03` | 2 字节 `INT 3` |
| BP #3 | `(uint16_t)(word[target] + 0xF4F1) == 0` | `0x0F 0x0B` | 2 字节 `UD2` |

每个虚化函数体内还嵌一段 7 块共享的内联 `VMP_CORE`（`0x140060900`）完整性循环（如 `0x14003A5BD..0x14003AC4C`、`0x140163E8C..0x140164513`），检查 `M64[p60900+...] ^ 0x81B2D129C5262E9E` 与 `gs:[0x60]->PEB.OSBuildNumber (+0x120)`；失败静默跳入 poison exit（`0x1401F534D` / `0x1400AB692`）。

## 4. 12 个虚化函数清单（校准样本）

| 原 VA | 角色 | CRC wrapper `VIP0` | 解密后真实 stub | 真实 `VIP0` | VM BB | CRC 检查 | SSE2 岛 | DynJMP | Lifted VA |
|---|---|---|---|---|---:|---:|---:|---:|---|
| `sub_140001010` | 二分求根 | `0x14015A27E` | `0x1400356BB` | `0x1401B4F4C` | 84 | 44 | 38 | 0 | `sub_14037D560` |
| `sub_1400010F0` | 复数乘法（`sret`） | `0x14013489A` | `0x1401B5DCB` | `0x1401013E8` | 43 | 15 | 13 | 0 | `sub_14037D1C0` |
| `sub_140001130` | 三次多项式 `x^3-2x-5` | `0x14014F367` | `0x14002E601` | `0x14019667D` | 28 | 10 | 8 | 0 | `sub_14037D540` |
| `sub_140001150` | 3x3 行列式 | `0x140029990` | `0x1401341D0` | `0x140105169` | 47 | 28 | 26 | 0 | `sub_14037D150` |
| `sub_1400011D0` | 欧几里得 GCD | `0x1401BB036` | `0x1401277A5` | `0x1401240CF` | 20 | 3 | 1 | 0 | `sub_14037D0C0` |
| `sub_140001200` | 高斯被积函数 `exp(-x^2)` | `0x140139ECE` | `0x1400509A0` | `0x14018363E` | 25 | 6 | 5 | 0 | `sub_14037D200` |
| `sub_1400016F0` | 3x3 矩阵乘 | `0x14002735C`（`.pdata`） | `0x14003E869` | `0x1401CBCE2` | 62 | 41 | 38 | 0 | `sub_14037D0F0` |
| `sub_1400017E0` | 模幂 | `0x140107303` | `0x14004301D` | `0x14008A29E` | 24 | 3 | 1 | 0 | `sub_14037D000` |
| `sub_140001830` | Newton `sqrt` | `0x1401FA89C` | `0x1400436DD` | `0x1400AF88A` | 61 | 46 | 43 | 0 | `sub_14037D080` |
| `sub_1400018F0` | 埃拉托斯特尼筛 | `0x140166931` | `0x14019F1BA` | `0x140160EF7` | 35 | 5 | 1 | 0 | `sub_14037D380` |
| `sub_1400019E0` | 复合 Simpson 积分 | `0x1400E13C7` | `0x1401C1308` | `0x14016E843` | 97 | 43 | 37 | 0 | `sub_14037D220` |
| `sub_140001AF0` | Taylor `e^x` | `0x140113323` | `0x14003D432` | `0x1401B30D5` | 131 | 62 | 59 | 0 | `sub_14037D320` |
| **合计** | **12 函数** | | | | **657** | **306** | **270** | **0** | `.devirt` 2,160 B |

## 5. `.oPe` 单指令 SSE2 岛与虚化 CALL 续体

- VMP **没有** XMM/SSE2 VM handler：每个浮点指令经 CRC 检查退出 VM，在 `.oPe` 的 1-insn native island 执行，然后 `push imm32; call 0x140068E39` 回到 VM。校准样本 `sub_140001150` 的 26 个岛合起来就是 3x3 行列式公式。
- 7 个虚化 `CALL` + `[VSP+0x90]` 返回续体：
  - `sub_1400018F0`：`CALL sub_140003F90`（`calloc`）→ `RESUME 0x1400E7EE3 (VIP 0x1401E38CA)`；`CALL sub_140003FA0`（`free`）→ `RESUME 0x1400E7EEE (VIP 0x140073849)`
  - `sub_140001010`：2 个间接 `f(x)` 回调 → `RESUME 0x140075BB7 (VIP 0x1401BEB81)`、`RESUME 0x140075BDD (VIP 0x1400DC8B5)`
  - `sub_1400019E0`：3 个间接 `f(x)` 回调 → `RESUME 0x14006E7D7`、`0x14006E7FC`、`0x14006E8B6`
  - `sub_140001200`：尾调用二进制自带 MSVC CRT `exp` @ `sub_140003FB0`（直接调用以保 IEEE-754 bit-exact）

## 6. 版本/样本适配清单

换样本时逐个重新提取，不要照抄本文件：
1. `.80R` 四区边界与 Packer EP / `VIP0`；
2. Packer 与 App VM 的 `VM_ENTER` / `DISPATCH` / handler 表（256 槽）；
3. `decrypt_vip` 的减法常数与 `0x100000000` 基（本样本 `0x36198322`）；
4. `VMP_CORE` 指针全局、magic、self-XOR 偏移（本样本 `0x140060900`、`0x81B2D129C45DA18E`、`+0x90/+0x98`）；
5. CRC 描述符表基址、条数、XOR key（本样本 `0x14022B7E8`、3,251 条、`0x3B377D0B`）与 4 个 handler salt/表；
6. 12 函数（或实际函数集合）的 wrapper `VIP0`、真实 stub、真实 `VIP0`。
