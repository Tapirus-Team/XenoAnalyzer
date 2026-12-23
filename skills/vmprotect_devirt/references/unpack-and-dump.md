# 剥离 `.80R`：运行时 OEP 转储与 VMP_CORE 重定位

前置：阶段 0 已拿到原生 golden（stdout / 退出码 / 耗时）；阶段 1 已定位 `.80R` 的 Packer EP、`VIP0`、四区边界与 CRC 检查点。地址均为校准样本 `crackme.vmp.exe` 的值。

## 1. 为什么不能纯静态解 `.80R`

- Zone 3（`0x14024A500..0x140327000`，903,936 B）熵 7.9984..7.9988，但 raw LZMA 头（`5D 00` 等）全量扫描 0 命中：VMP 在 `.80R` packer VM 内先用流密码解密压缩流，再走 LZMA range decode。
- 复刻流密码/LZMA 成本远大于一次运行时 dump。正确拆分：**运行时 dump 去掉 `.80R`，`.oPe` VM 全部静态 lifting**。

## 2. OEP 捕获：`NtProtectVirtualMemory` 守卫

标准做法 hook `NtProtectVirtualMemory`，但**时机**是关键（Dead End #2）：

1. `.80R` 在开始解压之前就把 `.text`（`0x140001000`）改成 `0x40 (PAGE_EXECUTE_READWRITE)`。若此时就布 `PAGE_READONLY` 守卫，会在解压中途 trap，拿到半成品 `.text`。
2. 忽略所有 `0x40` 权限变更，**只在 `.text` 变回 `0x20 (PAGE_EXECUTE_READ)` 时**布 `PAGE_READONLY` 守卫。这一步发生在解压、重定位、导入 stub 全部完成后。
3. 守卫触发后确认 RIP 落在 OEP：校准样本 `OEP = sub_1400120C8`（`mainCRTStartup`）：

```asm
; crackme.unpacked.exe — 捕获的 OEP
  0x1400120C8: 4883ec28    sub  rsp, 0x28
  0x1400120CC: e8330b0000  call 0x140012c04
  0x1400120D1: 4883c428    add  rsp, 0x28
  0x1400120D5: e972feffff  jmp  0x140011f4c
```

伪代码（hook 侧逻辑）：

```text
on NtProtectVirtualMemory(addr, size, new_protect):
    if range covers .text (0x140001000..):
        if new_protect == 0x40:  # RWX during decompress
            pass through (do not arm)
        elif new_protect == 0x20:  # PAGE_EXECUTE_READ after unpack
            arm PAGE_READONLY guard on .text; keep process suspended/resume
    return original(...)

on guard fault in .text:
    OEP = RIP
    dump image + VMP_CORE + STARTUPINFOA; stop process
```

校准样本在第一次 `.text -> 0x20` 之后立刻 fault 到 `0x1400120C8`。

## 3. 转储镜像

1. 把进程内存镜像按 RVA 1:1 落盘（内存 dump 的 raw 偏移 = RVA），或按节表重建；把 `AddressOfEntryPoint` 设为捕获的 OEP RVA（`0x120C8`）。
2. 记录此时 `.text` 已完整、`.oPe` 已存在，`.80R` 仍在（后续 devirt 完成后擦除）。
3. **必须同时转储以下两块**，否则独立运行会在第一个虚化函数 AV（Dead End #3/#4）：
   - `VMP_CORE`：`0x198` B，通过 `.oPe` 全局 `0x140060900` 找到（校准样本分配于首次 Packer VM `HeapAlloc(process_heap, ..., 0x198)`）。
   - `STARTUPINFOA`：`0x68` B，由 `VMP_CORE + 0x08` 指向。

## 4. 新节 `.vmpctx` 与自 XOR 重编码

新建 RW 节（校准样本 VA `0x14037D000`，VSize `0x227`，RSize `0x1000`）：

1. 把 `VMP_CORE` 复制到 `.vmpctx` 起点 `0x14037D000`（保留原 0x198 字节）。
2. 把 `STARTUPINFOA` 复制到 `.vmpctx + 0x1A0`（校准样本 `0x14037D1A0`）。
3. 改写指针：
   - `*(uint64_t*)(0x140060900) = 0x14037D000`
   - `*(uint64_t*)(vmpctx + 0x08) = 0x14037D1A0`
4. 重编码两个自 XOR token：

```c
// Re-encoding VMP_CORE self-XOR tokens after relocating p60900 -> .vmpctx (0x14037D000)
*(uint64_t*)(vmpctx + 0x08)  = 0x14037D1A0ULL;                // relocated STARTUPINFOA (0x68 B)
*(uint64_t*)(vmpctx + 0x90) ^= (old_p60900 ^ 0x14037D000ULL); // preserves p ^ 0x81B2D129C45DA18E
*(uint64_t*)(vmpctx + 0x98) ^= (old_p60900 ^ 0x14037D000ULL); // preserves (p ^ 0x10) ^ 0x81B2D129C45DA18E
*(uint64_t*)(0x140060900)    = 0x14037D000ULL;
```

为什么：`VMP_CORE` 里存的是 `p ^ magic` 与 `(p ^ 0x10) ^ magic`，其中 `p` 是原堆地址。搬到新基址后只改指针不重编码，每个虚化函数内的内联完整性循环会静默跳到 poison exit。

验证（实测配套 `crackme.unpacked.exe`）：

```text
ctx+0x08 = 0x14037D1A0
ctx+0x90 ^ 0x14037D000  = 0x81B2D129C45DA18E
ctx+0x98 ^ 0x14037D010  = 0x81B2D129C45DA18E
```

命令：

```bash
python vmp312_check.py vmpcore crackme.unpacked.exe --rva 0x37D000
```

无 hook 备选：`CreateProcessW(CREATE_SUSPENDED)` 后在进程外 `VirtualQueryEx`/`ReadProcessMemory` 按 RVA 转储同两段数据与镜像。

### 4.1 独立运行门禁

- 在不执行 `.80R` 的前提下运行 `crackme.unpacked.exe`（可换目录/改名 `.80R` 不可用），应得到与 golden 逐字节一致的 stdout 与相同退出码。
- 校准值：`rc = 201`、`460.4 ms` 计算耗时（不含 7 s `Sleep`）。
- 失败排查：若首个虚化函数 AV，检查 `0x140060900` 是否指向 `.vmpctx`、`+0x08` 是否指向 `STARTUPINFOA`、`+0x90/+0x98` 是否按 delta 重编码；若启动即崩，检查 PE 头 `AddressOfEntryPoint` 与节对齐。

## 5. 导入保护与 4 种 stub 模板

VMP 抹掉了原 `.rdata` IAT（并把 `0x140018000` 起死槽复用为字节码），把 162 个 API 调用（`kernel32.dll` + `ntdll.dll`，78 个唯一 API）改写成 6 字节 `.oPe` trampoline。**devirt 前不要改这些 `.text` 调用点**（见 §6）。

| 模式 | 数量 | `.text` 原字节（6 B） | `rsp_delta` / `ret_delta` | 干净替换 | 写入位置 |
|---|---:|---|---|---|---|
| Type 1 | 69 | `E8 <rel32> ; C3`（`call stub; ret`） | 0 / 1 | `FF 15 <rel32>`（`call [rip+...]`） | `site_rva` |
| Type 2 | 72 | `5x ; E8 <rel32>`（`push reg; call stub`） | 8 / 0 | `FF 15 <rel32>` | `site_rva - 1` |
| Type 3 | 8 | 尾 `E8 <rel32> ; C3` | 8 / >1 | `FF 25 <rel32>`（`jmp [rip+...]`） | `site_rva` |
| Type 4 | 13 | 尾 `5x ; E8 <rel32>` | 16 / >1 | `FF 25 <rel32>` | `site_rva - 1` |
| **合计** | **162** | 162 个受保护 API 转移 | | **162 个干净 IAT 调用/跳转** | |

例（`0x14000167E`，`KERNEL32!Sleep`）：

```asm
; BEFORE
0x14000167E: e8bc2f1d00  call 0x1401d463f
0x140001683: c3          ret
; AFTER
0x14000167E: ff158ccb3700  call qword ptr [rip + 0x37cb8c]  ; IAT @ 0x14037E210 -> KERNEL32!Sleep
```

VMP stub 内部（`0x1401D463F`，Sleep 例）：`lea rbx,[rbx+1]` 跳过伪 `ret`（即 `ret_delta=1`），`lea rbx,[rip+0x408d5]` 取加密槽，`+0x2427EE24` 解码，`xchg [rsp],rbx; ret` 还原 `rbx` 尾跳到目标 API。

注意：`0x140001122..0x140001ABE` 中有 8 个额外的 `jmp` 命中是 `.text` 空洞里的死 stub 残片，扫描时按“调用点/可达性”过滤，否则会误覆盖非调用字节。

重建后复核（校准样本实测）：`.text` 中 162 个指向 `.idata2` 的干净点 = 141 个 `FF 15` + 21 个 `FF 25`（与 Type1+2 / Type3+4 数量吻合）。

## 6. Dead End #5：为什么不能提前 patch `.text`

- 全局 CRC 表中 `.text` 有 183 个 chunk（文章统计）/ 148 个（配套 exe 实测）。
- 每个虚化函数在 entry trampoline、SSE2 岛出口、`VM_EXIT` 前都会用 `RDTSC % 0xCB3` 随机抽一个 chunk 校验；delta≠0 会把 `VM_EXIT` 目标毒化。
- 案例：`sub_1400017E0` 只有 3 次 CRC 检查，侥幸躲过已 patch 的 `.text`；`sub_140001830` 有 46 次检查，必抽中并跳进未映射内存。
- 结论：devirt 期间保持 `.text` 原始字节；所有导入替换推迟到零 VMP 重建阶段（此时 CRC 已全部静态折叠，不再执行）。

## 7. 交付物

- `crackme.unpacked.exe`（含 `.vmpctx`，可独立运行，bit-exact golden）
- `.vmpctx` 重定位脚本/日志与 `vmpcore` 校验输出
- 导入 stub 扫描表（162 处：site_rva、类型、目标 `dll!api`、IAT 槽）
- 未解决项写 `NOT_RUN` 或失败地址；不要把未验证的 dump 当完成。
