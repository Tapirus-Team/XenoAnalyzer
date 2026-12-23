# 重建与验证（`app_x64_devirt.exe`）

校准 PE 事实（已对配套二进制复核）：`app_x64_protected.exe` 4,214,784 B / `SizeOfImage 0xAED000` / 9 节 / EP `0x1406F6058` / 1 导入 / checksum `0x411AF7`；`app_x64_devirt.exe` 119,808 B / `SizeOfImage 0x20000` / 7 节 / EP `0x22B0` / 76 导入（1 descriptor，`kernel32.dll`）/ `.pdata` 339 条 / checksum 有效。

## 1. IAT 恢复（76 项）与 `ExitProcess` 反 hook

1. 扫 `.text` 所有 RIP-relative `FF 15` / `FF 25` 指向 `.rdata` `0x140010000..0x140010800` 的位置。
2. 在 `0x140010000..0x140010258` 解析所有 live 指针（NULL 终止于 `0x140010260`），对着已加载的 18 个 Windows DLL 共 17,909 个导出解析：
   - 76 个连续 IAT 槽，全部属于单个 `kernel32.dll` import descriptor；
   - 67 项直接匹配 `kernel32` 导出（`GetStdHandle`, `ReadFile`, `WriteFile`, `RtlCaptureContext`, `VirtualProtect`, `CreateFileW`, `CloseHandle` 等）；
   - 8 项解析到 `ntdll` 转发目标，重映射到规范 `kernel32` 名：
     - `RtlAllocateHeap → HeapAlloc`
     - `RtlSizeHeap → HeapSize`
     - `RtlReAllocateHeap → HeapReAlloc`
     - `RtlEnterCriticalSection → EnterCriticalSection`
     - `RtlLeaveCriticalSection → LeaveCriticalSection`
     - `RtlDeleteCriticalSection → DeleteCriticalSection`
     - `RtlEncodePointer → EncodePointer`
     - `RtlInitializeSListHead → InitializeSListHead`
   - 第 76 项 `0x140010130` 被 Themida 重定向到 `.themida!STUB_0x1400B3CE8`。唯一调用者 `0x140005E76`（MSVC `__declspec(noreturn)`）：

```asm
0x140005E74: mov ecx, ebx
0x140005E76: call qword ptr [rip + 0xA2B4]   ; [0x140010130] -> ExitProcess
0x140005E7C: int3 x4
```

重绑 `0x140010130 = kernel32.dll!ExitProcess`，去掉最后一个 `.themida` 运行时 hook。
3. 全 `.text` 交叉扫描 339 个 `.pdata` 函数：9 个 macro 站点之外无 `call/jmp` 进 `0x140020000..0x1406F6000`。

## 2. CRT `.data` / `.bss` 修复（后 dump 崩溃根因）

被动快照在 CRT 启动后抓取，`.data`（`0x14001A000..0x14001BB50`，VSize `0x1B50`）含脏运行时全局。第一次重建从 `+0x600` 清零会触发 `0xC0000005`（fault_addr=`0xC`）：UCRT locale 初始化 `0x1400081EA: cmp dword ptr [rax+0xC], r9d`（`CP_UTF8=0xFDE9`）时 `rax==0`。

精确 `.data` 布局与处理：

| 范围 | 内容 | 处理 |
|---|---|---|
| `+0x000..+0x047` | `__security_cookie` (`+0x00`) 与其补码 (`+0x40`) | **重置默认值**：`+0x00 = 0x00002B992DDFA232`，`+0x40 = 0xFFFFD466D2205DCD` |
| `+0x048..+0xAA8` | 静态 MSVC `.data`：ctype、`__acrt_initial_locale_data`、RTTI（` .?AVtype_info@@` @ `+0xAA8`） | **完整保留** |
| `+0xAB0..+0xFFF` | 零填充 | 保持 0 |
| `+0x1020..+0x1B50` | 脏运行时 `.bss`：`startup_state=2` @ `+0x1020`、`argv[0]` @ `+0x11C0`、`CRITICAL_SECTION spin=0xFA0` @ `+0x13A0..+0x15F0` | **整段清零** |

简化操作：重置 `+0x00/+0x40`，保留 `+0x048..+0xAFF`，清零 `+0xB00..+0x1B50`。

## 3. 九个 macro 点的原生补丁

| 站点 | 原范围 | 替换 |
|---|---|---|
| Macro #1..#5 `ANTI-*` | `0x14000119D..0x1400011FD` | 5× `89 11 90 90 90`（`mov dword ptr [rcx], edx; nop; nop; nop`），并清对应输出槽（见 `run_auth` 帧） |
| `STR-DEC` 边界 | `0x14000121E`, `0x140001264` | `NOP`（字符串已由 `run_auth` 原生 `mov [rsp+off], imm8` 初始化） |
| `TIGER64 (White)` #8 | `0x1400012F3..0x140001399`（167 B 槽） | `149` B 原生 + NOP 填充（见下） |
| `FLAT-1` #7 | `0x14000139A..0x1400013DD`（68 B 槽） | `53` B 原生 + NOP 填充（见下） |
| `TIGER64 (Red)` #9 OEP | `0x1400022B0..0x1400022C1`（18 B 槽） | 精确 18 B `mainCRTStartup` |

White 槽原生（149 B）：

```asm
0x1400012F3: mov byte ptr [rsp+0x80], 'a' ; ... 'd','m','i','n'
0x14000131B: mov byte ptr [rsp+0x30], '1' ; ... '2','3','4'
0x14000132F: mov dword ptr [rsp+0x38], 0        ; auth_ok = 0
0x140001337: cmp dword ptr [rsp+0x5C], 5        ; jne 0x140001388 (ulen != 5)
0x14000133E: cmp dword ptr [rsp+0x60], 4        ; jne 0x140001388 (plen != 4)
0x140001345: mov r8d, 5 ; lea rdx,[rsp+0x80] ; lea rcx,[rsp+0x88] ; call 0x140001000
0x140001360: test eax, eax ; je 0x140001388
0x140001364: mov r8d, 4 ; lea rdx,[rsp+0x30] ; lea rcx,[rsp+0xA8] ; call 0x140001000
0x14000137C: test eax, eax ; je 0x140001388
0x140001380: mov dword ptr [rsp+0x38], 1        ; auth_ok = 1
```

FLAT-1 槽原生（53 B）：

```asm
0x14000139A: cmp dword ptr [rsp+0x38], 0        ; je 0x1400013B8
0x1400013A1: mov r8d, 3 ; lea rdx,[rsp+0x2C] ; mov rcx,[rsp+0x40] ; call 0x140001070 ; jmp 0x1400013CD
0x1400013B8: mov r8d, 4 ; lea rdx,[rsp+0x34] ; mov rcx,[rsp+0x40] ; call 0x140001070
```

OEP 槽（18 B）：`48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ??`（`mainCRTStartup`: `sub rsp,0x28; call __security_init_cookie; add rsp,0x28; jmp __scrt_common_main_seh`，地址按重建后镜像重算）。

## 4. 最终 PE64 构建

- 新 `.idata` 节：RVA `0x1F000`，`FirstThunk = 0x10000`（76 项 + NULL = `0x268` B），单个 `kernel32.dll` descriptor；PE 头 `DD[1] = 0x1F000`、`DD[12] = (0x10000, 0x268)`。
- `AddressOfEntryPoint = 0x22B0`；`EXCEPTION = (0x1C000, 0xFE4)`（339 条 `.pdata`）。
- 删除 `.themida` 与 `.boot`；重算 `OptionalHeader.CheckSum`。
- 最终节表（7 节）：

| 节 | RVA | VirtualSize | RawSize | 熵 |
|---|---:|---:|---:|---:|
| `.text` | `0x1000` | `0xEE50` | `0xF000` | 6.4398 |
| `.rdata` | `0x10000` | `0x98FE` | `0x9A00` | 4.4839 |
| `.data` | `0x1A000` | `0x1B50` | `0x1C00` | 1.1745 |
| `.pdata` | `0x1C000` | `0xFE4` | `0x1000` | 4.8573 |
| `_RDATA` | `0x1D000` | `0x100` | `0x200` | 0.3521 |
| `.rsrc` | `0x1E000` | `0x660` | `0x800` | 4.8816 |
| `.idata` | `0x1F000` | `0x1000` | `0x1000` | 2.6910 |

实测 PE 头：`SizeOfImage 0x20000`、EP `0x22B0`、`DD[1]=0x1F000/0x28`、`DD[3]=0x1C000/0xFE4`、`DD[12]=0x10000/0x268`，导入解析 1 descriptor / 76 entries。

## 5. 真机验证

Windows x64 独立运行 `app_x64_devirt.exe`：

```text
[PASS] U='admin'  P='1234'   -> rc=0 stdout='U: P: OK\n'
[PASS] U='admin'  P='wrong'  -> rc=0 stdout='U: P: ERR\n'
[PASS] U='wrong'  P='1234'   -> rc=0 stdout='U: P: ERR\n'
[PASS] U='admix'  P='1234'   -> rc=0 stdout='U: P: ERR\n'
[PASS] U='admin'  P='12345'  -> rc=0 stdout='U: P: ERR\n'
```

Before/After 指标：

| 指标 | `app_x64_protected.exe` | `app_x64_devirt.exe` |
|---|---:|---:|
| 文件大小 | 4,214,784 B（4,116.0 KiB） | 119,808 B（117.0 KiB，-97.16%） |
| 全文件熵 | 7.9600 | 5.6871 |
| `SizeOfImage` | 0xAED000（10.93 MiB） | 0x20000（128 KiB） |
| 节数 | 9（含 `.themida` + `.boot`） | 7（零保护器字节） |
| EP VA | 0x1406F6058（`.boot`） | 0x1400022B0（`mainCRTStartup` OEP） |
| 静态导入 | 1（`kernel32!GetModuleHandleA`） | 76（`kernel32.dll`，`ExitProcess` 未 hook） |
| 校验和 | 有效（0x411AF7） | 有效 |
| 真机验证 | 4/4 PASS | 5/5 PASS（零 `.themida` 代码） |

附加检查：
- 全 `.text` 339 个 `.pdata` 函数无指向 `0x140020000..0x1406F6000` 的残留调用/跳转（9 个 macro 站点全部替换）；
- `RtlLookupFunctionEntry` 验证 `run_auth`/`main`/`mainCRTStartup` 等展开条目有效；
- `ExitProcess` 指向真实 `kernel32` 导出；IAT 全部 76 项可解析；无 `.themida`/`.boot` 节或字符串残留。

## 6. 交付清单

- [ ] `app_x64_devirt.exe`（7 节、EP `0x22B0`、76 `kernel32` 导入、校验和有效、无 `.themida/.boot`）
- [ ] `.boot` 12 chunk 解包记录与 `themida_unpacked.bin` 哈希
- [ ] 被动快照流程记录（PID、dump 范围、节熵变化、`run_auth` 栈帧）
- [ ] White/Red context sentinel 映射表与 handler 提升统计（33/21 唯一 handler、77,315/22,169 insn）
- [ ] Red OEP 折叠 18 B、White 149 B、FLAT-1 53 B 的原生 patch 记录
- [ ] `.data/.bss` 修复表、IAT 76 项映射（含 8 个转发重映射 + `ExitProcess`）
- [ ] 5/5 真机 stdout/rc 表与 PE64 审计输出
- [ ] 未验证项写 `NOT_RUN`

### 失败排查

| 现象 | 原因 / 排查 |
|---|---|
| `.boot` 解压输出为空/跳 SecureEngine 失败 | `rbx`/chunk 计数读取错；确认 `[0x1406F6248]==0x0C` 且 hook 了 `0x1406F622B/622D` |
| 模拟 White/Red VM 第 477 条 `gs:[0x30]` 读失败 | 未映射合成 TEB/PEB 或未设 `GS_BASE=0x7FF00000` |
| handler 符号化 AST 爆炸 | 在 dispatch 边界切片，只符号化 `reg_map/VSP/vSTK/FRAME`，不要符号化 bytecode/rolling-key/表读 |
| 条件分支漏一条 | 只处理 `VM_COND_EXIT`；`ret_slot` 改写 + `image_base + target_rva` 未配对；检查 `jcc_sel` 与 `vflags_off` |
| 重建后 UCRT 崩溃（`0x1400081EA`、`rax=0`） | `.data` 处理错：cookie 默认值、`+0x48..0xAFF` 保留、`+0xB00..+0x1B50` 清零 |
| 运行即退/导入失败 | 最后一个 `ExitProcess` 仍指 `.themida!STUB`；扫描 76 个 IAT 槽全部解析到 `kernel32` |
| 外审报校验和/节残留 | 未删 `.themida/.boot` 或未重算 checksum；确认 7 节表与 `DD[3]/DD[12]` |
| 5 个用例中某个失败 | 对照 White VM-IL 检查 `ulen==5`/`plen==4` 检查顺序、`mem_eq` 参数、`auth_ok` 置位、FLAT-1 分支 |
