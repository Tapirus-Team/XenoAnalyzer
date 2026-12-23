# 解包、被动快照、悬赏符号提升与 FLAT-1

前置：已拿到 `.boot`/`.themida` 校准值；`app_x64_protected.exe` 可带 stdin 管道运行。

## 1. `.boot` 离线 Unicorn 解包

EP `0x1406F6058` 的调用序列：

```nasm
0x1406F6058: e8 82 01 00 00        call   0x1406F61DF   ; push RAX = 0x1406F605D
; 0x1406F605D..0x1406F61DE: inline x64 aPLib depacker（零 Win32 API）
; 0x1406F61DF..0x1406F6246: multi-chunk driver
0x1406F61DF: pop rax ; push rbx,rcx,rdx,rsi,rdi,rbp
0x1406F61E6: mov rbx,rax ; sub rbx,5 ; mov ecx,0x6D6058 ; sub rbx,rcx  ; rbx = 0x140020000 (.themida)
0x1406F61F6: mov eax,0x300FCC ; add rax,rbx                          ; rax = 0x140320FCC (SecureEngine EP)
0x1406F61FE: cmp dword ptr [rax],0                                  ; 已解压?
0x1406F6203: pop rax ; jmp 0x1406F6238                               ; 是 -> 直接跳 SecureEngine
0x1406F6207: mov ecx,0x1F0 ; sub ecx,5 ; add rcx,rax               ; rcx = 0x1406F6248 (compressed payload)
0x1406F6216: mov rdi,rbx ; mov cl,byte ptr [rsi]                    ; cl = 0x0C (12 chunks)
0x1406F621B: inc rsi                                                ; rsi = 0x1406F6249
0x1406F622B: call rax                                               ; aP_depack(rsi, rdi) -> out_len
0x1406F622D: pop rdi ; add rdi,rax ; dec cl ; jnz 0x1406F621E
0x1406F6246: jmp rax                                                ; -> 0x140320FCC
```

Unicorn 配置：映射镜像 `0x140000000..`；在 `0x1406F622B`（读取 `rax`/callee、`rsi`、`rdi`）和 `0x1406F622D`（读取返回 `rax`）设代码 hook，或直接在 `0x1406F622B` 记录 `(src=rsi, dst=rdi)`、在 `0x1406F622D` 记录 `out_len=rax`。跑完后得到 12 个 chunk（表见 `architecture.md` §2），拼出 7,168,000 B 镜像到 `0x140020000`，校验：
- `[0x140320FCC]` 非 0；
- 异常目录 `0x1406C1AD8` 有 343 条 `RUNTIME_FUNCTION`；
- 镜像熵约 6.0374、非零字节约 5,377,947；
- 内部串 `Software\WinLicense`、`WinLicenseInstance`、`WinLicenseDriverVersion`、`Exception Information`。

产物 `themida_unpacked.bin` 可用于静态查看 SecureEngine/ANTI/VM 表与字节码池（Red 池 `0x1406A1600..0x1406A1C60`，White 池 `0x1406EC777..0x1406ED6C5`）。

## 2. 被动快照（无调试器、无内存 patch）

1. `subprocess.Popen(app_x64_protected.exe, stdin=PIPE, stdout=PIPE)`，不喂输入。
2. SecureEngine 自行解压 `.text/.rdata/.data/.pdata/_RDATA/小 RO 节`，解析 IAT，跑完 5 个 `ANTI-*`，解密 `STR-DEC`，打印 `U: `，阻塞在 `kernel32!ReadFile`。
3. 约 500 ms 后 `OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)`，按 4 KB 逐页 `ReadProcessMemory` 读满 `0x140000000..0x140AED000`（11,456,512 B）；再写 dummy stdin `AAAA-BBBB-CCCC-DDDD\n` 让进程自然退出（`U: P: ERR\n` rc=0，约 0.104 s）。
4. 校验节熵下降（`.text 7.96→6.47`、`.rdata 7.89→4.56`、`.data 6.50→1.76`、`.pdata 7.27→4.88`）；解析 `.pdata`（`0x14001C000`，`0xFE4` B）= 339 条 `RUNTIME_FUNCTION`；确认 `0x14000121E..0x140001264` 的 `STR-DEC` 已解密成 13 条 `mov byte ptr [rsp+off], imm8`（`STR-DEC` 在阻塞前执行）。

函数识别与 `run_auth` 栈帧映射见 `architecture.md` §1.1。

## 3. 上下文恢复（sentinel 注入）

### 3.1 合成 TEB/PEB

`TIGER64 (White)` 在 Unicorn 裸环境第 477 条指令 `0x1404621B6`（`movabs rax, gs:[0x30]`）报 `UC_ERR_READ_UNMAPPED`（地址 0x30）。修复：

- 映射 16 KB 合成 TEB/PEB（如 `0x7FF00000`）：`TEB+0x08=StackBase`、`TEB+0x10=StackLimit`、`TEB+0x30=0x7FF00000`、`TEB+0x48=0x1234`、`TEB+0x60=0x7FF02000`；
- 设 `UC_X86_REG_GS_BASE = 0x7FF00000`。

White/Red 都用 `TEB.NtTib.Self` 哈希出线程安全 VM 上下文并在 `[RBP+0xE7]` 维护锁计数；不必模拟 Win32 API。

### 3.2 Sentinel 注入

1. 在所有 macro 入口（#1..#9）前，向非 RSP GPR 装 15 个互不相同 64 位值（`RAX=0x1111111111110001` .. `R15=0xFFFFFFFFFFFF000F`）。
2. 模拟入口，监控 `[RBP .. RBP+0x200]` 每个 8 字节写（Unicorn 内存写 hook，条件 `addr in [rbp, rbp+0x200)`）。
3. 首轮写直接映射 15 个原生 GPR 槽（值等于 sentinel）；之后按读写频次与单调性识别：
   - `VIP`：读远多于写、单调前进（White `+0x8F`，Red `+0x11F`）；
   - `VSP`：读写成对且用于栈地址（White `+0x6F`，Red `+0xE2`）；
   - `rolling_bytecode_key`（`K_df`）、`rolling_handler_key`（White `+0x1D`，Red `+0xF7`）、`handler_table_base`、`image_base`、`next_handler_va`。
4. 记录映射结果；与 `architecture.md` §3.2 校准表核对（若样本不同，偏移必然不同，不得复用）。

## 4. 逐 handler concolic 符号提升（Unicorn → Triton）

### 4.1 为什么不能整程序符号执行

从 White 入口开始符号执行（77,315 条 x86-64 指令）会立即失败：rolling key 与间接 handler 跳转产生巨大符号地址表达式。按 handler 边界切片：

1. **Concrete delimitation**：Unicorn 具体执行，记录相邻间接 dispatch（`jmp reg` 且 `RBP == ctx_rbp`）之间的每条指令 `(va, raw_bytes)` 与每次内存读 `(addr, size, raw_bytes)`。
2. **Selective symbolization**：每个 handler slice 重放进干净 `TritonContext(ARCH.X86_64)`，开启 `ALIGNED_MEMORY`、`CONSTANT_FOLDING`、`AST_OPTIMIZATIONS`。字节码/rolling-key/handler-table 读保持具体；只符号化架构 VM 状态：

```python
for rname, off in reg_map.items():
    ctx.symbolizeMemory(MemoryAccess(ctx_rbp + off, 8), f"v{rname}")
ctx.symbolizeMemory(MemoryAccess(ctx_rbp + vsp_off, 8), "VSP")
for d in range(-0x10, 0x30, 8):
    ctx.symbolizeMemory(MemoryAccess(vsp_pre + d, 8), f"vSTK_{d:+x}")
for foff, fsz, _ in handler["frame_reads"]:
    ctx.symbolizeMemory(MemoryAccess(frame_rsp + foff, fsz), f"FRAME_0x{foff:x}")
```

3. **AST collapse**：执行完 handler 的原生指令后，对每个被修改的 `vReg`、`VSP`、虚拟栈槽、`run_auth` 栈帧地址做 `ctx.simplify(ast, solver=True)`。死垃圾、寄存器搬运、MBA 恒等式消失，得到每 handler 规范化 VM-IL 方程。

若没有 Triton，可按同样原则自写：具体执行每个 handler 建立符号映射，再对目标槽表达式做代数化简。

### 4.2 提升结果：`TIGER64 (Red)` OEP（Macro #9，`0x1406C975E`）

21 个唯一 handler、89 次执行、22,169 条原生指令；代表结果：

| Handler VA | Execs | 平均原生 insn | 主微操作 | 化简结果 |
|---|---:|---:|---|---|
| `0x140039DAC` | 20 | 280.9 | `VM_PUSH_REG` | `VSP=(VSP-8)&u64; *VSP=vREG` |
| `0x14003F017` | 18 | 204.2 | `VM_POP_REG` | `vREG=*VSP; VSP=(VSP+8)&u64` |
| `0x140040656` | 14 | 213.4 | `VM_POP_REG` clone | 同上 |
| `0x1400668F4` | 13 | 263.5 | `VM_PUSH_REG` clone | 同上 |
| `0x140038029` | 1 | 372.0 | `VM_SUB_VSP` | `VSP=(VSP-0x28)&u64` + 精确 RFLAGS 合成 |
| `0x14005B231` | 1 | 1,358.0 | `VM_EXIT_CALL` | 原生 `call 0x140002504`（`__security_init_cookie`，ret `0x1406C62AC`） |
| `0x140070FAA` | 1 | 350.0 | `VM_ADD_VSP` | `VSP=(VSP+0x28)&u64` |
| `0x14004DC95` | 1 | 285.0 | `VM_EXIT_TO_NATIVE` | 尾跳 `0x140002134`（`__scrt_common_main_seh`） |

去掉入口/出口 spill 后，整条 `22,169` 条指令（~5,542x 膨胀）折叠为 4 条原生指令（18 B，与原 MSVC `mainCRTStartup` 相同）：

```asm
0x1400022B0: sub  rsp, 0x28        ; H[21] 0x140038029
0x1400022B4: call 0x140002504      ; H[44] __security_init_cookie
0x1400022B9: add  rsp, 0x28        ; H[65] 0x140070FAA
0x1400022BD: jmp  0x140002134      ; H[89] __scrt_common_main_seh
```

### 4.3 提升结果：`TIGER64 (White)`（Macro #8，`0x1406F3AAE`）

33 个唯一 handler、268 次间接 dispatch + 1 次 exit = 269 次执行、77,315 条原生指令；代表 handler：

| Handler VA | Execs | 平均 insn | 微操作 | 化简效果 |
|---|---:|---:|---|---|
| `0x1400583E2` | 48 | 156.0 | `VM_POP_REG` | `vREG=*VSP; VSP+=8` |
| `0x140040EFD` / `0x1401A9290` / `0x1402BDF5E` | 48/35/31 | 171–185 | `VM_PUSH_REG`（3 clone） | `VSP-=8; *VSP=vREG` |
| `0x140272C7C` | 17 | 242.4 | `VM_LEA_FRAME` | `vRDX/vRCX = frame+{0x80,0x88,0x30,0xA8}` |
| `0x140251A2B` / `0x140240F6F` / `0x14018ACE0` | 2/6/1 | 214–487 | `VM_STORE_MEM8` | `MEM8[frame+0x80..0x84]="admin"`, `MEM8[frame+0x30..0x33]="1234"` |
| `0x140107D8C` | 2 | 232.0 | `VM_STORE_MEM32` | `MEM32[frame+0x38]=0`（H[48]）后 `=1`（H[249]） |
| `0x140040741` | 2 | 100.0 | `VM_MOVSXD` | `vRAX=sext32(FRAME_0x5c / FRAME_0x60)` |
| `0x140033C36` | 2 | 496.0 | `VM_MOV_IMM` | `vR8=5`（H[103]）, `vR8=4`（H[175]） |
| `0x1401000D9` / `0x1400254DB` | 2/2 | 180–198 | `VM_COND_EXIT` | 虚拟 RFLAGS `Jcc` + 投机 spill |
| `0x14005CFE9` | 2 | 1,275.5 | `VM_EXIT_CALL` | 原生 `call 0x140001000`（`mem_eq`）+ VM 重入 |

VM-IL 序列（省略 push/pop spill 帧）：

```text
[ 23.. 33] MEM8[frame+0x80..0x84] = 0x61,0x64,0x6d,0x69,0x6e   ; "admin"
[ 36.. 45] MEM8[frame+0x30..0x33] = 0x31,0x32,0x33,0x34       ; "1234"
[ 48]      MEM32[frame+0x38]      = 0                          ; auth_ok = 0
[ 51]      vRAX = sext32(FRAME_0x5c)                           ; ulen
[ 75]      VM_COND_EXIT if (ulen != 5) -> 0x140001395
[ 78]      vRAX = sext32(FRAME_0x60)                           ; plen
[102]      VM_COND_EXIT if (plen != 4) -> 0x140001395
[103..108] vR8=5 ; vRDX=frame+0x80 ; vRCX=frame+0x88
[130]      NATIVE_CALL mem_eq(0x140001000) -> vRAX
[174]      VM_COND_EXIT if (vRAX == 0) -> 0x140001395
[175..180] vR8=4 ; vRDX=frame+0x30 ; vRCX=frame+0xA8
[202]      NATIVE_CALL mem_eq(0x140001000) -> vRAX
[246]      VM_COND_EXIT if (vRAX == 0) -> 0x140001395
[249]      MEM32[frame+0x38]      = 1                          ; auth_ok = 1
[270]      VM_EXIT_TO_NATIVE      -> 0x140001395
```

两条被直接证明的事实：
1. 编译求值顺序：两个长度检查（H[51]、H[78]）都在任一 `mem_eq` 之前 → `if (ulen == 5 && plen == 4 && mem_eq(user,exp_u,5) && mem_eq(pass,exp_p,4))`。
2. ANTI 独立：把 5 个 `ANTI-*` 栈槽（`[rsp+0x48..0x58]`）全设 0，仍执行完全相同的 77,315 条指令并置 `auth_ok=1` → 重建可直接 NOP 掉 ANTI。

## 5. FLAT-1 去混淆（Macro #7，`0x1400445AB`）

`FLAT-1`（`0x14000139F..0x1400013D4`，53 B → 1,436 B）不用 VM：指令被无条件 `E9` 打散在 `.themida`，伴随垃圾栈槽分配 + `pop qword ptr [rsp]` 折叠 + 自消 XOR。示例：

```nasm
; 10 条指令实现的 push rdi + 死 XOR 恒等式
0x1404540D4: push 0x79e59ca8
0x1404540D9: push 0x5ffd4b67
0x1404540DE: mov  qword ptr [rsp], rdi
0x1404540E2: pop  qword ptr [rsp]         ; [rsp+8]=rdi, rsp+=8
0x1404540E5: push rdi
0x1404540E6: xor  qword ptr [rsp], 0x7df1123f
0x1404540EE: pop  rdi
0x1404540EF: xor  rdi, 0x7df1123f         ; (rdi^C)^C == rdi
0x1404540F6: mov  qword ptr [rsp], 0
0x1404540FE: jmp  0x1401CF990

; 7 条指令实现的 push rbp
0x1401CF990: sub rsp, 8 ; sub rsp, 8 ; sub rsp, 8
0x1401CF9A5: mov [rsp], rbp
0x1401CF9A9: pop qword ptr [rsp] ; pop qword ptr [rsp]
0x1401CF9AF: jmp 0x140450375
```

在 Triton 符号化 `auth_ok`（`[rsp+0x38]`）与 `hOut`（`[rsp+0x40]`），两条路径（424/438 条指令到 `call write_str`）折叠为：

- `auth_ok == 0`：`RCX=hOut`，`RDX=frame+0x34 ("ERR\n")`，`R8=4`，`call 0x140001070`，返回 `0x1400013D4`。
- `auth_ok == 1`：`RCX=hOut`，`RDX=frame+0x2C ("OK\n")`，`R8=3`，`call 0x140001070`，返回 `0x1400013D4`。

## 6. 验证门禁

- 12 段 `.boot` chunk 大小/目标与 `architecture.md` §2 一致（或换样本后总数与构建日志一致）；
- 每个 VM 的 context 映射经 sentinel 首轮验证 15/15 GPR 槽；
- Red OEP 折叠为 18 B `mainCRTStartup`；White 折叠出完整 `auth_ok` 判定序列；
- FLAT-1 两分支与 `run_auth` 栈帧 `+0x2C/+0x34` 对应；
- 9 个 macro 点全部有原生替换，且全 `.pdata` 339 函数交叉扫描无残留 `.themida` 引用。
