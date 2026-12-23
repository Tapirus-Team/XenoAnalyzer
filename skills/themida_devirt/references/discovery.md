# 通用化定位：Themida 3.2.x 目标 Profile 提取

目标：所有后续阶段消费 `target_profile.json`，不消费 `app_x64_protected.exe` 的字面地址。`architecture.md` / `unpack-and-lift.md` / `rebuild-and-verify.md` 中的地址、chunk 数（12）、VM kind、context 偏移、`VM_COND_EXIT` 地址/选择子、IAT 槽（76）等都是**校准样本回归值**；目标样本必须先用本文件流程重新提取。

## 脚本入口

```bash
python themida_discover.py <protected.exe> [-o target_profile.json] [--boot-out flat_image.bin] [--dump runtime_snapshot.bin] [--strict]
```

脚本定位 `.boot` 与零 raw 保护节，用 Unicorn 离线模拟 `.boot` aPLib 12 段 driver（`call rax`/`add rdi,rax` 模式），捕获每个 chunk、SecureEngine EP 与总解压；在解包内存上扫描指向 `E9 rel32` trampoline 的 handler 偏移表候选（`vm_handler_tables`，多表不猜角色）。`--dump` 时读取运行时 `.pdata` 与跳入保护节的 macro 站点。多 VM context 偏移、条件 exit、提升/重建与 golden 保持 `not_run`；`--strict` 仅在 `status == "ok"` 时返回 0。

## 0. 三层值

| 层 | 例子 | 使用方式 |
|---|---|---|
| 家族/版本常量 | `.themida` 型零 raw 大节 + `.boot` aPLib 启动壳；多 VM（TIGER64）分配；随机化 `VM_CONTEXT`；linked-list rolling-key 字节码；unpaired/paired macro 类型；VM 退出/条件分支模型 | 版本/形态 gate 匹配后用 |
| 样本派生值 | `.boot` chunk 数/边界/SecureEngine EP、快照范围与函数表、macro 站点、每个 macro 的 VM 引擎/ctx 基址、每个 VM 的 context 字段偏移、handler 表基址/项数、字节码池/rolling key 公式、条件 exit handler/header 布局/选择子表、IAT/`.data` 布局/宏补丁字节 | **必须从目标提取**；缺项停止并 `NOT_RUN` |
| 校准回归值 | 本文 §4 的 `app_x64_protected.exe` / `app_x64_devirt.exe` 数值 | 仅验证定位器；不得默认套用 |

## 1. 输出模板

```json
{
  "fingerprint": {"family": "themida", "version": "3.2.x", "target": "x64", "confidence": "high|medium"},
  "pe_protected": {"image_base": 0, "size_of_image": 0, "entry_rva": 0, "sections": [{"name": "", "va": 0, "vsize": 0, "raw_ptr": 0, "raw_size": 0, "flags": 0, "role": "original|themida|boot"}]},
  "boot": {"ep_rva": 0, "depacker_range": [0, 0], "driver_range": [0, 0], "chunk_count": 0, "chunks": [{"src_rva": 0, "packed_size": 0, "dst_rva": 0, "unpacked_size": 0}], "secure_engine_ep_rva": 0, "total_unpacked": 0},
  "snapshot": {"pid": 0, "base": 0, "size": 0, "method": "blocked-read|dll", "original_text": [0, 0], "pdata": {"rva": 0, "count": 0}, "functions": [{"entry_rva": 0, "end_rva": 0, "role": "", "kind": "native|macro_vm|macro_flat|anti|strdec"}]},
  "macros": [{"id": "", "range": [0, 0], "kind": "anti|strdec|flattened|tiger64|thunk", "entry_target_chain": [], "vm": "red|white|lightning|none", "ctx_base_rva": 0}],
  "vms": {"white": {"ctx_base_rva": 0, "ctx_size": 0, "fields": {"VIP": 0, "VSP": 0, "vRFLAGS": 0, "handler_table_base": 0, "next_handler_va": 0, "rolling_bytecode_key": 0, "rolling_handler_key": 0, "image_base": 0, "lock_refcount": 0, "cond_exit_flag": 0}, "reg_map": {"RAX": 0}, "handler_table": {"base_rva": 0, "entries": 0}, "bytecode_pools": [], "cond_exit": {"handler_rva": 0, "header": {"target_rva": 0, "ret_slot": 0, "vflags_off": 0, "jcc_sel": 0}, "jcc_decode": {}}}, "red": {}, "lightning": {}},
  "frame": {"run_auth_frame_size": 0, "frame_base_rsp": 0, "vars": [{"off": 0, "size": 0, "role": ""}]},
  "rebuild": {"iat": {"rva": 0, "slots": 0, "modules": [{"dll": "", "count": 0}], "exitprocess_hook_slot": 0, "forwarded_remap": []}, "data_layout": {"cookie_off": 0, "cookie_default": 0, "cookie_complement_off": 0, "static_data_range": [0, 0], "runtime_bss_range": [0, 0]}, "macro_patches": [{"range": [0, 0], "kind": "", "bytes": ""}], "strip_sections": [], "new_idata": {"rva": 0, "first_thunk": 0}},
  "golden": {"cases": [{"input": "", "stdout": "", "exit_code": 0}]}
}
```

## 2. 指纹与 `.boot` 解包

1. PE 解析：x64；识别“极大零 raw `.themida` 节 + `.boot`/启动壳节（raw 巨大、含 EP）”；若节名改，用 `raw_size==0` + VSize 巨大 + EP 所在可执行节判定。
2. 在 EP 处确认 aPLib 解包 shell：典型 aPLib 位流形态（`mov dl,0x80`；`add dl,dl`/`shl` + 借位重载；`LWM` 初值 2；literal/match 拷贝循环）与多 chunk driver（读首字节计数、循环调用 depack）。不依赖 EP 地址固定值。
3. Unicorn/任意 x64 仿真从 EP 运行：
   - 在 `.boot`/启动壳范围内拦截每次间接调用（`call reg`/`call [mem]`）；若某次调用返回后目标指针大幅前进且写入 `.themida` 零 raw 区域，记录 `(src_before, dst_before, out_len)` 和写入范围；用内存写 hook 限定 `.themida` 区域，自动得到 chunk 边界。
   - 继续直到 RIP 首次进入 `.themida`（或 `call` 目标落在 `.themida` 内且 `[target]` 非零）→ 记录 `secure_engine_ep_rva`；验证解压写入总字节数、chunk 数、每个 chunk 的输出大小。
   - 若目标不使用 aPLib/一次性解压，按同样“写入零 raw 节区间 / 首次进入 `.themida`”原则记录实际解包事件，不强行套 12 chunk 模型。

## 3. 被动快照与宏/VM 定位

| profile 字段 | 通用查找/推导 | 校验 |
|---|---|---|
| `snapshot` | 以 `stdin=PIPE` 启动保护 exe（或按其真实交互接口）；等待进程阻塞在输入系统调用（可通过线程等待状态/`ReadFile` 返回前的栈回溯或 CPU 静止检测；不写死 500 ms）。用 `OpenProcess(PROCESS_VM_READ|QUERY_INFORMATION)` 按 PE `SizeOfImage` 全量读 0x140000000..base+size；再喂 dummy 输入正常退出 | 读到的原始 `.text` 等节非零；熵相对磁盘显著下降；解析出的函数数与地址合理 |
| `snapshot.functions` | 从解包后的 `.pdata`（用 PE 数据目录/原节名定位，注意保护器可能覆盖/隐藏目录）读 `RUNTIME_FUNCTION`；结合反汇编区分 native 函数、跳入保护区的 macro（`macro_vm`/`macro_flat`）、小 thunk；`macro_vm` 的入口跳/调用链进入 `.themida` | 所有用户逻辑地址被覆盖；`main`/CRT 入口可由入口链与调用图确定 |
| `macros[].kind` | 对每个跳入保护区的站点：在 Unicorn 中执行入口 trampoline 若干步，记录是否出现稳定 `RBP=ctx` 的间接 handler 分发（VM 宏）或只有原生 `E9` 跳转/栈操作（flattened 宏）；anti 块由行为/位置/大小或保护器元数据识别，但**不依赖固定编号** | 分类后的 macro 范围不重叠；每类有执行证据 |
| `macros[].vm` | 对各 macro 入口模拟，记录出现间接分发时的 `RBP` 值；按相等 `RBP` 聚类 → 每个 VM 的 `ctx_base_rva`；没有稳定 `RBP` 且运行在 `.themida` 原生跳板 → flattened | 同一 VM 的多个 macro 共享 `ctx_base`；不同 VM 的 `ctx_base` 不同 |
| `vms.*.fields` | **sentinel 注入**：在宏入口前把 15+ 个互不相同的 64-bit 值装入所有非 RSP GPR，且设置可识别的 `RFLAGS`；模拟到 VM 首次 dispatch 前，hook `[RBP, RBP + window)` 的 8 字节写。首轮按 sentinel 值映射原生 GPR；再按访问频次/地址来源/单调性推导：`VIP`（指向字节码池、单调前进）、`VSP`（被用作地址基）、`handler_table_base`（指向连续表）、`image_base`（等于模块基址）、`vRFLAGS`（被条件 handler 读）、`rolling_*`（读写频繁且逐 handler 变化）、`lock_refcount`（lock inc/dec）、`cond_exit_flag`、`next_handler_va` | 15/15 GPR 槽唯一；字段偏移在多个 handler trace 中一致；重定位后的 RVA 与快照一致 |
| `vms.*.handler_table` | 从 `handler_table_base` 读连续表项：表项为指向 `.themida` 的代码地址或需加 `.themida` 基址的 RVA；直到条目失效/越界/重复模式停止；若入口初始化循环扫描该表，可用其循环次数校验 | 每个非空项可反汇编为 handler；条目数/唯一 handler 数统计落 profile；在 dispatch 处观察到的 handler index 不越界 |
| 字节码池 / linked-list | 从 macro trace 采集所有 `VIP` 值范围（落在 `.themida`/独立节的字节码池）；对每条被观察字节码包解析 handler 的 VIP 推进（`VIP += delta` 位置由具体执行/切片推导）；包结构（字段宽度/顺序）由每个 handler 的读字节模式恢复 | 所有 trace 中的下一 VIP 落在池内；连续重放无未定义字节 |
| `rolling key` / modifier 公式 | 对每个 handler 做具体+符号切片（或探针执行）：保持字节码字节具体，符号化 `rolling_*`/`key_modifier` 与相关临时量，执行后化简出新的 key 更新与操作数解密式；记录公式与字段偏移，不照抄样本常数 | 用该公式在 trace 上离线重放，得到与真实执行一致的 vreg 偏移/操作数；多段字节码验证通过 |
| `vms.*.cond_exit` | 找 VM 内“唯一条件分支”handler：在运行多输入/多路径 trace 时，观察某 handler 读取 `vRFLAGS` 槽 + 选择子字节，并按结果把 `image_base + u32` 写入退出栈 `ret_slot`、释放 lock、恢复寄存器后 `ret`；记录 handler VA、header 字段偏移（`target_rva`/`ret_slot`/`vflags_off`/`jcc_sel`）和 `jcc_sel → 条件` 映射（从 handler 内条件解码表/分支反推，或对 flag 值做探针） | 构造/跟踪覆盖至少两个条件结果：一个续跑 VM、一个退出到原生；header 字段与行为一致 |
| `frame` / `Jcc` 语义 | 从 macro 跳转/调用与原生残片间的栈偏移推导 `run_auth` 等用户函数的栈帧：对比反汇编（`sub rsp,imm`、`[rsp+disp]` 读写）与重放/VM-IL 中 `FRAME_0x...` 的访问；不写死 `+0x24/+0x30` | 所有变量偏移被至少一次读写证据覆盖；与 `.pdata`/调用约定一致 |

## 4. 提升与重建的通用化规则

- **逐 handler concolic 切片**：切片边界自动定为“相邻 `jmp reg` 且 `RBP == ctx_base`”；符号化集合 = profile 中该 VM 的 `reg_map` + `VSP` + 虚拟栈槽 + 被访问的 `FRAME` 槽；字节码/rolling key/表读保持具体。`simplify` 后得 VM-IL。目标若使用不同寄存器映射，按 profile 填。
- **FLAT/扁平化宏**：自动检测为“无稳定 ctx 的原生跳板链”；对其做符号执行/切片时符号化其读取的用户栈帧（由数据流发现，不硬编码 `auth_ok/hOut` 偏移）；若控制流折叠失败，保留逐块结果并报告。
- **ANTI/STR-DEC**：不假定其输出语义；对每个反调试/反虚拟机块做依赖检查（把其输出槽在符号/重放中置任意值，观察是否影响应用程序输出）；独立则可 NOP；不独立则按真实语义在重建中原生实现或保留等效检查。字符串解密若已在运行时快照前完成，可从快照读明文；若未完成，保留原解密逻辑或等价实现。
- **IAT 恢复**：在原 `.text` 扫描 RIP-relative `FF 15`/`FF 25`指向 `.rdata`/IAT 范围；用进程模块导出表解析每个槽的 VA → `(dll, api)`；对转发导出递归解析；对指向保护器 stub 的槽，反汇编其 wrapper/调用点并可通过受控调用/行为探针确定真实 API（如 `ExitProcess` 的 `__declspec(noreturn)` 尾部 `int3` + 调用者语义）；不能确认的槽记为 `unresolved`，不得伪造名称。
- **`.data` 清理**：通过差分（解包后 OEP 时刻 vs CRT 初始化完成/阻塞输入时刻的快照）识别被 CRT 写脏的运行时 `.bss`；保留静态只读初始化区；用 `__security_cookie` 的默认常数/初始化模式（函数 prologue 的 `mov rax, cookie; xor rax, rsp` 引用）定位 cookie 与补码并重置；不硬编码 `+0x1020`/`+0x13A0`。
- **宏补丁**：按 lifting 结果生成原生代码；槽大小由原函数/`.pdata` 边界决定；若新代码超出原槽，按 `.pdata` 扩展并校验不重叠；更新 `.pdata`/入口点/校验和；删除保护器节（原 raw=0 的大节 + 启动壳节）。
- **最终验证**：用程序输入接口生成覆盖有效/无效/边界/空输入等多组用例（不只样本的 5 组）；PE 审计：无保护器节、导入完整、`.pdata` 可查、校验和有效、无 RWX、所有对保护区的引用清零。

## 5. 校准样本回归（仅用于验证定位器）

在 `app_x64_protected.exe` / `app_x64_devirt.exe` 上，定位器应复现（详见 `architecture.md`）：

- `.boot` EP `0x1406F6058`、SecureEngine EP `0x140320FCC`；12 个 chunk 总解压 `7,168,000 B`、压缩 `4,152,814 B`（57.94%）；`.themida` 基址 `0x140020000`；
- 快照：PE 范围 `0x140000000..0x140AED000`（11,456,512 B）；`.pdata` `0x14001C000` / 339 条；5 个用户函数与 `run_auth` 栈帧偏移；`admin`/`1234` 验证；
- macro：ANTI-1..5、`STR-DEC`、`FLAT-1`、White #8（ctx `0x1402DFFA2`）、Red #9（ctx `0x140033C48`）；White handler 表 `0x140435C29` 1,158 项；`VM_COND_EXIT` `0x1401000D9` @ `0x1406ED5EF`（`jcc_sel=0x50`、`vflags_off=0x174`、`ret_slot=0x80`）；
- 提升：Red OEP 21 handler / 89 执行 / 22,169 insn → 18 B；White 33 handler / 269 执行 / 77,315 insn；
- 重建：IAT `0x140010000..0x140010258` 76 项单 `kernel32` descriptor；`ExitProcess` 槽 `0x140010130`；`.data` `0x14001A000..0x14001BB50`（`+0x00` cookie、`+0x40` 补码、静态区 `+0x48..0xAA8`、脏 bss `+0x1020..`）；7 节 / EP `0x22B0` / `SizeOfImage 0x20000`；5 组用例 5/5。

若定位器在样本上对不上：修定位器；其他样本输出不同不是失败，但所有门禁必须通过。

## 6. 失败与降级

- `.boot` 不是 aPLib（例如直接 VM stub 或不同版本）：按“解压写零 raw 区 + 首次进入 `.themida`”检测实际解包边界，记录方法；没有先验构建日志时 chunk 数由写区间统计得出，不硬套 12。
- 找不到 `gs:[0x30]` 或 TEB 结构不同：按入口反汇编找实际 TEB/PEB 偏移并搭合成环境；不能直接跳过、也不能硬编码。
- VM_CONTEXT 偏移恢复失败：扩大扫描窗（按首次访问页/地址跨度）、增加 sentinel 位数/多次运行区分；仍失败则 `NOT_RUN`，不要套用样本偏移。
- 找不到 `VM_COND_EXIT`：用多输入/多路径 trace 找分支分歧点，检查退出栈改写与 lock 释放；若该 VM 支持 VM 内 Jcc（不同版本），按实际分支语义记录。
- FLAT 块符号折叠失败：保留 native 块结构、按块输出操作数/跳转证据；不要凭猜测重写。
- IAT/`.data` 修复后运行崩溃：先在重建进程定位 fault（例如 `WaitForDebugEvent`），对照 profile/差分修复；无法解决的项写 `NOT_RUN`，不伪装 5/5。
