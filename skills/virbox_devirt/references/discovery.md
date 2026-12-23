# 通用化定位：Virbox Protector 目标 Profile 提取

目标：skill 的阶段步骤消费 `target_profile.json`，不消费 `loginvirbox.exe` 的字面地址。`architecture.md` / `unpack-and-lift.md` / `rebuild-and-verify.md` 中的地址、hook 数（99）、函数数（14）、handler 表 `0x1400e4050`、帧大小 `0xc0` 等都是**校准样本回归值**；目标样本必须先用本文件流程重新提取。

## 脚本入口

```bash
python virbox_discover.py <protected.exe> [-o target_profile.json] [--dump flat_snapshot.bin] [--oep 0x100a] [--strict]
```

受保护 PE 上自动提取节角色/零 raw 模式/静态诱饵导入；`--dump` 是 ImageBase 起点的 flat 内存镜像，再提取 `.pdata` 函数、函数范围内的 5B `e9` hook、VM 数据节 qword handler 表、表引用/dispatcher、`lea rsp,[rsp-imm]` 帧大小候选与 `ff 25` thunk 槽。sentinel 上下文偏移、每 hook 的 VIP、API 解析、handler 语义与重建字段留 `not_run`（需下游模拟/提升）。`--strict` 仅在 `status == "ok"` 时返回 0。

## 0. 三层值

| 层 | 例子 | 使用方式 |
|---|---|---|
| 家族常量 | 保护器特征：若干 raw=0 原节 + 巨大 RX/RAM VM 节；VM 为统一 `RSP` 上下文帧 + 字节粒度栈；5 字节 `e9` 混合拼接；dispatcher 形态；导出包装 IAT | 版本/形态 gate 匹配后复用 |
| 样本派生值 | section 范围、OEP、IAT 槽/包装 stub、14 个（或任意 N 个）API、函数表、hook 列表与目标、每个 hook 的 VIP、handler 表基址/项数、上下文帧大小/寄存器偏移、guard 前缀、`.pdata` 边界、新 import 描述符布局 | **必须从目标提取**；缺项 → `NOT_RUN` |
| 校准回归值 | 本文件 §4 的 `loginvirbox.exe` / `loginvirbox_devirt.exe` 数值 | 只用于验证定位器；不能作为目标默认值 |

## 1. 输出模板

```json
{
  "fingerprint": {"family": "virbox-protector", "target": "x64", "confidence": "high|medium"},
  "pe": {"image_base": 0, "size_of_image": 0, "entry_rva": 0, "sections": [{"name": "", "va": 0, "vsize": 0, "raw_ptr": 0, "raw_size": 0, "flags": 0, "role": "original|vm|unpacker|loader_state|reloc"}]},
  "unpacked": {"oep_rva": 0, "method": "emulation|sandbox-snapshot", "original_text_range": [0, 0], "imports": [{"slot_rva": 0, "wrapper_rva": 0, "dll": "", "api": ""}]},
  "vm": {
    "dispatcher_rva": 0, "handler_table_rva": 0, "handler_count": 0,
    "handler_entries": [{"op": 0, "rva": 0, "semantic": "", "length": 0, "sp_delta": 0, "exits": []}],
    "vmenter_builder_rva": 0, "frame_size": 0, "context_reg_offsets": {"RFLAGS": 0, "RAX": 0, "RCX": 0, "RSP_CALLER": 0, "VIP": 0},
    "context_shift_op": {"op": 0, "offset": 0, "count": 0},
    "guard": {"present": true, "op": 0, "bytes_to_skip": 0},
    "registers": {"vip": "rsi", "vsp": "rsp", "handler_index": "rax", "prefetch": "rbx", "table_base": "rdx"}
  },
  "hooks": [{"site_rva": 0, "stub_rva": 0, "vip": 0, "parent_fn": "140001050", "guard": true}],
  "functions": [{"entry_rva": 0, "slot_end_rva": 0, "entry_thunk": "", "role": "", "native_ranges": [], "hook_ids": []}],
  "rebuild": {"new_import_dir_rva": 0, "first_thunk_groups": [{"dll": "", "rva": 0, "count": 0}], "pdata_records": [{"begin": 0, "end": 0, "unwind": 0, "flags": 0}], "strip_sections": []},
  "golden": {"cases": [{"input": "", "stdout": "", "exit_code": 0}]}
}
```

## 2. 指纹与解包

1. 解析 PE：x64、`SizeOfImage`、节表。识别“原节 raw=0”模式：至少 `.text/.rdata/.pdata/.idata` 类似节 `RawSize=0`；再找出巨大 RX append 节（VM handlers/stubs）与巨大 RW 节（bytecode/handler 表）；外层 unpacker 节（raw 非 0、入口所在）。节名可被改，按 raw/vsize/权限 + 入口引用判断。
2. 模拟/沙箱跑到解包完成：从 PE EP 起执行/模拟，监控对原零 raw 节对应内存范围的写；当 RIP 首次进入原 `.text` 范围且该范围已被写入后，该 RIP 即 `unpacked.oep_rva`。不要写死 `0x14000100a`。
3. 环境策略（与地址无关）：
   - 对目标模块导出表中**不存在**的 `GetProcAddress` 请求返回 `NULL`（诱饵探针）；转发导出按真实模块解析；
   - 模拟时钟落在反射试用 DLL 的有效窗口内，或识别 `GetSystemTimeAsFileTime` 调用后的时间比较并给窗口内值；
   - 对 `NtOpenFile/NtCreateSection/NtMapViewOfSection` 打开的磁盘 `ntdll.dll` 提供真实磁盘字节映射（不要给内存中已 hook 的视图）；
   - 反调试查询按正常无调试器应答。
   若目标无反射试用 DLL/不同保护等级，按实际遇到的 API/行为处理，不假设这些分支一定存在。
4. 校验：解包后的原 `.text`/`.rdata`/`.pdata`/`.idata` 内容非零；解析原 `.pdata` 得 `RUNTIME_FUNCTION` 列表（注意 `CHAININFO` 段）；`.idata` 槽位非零且指向包装 stub。

## 3. 定位器清单

| profile 字段 | 通用查找/推导 | 校验 |
|---|---|---|
| `unpacked.imports` | 在原 `.text` 找 6 字节 `FF 25 disp32` thunk（落在 `.idata` 范围）；对每个 `.idata` 槽，从其指向的包装 stub 开始模拟/单步直到 RIP 进入任一已加载系统 DLL；用模块导出表反查 API 名 | 所有槽解析到真实导出；记录模块分组；不保留包装 stub 地址 |
| `hooks[]` | 在原 `.text` 代码范围扫描 5 字节 `E9 rel32`，目标落在保护器 RX VM 节；过滤非入口/死字节（按目标是否为合法 VMENTER stub、是否在函数范围内） | 每个 hook 的 stub 能算出 VIP 并跳到共享 builder；`parent_fn` 由 `.pdata` 范围确定 |
| `hooks[].vip` | 从 hook `site_rva` 模拟进入 stub（给定任意合法调用现场/快照），执行到 `RSI`（或 profile 的 VIP 寄存器）首次落入 bytecode 范围且下一条 RIP 在 dispatcher；记录该指针值为 `vip`。也可静态简化 stub 的 `movabs delta; lea base,[rip]; movsxd; lea reg,[base+reg-const]; xchg [rsp],reg` 链 | 所有 VIP 落在 bytecode 节范围内；该地址首字节是合法 opcode（表内 handler 可执行） |
| `functions[]` | 由 `.pdata` 的 `RUNTIME_FUNCTION`/`CHAININFO` 与入口 thunk 划分函数范围；函数内 hook 集合由地址落在 `[entry, slot_end)`；`native_ranges` = 函数范围内不属于 hook 覆盖的连续原生字节区间（至少包含 hook 之间的残片，例如 `inc rax`） | 所有函数区间不重叠并覆盖被 hook 的原代码；每个 hook 有唯一 parent |
| `vm.dispatcher_rva` | 从 VMENTER stub 的最终跳转目标/共享返回 stub 跟踪到中央分发器；或在 VM 代码节搜索 `movzx r64, byte ptr [vip]`、`mov eax, dword ptr [vip+1]`、间接 `jmp [table + rax*8]` 的形态 | 分发目标落在 handler 表内；多次执行 opcode 索引范围一致 |
| `vm.handler_table_rva`, `handler_count` | 从分发器反汇编求 `lea reg,[rip]; add reg, imm` 或 `movabs` 得到的表基址；表项为 qword 指针，扫描连续指向 VM 代码节的指针数组，遇非代码指针停止 | 表项数 ≥ 实际最大 opcode+1；表内每个非空指针落在 VM 节且可反汇编 |
| `vm.vmenter_builder_rva`, `vm.frame_size` | 从 hook stub 跟踪到共享上下文构造器：识别 `lea rsp,[rsp-imm]`（imm 即 `frame_size` 候选）后的连续寄存器压栈 (`push`/`xchg+lea` 宏) + `pushfq`；也可通过 sentinel 注入确定实际帧边界 | 在 dispatcher 入口用 sentinel 验证：帧大小内能容纳所有 GPR+flags+VIP/return 槽 |
| `vm.context_reg_offsets` | 进入 VM 前给所有非 RSP GPR 装不同 sentinel、设可识别 RFLAGS 位、在栈上放不同 sentinel RIP；运行到 dispatcher 入口后读取上下文帧，按 sentinel 值匹配各槽偏移；`VIP` 槽为指向字节码的指针；`RSP_CALLER` 槽为原调用者 RSP；`RFLAGS` 槽为 sentinel flags | 16 GPR + RFLAGS + VIP + return 槽全部唯一映射；偏移与 frame_size 相容 |
| `vm.context_shift_op` | 在每个入口 hook 的 VIP 处解码前几条字节码：若出现重复 `POP_STK_w` 把上下文整体上移（24×`POP_STK_8 0xc0` 是样本形态），从 handler 语义/执行效果确定 op、offset 与次数；次数 = 帧 qword 数 | 执行后 `RSP+frame_size` 为消费的 VIP 槽、`RSP+frame_size+8` 为调用者 RSP |
| `vm.guard` | 检查函数入口 VIP 的首条 opcode 语义：若 handler 做全局内存/CPUID/堆检查且只在特定状态继续，记录 `op`、从入口到正常路径的字节长度；冷 dump 调试时在 dispatcher 拦截该 opcode 并跳过 | 跳过 `guard.bytes_to_skip` 后能到达正常字节码流；正常解包镜像上与不跳过结果一致 |
| `vm.handler_entries[]` | 对每个 handler 做“参数化探针”：在受控上下文中用不同栈/寄存器宽度输入调用 handler，记录栈指针变化、内存读写、算术/标志效果；再归约成语义类、指令长度（由后续 VIP 增量确定）、`sp_delta`、退出类型 | 每个 handler 语义稳定；所有字节码可解；无未知 handler（未知记 `NOT_RUN`） |
| `hooks` 语义/混合 CFG | 用 `handler_entries` 对每个 hook 的 VIP 字节码做符号栈求值（SP_0 任意固定基准，上下文偏移来自 profile）；`VMEXIT_JMP/COND/CALL` 的边由退出语义 + 栈顶目标得到；原生区间按地址顺序接边 | 99/99（或实测 hook 数）全部可达；每条退出边落到函数内合法地址；无断边 |
| 标志谓词映射 | 从 handler 语义找 `RFLAGS` 槽（使用 profile `context_reg_offsets.RFLAGS`）的读取和常见位提取表达式；记录 CF/ZF/SF（或其他条件）位号与提取/取反序列；对 `JNZ_REL32`/`VMEXIT_COND` 条件求值 | 每个条件分支/条件 exit 可解释为某个谓词；重放结果与原程序一致 |
| `rebuild.pdata_records` | 原 `.pdata` 16 类条目解析（含 CHAININFO）；重建后对每个函数计算新 `[begin,end)`，更新超长函数的 `EndAddress`；`UNWIND_INFO` 保留/按新 prologue 修正 | 所有非叶函数有 `RUNTIME_FUNCTION`；`RtlLookupFunctionEntry` 有效；SEH 可展开 |
| `rebuild.new_import_dir_rva` | 原 `.idata` 保留；在节内/节尾可用空间选新描述符位置；按 API 模块分组生成 descriptor；`FirstThunk` 指向原槽地址；不改原 thunk 字节 | 重建 exe 导入解析到 KERNEL32/bcrypt 等正确模块；无残留指向被删 VM 节的引用 |
| `golden.cases` | 从原程序可交互/命令行接口设计输入覆盖：有效凭据、错误凭据、空输入、边界长度、特殊字符；捕获 stdout 与 rc | 重建 exe 对所有用例一致；若无法运行原程序则 `NOT_RUN` |

## 4. 校准样本回归（仅用于验证定位器）

在 `loginvirbox.exe` / `loginvirbox_devirt.exe` 上定位器应复现（详见 `architecture.md`）：

- 解包 OEP `0x14000100a`；原 `.rdata` 常量 `0x140003000` 起 `"admin"`、salt、digest、字符串；PBKDF2 已知答案 `admin123`；
- 14 个函数（`sub_140001050..sub_140001a80`），99 个 `e9` hook；每个 hook 的 stub/VIP 见 `architecture.md` 表；
- 14 个 IAT 槽 / 14 个 API（KERNEL32 6 + bcrypt 8），包装 stub 位于 `.text@0x6000`；
- dispatcher `0x1400a88b0`，handler 表 `0x1400e4050`（116 项）；统一上下文帧 `0xc0`；`RFLAGS` `+0x38`、`RSP_caller` `+0x98`、`RAX` `+0xb8` 等；
- `op=115` 入口 guard 首字节 `73 01 00`；`op=105/103/114` 退出/调用语义；
- 重建：14 函数 2,375 B / 562 insn（槽总 2,871 B，0 溢出），`.pdata` 16 条（7 个函数需延界 5–98 B），IAT 14 项，最终 13,312 B / 4 节 / `SizeOfImage 0x6000`。

若定位器在样本上对不上：修定位器；其他样本上数值不同不是失败，但各校验门禁必须通过。

## 5. 失败与降级

- 节 raw=0 模式不匹配或无法解包到 OEP：先确认是否为 Virbox 保护（或不同版本）；写 `NOT_RUN` 与已有证据，不套用 `loginvirbox` 偏移。
- 找不到 dispatcher 表：从 VMENTER stub 动态跟踪到第一次 `jmp qword ptr [reg+rax*8]` 并读取计算后的表基址；若使用其他寄存器分配，按运行时寄存器值确定，不假设 `RSI/RSP`。
- 上下文帧非 `0xc0`/寄存器偏移不同：一律用 sentinel 注入重新测量；文档中的 `0xc0`/`+0x38` 仅样本值。
- 混合函数不是 `e9` 钩子形式（如 inline patch）：按目标实际保护粒度扩展 hook 识别；若与原模型不符，标记未覆盖区域并 `NOT_RUN`，不要伪造 99/14 统计。
- 标志位提取不在 `+0x38`：用 profile 的 `RFLAGS` 槽偏移；若 handler 直接读 native flags 寄存器而非槽，重新建谓词映射。
- 重建后 SEH/导入异常：按 profile 的 `.pdata`/IAT 记录回查，不回到样本 `0x5100/0x5000/0x4000` 硬编码。
