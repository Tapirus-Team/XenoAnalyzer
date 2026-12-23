# 通用化定位：Code Virtualizer 目标 Profile 提取

目标：把 skill 从“记住校准样本地址”改成“先对目标二进制探测，再按 profile 执行”。`SKILL.md` / `architecture.md` / `trace-and-lift.md` / `rebuild-and-verify.md` 中所有具体地址、数量、key/salt 都是**校准样本回归值**，仅用于校验定位器；目标样本上必须由本文件流程生成 `target_profile.json`，后续阶段只引用 profile 键。

## 脚本入口

```bash
python cv_discover.py <target.exe> [-o target_profile.json] [--dump flat_snapshot.bin] [--strict]
```

`cv_discover.py` 自动执行 §2/§3 的静态定位：loader 节 64B 头 + Stafford32 tag、32B chunk 描述符、14B LZMA 流帧/props/dict/`probs_size`、10B `E8 loader; E9 vmcode` stub、`.ehx/.pdata` 函数、`.rtdat` Outer/Inner 指针表聚类（VA/RVA）、`lock cmpxchg` 偏移候选与 `.rtreloc` 保留块。样本原 `.text/.rtcod` 为 zero-raw 时需 `--dump`；动态 trace/`/Od` 帧/VIP 写 `not_run`。`--strict` 仅在 `status == "ok"` 时返回 0。

## 0. 三层值

| 层 | 例子 | 使用方式 |
|---|---|---|
| 家族/版本常量 | 节角色命名规则、`.cvc1` 头字段关系（版本 4、64-bit、`SizeOfImage`、`ImageBase`、loader 自身边界）、双 VM 分层、25B CISC/Inner micro-VM 模型 | 版本 gate 通过后可复用；不匹配就 `NOT_RUN` |
| 样本派生值 | section VA/RVA、header RVA、chunk 表、虚化点、两张 handler 表基址/槽数/空槽、pool 页、lock 偏移、VM_CTX 字段偏移、trace 段、栈帧变量偏移、函数槽界、reloc 块 | **必须从目标提取**并写进 profile；缺任何一项就停止，不得用校准值兜底 |
| 校准回归值 | 本文 §5 列出的 `CodeVirtualizerEagleBlack.exe` 数值 | 只用于在样本上运行定位器时自测；不得作为其他样本默认参数 |

硬规则：每个 profile 字段附 `evidence`（PE 文件偏移/RVA、十六进制字节、查找/模拟命令、校验结果）。所有后续操作从 profile 读值；禁止在脚本/步骤里硬编码字面量。

## 1. 输出模板

```json
{
  "fingerprint": {"family": "code-virtualizer", "version": "4.x", "target": "x64", "confidence": "high|medium", "evidence": []},
  "pe": {"image_base": 0, "size_of_image": 0, "entry_rva": 0, "sections": [{"name": "", "va": 0, "vsize": 0, "raw_ptr": 0, "raw_size": 0, "flags": 0, "role": "original|table|vmcode|loader|exception|reloc"}]},
  "loader": {
    "section_rva": 0, "section_size": 0, "header_rva": 0,
    "header": {"seed": 0, "version": 0, "bits": 0, "state_rva": 0, "chunk_count": 0, "chunk_table_rva": 0, "callsite_table_rva": 0, "scratch_rva": 0, "scratch_size": 0, "hdr_tag": 0},
    "lzma": {"stream_prefix_len": 14, "props": 0, "lc": 0, "lp": 0, "pb": 0, "dict_size": 0, "chunks": [{"dst_rva": 0, "unpacked_size": 0, "src_rva": 0, "packed_size": 0}], "probs_size": 0}
  },
  "sites": [{"site_rva": 0, "stub_target_rva": 0, "vm_target_rva": 0, "implies_start_or_func": ""}],
  "vm": {
    "outer": {"table_rva": 0, "slots": 0, "nonnull": 0, "empty_slots": [], "handler_min_rva": 0, "handler_max_rva": 0, "pool_global_rva": 0, "pool_pages": [0], "lock_off": 0, "lock_size": 4},
    "inner": {"table_rva": 0, "slots": 0, "nonnull": 0, "unique_handlers": 0, "empty_slots": [], "handler_min_rva": 0, "handler_max_rva": 0, "pool_global_rva": 0, "pool_pages": [0], "lock_off": 0}
  },
  "trace": {"dispatch_count": 0, "unique_vips": 0, "active_opcodes": [], "loops": [], "diamonds": [], "segments": [{"id": 0, "entry_vip": 0, "snapshot": "snap_00.bin"}]},
  "frame": {"base_rsp": 0, "size": 0, "vars": [{"off": 0, "size": 0, "role": "", "evidence": ""}]},
  "functions": [{"entry_rva": 0, "slot_end_rva": 0, "vip_stub": 0, "vip_real": 0, "role": ""}],
  "rebuild": {"reloc_blocks_keep": [], "unwind_slot_rva": 0, "start_bytes": "", "strip_sections": []},
  "golden": {"command": "", "stdout_sha256": "", "exit_code": 0, "input_outputs": []}
}
```

## 2. 指纹（先确认家族/版本）

1. 解析 PE：x64、`ImageBase`、`SizeOfImage`、节表、入口、数据目录 `#3/#4`。
2. 节表角色判定：正常 MSVC 节（原始代码/只读/数据/`.pdata`/资源）+ Code Virtualizer 5 类附加节：
   - 2 个巨大节：一个 raw=0 的 RX VM 代码节、一个 RW 表/上下文节；
   - 1 个 loader 节（RX，raw 非 0，内含 64B 头候选与压缩流）；
   - 2 个替换 `EXCEPTION`/`BASERELOC` 的小节。
   若节名被改，按“数据目录指向的小节 + raw/vsize 形态 + loader 节内嵌头”判定，不依赖名字字面量。
3. 在 loader 节内搜索 64B 头候选：某对齐结构满足 `+0x04 == 4`（版本）、`+0x06 == 0x40`（64-bit）、`+0x0C == PE.SizeOfImage`、`+0x10 == PE.ImageBase`、loader 边界字段等于本节 `(RVA, VSize)`、chunk 数在 `1..64`、两个表指针落在自身/loader 范围内。候选唯一后按代码对 `+0x3C` 的校验（引用该头的 Stafford32/mix 函数）推导/验证 tag 常量，不照抄 `0x4B33FA12`。
4. 版本/模式不匹配或找不到头候选 → 记录假设并 `NOT_RUN`；不要回退到校准地址。

## 3. 定位器清单（字段 ← 不变量/查找方法 → 校验）

| profile 字段 | 通用查找/推导 | 通过条件 |
|---|---|---|
| `sites[]` | 在原代码节扫描 10 字节 stub：`E8 rel32` 目标落在 loader 节，紧接 `E9 rel32` 目标落在 raw=0 的 VM 代码节。不限函数数量 | 每个 stub 两个目标可解码且在对应节内；映射到函数/入口 thunk |
| `loader.header` | 见 §2.3；字段语义通过读取引用该结构 `+off` 的代码/模拟首次 `sub_140516000` 调用交叉确认 | 边界/chunk 目标不重叠、tag 校验通过、`NtProtectVirtualMemory` 等常量关系符合 |
| `loader.lzma` | 按 `chunk_table_rva` 读 32B 描述符直到 `chunk_count`；流前缀逐字节验证（版本字节 + 5B props + 8B unpacked_size），从 `sub_140518814`/`LzmaDec` 参数取 `lc/lp/pb/dict/probs_size` | 每个 chunk 的 `dst/size` 与 `.rtcod` 范围一致；解压后输出长度等于 `unpacked_size`（可用被动快照或 Unicorn 复核） |
| `vm` 两张表 | 在 RW 表节扫描连续 qword 指针且目标都落在 VM 代码节；做最大连续段聚类，得到两个表段；槽数=段长，空槽= NULL/无效项。较大的 handler 集合为 Inner，较小为 Outer（或按入口 gate 引用判定） | 每个非空槽指向 VM 代码节；Outer 每个 handler 经 Inner 执行可动态验证；`table_rva` 位于表节 |
| `vm` pool 页与锁 | 在表节扫描 qword 指向对齐 4KB 页簇（每簇 32 页左右），且该页簇内/入口 gate 代码出现 `lock cmpxchg dword ptr [reg+disp], reg`；`disp` 即 `lock_off`，页簇即 pool 页；pool 全局 = 该 qword 的 VA | 每页大小 0x1000、页数可枚举；gate 中 `lea rbp,[...]` 步长 `0x1000`；退出代码对同 `disp` 做 `lock sub`/清零 |
| `vm` 上下文字段 | 对 Inner/Outer 池页做 sentinel/taint：进入 handler 前给 context 页写入唯一标记，记录读写偏移；或用 handler 反汇编的栈/上下文访问归约（`inner_VIP`、rolling key、cache way、表指针等） | 关键字段能被两个独立 handler 一致引用；字节码指针落在 VM 代码节且单调 |
| `functions[]` / wrapper/real VIP | 从 `sites[]` 的 `vm_target_rva` 开始 Unicorn 模拟（快照或最小上下文）：停在首次 `jmp reg`/表分发，记录上下文里的 VIP 字段；再静态跟随 CRC wrapper 的 exit target 链到真实 stub，重复模拟得到 `vip_real` | 所有解密出的 VIP 落在 VM 字节码范围；后续解码得到合法 handler；`slot_end_rva` 来自 `.pdata`/下一个函数边界 |
| `functions[].slot_end_rva` | 原 `.pdata` 的 `RUNTIME_FUNCTION`（含 CHAININFO 分段）或相邻函数入口；对 `start` 用 PE 入口/`.text` 首函数边界 | 所有原函数槽覆盖无重叠；重建代码必须落在槽内 |
| `trace` | 把表节可写 handler 指针替换为日志 stub（stub 大小自定，只要求保存全部现场并把 `op/regs/VIP` 写环形缓冲）；调用 `sites[]` 对应函数入口或 `vm_target_rva`（不改代码字节） | trace 成功返回；记录 dispatch 次数/唯一 VIP 集/活跃 opcode 集；由 VIP 边集合自动识别循环（回边）和菱形（双后继） |
| `frame` | 由目标函数编译形态（`sub rsp,imm`、大量 `[rsp+disp]` 读写）与 12 段快照重放收集实际访问的栈偏移；帧基址 `base_rsp` 取函数入口 RSP，大小取 prologue `sub rsp,imm` 对齐；变量语义由重放值/常量/调用参数匹配确认 | 所有栈访问落在 `[base_rsp, base_rsp+size)`；读取的栈偏移集合稳定可复现 |
| `trace.segments[]` | 按 VIP 边图找 12 个左右非重复简单段（每段一个入口 VIP/前驱计数=1），在原生 trace 时刻抓 `(GPRs,RFLAGS,ctx_outer,ctx_inner,stack)` | 每段重放后能执行到其出口且无未定义访问；重复段可合并 |
| 未访问分支/强制翻转 | 在 trace 中找单边条件分支（有 fall-through/目标一侧从未走）；从分支前快照克隆，按分支语义把条件结果翻转（优先改该分支比较后的标志/条件临时量，而不是硬编码某个标志位） | 重放成功进入未访问后继并到达汇合点；`merge_vip` 由 CFG 后继集计算 |
| 重放修正参数 | 对 CISC store op：检查写入前的读序列，去掉对同一栈槽的连续 dummy 读（数量由实际 trace 检测，不固定 2）；`if` 停止条件设为目标后继集合/`vip >= merge_vip` | 剥离后 def-use 链闭合；每段停止在预期出口 |
| Outer opcode 语义 | 对每个活跃 opcode 做 concrete probe（构造/截获一次真实字节码包并记录寄存器/VIP/栈变化）或按 handler 反汇编切片（后向活跃度）；字段排列/长度由 `VIP` 差与读写字段推导 | 同一 opcode 在多段 trace 中语义一致；`vip_delta` 和字节码长度稳定 |
| `vm.*.lock_off` / gate | 反汇编入口 gate：找 `lock cmpxchg [reg+disp], reg` 与 `add reg, 0x1000` 页步进；退出路径对 `[reg+disp]` 清零/sub | 锁页在 pool 页内；并发页计数与页数一致 |
| `rebuild.*` | 槽界来自函数表；`UNWIND_INFO` 由恢复函数的序言动态生成（栈分配/保存寄存器必须覆盖真实 prologue）；`.rtreloc` 保留“PageRVA 不落在被删保护节内”的块；`start` 恢复目标由模拟 `vm_target` 离开 VM 区域后命中的原生目标唯一确定 | 重建 PE 通过 PE 加载、`RtlLookupFunctionEntry`、ASLR；全 `.text` 无残留跳入被删节 |

## 4. 校准样本回归（仅用于验证定位器）

在 `CodeVirtualizerEagleBlack.exe` 上运行上述定位器，应得到（与 `architecture.md` 一致）：

- loader 头 `0x14051B000`，seed `0x2DD8E059`，tag `0x4B33FA12`，4 chunk，scratch `0x3F80`；
- `sites`: `0x1030 -> 0x1404ADED0`、`0x2CF0 -> 0x1404ADE60`；
- Outer 表 `0x14000E000`，146 槽 / 144 非空 / 空槽 `0x26,0x27`；Inner 表 `0x14000E490`，787 槽 / 774 唯一 / 13 空槽；pool 页 `0x140010000..0x14002F000`、`0x140031000..0x140050000`；
- trace：25,756 dispatch / 2,859 唯一 VIP / 28 活跃 opcode / 3 循环 / 7 菱形；12 段；288 原子操作（261 循环解 + 7 结构 + 13 单次 + 7 谓词）；
- `rebuild`: `start` 18 B、`sub_140001030` `0x416` B；`.rtreloc` 保留块 0（PageRVA `0x4000`）；重建 `19,456` B / 6 节；
- golden：10 输入 / 15 分支表。

若定位器在样本上不能复现这些值：修定位器，不要改文档去硬编码；在其他样本上输出不同值不是失败，只要校验门禁通过。

## 5. 失败与降级

- 头候选不唯一 / tag 校验无法推导：先确认是否 4.x x64；写 `NOT_RUN` 并保留候选证据，不猜字段偏移。
- 表聚类失败（指针跨界/混淆）：改用动态执行入口 gate + 单步 `jmp reg` 记录 `R11+idx*4` 访问，反推表基址与槽数。
- 目标不是 `/Od` 编译：Cut #2 不成立，改用通用逐指令/virtual stack 符号提升；不要假设 `[rsp+disp]` 明文。
- 快照拿不到（不阻塞 stdin）：改在 OEP/解包完成点做快照，或用 Unicorn 按 loader 语义解 4 chunk；校验 `state == 2` 与 `.rtcod` 页内容非零。
