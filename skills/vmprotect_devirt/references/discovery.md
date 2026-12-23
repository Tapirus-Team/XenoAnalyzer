# 通用化定位：VMProtect 3.x 目标 Profile 提取

目标：把 skill 从“记住 3.12 crackme 的地址”改成“先对目标二进制探测，再按 profile 执行”。`SKILL.md`、`architecture.md` 等文件中的地址、salt、opcode、数量都是**校准样本回归值**；目标样本必须先生成 `target_profile.json`，后续阶段只读 profile 键。

## 脚本入口

```bash
python vmp_discover.py <target.exe> [-o target_profile.json] [--dump flat_snapshot.bin] [--strict]
```

`vmp_discover.py` 实现本文件 §2/§3 的静态定位器：256 槽相对 handler 表（RIP-relative LEA 引用校验）、VM_ENTER/DISPATCH、VIP 解密参数、wrapper VIP/函数入口（排除 SSE2 island 内 `push imm; call`）、`.vmpctx` 自 XOR core、12B CRC 描述符表自动找 key 并逐条校验、4 个 salted CRC handler（Capstone 可达性）、导入 stub 模板与高熵 zone。依赖运行时 trace/lifting 的字段写入 `not_run`，`--strict` 仅在 `status == "ok"` 时返回 0。无 Capstone 时 CRC handler 列表留空并写 `not_run`。

## 0. 三层值

| 层 | 例子 | 使用方式 |
|---|---|---|
| 家族/版本常量 | `VM_ENTER`/`DISPATCH` 语义结构、18 槽原生帧、handler 表 `int32` 相对偏移、`VM_CRC32`/`VM_CALL_NATIVE`/`VM_EXIT` 语义类、VIP 解密链形状 | 版本/形状匹配后复用；变体（3.10/3.12/其他）先做版本 gate |
| 样本派生值 | 各节 VA/大小、packer EP、packer/App VM 的 `VM_ENTER`/`DISPATCH`/handler 表基址、各函数 wrapper/real VIP、CRC 表基址/key/条数/salt/表 VA、`VMP_CORE` 全局/大小/偏移/magic、import stub 数量/模板、函数槽界 | **必须从目标提取**；缺项停止并写 `NOT_RUN` |
| 校准回归值 | 本文件 §4 列出的 3.12 `crackme` 值 | 只做定位器自测，不能当目标默认值 |

每个字段写入 profile 时附 `evidence`（RVA/文件偏移、字节、模拟/查找命令、校验结果）。后续步骤禁止使用硬编码字面量；缺失字段不得回退到 `architecture.md` 的样本值。

## 1. 输出模板

```json
{
  "fingerprint": {"family": "vmprotect", "version": "3.12|3.x|unknown", "target": "x64", "confidence": "high|medium"},
  "pe": {"image_base": 0, "size_of_image": 0, "entry_rva": 0, "sections": [{"name": "", "va": 0, "vsize": 0, "raw_ptr": 0, "raw_size": 0, "flags": 0, "role": "packer|packed_blob|app_vm|text|data"}]},
  "packer": {
    "entry_rva": 0, "zones": [{"kind": "", "va": 0, "size": 0, "entropy": 0}],
    "vm": {"enter_rva": 0, "dispatch_rva": 0, "handler_table_rva": 0, "handler_slots": 256},
    "vip0": 0, "vip_decrypt": {"sub_const": 0, "bswap": true, "dec": true, "base": 0}
  },
  "dump": {"oep_rva": 0, "text_rx_after_rw_rva": 0, "vmp_core": {"global_ptr_rva": 0, "core_rva": 0, "core_size": 0, "startupinfo_off": 0, "startupinfo_size": 0, "self_xor": [{"offset": 0, "magic": 0, "variant": ""}]}},
  "app_vm": {
    "enter_rva": 0, "dispatch_rva": 0, "handler_table_rva": 0, "handler_slots": 0, "handler_variants": 0, "dispatch_regs": {"vip": "", "vsp": "", "vregs": "", "table": ""},
    "frame": {"native_slots": 18, "vregs_base_delta": -512, "vregs_align_mask": 15, "vip_key_off": 0, "ret_slot_off": 0},
    "functions": [{"entry_rva": 0, "slot_end_rva": 0, "wrapper_vip": 0, "real_stub_rva": 0, "real_vip": 0, "role": ""}]
  },
  "integrity": {
    "crc_handlers": [{"opcode": 0, "handler_rva": 0, "table_rva": 0, "salt": 0}],
    "crc_table": {"rva": 0, "count": 0, "populated": 0, "xor_key": 0, "crc_variant": {"poly": 0, "init": 0, "xor_out": 0}},
    "regions_covered": [{"section": "", "chunks": 0, "bytes": 0}],
    "anti_bp": {"exit_rva": 0, "byte_checks": []}
  },
  "imports": {"sites": [{"site_rva": 0, "type": 1, "stub_rva": 0, "iat_slot": 0, "api": ""}], "total": 0, "unique_apis": 0},
  "rebuild": {"new_sections": [{"name": "", "rva": 0, "vsize": 0, "raw_size": 0, "flags": 0}], "stripped_sections": [], "zero_wipe_ranges": [], "pe_dirs": {}},
  "golden": {"stdout_sha256": "", "exit_code": 0, "compute_ms": 0, "inputs": []}
}
```

## 2. 指纹与打包层定位

1. 解析 PE；按 128 KiB 窗熵 + 节属性做 zone map：packer 代码/表区（中熵、含相对偏移表）、packer bytecode、密文+压缩 blob（高熵 7.9+）、PE 元数据；节名（`.80R/.oPe/.vmp0/.vmp1` 等）只作提示，不作为唯一依据。
2. 找 packer 入口 VM：从 PE `AddressOfEntryPoint` 起跟踪 `push imm32; call/jmp <vm_enter>` 或 `mov reg,imm; call`；在目标处识别 `VM_ENTER` 形态（保存标志 + 压 18 槽左右原生帧 + 解密入口 imm 为字节码 VIP）并找分发器（`movzx reg8, byte ptr [vip_reg]` → 计算 `table + idx*4` → `jmp`）。handler 表通常为 256 个 `int32` 相对偏移；从分发器代码提取表基址/槽数。
3. 解密 `VIP`：对 `VM_ENTER` 中从入口参数（`push imm32`）到字节码指针寄存器的数据流做符号简化/手算，得到 `~(imm) - C -> bswap -> dec (+ base)` 的参数（常数/是否 bswap/dec/base 全部从目标提取）；用多个函数入口 imm 验证解密结果都落在 VM 字节码区间。
4. 可选镜像比对：比较 packer VM 与 App VM 的 handler 表长度、live 指令统计、VIP 解密形状、CRC salt/XOR key，确认同源克隆；不强制要求完全相等（版本差异可能不同）。

## 3. 探测与恢复各 profile 字段

| 字段 | 通用查找/推导 | 通过条件 |
|---|---|---|
| `dump.oep_rva` | hook `NtProtectVirtualMemory`：跟踪原始 `.text` 的权限变迁。忽略 RWX（解压中），只在恢复为 RX 后布 `PAGE_READONLY` 守卫；首个 fault RIP = OEP | fault 位于原始 `.text` 的合法地址；抓取完整镜像后独立运行复现 golden |
| `dump.vmp_core` | ① 在解压 trace 中记录写入 app 代码节的全局指针值 + 对应分配（大小/写入）；② 或对运行时 `.oPe`/app VM 区扫描 qword 指针指向可读堆/新节块，块内存在自 XOR 一致性。**两次独立运行**对比：若 `q1 ^ q2 == P1 ^ P2`（P 为块地址、q 为同偏移字段），该偏移即 self-XOR 字段，`magic = q1 ^ P1`，并同时得到有效 `variant`/偏移关系。StartupInfo 偏移由 core 内指向的 0x68 结构或初始化代码访问推导 | core 初值 + 重编码后 `vmpcore` 校验通过；重定位后独立运行不触发内联完整性失败 |
| `app_vm.enter_rva` | 在解压镜像的原代码节/VM 区扫描 `push imm32; call <common_target>`/`mov reg,imm32; call` 的入口桩；统计被大量调用且目标内有 VIP 解密 + 18 槽压栈的 common target；或扫描 `jmp` trampoline 指向的 `push imm32; call` | `decrypt_vip(imm)` 全部落在 VM 字节码区；目标前导与 packer `VM_ENTER` 形态一致 |
| `app_vm.handler_table_rva` | 反汇编/符号化 `DISPATCH`：查找 `movzx reg8, byte ptr [vip]`、`inc/add vip,1`、`movsxd reg32, dword ptr [table_base + reg8*4]`、`add reg,table_base`、`jmp reg`（或 8 字节绝对表变体）；从 RIP-relative 或 `movabs` 计算表基址；扫描表项验证每个目标在 VM 区 | 槽数=256 或由分发逻辑掩码/边界确认；所有非空槽指向可执行 VM 区 |
| `app_vm.functions` | 收集入口桩（`jmp` 到 `push imm32; call VM_ENTER` 或直接 `push imm32; call`），记录 `entry_rva`；`slot_end_rva` 取 `.pdata`/相邻函数边界；wrapper `imm` 解密出 `wrapper_vip`；从 wrapper 的 CRC 检查 exit 目标找到 decrypt 后的真实 stub，再解出 `real_vip` | 每个函数有可解码的 wrapper/real VIP；入口不重叠；覆盖目标 `.text` 中所有虚化函数 |
| `app_vm.frame` | 对 `VM_ENTER` 做后向切片/模拟：记录各 GPR push 顺序、`pushfq` 位置、`lea rsp,[rbp-0x200]` 的 VREGS 大小/对齐、ret 地址在 VSP 的槽偏移；`ret_slot_off` 由栈残差（进入时 vregs 与帧大小）计算，不照抄 `+0x90` | 栈布局在多个入口/exit 一致；VSP/VREGS/VIP 寄存器映射与 DISPATCH 实际代码一致 |
| `integrity.crc_handlers` | 对 handler 表逐项做后向活跃度切片；找出“读数据指针+长度、循环按字节查 1KB 表并 `xor` 立即数、取反写回”的 4 个语义类 handler；`salt` 取循环内 XOR 立即数/等价表达式；`table_rva` 取 1KB 表地址 | CRC 循环结果与表内容对采样块可复现；salt/表地址在 handler 反汇编中可定位 |
| `integrity.crc_table` | 在数据/VM 区扫描 `12 字节` 记录候选（`enc_rva/enc_len/neg_crc`）；从读取该表的 handler 代码提取 `xor_key`（或对候选枚举 key 验证）；解码后要求 `real_rva` 在映像内、`real_len` 合理，再用目标 CRC 变体逐条校验 | 成功条目连续/表尾可判定；覆盖报告由实测统计生成（不硬编码 3,251/1,410,065） |
| `integrity.anti_bp` | 在 SSA/符号折叠中发现 `byte[target]+0x34` / `word[target]+0xFC33` / `word[target]+0xF4F1` 等比较链；记录该 exit 的常规检查与 poison 目标；对目标 byte 做符号/值验证 | 三个检查在干净镜像上都折叠为通过；毒化变更字节会在模拟中跳飞 |
| `imports.sites` | 在 `.text` 扫描调用点指向 app VM 的 6B/7B import trampoline 特征；按调用点字节模式（`E8 rel32; C3`、`5x; E8 rel32`、尾部 `E8/C3`、`5x; E8`）分类并用局部栈 delta/返回值流校验；扫描时排除空洞中的死 stub（按可达性/函数边界过滤）；解析 stub 编码槽得到 API 名 | 162 类模式按目标实测计数；每个站点可映射到 API；重建后重新扫描干净 IAT 调用点数量一致 |
| `rebuild.*` | 新节放在空闲 RVA 对齐区（`.devirt`/`.idata2` 名称可自定）；`.text` 导入点只在所有 CRC/完整性折叠完成后替换；PE 目录更新项按实际数据目录校验；`.oPe`+`.80R` 全量 `0xCC` | 重建 exe golden bit-exact、退出码一致、0xCC 无陷阱；`RtlLookupFunctionEntry` 有效 |

## 4. 校准样本回归（仅用于验证定位器）

在 `crackme.vmp.exe` / `crackme.unpacked.exe` / `crackme.devirt.exe` 上，定位器应复现（详见 `architecture.md`、`rebuild-and-verify.md`）：

- packer EP `0x14032EAE4`、`PACKER_VM_ENTER` `0x14023DFC9`、`VIP0=0x140368127`（`decrypt_vip(0xA165469D)`）、4 个 salt 与 XOR key `0x3B377D0B`；
- OEP `0x1400120C8`；`VMP_CORE`（`0x198` B）+ `STARTUPINFOA`（`0x68` B @ `+0x1A0`），`+0x90`/`+0x98` 自 XOR magic `0x81B2D129C45DA18E`（helper `vmp312_check.py` 可验证 `+0x90 ^ base == +0x98 ^ (base+0x10)`）；
- App VM `VM_ENTER=0x140068E39`、`DISPATCH=0x140068F32`、表 `0x14006B480` 256 槽 / 259 变体；12 个函数清单；
- CRC 表 `0x14022B7E8`：配套 unpacked 实测 3,251 条描述符全匹配（覆盖 1,410,065 B；表后 335 个零槽；`vmp312_check.py crc` 默认参数即样本值）；
- CFG：657 VM BB、306 CRC 检查、270 SSE2 岛、7 CALL 续体、0 unresolved；重建 `.devirt` `0x870` B、`.idata2`、162 站点、`0xCC` `3,485,696` B。

`vmp312_check.py` 的默认参数是校准样本值；目标样本上用定位器得到 `--table-rva/--count/--xor-key/--rva/--magic` 再调用，不要不带参数直接跑。

## 5. 失败与降级

- 找不到 `VM_ENTER`/DISPATCH 形态：先确认是 3.x（不是 32-bit/ARM 或 VMP 4.x）；记录已做过的扫描/符号证据并 `NOT_RUN`，不套用 3.12 偏移。
- VIP 解密链与样本差一个常数：按目标 `VM_ENTER` 数据流重新解，不用 `0x36198322` 硬算。
- `VMP_CORE` 自 XOR 字段找不到：用两次运行差分（`q1^q2 == P1^P2`）或动态 trace 定位初始化写入偏移；大小/STARTUPINFO 偏移同样从分配写入/引用推导。
- CRC 表定位失败：从 `VM_CRC32` handler 反汇编找表基址和读取方式，再按 12B 记录结构解码；不要硬编码 `0x14022B7E8`。
- 目标样本不同时，`architecture.md` 的 `259/657/306/270` 只是观测值；以 profile 中实测统计为准。
