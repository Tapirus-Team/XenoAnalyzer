# 零保护重建与验证（`CodeVirtualizerEagleBlack_devirt.exe`）

前置：2 个虚化函数（`sub_140001030`、`start`）已恢复为原生 x64，10 输入 / 15 分支等价已验证。

## 1. 补丁 `sub_140001030`（`0x140001030..0x14000277F`）

- 恢复代码用 freestanding x64 编译，零 `.rdata`/常量池引用，唯一外部调用是 `sub_140001020`，尺寸 **`0x416` B**，可放进原 `RUNTIME_FUNCTION` 槽 `0x1744` B / `0x1750` B 跨度。
- 唯一 `IMAGE_REL_AMD64_REL32` 定点在 `0x1400013F4`，指向 `sub_140001020`：
  - 编码位于 `0x1400013F3`：`E8 28 FC FF FF`（`rel32 = 0x1020 - 0x13F8 = -0x3D8`）。
- 剩余 `0x133A` B 到 `0x14000277F` 用 `0xCC` 填满（其中 `0x132E` B 在原 `RUNTIME_FUNCTION` 跨度内 + 12 B 对齐填充）。

补丁后函数头/尾校验（与原文一致）：

```asm
0x140001030: mov [rsp+18h], rbx ; push rbp/rsi/rdi/r12/r13/r14/r15; sub rsp,20h
...
0x1400013F0: mov ecx, r15d
0x1400013F3: call sub_140001020
0x1400013F8: test eax, eax
0x1400013FA: jns 0x140001411        ; 两臂更新 a/b/s 后在 0x140001424 汇合
...
0x14000142A: add eax, r14d
0x14000142D: add eax, edi
0x14000142F: add eax, ebx
0x140001431: mov rbx, [rsp+70h]
0x140001436: add rsp, 20h
0x14000143A: pop r15/r14/r13/r12/rdi/rsi/rbp
0x140001445: retn
```

## 2. 恢复 `start`（`0x140002CF0`，18 B）

利用磁盘上保留的原 `.pdata`（`0x140007000`）与 `.rdata` `UNWIND_INFO`：

- `0x140007078`: `BeginAddress=0x2CF0`, `EndAddress=0x2D02`（18 B）, `UnwindData=0x4934`；`unk_140004934` 字节 `01 04 01 00 04 42` → `SizeOfProlog=4`，`UWOP_ALLOC_SMALL 0x28`（即 `sub rsp, 28h`）。
- 跟踪 `loc_1404ADE60` 直到离开 `.rtcod` 回到 `.text`，只命中两个目标：`sub_1400030C0`（`_security_init_cookie`，在 `RSP_entry - 0x30`）后尾跳 `sub_140002B74`（`__scrt_common_main_seh`，在 `RSP_entry`）。
- 18 字节唯一确定：

```asm
0x140002CF0: 48 83 EC 28              sub  rsp, 28h
0x140002CF4: E8 C7 03 00 00           call sub_1400030C0  ; _security_init_cookie
0x140002CF9: 48 83 C4 28              add  rsp, 28h
0x140002CFD: E9 72 FE FF FF           jmp  sub_140002B74  ; __scrt_common_main_seh
```

## 3. 修 x64 SEH

直接把 `EXCEPTION` 从 `.ehx`（`0x514010`）指回 `.pdata`（`0x7000`）不行：`RUNTIME_FUNCTION[0]` 仍指向旧 `unk_140004880`（`sub rsp, 0x358h`），与新 `0x416` B 函数序言（`push rbp..r15; sub rsp,0x20`）不符。

- 在 `.rdata` 尾部 `0x140005440` 写 24 字节新 `UNWIND_INFO`：

```text
01 14 0A 00 14 34 0E 00 14 32 10 F0 0E E0 0C D0 0A C0 08 70 07 60 06 50
```

- `.rdata` `VirtualSize` `0x143C -> 0x1458`。
- `RUNTIME_FUNCTION[0]` @ `0x140007000` 改为 `{Begin=0x1030, End=0x1446, UnwindData=0x5440}`。
- `IMAGE_DIRECTORY_ENTRY_EXCEPTION`（Data Directory `#3`）→ `0x7000`（原 `.pdata`）。

## 4. 从 `.rtreloc` 抢救 ASLR 重定位

`.rtreloc` 替换了原 `.reloc`；全删会破坏 `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`。

- 块 0（`0x140515000`，`0x30` B）仍保留未修改的 `20` 个 `DIR64`，`PageRVA = 0x4000`（`.rdata` 指针 `0x140004210..0x140004428`）。
- 块 1–68 只重定位 `.rtdat`（`off_14000E000`、`off_14000E490`、64 个 `VM_CTX` 页），删节时丢弃。
- 把块 0 的 48 字节切进新 `.reloc` 节（VA `0x14000A000`），恢复完整 ASLR 支持。

## 5. 删除 VM 节并修 PE 头

- 删除 `.rtdat`、`.rtcod`、`.ehx`、`.rtreloc`、`.cvc1` 五节；
- `NumberOfSections = 6`（`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`）；
- `SizeOfImage = 0x00B000`；
- 重算 `OptionalHeader.CheckSum`；
- 确认 `EXCEPTION` 目录指向 `.pdata`（`0x7000`）、`.reloc` 在 `0x14000A000`。

## 6. 前后对比（校准样本）

| 指标 | `CodeVirtualizerEagleBlack.exe` | `CodeVirtualizerEagleBlack_devirt.exe` |
|---|---:|---:|
| 磁盘大小 | `2,086,912` B（2,038.0 KiB） | **`19,456` B（19.0 KiB）** |
| `SizeOfImage` | `0x6BE000`（6,904 KiB） | **`0x00B000`（44 KiB）** |
| 节数 | 10（`.text`..`.cvc1`） | **6**（`.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`） |
| `.text` 熵 | 6.57 | **4.27** |
| 运行时间（`0x5A17C3E9`） | ~2,905 ms 墙钟（~2,830 ms VM 计算） | **~36 ms（OS spawn）/ `< 0.001 ms`（`sub_140001030`）** |

## 7. 最终验证

1. **分支等价**：10 个输入覆盖全部 15/15 分支结果（两臂 7 个菱形 + `b0==b1` 边界），输出表见 `architecture.md` §5.1；重建 exe 与原始 `loc_1404ADED0` 结果逐项相同。
2. **Windows loader / ASLR**：通过 `LoadLibraryExW` 加载重建 exe（ASLR 生效后基址如 `0x7FF77B460000`），确认 `RtlLookupFunctionEntry` 对 `sub_140001030`（`base+0x1030`）与 `start`（`base+0x2CF0`）返回有效 `RUNTIME_FUNCTION`；`start` 修改后 `base+0x2CF0` 生效。
3. **IDA FLIRT**：加载 `CodeVirtualizerEagleBlack_devirt.exe`，FLIRT 命中 `start`、`_security_init_cookie`、`__scrt_common_main_seh`、`main`；`sub_140001030` 可正常反编译/反汇编为闭环 CFG。
4. **PE 完整性**：校验和有效，节表/目录无 `.rtdat/.rtcod/.ehx/.rtreloc/.cvc1` 残留，ASLR 重定位表只含 `PageRVA 0x4000` 的 20 项。

## 8. 交付清单

- [ ] `*_devirt.exe`（零保护重建，6 节，ASLR + SEH + 校验和有效）
- [ ] `sub_140001030` 恢复代码（`0x416` B）与 `start` 18 字节恢复证据
- [ ] 新 `UNWIND_INFO`、`RUNTIME_FUNCTION[0]`、`.reloc` 块 0 的字节级修改记录
- [ ] 10 输入 / 15 分支等价表（原始 VM vs 重建）
- [ ] `RtlLookupFunctionEntry` 与 IDA FLIRT 验证输出
- [ ] 未验证项写 `NOT_RUN`，不把静态推断写成运行时已验证

### 失败排查

| 现象 | 原因 / 排查 |
|---|---|
| 运行即 int3 / 崩溃 | call-site 校验未绕过（还在跑原 exe 或改了虚化入口字节）；重建 exe 不应含 `sub_140516000` |
| 异常展开失败 | `UNWIND_INFO`/`RUNTIME_FUNCTION[0]`/`.rdata` VSize 未改，或 EXCEPTION 目录仍指 `.ehx` |
| ASLR 加载失败 | 未从 `.rtreloc` 块 0 恢复 `.reloc`，或 `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` 与实际重定位不符 |
| 某输入输出不一致 | 重放漏了 dummy 读 / `if` 停止条件错 / 未强制翻转第 15 条分支路径；逐块对照 `BB_*` 公式 |
| 10 输入通过但罕见分支未覆盖 | 补 basis 输入集，或按 `BB_L1/L2/L3` 条件构造精确边界（`0x5A17C3E9`、`0x80000000` 等）再验 |
