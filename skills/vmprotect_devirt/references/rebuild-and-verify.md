# 零 VMP 重建、导入恢复与最终验证

前置：12/12 函数已恢复为原生代码（或实际函数集合），全部 CRC/反断点/`VMP_CORE` 检查已静态折叠，handler 未知数 0，动态跳转 0。

## 1. 新节布局（校准样本实测）

| 节 | VA | VSize | RSize | 权限 | 内容 |
|---|---|---:|---:|---|---|
| `.vmpctx`（unpacked） | `0x14037D000` | `0x227` | `0x1000` | RW `0xC0000040` | 仅用于 unpacked 中间产物：`VMP_CORE`（`0x198` B）+ `STARTUPINFOA`（`0x68` B @ `+0x1A0`） |
| `.devirt`（devirt） | `0x14037D000` | `0x870` | `0x1000` | RX `0x60000020` | 12 个恢复函数 `sub_14037D000..sub_14037D560` + 只读 IEEE-754 常量；相对 `.oPe` 的 `2,146,380` B 是 **993.7x** 代码体积下降 |
| `.idata2`（devirt） | `0x14037E000` | `0xACE` | `0x1000` | RW `0xC0000040` | PE32+ Import Dir + ILT + IAT（`kernel32.dll` + `ntdll.dll`，78 API）；文章写 `0xB1E` B，以实际 PE 头 `VSize` 为准 |

> 注意：`.vmpctx` 与 `.devirt` 在各自镜像里都占 `0x14037D000`；最终 devirt 镜像不再需要 `.vmpctx`，用 `.devirt` 覆盖该位置。

## 2. `.idata2` 与 `.text` 导入点替换

4 种模板与数量见 `unpack-and-dump.md` §5。此时所有虚化函数的 CRC 检查已移除，才可以改 `.text`：

| 模式 | 数量 | 原字节 | 替换 | 写入位置 |
|---|---:|---|---|---|
| Type 1 | 69 | `E8 <rel32>; C3` | `FF 15 <rel32>` | `site_rva` |
| Type 2 | 72 | `5x; E8 <rel32>` | `FF 15 <rel32>` | `site_rva - 1` |
| Type 3 | 8 | 尾 `E8 <rel32>; C3` | `FF 25 <rel32>` | `site_rva` |
| Type 4 | 13 | 尾 `5x; E8 <rel32>` | `FF 25 <rel32>` | `site_rva - 1` |
| **合计** | **162** | | | |

- 全部指向 `.idata2` 的 IAT 槽；`FF 15` 共 141（Type 1+2），`FF 25` 共 21（Type 3+4）。
- 跳过 `.text` 空洞里 `0x140001122..0x140001ABE` 的 8 个死 stub `jmp`，否则会覆盖非调用字节。
- 校验：扫描 `.text` 中 RIP-relative `FF 15`/`FF 25` 且目标落在 `0x14037E000..0x14037F000` 的站点应为 162。

## 3. PE 数据目录修改

校准样本前后对照（实测）：

| Data Directory | unpacked | devirt |
|---|---|---|
| `DD[1]` Import | `0x32C7C0 / 0x50`（VMP Mini Import） | `0x37E000 / 0x3C`（`.idata2`） |
| `DD[12]` IAT | `0x236000 / 0x58`（`.D#t`） | `0x37E040 / 0x270`（`.idata2`） |
| `DD[3]` Exception | `0x377F00 / 0x4308`（VMP `.pdata`） | `0x26000 / 0x13F8`（原 MSVC `.pdata`） |
| `DD[10]` LoadConfig | `0x377DC0 / 0x140` | `0 / 0`（清零） |

## 4. `0xCC` 擦除与“没有遗漏引用”证明

把 `.oPe` 与 `.80R` 的每个字节覆盖为 `0xCC`（`int3`）：

- `.oPe`：`0x20D000` = `2,150,400` B
- `.80R`：`0x146000` = `1,335,296` B
- 合计：**`3,485,696` B（3.32 MiB）**

校准 `crackme.devirt.exe` 实测两节全部为 `0xCC`（`all(x == 0xcc)`）。若运行中还有任何遗留跳转/导入 stub 落入 VMP 区，Windows 会直接抛 `STATUS_BREAKPOINT (0x80000003)`；这是比“能跑起来”更强的零遗漏证明。

复核片段：

```python
import struct
dev = open("crackme.devirt.exe", "rb").read()
# 0xCC wipe（此样本节 VA == 文件偏移）
assert set(dev[0x29000:0x29000 + 0x20d000]) == {0xCC}   # .oPe
assert set(dev[0x237000:0x237000 + 0x146000]) == {0xCC} # .80R
# 162 个干净 IAT 点（141 FF15 + 21 FF25）
hits = []
for i in range(0x1000, 0x1000 + 0x16068 - 6):
    if dev[i] == 0xFF and dev[i+1] in (0x15, 0x25):
        tgt = 0x140000000 + i + 6 + struct.unpack_from("<i", dev, i+2)[0]
        if 0x14037E000 <= tgt < 0x14037F000:
            hits.append((0x140000000 + i, dev[i+1]))
assert len(hits) == 162 and sum(op == 0x15 for _, op in hits) == 141
```

## 5. 最终原生验证

在校准 Windows 宿主上运行：

- 运行 `crackme.devirt.exe`，与 golden 比较：stdout **逐字节一致**、退出码一致。
- 计时去掉 `Sleep(7000)` 后与 unpacked 对比。

| 二进制 | 大小 | 活跃 VMP 代码 | 计算耗时（去掉 7 s Sleep） | 退出码 | stdout |
|---|---:|---|---:|---:|---|
| `crackme.vmp.exe` | 1,333,760 B | 完整 `.80R` packer + `.oPe` VM + CRC | `~1,820 ms` | **201** | Golden |
| `crackme.unpacked.exe` | 3,661,824 B | `.oPe` VM + CRC + `.vmpctx` | `460.4 ms` | **201** | 100% bit-exact |
| `crackme.devirt.exe` | 3,665,920 B | **`0 B`**（3,485,696 B `0xCC`） | **`20.9 ms`（约 87x 加速）** | **201** | **100% bit-exact** |

Golden stdout（`crackme.vmp.exe` 与 `crackme.devirt.exe` 必须完全相同）：

```text
[1] Modular Exponentiation
    3^100 mod 1000000007 = 886041711

[2] Newton-Raphson Square Root
    sqrt(2) = 1.414213562373095  (error = 2.220e-16)

[3] Euclidean GCD
    gcd(1071, 462) = 21

[4] 3x3 Matrix Multiplication  (A * B)
    [   30.0    24.0    18.0 ]
    [   84.0    69.0    54.0 ]
    [  138.0   114.0    90.0 ]

[5] Determinant of A
    det(A) = 0.0000

[6] Multiplication
    (3 + 4i) * (1 - 2i) = 11.00 -2.00i

[7] Simpson's Rule Integration
    Integral[-3,3] exp(-x^2) dx = 1.7724146965  (~sqrt(pi))

[8] Taylor Series of e^x
    e^1 (20 terms) = 2.718281828459046  (error = 4.441e-16)

[9] Sieve of Eratosthenes
    primes below 100000 = 9592

[10] Bisection Finding
     root of x^3 - 2x - 5 = 2.0945514822  (f = 7.763e-09)

Composite fingerprint : 886051529.999462
Exit code             : 201
```

## 6. 辅助校验复跑

```bash
# VIP 解密链（校验样本/常量）
python vmp312_check.py vip 0xA165469D 0x6C737A9D

# unpacked 的 CRC 描述符全表校验（非零项必须全匹配）
python vmp312_check.py crc crackme.unpacked.exe --table-rva 0x22B7E8 --count 3251

# VMP_CORE 自 XOR 在 .vmpctx 的重编码
python vmp312_check.py vmpcore crackme.unpacked.exe --rva 0x37D000
```

## 7. 交付清单

- [ ] `*_unpacked.exe`（带 `.vmpctx`，独立运行 bit-exact；记录 `vmpcore` 输出）
- [ ] `*_devirt.exe`（`.devirt` + `.idata2`，`.oPe`/`.80R` 全 `0xCC`；记录 0xCC 与 162 站点校验）
- [ ] 函数恢复表：原 VA、角色、wrapper `VIP0`、真实 `VIP0`、BB 数、CRC 数、SSE2 岛数、CALL 续体数、Lifted VA（对照 `architecture.md` §4）
- [ ] golden 对比结果：stdout 字节一致（或哈希）、退出码、计算耗时
- [ ] `vmp312_check.py` 三项输出（vip / crc / vmpcore）
- [ ] 未验证项列表（`NOT_RUN`）；不把静态恢复写成运行时已验证

### 失败判定

| 现象 | 判定 / 排查 |
|---|---|
| devirt 运行立刻 `STATUS_BREAKPOINT (0x80000003)` | 有遗漏引用跳入仍为 `0xCC` 的 VMP 区：查导入点/尾调用/回调续体/SSE2 island 尾部 |
| stdout 不一致但能跑 | 算法提升错（位运算/移位/除法/CQO 符号扩展）或用了不同 libm；逐函数对照 SSE2 岛与 ABI |
| unpacked 首调虚化函数 AV | `.vmpctx`/`STARTUPINFOA`/`VMP_CORE` 自 XOR 未修，用 `vmpcore` 复核 |
| CRC / anti-BP 折叠后仍卡住 | 目标在 `.pdata`/MZ 头，只读范围没开全 PE；或 `[VSP+0x90]` 续体未接 |
| 任何阶段缺少 golden / 样本 / 工具 | 写 `NOT_RUN` 与阻塞原因，不编造结果 |
