# 重建与验证（`loginvirbox_devirt.exe`）

校准 PE 事实（已对配套二进制复核）：`loginvirbox_devirt.exe` 13,312 B，`SizeOfImage 0x6000`，4 节（`.text/.rdata/.pdata/.idata`），入口 `0x14000100a`，14 个导入（KERNEL32 6 + bcrypt 8，2 个 descriptor），`.pdata` 16 条（0xc0 B），`DD[1]=0x5100/0x3C`、`DD[3]=0x4000/0xC0`、`DD[12]=0x5000/0xD8`，无 RWX 节。

## 1. 14 函数重建与槽预算

每函数在原槽 `[fn_rva, limit_rva)` 内用两遍 x86-64 汇编器生成（Pass 1 定长/标签，Pass 2 回填位移 + 校验不越界，尾部 `0xCC`）。

| 函数 | 角色 | 槽预算 | 生成字节 / 指令 | 重建要点 |
|---|---|---:|---:|---|
| `sub_140001050` | `mainCRTStartup` | 18 B | 17 B / 5 | `sub rsp,0x28; call sub_140001330; mov ecx,eax; call ExitProcess; int3` |
| `sub_140001070` | `prompt_and_read` | 144 B | 122 B / 30 | 尾跳 `sub_140001250` |
| `sub_140001100` | `prompt_and_read_no_echo` | 336 B | 264 B / 69 | `GetConsoleMode`/`SetConsoleMode` 开关 echo |
| `sub_140001250` | `read_line` | 224 B | 175 B / 48 | 1 字节 ReadFile 循环，跳过 `\r`，遇 `\n` 停 |
| `sub_140001330` | `main` 登录 | 1,152 B | 1,012 B / 214 | 内联 prompt/strcmp/strlen/write_cstr；调 `sub_140001920`/`sub_140001880` |
| `sub_1400017b0` | `strcmp_eq` | 64 B | 53 B / 16 | 叶函数 |
| `sub_1400017f0` | `strlen` | 32 B | 25 B / 7 | 叶函数 |
| `sub_140001810` | `write_cstr` | 112 B | 86 B / 22 | WriteFile 封装 |
| `sub_140001880` | `ct_memcmp` | 80 B | 67 B / 19 | 整函数单 VM；`diff |= a[i]^b[i]` 常量时间 |
| `sub_1400018d0` | `hmac_sha256` | 80 B | 52 B / 12 | 传 `L"SHA256"`、flags=8 给 `sub_140001a80` |
| `sub_140001920` | `pbkdf2_sha256` | 240 B | 194 B / 45 | 见 §2 栈参数修正 |
| `sub_140001a10` | `random_bytes` | 48 B | 33 B / 10 | `BCryptGenRandom` flags=2 |
| `sub_140001a40` | `sha256_hash` | 64 B | 44 B / 11 | 传 `L"SHA256"`、flags=0 |
| `sub_140001a80` | `bcrypt_hash_helper` | 277 B | 231 B / 54 | `BCryptCreateHash/HashData/FinishHash`，输出固定 32 B |
| **合计** | | **2,871 B** | **2,375 B / 562 insn** | 0 溢出，0 外部 trampoline |

## 2. 必须对齐的两处 ABI 细节

1. **`sub_140001920` 栈参数偏移**：prologue 把 `rbx/rbp/rsi` 存进调用者 shadow space（`[rsp+8..0x18]`），只 `push rdi`（8 B），再 `sub rsp,0x60`（总 frame `0x68`）。Win64 第 5..7 个参数（`iterations`, `out`, `out_len`）在 `[rsp+0x90]`、`[rsp+0x98]`、`[rsp+0xa0]`。按普通计算会低 8/16 B，导致 PBKDF2 参数错。
2. **`sub_140001330` late callee-saved 恢复**：`r12/r14/r15` 在空用户名判断（`0x140001426`）通过后才保存到 `[rsp+0x1f8/0x1a8/0x1a0]`。因此：
   - 空用户名出口（`0x140001421 -> 0x1400016ed`）**不能**恢复这三者；
   - 空密码（`0x1400015ac`）、认证失败（`0x1400016be`）、成功（`0x14000169f`）三个出口必须恢复；
   - 与 `.pdata` 条目 #6..#9（`0x1330..0x1415` + CHAININFO `0x1415..0x152b`、`0x152b..0x1550`、`0x1550..0x16c2`）一致。

## 3. IAT 重建（不改 thunk 字节）

14 个原 thunk `sub_140001b95..sub_140001be3` 都是 `ff 25 disp32`，直接指向 `.idata`：

- 在 `.idata` 内 `0x140005100` 放 2 个 `IMAGE_IMPORT_DESCRIPTOR` + 终止项（`DD[1] = 0x5100, size 0x3C`）。
- `FirstThunk`：
  - `KERNEL32.dll` → `0x140005000`（6 项：`GetStdHandle`, `ReadFile`, `WriteFile`, `ExitProcess`, `GetConsoleMode`, `SetConsoleMode`）
  - `bcrypt.dll` → `0x140005090`（8 项：`BCryptOpenAlgorithmProvider`, `BCryptCloseAlgorithmProvider`, `BCryptCreateHash`, `BCryptHashData`, `BCryptFinishHash`, `BCryptDestroyHash`, `BCryptGenRandom`, `BCryptDeriveKeyPBKDF2`）
- 原始名表/FirstThunk 需在 `.idata` 内排布；`DD[12]` IAT = `0x5000`，size `0xD8`。
- 重建后验证 IAT 14 项全部解析到 KERNEL32/bcrypt，不再指向 `0x6000..0xecfff`。

## 4. PE 重建：删节、`.pdata`、入口

- 删除 5 个保护相关节：`.text@0x6000`（`0xd8558`）、`.data@0xdf000`（`0xd268`）、`.text@0xed000`、`.data@0x18a000`、`.reloc@0x18b000`（整体 `0x6000..0x18bfff`）；保留原 4 节 `.text/.rdata/.pdata/.idata`，重新打包为 4 节 PE。
- 入口 `AddressOfEntryPoint = 0x100a`（`sub_14000100a -> sub_140001050`）。
- `.pdata`：保留 16 条 `RUNTIME_FUNCTION`，`DD[3] = 0x4000 / 0xC0`；重建代码比原 `EndAddress` 长的 **7 个函数**（近跳转编码导致 +5..98 B）要更新 EndAddress，避免展开越界/错位。
- `EXCEPTION` 目录启用（原保护样本 `.pdata` 在 header 里被藏掉/改写）。
- 零 RWX 节；`.text` RX、`.rdata`/`.pdata` R、`.idata` RW（4 节 flags 与样本一致）。
- 重算 `OptionalHeader.CheckSum`；不保留任何 `e9` 指向已删除 VM 区。

## 5. `.rdata` 常量与 PBKDF2 已知答案

| VA | 大小 | 内容 |
|---|---:|---|
| `0x140003000` | 6 | `"admin\0"` |
| `0x140003008` | 16 | `e4 ea cc b0 19 8d 5f f0 f1 58 3d 9c 5b d5 82 b6` |
| `0x140003018` | 32 | `e4 2d 8f d7 1a 2b 34 28 46 81 97 b1 e8 4d 25 e3 39 7e 70 4f ba ef ac 6d cc fc e6 69 f1 36 9d d7` |
| `0x140003048` | 11 | `"Username: \0"` |
| `0x140003058` | 17 | `"Empty username.\n\0"` |
| `0x140003070` | 11 | `"Password: \0"` |
| `0x140003080` | 17 | `"Empty password.\n\0"` |
| `0x140003098` | 31 | `"Invalid username or password.\n\0"` |
| `0x1400030c0` | 17 | `"Access granted.\n\0"` |
| `0x1400030d8` | 14 | `L"SHA256\0"` |

已知答案校验：

```text
PBKDF2-HMAC-SHA256(password="admin123",
                   salt=e4eaccb0198d5ff0f1583d9c5bd582b6,
                   iterations=120000, dkLen=32)
=== e42d8fd71a2b3428468197b1e84d25e3397e704fbaefac6dccfce669f1369dd7
```

## 6. 验证

1. **登录行为**（原程序 vs 重建，stdout + rc）：
   - `admin` / `admin123` → `Access granted.\n`，rc=0；
   - `admin` / `wrong`、`wrong` / `admin123`、`admin` / `admin12`、`admin` / `admin1234` → `Invalid username or password.\n`，rc=1；
   - 空用户名 → `Empty username.\n`，rc=1；空密码 → `Empty password.\n`，rc=1。
2. **PE/加载器**：`LoadLibraryExW`/直接运行成功；14 个导入解析正确；`RtlLookupFunctionEntry` 对 16 条 `.pdata` 全部有效；无 RWX 节；所有 `e9` 目标落在 `.text` 内原槽。
3. **静态可读性**：IDA Pro/Ghidra 加载后 14 函数均可识别、反编译为清晰 CFG；入口 thunk `sub_14000100a -> sub_140001050` 正确。
4. **Before/After 指标**：磁盘 644,608 → 13,312 B（-97.93%）；`SizeOfImage 0x18c000` → `0x6000`；VM 区 939,968 B（886,104 + 53,864）→ 0；99 hooks → 0；导入 2 诱饵 + 14 包装 stub → 14 直接导入；`.pdata` 隐藏 → 16 条。

## 7. 交付清单

- [ ] `loginvirbox_devirt.exe`（4 节、零 RWX、零 VM 节、校验和有效）
- [ ] 14 函数重建表（角色、槽预算、生成字节/指令、hook 数）
- [ ] 99/99 hook 的 lift/合并证据（VIP 入口、退出目标、原生残片衔接）
- [ ] IAT 14 项与 `.pdata` 16 条（含 7 个更新边界）的字节级记录
- [ ] 登录用例 stdout/rc 对照 + PBKDF2 已知答案验证
- [ ] 未验证项写 `NOT_RUN`

### 失败排查

| 现象 | 原因 / 排查 |
|---|---|
| 解密 IAT 失败/入口跳错 | `.idata` 槽/描述符/FirstThunk 排布错，或 thunk `ff 25` 字节被改 |
| 空密码/认证失败路径崩 | `sub_140001330` late callee-saved（r12/r14/r15）恢复放错边 |
| PBKDF2 返回 0 / 结果错 | `sub_140001920` 栈参数偏移（+0x90/+0x98/+0xa0）或 `L"SHA256"`/flags 传错 |
| SEH/异常展开异常 | `.pdata` 16 条未更新 7 个函数的新 EndAddress，或 EXCEPTION 目录未启用 |
| 冷调函数 AV/死循环 | `op=115` guard 未绕过（RSI+=3）或 loader 堆未初始化；改在 dispatcher 剥 3 字节 + 代码生成删 op115 |
| 重建 exe 仍引用 `.text@0x6000` | 漏更新 IAT 或 thunk 未指向新 `.idata`；用全 `.text` 扫描 `e9`/`ff 25` 目标确认 |
| 未跑原程序对比 5 类输入 | 无法证明输出/退出码等价，视为未完成 |
