# 受控模拟执行（xa-emu / unicorn）

## 概述

模拟通过 `emu` 查询域（`xa query emu run|diff`）暴露，后端由 `emulate` 后端注册表与目标分派：

- `xa-emu`（Rust / x86rc-emu，默认）：x86-64 PE/ELF；只支持整数指令，SSE/x87/AVX 报 `unsupported`。
- `unicorn`（Python 绑定）：x86 32/64 PE 与裸代码；支持 xa-emu 未实现的指令，PE 导入同样落合成 stub。

`engine=auto`（默认）的选择：

| 目标 | 后端 |
|---|---|
| PE32（x86） | unicorn |
| PE64（x86-64） | xa-emu；报 `unsupported` 或不可用时自动重跑 unicorn |
| `mode=code` + `bits=32` | unicorn |
| `mode=code`（默认 64 位） | xa-emu；`unsupported` 时自动回退 unicorn |

显式 `engine=xa-emu|unicorn` 可强制指定；强制 xa-emu 不会回退。结果里的 `data.engine` 是实际执行的后端，`data.fallback_from` 记录回退来源（如 `xa-emu:unsupported`）。ARM64 / 非 x86 不在本工具内，记 NOT_RUN 并交由外部原生工具链。

实验设计与证据分级见 `analysis.md`；这里只列命令与门禁。

两个后端共有的边界：

- 不是系统模拟器：没有 WinAPI 语义、没有调度、没有真实内存管理；导入调用是合成 stub（返回 0）。PE32 常见 stdcall 按内置参数表用 `ret imm16` 清栈；未列入的 PE32 导入按调用点动态推断：先看返回地址后的显式清栈（`add esp,imm`/`lea esp,[esp+imm]`/`pop reg`）；`pop ebx/esi/edi/ebp` 与 `popad/popal` 视为寄存器/帧恢复，`pop eax/ecx/edx` 在调用前有同寄存器 `push` 时也视为保存/恢复，未配对的 `pop` 才按 4 字节清栈。没有显式清栈时，从调用前执行历史里的 `push`（按实际 ESP 变化）/`sub esp`/`[esp+disp]` 实参槽推 `argc`，按 `ret 0` 或 `ret argc*4` 的效果返回。每个不同的 `(name, argc, source)` 记录一次，写进 `result.inferred_imports` 和 stage `data.inferred_imports`（`argc/cleanup/source/stack_source/confidence/caller_cleanup/stack_argc/saved_regs/esp_*`）。
- 推断不是签名数据库：清栈发生在更远的块、`sub esp`/`[esp+disp]` 同时用于局部变量、`push`/`pop` 配对误判（同一寄存器既当实参又当保存值）、或混淆调用点时会偏差；`source`/`confidence` 仅为推断强度，最终以 `exit` 与实际 ESP 行为为准。只有返回地址/调用点不可读，或调用点不是 `call`（tail-call `jmp [IAT]`）时才以 `stop_reason=import` 停下。
- PE 在 preferred image base 上映射；Unicorn 后端不处理重定位与 TLS 回调。x86 参数按 cdecl 压栈，x64 前 4 个走寄存器。
- 默认不执行原始样本进程；模拟结果是“模拟”，必须与真机区分。

## 前置

```powershell
uv run xa doctor --json | jq '.features | {emu_pe, emu_unicorn}'
uv run xa catalog --json | jq '.backends.emulate'
```

`emu_unicorn=false` 时 `engine=unicorn` 与 32 位裸代码记 NOT_RUN（`emu.unicorn_missing`）。

## 工作流

```powershell
# x86-64 裸代码（auto 选 xa-emu）
uv run xa query emu run --ws <ws> --param mode=code --param code=tests/fixtures/mov_rax_42.bin --param base=0x1000 --json
# 32 位裸代码（auto 选 unicorn）
uv run xa query emu run --ws <ws> --param mode=code --param bits=32 --param code=tests/fixtures/mov_eax_42.bin --param base=0x1000 --json
# PE 入口（PE32 自动 unicorn，PE64 自动 xa-emu）
uv run xa query emu run --ws <ws> --param mode=pe --param max_steps=200000 --json
# 强制后端
uv run xa query emu run --ws <ws> --param mode=pe --param engine=unicorn --json
# oracle 对比
uv run xa query emu diff --ws <ws> --param mode=code --param bits=32 --param code=a.bin --param base=0x1000 --param diff_until=0x1008 --param compare_stack=true --json
# VM/数据流实验：跟踪 VM ip/SP 与每条指令的内存读写
uv run xa query emu run --ws <ws> --param mode=pe --param start=<OEP> --param max_steps=200000 `
  --param watch_regs=r9,r10,rbp --param reads=true --param writes=true --json
```

MCP 等价：`xa_query(ws_path, domain="emu", op="run"|"diff", params={"engine": "auto", "bits": 32, ...})`。参数也可用 `--params-file` 传 JSON 对象。

读 `result.stop_reason`：`exit`（正常返回）、`invalid`（非法指令，退出码 3）、`limit`（步数上限）、`timeout`、`unsupported`（xa-emu 未实现指令）、`import`（调用点不可读，无法推断导入清栈，退出码 3）、`interrupt`、`error`。未知 PE32 导入默认会被推断并继续，不再因“未知”直接停。

- `reads=true` / `writes=true` 在 `artifacts/emu/<run-id>/` 写 `reads.jsonl` / `writes.jsonl`：读记录含 `address/size/value`（`value` 是实际字节，`len < size` 表示捕获截断），写记录含 `address/size/value`；超过上限会静默截断（读 2,000,000、写 100,000），不要把截断窗口当全量。
- `watch_regs=r9,r10` 每条 trace 带执行前寄存器值，用来定位 VM ip/SP/key；先固定 `start` 与 `max_steps`，只改一个变量做对照，`stop_reason != exit` 不能写行为结论。

## 门禁

- 只有 `stop_reason == "exit"` 才能讨论执行结果；`limit`/`timeout`/`unsupported`/`invalid`/`import` 一律写“未完成”并给出原因。
- `diff` 需要两次运行都是 `exit` 才能判定一致；任一侧 `invalid`/`unsupported`/`syscall`/`interrupt`/`error`/`import` → `failed`，只有 `limit`/`timeout` 才记 `partial`。
- `xa query emu run` 的 CLI 退出码：`exit` → 0，`invalid`/`unsupported`/`import` → 3，其它失败 → 1。
- 回退不改变门禁：以 stage 的 `data.engine` 与 `verification.result` 为准，`fallback_from` 只解释为什么从 xa-emu 切走。
- 需要看寄存器时加 `watch_regs`：每条 trace 带执行前寄存器值；32 位用 eax/esp/eip，64 位用 rax/rsp/rip。
- 导入调用是合成 stub，任何“API 返回值”结论都要标注 synthetic；PE32 导入清栈有推断成分，报告里同时给出 `source`/`confidence`，不要把 `argc` 当权威签名。
- 模拟结果不能当作真机证明；需要真机时明确交接。
- `emu_pe=false`、`emu_unicorn=false`、架构不支持或参数非法时写 `NOT_RUN`，不要用“跑不起来”冒充失败结论。

## 常见坑

- `mode=code` 下 `stack` 与 `regs={"rsp": ...}`（32 位 `esp`）互斥。
- `bits` 只影响 code 模式；PE 位数由镜像头决定，冲突报 `emu.arch`。
- `compare_stack=true` 要求两次运行都 `dump=true`，否则没有可比的内存。
- trace 默认开启，会产生 JSONL；长跑用 `--param trace=false` 或限制 `max_steps`。
- 强制 `engine=xa-emu` 时 SSE/x87 仍报 `unsupported`，不会静默回退；强制 xa-emu 跑 `bits=32` 直接报 `emu.arch`。
- Unicorn 的 PE 映射不处理重定位和 TLS；依赖两者的样本只能看入口附近行为。
- 未知 PE32 导入的清栈是调用点推断：`push`/`sub esp`/实参槽和返回后的 `add esp`/`pop`。清理发生在更远的基本块、实参槽与局部变量混用、或调用点被混淆时可能推断错误；看 `inferred_imports` 的 `source`/`confidence` 与最终 ESP，必要时用 `watch_regs=esp` 对照。

## 交付物

- `artifacts/emu/<run-id>/{trace.jsonl,memory.bin,result.json}`
- manifest 中 `emu:run` stage（gate `emu.run` / `emu.diff`），`data.engine` 标明实际后端，`data.inferred_imports` 记录 PE32 导入清栈推断
- 两次 diff 的差异列表
