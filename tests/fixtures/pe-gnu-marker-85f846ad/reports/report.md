# XenoAnalyzer report: pe-gnu-marker.exe

- generated: 2026-12-22T20:55:48+08:00
- xenoanalyzer: 0.1.0
- original: `D:\OpenSources\XenoAnalyzer\tests\fixtures\pe-gnu-marker.exe`
- workspace: `D:\OpenSources\XenoAnalyzer\workspaces\pe-gnu-marker-85f846ad`
- original sha256: `85f846ad0637f89111b288617065e8e9c48a74ba53e5ff2c7f1b884385a0279d`
- active sample: `sample/pe-gnu-marker.exe`
- format/arch: PE / x86-64
- size: 5145 bytes

## 0. Analysis summary

- sample: `pe-gnu-marker.exe`, 5145 bytes, sha256 `85f846ad0637f891`
- binary: PE / x86-64, entry `0x0000000140001000` (in an executable section: True), 8 sections, 0 imports
- protector call: `native-x64` — candidates: iat-obfuscation (medium: no imports)
- code: 1 function(s) from mashbox-decomp, 1 decompiled (§4)
- decompiled order: PE entry `0x0000000140001000` first
- functions: `sub_140001000`
- notable strings: `@.idata`, `@.pdata`, `@.xdata`, `XA_UNIQUE_MARKER_7f3c9a1e`, ``.data`
- YARA: 1 rule(s) drafted, 1 hit the target, no baseline configured
- capabilities: 33 feature(s), 0 ATT&CK, 0 MBC, 9 security check(s)
- additional analysis (hand-written, not a stage artifact and not an E-xxx anchor): `reports/analysis.md`
- not attempted here: unpack:vmp, unpack:themida, devirt:scan, devirt:run, devirt:verify, decompile:annotate, apk:recon, apk:extract, apk:decompile, apk:audit

## 1. Protection diagnosis

- format: PE / x86-64 (64 bit)
- entry: 0x0000000140001000 (in executable section: True)
- sections: 8, imports: 0
- recommended route: native-x64

| candidate | confidence | evidence |
| --- | --- | --- |
| iat-obfuscation | medium | no imports |

## 2. Unpacking

- vmp-unpack: NOT_RUN (not attempted)
- unthemidator: NOT_RUN (not attempted)

Dump triage: NOT_RUN (no dump produced)

## 3. Devirtualization (TVM)

- scan: NOT_RUN (not attempted)
- listings: NOT_RUN (not attempted)
- differential verify: NOT_RUN (not attempted)

## 4. Native decompilation

- session: ok (verification: pass), 1 functions, backend mashbox-decomp
- project: `artifacts/decompile/pe-gnu-marker.mbproj`
- annotations: NOT_RUN (not attempted)

| address | name | size |
| --- | --- | --- |
| `0x140001000` | sub_140001000 | 11 |

#### `0x140001000` sub_140001000

state: ok

```c
/* sub_140001000 @ 0x140001000
 * 11 bytes, 1 blocks, 4 instructions; found by EntryPoint (High confidence); state ok
 * structure: 0 ifs, 0 switches, 0 loops, 0 gotos, 0 labels
 * interface:
 *   signature: i32@rax sub_140001000()  [parameters proven; result likely]
 *   summary: reads {}; writes {rax}; preserves {rcx, rdx, r8, r9, r10, r11, xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, ymm0h, ymm1h, ymm2h, ymm3h, ymm4h, ymm5h, ymm6h, ymm7h, ymm8h, ymm9h, ymm10h, ymm11h, ymm12h, ymm13h, ymm14h, ymm15h, fpr0, fpr1, fpr2, fpr3, fpr4, fpr5, fpr6, fpr7, fpsw, fptw, avx512}
 * body: C (types and helpers: fd_prelude.h)
 */
// 0x140001000 sub_140001000 (11 bytes)
// likely: the result (heuristic)
int32_t sub_140001000(void)
{
    return 0;
}
```

Coverage is reported per function read from the session; there is no whole-program claim.

## 5. Capabilities & security checks

- status: ok (verification: pass)
- features: 0

### Security checks

| check | detail |
| --- | --- |
| ASLR | status=Expensive |
| CHECKSUM | status=Fail |
| CONSIDER-MANIFEST | status=Pass |
| CONTROL-FLOW-GUARD | status=Unsupported |
| DATA-EXEC-PREVENT | status=Fail |
| HANDLES-ADDR-GT-2GB | status=Pass |
| RUNS-IN-APP-CONTAINER | status=Fail |
| SAFE-SEH | status=Pass |
| VERIFY-DIGITAL-CERT | status=Fail |

## 6. Emulation

- ok (verification: pass)
- xa-emu pe emulation stopped: exit after 4 steps, ret=0x0; imports are emulated stubs
- stop reason: exit, steps 4
- imports are synthetic stubs, not real WinAPI behaviour

## 7. APK

- NOT_RUN (not an APK workspace)

## 8. YARA

- suggest: ok (verification: pass)
  - 1 rule(s); 6 rejected
- compile: ok (verification: pass)
  - compiled draft.yara
- validate: ok (verification: pass)
  - validate draft.yara: pass (1 rule(s) hit the target)

## 9. Evidence

| id | stage | artifact | sha256 | size | gate |
| --- | --- | --- | --- | --- | --- |
| E-001 | capabilities | `artifacts/capabilities/capa.json` | `5e367cc218431123...` | 647 | verification: pass |
| E-002 | decompile:open | `artifacts/decompile/inventory.json` | `e9b5845a067d6a6b...` | 1220 | verification: pass |
| E-003 | decompile:open | `artifacts/decompile/session.json` | `188c4bc0229fa587...` | 1251 | verification: pass |
| E-004 | emu:run | `artifacts/emu/run-20261222-200544/result.json` | `e498fd9a4af7d80b...` | 1605 | verification: pass |
| E-005 | emu:run | `artifacts/emu/run-20261222-200544/trace.jsonl` | `fb4fd209d0e98eeb...` | 225 | verification: pass |
| E-006 | emu:run | `artifacts/emu/run-20261222-201951/reads.jsonl` | `0971b6bad985a543...` | 84 | verification: pass |
| E-007 | emu:run | `artifacts/emu/run-20261222-201951/result.json` | `64ef54991baa6fe4...` | 2075 | verification: pass |
| E-008 | emu:run | `artifacts/emu/run-20261222-201951/trace.jsonl` | `cf23ad70f5a81f07...` | 465 | verification: pass |
| E-009 | emu:run | `artifacts/emu/run-20261222-201951/writes.jsonl` | `e3b0c44298fc1c14...` | 0 | verification: pass |
| E-010 | emu:run | `artifacts/emu/run-20261222-201955/reads.jsonl` | `d5b2b3598c066ac3...` | 87 | verification: pass |
| E-011 | emu:run | `artifacts/emu/run-20261222-201955/result.json` | `64705facc6692fa4...` | 1656 | verification: pass |
| E-012 | emu:run | `artifacts/emu/run-20261222-201955/trace.jsonl` | `6e0d636833988af4...` | 518 | verification: pass |
| E-013 | emu:run | `artifacts/emu/run-20261222-201955/writes.jsonl` | `e3b0c44298fc1c14...` | 0 | verification: pass |
| E-014 | emu:run | `artifacts/emu/run-20261222-202001/reads.jsonl` | `fcac513e5f7314ad...` | 54 | verification: FAIL |
| E-015 | emu:run | `artifacts/emu/run-20261222-202001/result.json` | `81f3ca1dbbe1f32a...` | 2239 | verification: FAIL |
| E-016 | emu:run | `artifacts/emu/run-20261222-202001/trace.jsonl` | `379f50755cd88cb3...` | 114 | verification: FAIL |
| E-017 | emu:run | `artifacts/emu/run-20261222-202001/writes.jsonl` | `e3b0c44298fc1c14...` | 0 | verification: FAIL |
| E-018 | emu:run | `artifacts/emu/run-20261222-202016/result.json` | `d8d2460b4d966a5a...` | 1639 | verification: pass |
| E-019 | emu:run | `artifacts/emu/run-20261222-202016/trace.jsonl` | `fb4fd209d0e98eeb...` | 225 | verification: pass |
| E-020 | emu:run | `artifacts/emu/run-20261222-202017/result.json` | `d7529c66503996a9...` | 1639 | verification: pass |
| E-021 | emu:run | `artifacts/emu/run-20261222-202017/trace.jsonl` | `fb4fd209d0e98eeb...` | 225 | verification: pass |
| E-022 | emu:run | `artifacts/emu/run-20261222-204151/result.json` | `2b898f031362c189...` | 1730 | verification: pass |
| E-023 | emu:run | `artifacts/emu/run-20261222-204151/trace.jsonl` | `553aac159f51c885...` | 649 | verification: pass |
| E-024 | emu:run | `artifacts/emu/run-20261222-204155/reads.jsonl` | `0971b6bad985a543...` | 84 | verification: pass |
| E-025 | emu:run | `artifacts/emu/run-20261222-204155/result.json` | `8d66679bef031e20...` | 2111 | verification: pass |
| E-026 | emu:run | `artifacts/emu/run-20261222-204155/trace.jsonl` | `cf23ad70f5a81f07...` | 465 | verification: pass |
| E-027 | emu:run | `artifacts/emu/run-20261222-204155/writes.jsonl` | `e3b0c44298fc1c14...` | 0 | verification: pass |
| E-028 | emu:run | `artifacts/emu/run-20261222-204156-2/result.json` | `7f2c0415fdab6d49...` | 1609 | verification: pass |
| E-029 | emu:run | `artifacts/emu/run-20261222-204156-2/trace.jsonl` | `fb4fd209d0e98eeb...` | 225 | verification: pass |
| E-030 | emu:run | `artifacts/emu/run-20261222-204156/result.json` | `5167d40727bf84be...` | 1605 | verification: pass |
| E-031 | emu:run | `artifacts/emu/run-20261222-204156/trace.jsonl` | `fb4fd209d0e98eeb...` | 225 | verification: pass |
| E-032 | emu:run | `artifacts/emu/run-20261222-205515/reads.jsonl` | `0971b6bad985a543...` | 84 | verification: pass |
| E-033 | emu:run | `artifacts/emu/run-20261222-205515/result.json` | `cb4910a930c35fa2...` | 2072 | verification: pass |
| E-034 | emu:run | `artifacts/emu/run-20261222-205515/trace.jsonl` | `cf23ad70f5a81f07...` | 465 | verification: pass |
| E-035 | emu:run | `artifacts/emu/run-20261222-205515/writes.jsonl` | `e3b0c44298fc1c14...` | 0 | verification: pass |
| E-036 | strings | `artifacts/strings.json` | `8f1a9b20be6c9394...` | 1120 | verification: pass |
| E-037 | triage | `artifacts/triage.json` | `4544e4f57b2baaa4...` | 2613 | verification: pass |
| E-038 | yara:compile | `artifacts/yara/compile.json` | `09ec32052aa04ded...` | 247 | verification: pass |
| E-039 | yara:suggest | `artifacts/yara/draft.yara` | `7669f894013fe247...` | 740 | verification: pass |
| E-040 | yara:suggest | `artifacts/yara/features.json` | `7712131db92c7b2f...` | 1568 | verification: pass |
| E-041 | yara:validate | `artifacts/yara/validation.json` | `8467be8a98ea0d40...` | 1180 | verification: pass |

Stage argv is recorded in `manifest.json`; the hash above is the evidence anchor.

## 10. Limits

- Static analysis cannot prove runtime behaviour; emulation is bounded and non-OS.
- mashbox-decomp covers x86-64/x86/aarch64 PE/ELF and x86-64/aarch64 Mach-O; other architectures hand off to an external toolchain.
- vmp-unpack and unthemidator unpack and restore imports; neither devirtualizes.
- TVM listings are only meaningful when `truncated` is false; verify runs patched images on the host.
- Missing samples or tools are reported as NOT_RUN, never as a pass.

## 11. How this analysis is produced

This section documents the tool flow, not the sample: every other section is a projection of it.

### 11.1 The manifest is the single source of truth

- `manifest.json` (schema 2) holds the sample hashes, the active sample, an append-only `stages[]`, `plugins[]`, `harness{}` and `next[]` recommendations. Later sections read records, never memory.
- A stage record is `{id, status, tool, tool_version, started_at, duration_ms, argv, exit_code, summary, artifacts[], verification{gate, result, detail}, error}`; `status` is one of ok/partial/failed/skipped/not_run and `verification.result` one of pass/fail/not_run, so a refusal cannot be recorded as a success.
- Artifacts are hashed when the stage is recorded (`{path, sha256, size}`). A rerun that overwrites a path therefore invalidates the old citation instead of silently inheriting it.
- loaded plugins: core 1.0, unpack 1.0, devirt 1.0, decompile 1.0, mashbox 1.0, emulate 1.0, apk 1.0, apkaudit 1.0, capa 1.0, yara 1.0; registered tools: python-deps, xa-harness, vmp-unpack, unthemidator, tvm-python, mashbox-decomp, xa-emu, rust_ASC, droidsaw, apkparser, capa, yara-x.

### 11.2 Gates turn refusals into recorded NOT_RUN

- Adapters raise `GateError` when a precondition is missing: sample hash changed (`sample.hash`), wrong architecture (`native.*`), tool absent (`tool.missing`), host execution not authorised (`devirt.host_exec_denied`), no `.tvm0` (`devirt.no_tvm0`).
- `WorkflowRuntime` catches it and records the stage as `not_run` with `verification.result=not_run`. Optional injected stages (`optional_in_chain`) advance past a refusal; explicit profiles skip them and keep going; `auto` stops at required refusals. `_gate()` renders every non-pass as `not a pass`, which is what the tables above show.
- `pipeline.run` drives `HarnessSession` with `DeterministicDriver`: either it walks the `next[]` recommendations (profile `auto`, at most 40 steps) or a registered per-profile plan, stopping at the first failed stage.

### 11.3 Tool adapters

- `config.Settings.resolve_tool` resolves each binary: env override, then `config/xenoanalyzer.toml`, then `[tools.<name>]`, then `bin/`, then the 3rdparty build output; the first existing path wins and there is no PATH fallback. `toolchain.py` probes the registry's ToolSpecs and validates `path()`, and `xa doctor` is that same registry, not a second implementation.
- `src/xenoanalyzer/tools/*` are the subprocess adapters: `mashbox.py` (long-lived serve session, one JSON request per line, multi-arch ops), `vmpunpack.py`, `unthemidator.py`, `tvm.py` with `tvm_bridge.py` (run inside the TVM virtualenv), `rustasc.py`, `capa.py`, `apkaudit.py`, `yara_tool.py`.
- `util.run_process` uses argv arrays (never a shell), turns spawn failure and timeout into `ToolError`, and treats a non-zero exit as an error only when the caller asks (`check=True`): `xa-emu` reports a controlled stop in JSON while still exiting 3.
- `emulate.py` dispatches through registered `emulate` backends between the Rust `xa-emu` binary and the in-process `unicorn` backend (PE32 and unsupported-instruction fallback); `strings.py`/`triage.py`/`yara_rules.py` are native Python. Nothing re-implements a 3rdparty tool in Python except the emulation fallback.

### 11.4 Data flow and evidence

- `init -> triage -> route/profile -> plan stages -> report`. Each stage reads upstream artifacts and writes its own; the report reads only the manifest and the paths it names.
- Sections 1-8 are projections of stage records; section 9 assigns `E-001...` to the newest writer of each artifact path and prints its hash prefix and gate.
- `verify_evidence` re-hashes every cited artifact before the `report` stage is recorded; a mismatch fails that stage with `code=report.evidence`, so a report cannot outlive its evidence.

