"""Unicorn backend for controlled x86 emulation.

Fallback for ``xa-emu``: PE32 samples and instructions the Rust engine refuses as
unsupported. The payload mirrors xa-emu's RunReport so the stage shape does not
depend on the engine.
"""

from __future__ import annotations

import importlib.util
import json
import struct
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import capstone
import lief
from unicorn import (
    UC_ARCH_X86,
    UC_ERR_FETCH_UNMAPPED,
    UC_ERR_INSN_INVALID,
    UC_ERR_READ_UNMAPPED,
    UC_ERR_WRITE_UNMAPPED,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn import x86_const as x86

from .errors import GateError, XaError

DEFAULT_MAX_STEPS = 1_000_000
DEFAULT_TIMEOUT_MS = 10_000
DUMP_LIMIT = 1024 * 1024
TRACE_LIMIT = 2_000_000
WRITE_LIMIT = 100_000
READ_LIMIT = 2_000_000
READ_CAPTURE = 64

PAGE = 0x1000
STACK_BASE = 0x6000_0000
STACK_SIZE = 0x20_0000
CODE_STACK_BASE = 0x5000_0000
CODE_STACK_MIN = 0x10000
STUB_BASE = 0x7FF0_0000
STUB_SIZE = 0x10000
STUB_STRIDE = 8
MAX_STUBS = STUB_SIZE // STUB_STRIDE
SENTINEL_32 = 0x7FFF_1000
SENTINEL_64 = 0x7FF9_0000_1000
CODE_SENTINEL_32 = 0xDEAD_BEEF
CODE_SENTINEL_64 = 0xDEAD_BEEF_DEAD_BEEF
MAX_IMAGE = 0x1000_0000
MASK32 = 0xFFFF_FFFF
MASK64 = 0xFFFF_FFFF_FFFF_FFFF
HISTORY_LIMIT = 64
CLEANUP_SCAN = 8
ARG_SCAN = 16
MAX_INFERRED_ARGS = 32
MAX_INFERRED_BYTES = MAX_INFERRED_ARGS * 4
INFERRED_LIMIT = 32

# PE32 imports are stdcall: the callee must pop its arguments. Only APIs with
# a verified argument count get a ret imm16 stub; unknown PE32 imports stop
# before execution instead of guessing their stack cleanup.
_STDCALL_ARGC = {
    "NtClose": 1,
    "CloseHandle": 1,
    "VirtualAlloc": 4,
    "VirtualFree": 3,
    "VirtualProtect": 4,
    "LoadLibraryA": 1,
    "LoadLibraryW": 1,
    "GetProcAddress": 2,
    "GetModuleHandleA": 1,
    "GetModuleHandleW": 1,
    "Sleep": 1,
    "ExitProcess": 1,
    "ReadFile": 5,
    "WriteFile": 5,
    "CreateFileA": 7,
    "CreateFileW": 7,
    "GetLastError": 0,
}

_GPR32 = (
    ("eax", x86.UC_X86_REG_EAX),
    ("ebx", x86.UC_X86_REG_EBX),
    ("ecx", x86.UC_X86_REG_ECX),
    ("edx", x86.UC_X86_REG_EDX),
    ("esi", x86.UC_X86_REG_ESI),
    ("edi", x86.UC_X86_REG_EDI),
    ("ebp", x86.UC_X86_REG_EBP),
    ("esp", x86.UC_X86_REG_ESP),
    ("eip", x86.UC_X86_REG_EIP),
)
_GPR64 = (
    ("rax", x86.UC_X86_REG_RAX),
    ("rbx", x86.UC_X86_REG_RBX),
    ("rcx", x86.UC_X86_REG_RCX),
    ("rdx", x86.UC_X86_REG_RDX),
    ("rsi", x86.UC_X86_REG_RSI),
    ("rdi", x86.UC_X86_REG_RDI),
    ("rbp", x86.UC_X86_REG_RBP),
    ("rsp", x86.UC_X86_REG_RSP),
    ("r8", x86.UC_X86_REG_R8),
    ("r9", x86.UC_X86_REG_R9),
    ("r10", x86.UC_X86_REG_R10),
    ("r11", x86.UC_X86_REG_R11),
    ("r12", x86.UC_X86_REG_R12),
    ("r13", x86.UC_X86_REG_R13),
    ("r14", x86.UC_X86_REG_R14),
    ("r15", x86.UC_X86_REG_R15),
    ("rip", x86.UC_X86_REG_RIP),
)


_VEH_INSTALLED = False
_VEH_CALLBACK: Any = None


def _ensure_windows_veh() -> None:
    """Commit Unicorn's reserved JIT pages before faulthandler sees the AV."""
    global _VEH_INSTALLED, _VEH_CALLBACK
    if sys.platform != "win32" or _VEH_INSTALLED:
        return
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _ExceptionRecord(ctypes.Structure):
        _fields_ = [
            ("ExceptionCode", wintypes.DWORD),
            ("ExceptionFlags", wintypes.DWORD),
            ("ExceptionRecord", ctypes.c_void_p),
            ("ExceptionAddress", ctypes.c_void_p),
            ("NumberParameters", wintypes.DWORD),
            ("_pad", wintypes.DWORD),
            ("ExceptionInformation", ctypes.c_void_p * 15),
        ]

    class _ExceptionPointers(ctypes.Structure):
        _fields_ = [
            ("ExceptionRecord", ctypes.POINTER(_ExceptionRecord)),
            ("ContextRecord", ctypes.c_void_p),
        ]

    class _MemoryBasicInformation(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("PartitionId", wintypes.WORD),
            ("_pad", wintypes.WORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    virtual_query = kernel32.VirtualQuery
    virtual_query.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_MemoryBasicInformation),
        ctypes.c_size_t,
    ]
    virtual_query.restype = ctypes.c_size_t
    virtual_alloc = kernel32.VirtualAlloc
    virtual_alloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    virtual_alloc.restype = ctypes.c_void_p
    add_handler = kernel32.AddVectoredExceptionHandler
    add_handler.argtypes = [wintypes.ULONG, ctypes.c_void_p]
    add_handler.restype = ctypes.c_void_p

    def _handler(exception_pointers: Any) -> int:
        try:
            record = exception_pointers.contents.ExceptionRecord.contents
            if record.ExceptionCode != 0xC0000005 or record.NumberParameters < 2:
                return 0
            fault = int(record.ExceptionInformation[1])
            info = _MemoryBasicInformation()
            if not virtual_query(fault, ctypes.byref(info), ctypes.sizeof(info)):
                return 0
            if (
                info.State != 0x2000  # MEM_RESERVE
                or info.Type != 0x20000  # MEM_PRIVATE
                or info.AllocationProtect != 0x40  # PAGE_EXECUTE_READWRITE
                or info.RegionSize < 16 * 1024 * 1024
            ):
                return 0
            base = fault & ~0xFFF
            end = (info.BaseAddress or 0) + info.RegionSize
            size = min(4 * 1024 * 1024, end - base)
            if virtual_alloc(base, size, 0x1000, 0x40):  # MEM_COMMIT, PAGE_EXECUTE_READWRITE
                return -1  # EXCEPTION_CONTINUE_EXECUTION
        except Exception:
            pass
        return 0  # EXCEPTION_CONTINUE_SEARCH

    callback = ctypes.CFUNCTYPE(ctypes.c_long, ctypes.POINTER(_ExceptionPointers))(_handler)
    if add_handler(1, ctypes.cast(callback, ctypes.c_void_p)) is None:
        return
    _VEH_CALLBACK = callback
    _VEH_INSTALLED = True


def available() -> bool:
    return importlib.util.find_spec("unicorn") is not None


def require_available() -> None:
    if not available():
        raise GateError(
            "emu.unicorn_missing",
            "unicorn is not installed; install it with `uv sync` or `pip install unicorn`",
            result="not_run",
            code="emu.unicorn_missing",
        )


@dataclass
class _State:
    bits: int
    stack_base: int
    trace_enabled: bool
    watch_regs: list[str]
    watch_writes: bool
    capture_reads: bool
    steps: int = 0
    trace: list[dict[str, Any]] = field(default_factory=list)
    trace_truncated: bool = False
    writes: list[dict[str, Any]] = field(default_factory=list)
    reads: list[dict[str, Any]] = field(default_factory=list)
    interrupted: bool = False
    unknown_imports: dict[int, str] = field(default_factory=dict)
    import_stop: str | None = None
    import_stop_address: int | None = None
    history: deque[tuple[int, int, int]] = field(default_factory=lambda: deque(maxlen=HISTORY_LIMIT))
    inferred_imports: list[dict[str, Any]] = field(default_factory=list)

    @property
    def mask(self) -> int:
        return MASK32 if self.bits == 32 else MASK64

    @property
    def ip_reg(self) -> int:
        return x86.UC_X86_REG_EIP if self.bits == 32 else x86.UC_X86_REG_RIP

    @property
    def sp_reg(self) -> int:
        return x86.UC_X86_REG_ESP if self.bits == 32 else x86.UC_X86_REG_RSP


def run(
    *,
    mode: str,
    code: str | Path | None,
    image: str | Path | None,
    base: int | None,
    bits: int | None,
    start: int | None,
    until: int | None,
    args: list[int] | None,
    regs: dict[str, int] | None,
    max_steps: int | None,
    timeout_ms: int | None,
    stack: int | None,
    trace_path: str | Path | None,
    dump_path: str | Path | None,
    watch_writes: bool,
    watch_regs: list[str] | None,
    reads_path: str | Path | None,
    writes_path: str | Path | None,
) -> dict:
    """Run one emulation and return a payload shaped like xa-emu's RunReport."""
    require_available()
    _ensure_windows_veh()
    args = list(args or [])
    regs = dict(regs or {})
    watch_regs = list(watch_regs or [])
    steps_limit = int(max_steps or DEFAULT_MAX_STEPS)
    timeout = int(timeout_ms or DEFAULT_TIMEOUT_MS)
    if steps_limit <= 0 or timeout <= 0:
        raise XaError("max_steps and timeout_ms must be positive", code="bad-param")
    if len(args) > 16:
        raise XaError("at most 16 --arg values are supported", code="emu.arg")

    if mode == "pe":
        if image is None:
            raise XaError("mode=pe needs an image", code="bad-param")
        target = Path(image)
        if target.suffix.lower() == ".sys":
            raise GateError(
                "emu.kernel_unsupported",
                "kernel drivers (.sys) are out of scope; analyze them with an external native toolchain",
                result="not_run",
                code="emu.kernel_unsupported",
            )
        binary = _parse_pe(target)
        image_bits = _pe_bits(binary)
        if bits is not None and int(bits) != image_bits:
            raise GateError(
                "emu.arch",
                f"the image is {image_bits}-bit but --bits {bits} was requested",
                result="not_run",
                code="emu.arch",
            )
        bits = image_bits
        _validate_watch_regs(watch_regs, bits)
        try:
            uc, entry, sentinel, unknown_imports = _map_pe(target, binary, bits, stack)
        except UcError as exc:
            raise XaError(f"cannot map PE image: {exc}", code="emu.map") from exc
        if start is not None:
            image_base = int(binary.optional_header.imagebase)
            pc = image_base + int(start) if int(start) < image_base else int(start)
        else:
            pc = entry
        if args:
            _apply_stack_args(uc, bits, args)
        _apply_regs(uc, bits, regs)
        stop = int(until) if until is not None else sentinel
        stack_base = STACK_BASE
    elif mode == "code":
        if code is None or base is None:
            raise XaError("mode=code needs code and base", code="bad-param")
        if args:
            raise XaError("code mode takes --reg only, not --arg", code="emu.arg")
        bits = int(bits or 64)
        if bits not in (32, 64):
            raise XaError(f"unsupported code bitness: {bits}", code="bad-param")
        _validate_watch_regs(watch_regs, bits)
        try:
            uc, pc, sentinel = _map_code(Path(code), int(base), bits, stack)
        except UcError as exc:
            raise XaError(f"cannot map code: {exc}", code="emu.map") from exc
        unknown_imports = {}
        _apply_regs(uc, bits, regs)
        stop = int(until) if until is not None else sentinel
        stack_base = CODE_STACK_BASE
    else:
        raise XaError(f"unknown emulation mode: {mode!r}", code="bad-param")

    state = _State(
        bits=bits,
        stack_base=stack_base,
        trace_enabled=trace_path is not None,
        watch_regs=watch_regs,
        watch_writes=watch_writes or writes_path is not None,
        capture_reads=reads_path is not None,
        unknown_imports=unknown_imports,
    )
    _install_hooks(uc, state)
    started = time.monotonic()
    error: dict[str, Any] | None = None
    stop_reason = "error"
    try:
        uc.emu_start(pc, stop, timeout * 1000, steps_limit)
    except UcError as exc:
        stop_reason, error = _uc_error(exc, _read_reg(uc, state.ip_reg, state.mask))
    else:
        elapsed_ms = (time.monotonic() - started) * 1000
        if state.interrupted:
            stop_reason = "interrupt"
        elif state.import_stop is not None:
            stop_reason = "import"
            error = {
                "code": "emu.import_unknown",
                "message": (
                    f"cannot infer stack cleanup for PE32 import {state.import_stop}; "
                    "the return address or call site is unreadable"
                ),
                "address": hex(state.import_stop_address or 0),
                "opcode": None,
            }
        elif _read_reg(uc, state.ip_reg, state.mask) == stop:
            stop_reason = "exit"
        elif state.steps >= steps_limit:
            stop_reason = "limit"
        elif elapsed_ms >= timeout:
            stop_reason = "timeout"
        else:
            stop_reason = "halted"

    payload: dict[str, Any] = {
        "ok": stop_reason == "exit",
        "mode": mode,
        "image": str(image) if image is not None else None,
        "code": str(code) if code is not None else None,
        "start": hex(pc),
        "until": hex(stop),
        "stop_reason": stop_reason,
        "steps": state.steps,
        "bits": bits,
        "regs": _collect_regs(uc, state),
        "return_value": hex(
            _read_reg(uc, x86.UC_X86_REG_EAX if bits == 32 else x86.UC_X86_REG_RAX, state.mask)
        ),
        "trace": str(trace_path) if trace_path is not None else None,
        "trace_entries": len(state.trace),
        "trace_truncated": state.trace_truncated,
        "writes": len(state.writes),
        "reads": str(reads_path) if reads_path is not None else None,
        "read_entries": len(state.reads),
        "dump": str(dump_path) if dump_path is not None else None,
        "dump_start": None,
        "imports_emulated": mode == "pe" and state.import_stop is None,
        "inferred_imports": state.inferred_imports,
        "non_deterministic": False,
        "error": error,
    }
    if trace_path is not None:
        _write_jsonl(Path(trace_path), state.trace)
    if reads_path is not None:
        _write_jsonl(Path(reads_path), state.reads)
    if writes_path is not None:
        _write_jsonl(Path(writes_path), state.writes)
    if dump_path is not None:
        payload["dump_start"] = _dump_stack(uc, state, Path(dump_path))
    return payload


def _parse_pe(path: Path) -> Any:
    try:
        binary = lief.parse(str(path))
    except Exception as exc:  # lief raises its own exception types
        raise XaError(f"cannot parse PE {path}: {exc}", code="emu.parse") from exc
    if not isinstance(binary, lief.PE.Binary):
        raise XaError(f"cannot parse PE {path}", code="emu.parse")
    return binary


def _pe_bits(binary: Any) -> int:
    magic = binary.optional_header.magic
    if magic == lief.PE.PE_TYPE.PE32_PLUS:
        return 64
    if magic == lief.PE.PE_TYPE.PE32:
        return 32
    raise GateError("emu.arch", f"unsupported PE magic {magic}", result="not_run", code="emu.arch")


def _map_pe(
    path: Path, binary: Any, bits: int, stack: int | None
) -> tuple[Uc, int, int, dict[int, str]]:
    expected = lief.PE.Header.MACHINE_TYPES.I386 if bits == 32 else lief.PE.Header.MACHINE_TYPES.AMD64
    if binary.header.machine != expected:
        raise GateError(
            "emu.arch",
            f"unicorn backend handles x86 only ({bits}-bit); machine is {binary.header.machine}",
            result="not_run",
            code="emu.arch",
        )
    base = int(binary.optional_header.imagebase)
    size = int(binary.optional_header.sizeof_image)
    entry_rva = int(binary.optional_header.addressof_entrypoint)
    if entry_rva == 0:
        raise GateError("emu.entry", "image has no entry point", result="not_run", code="emu.entry")
    if size <= 0 or size > MAX_IMAGE:
        raise XaError(f"refusing image size {size:#x}", code="emu.image_size")
    if bits == 32 and base + size > 0x1_0000_0000:
        raise XaError("image does not fit in 32-bit memory", code="emu.image_size")
    stack_size = _align(int(stack or STACK_SIZE))
    sentinel = SENTINEL_32 if bits == 32 else SENTINEL_64
    image_size = _align(size)
    if (
        _overlaps(base, image_size, STACK_BASE, stack_size)
        or _overlaps(base, image_size, STUB_BASE, STUB_SIZE)
        or _overlaps(base, image_size, sentinel, PAGE)
    ):
        raise XaError("image overlaps reserved emulation memory", code="emu.map")

    data = path.read_bytes()
    uc = Uc(UC_ARCH_X86, UC_MODE_32 if bits == 32 else UC_MODE_64)
    uc.reg_write(x86.UC_X86_REG_EFLAGS, 0x202)
    uc.mem_map(base, image_size, UC_PROT_ALL)
    headers = min(int(binary.optional_header.sizeof_headers), len(data), size)
    if headers:
        uc.mem_write(base, data[:headers])
    for section in binary.sections:
        rva = int(section.virtual_address)
        raw_ptr = int(section.pointerto_raw_data)
        raw_size = int(section.sizeof_raw_data)
        if rva == 0 or raw_ptr == 0 or raw_size == 0 or rva >= size:
            continue
        chunk = data[raw_ptr : raw_ptr + min(raw_size, size - rva)]
        if chunk:
            uc.mem_write(base + rva, chunk)

    uc.mem_map(STUB_BASE, STUB_SIZE, UC_PROT_ALL)
    uc.mem_write(STUB_BASE, b"\x31\xc0\xc3")  # xor eax, eax; ret
    uc.mem_map(sentinel, PAGE, UC_PROT_ALL)
    uc.mem_write(sentinel, b"\xcc")

    unknown_imports = _patch_imports(uc, binary, base, size, bits)
    uc.mem_map(STACK_BASE, stack_size, UC_PROT_READ | UC_PROT_WRITE)
    sp = STACK_BASE + stack_size - 0x1000
    uc.mem_write(sp, _pack(sentinel, bits))
    uc.reg_write(state_sp_reg(bits), sp)
    return uc, base + entry_rva, sentinel, unknown_imports


def _map_code(path: Path, base: int, bits: int, stack: int | None) -> tuple[Uc, int, int]:
    blob = path.read_bytes()
    if not blob:
        raise XaError(f"{path} is empty", code="emu.io")
    if base <= 0 or base % PAGE:
        raise XaError(f"code base {base:#x} must be page-aligned", code="emu.map")
    if base + len(blob) > (MASK32 if bits == 32 else MASK64) + 1:
        raise XaError(f"code does not fit in {bits}-bit memory", code="bad-param")
    uc = Uc(UC_ARCH_X86, UC_MODE_32 if bits == 32 else UC_MODE_64)
    uc.reg_write(x86.UC_X86_REG_EFLAGS, 0x202)
    uc.mem_map(base, _align(len(blob)), UC_PROT_ALL)
    uc.mem_write(base, blob)
    size = max(_align(int(stack or CODE_STACK_MIN)), CODE_STACK_MIN)
    uc.mem_map(CODE_STACK_BASE, size, UC_PROT_READ | UC_PROT_WRITE)
    sp = CODE_STACK_BASE + size - 0x1000
    sentinel = CODE_SENTINEL_32 if bits == 32 else CODE_SENTINEL_64
    uc.mem_write(sp, _pack(sentinel, bits))
    uc.reg_write(state_sp_reg(bits), sp)
    return uc, base, sentinel


def _patch_imports(
    uc: Uc, binary: Any, base: int, size: int, bits: int
) -> dict[int, str]:
    unknown_imports: dict[int, str] = {}
    patched = 0
    try:
        modules = list(binary.imports)
    except Exception:
        return unknown_imports
    for module in modules:
        try:
            entries = list(module.entries)
        except Exception:
            continue
        for entry in entries:
            try:
                rva = int(entry.iat_address)
            except Exception:
                continue
            if rva == 0:
                continue
            va = rva if rva >= base else base + rva
            width = 4 if bits == 32 else 8
            if not (base <= va + width <= base + size):
                continue
            if patched >= MAX_STUBS:
                raise XaError("too many imports for the stub region", code="emu.imports")
            stub = STUB_BASE + patched * STUB_STRIDE
            name = str(getattr(entry, "name", "") or "")
            if bits == 32 and name not in _STDCALL_ARGC:
                label = name or f"ordinal#{getattr(entry, 'ordinal', '?')}"
                uc.mem_write(stub, b"\xcc")
                unknown_imports[stub] = label
            else:
                argc = _STDCALL_ARGC.get(name, 0) if bits == 32 else 0
                code = b"\x31\xc0" + (b"\xc3" if argc == 0 else b"\xc2" + struct.pack("<H", argc * 4))
                uc.mem_write(stub, code)
            try:
                uc.mem_write(va, _pack(stub, bits))
            except UcError:
                continue
            patched += 1
    return unknown_imports


def _apply_stack_args(uc: Uc, bits: int, args: list[int]) -> None:
    if bits == 32:
        sp = uc.reg_read(x86.UC_X86_REG_ESP)
        for value in reversed(args):
            sp -= 4
            uc.mem_write(sp, struct.pack("<I", int(value) & MASK32))
        sp -= 4
        uc.mem_write(sp, struct.pack("<I", SENTINEL_32))
        uc.reg_write(x86.UC_X86_REG_ESP, sp)
        return
    sp = uc.reg_read(x86.UC_X86_REG_RSP)
    for index, value in enumerate(args[:4]):
        uc.reg_write(
            (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9)[index],
            int(value) & MASK64,
        )
    for index, value in enumerate(args[4:]):
        uc.mem_write(sp + 0x28 + 8 * index, struct.pack("<Q", int(value) & MASK64))


def _apply_regs(uc: Uc, bits: int, regs: dict[str, int]) -> None:
    for name, value in regs.items():
        register = _register(name, bits)
        if register is None:
            raise XaError(f"unknown register {name}", code="emu.arg")
        uc.reg_write(register, int(value) & (MASK32 if bits == 32 else MASK64))


def _validate_watch_regs(names: list[str], bits: int) -> None:
    for name in names:
        if _register(name, bits) is None:
            raise XaError(f"unknown register {name}", code="emu.arg")


def _register(name: str, bits: int) -> int | None:
    text = name.strip().lower()
    if text == "eflags":
        return x86.UC_X86_REG_EFLAGS
    for candidate, register in _GPR32 if bits == 32 else _GPR64:
        if candidate == text:
            return register
    return None


def state_sp_reg(bits: int) -> int:
    return x86.UC_X86_REG_ESP if bits == 32 else x86.UC_X86_REG_RSP


def _install_hooks(uc: Uc, state: _State) -> None:
    uc.hook_add(UC_HOOK_CODE, _on_code, user_data=state)
    if state.watch_writes:
        uc.hook_add(UC_HOOK_MEM_WRITE, _on_write, user_data=state)
    if state.capture_reads:
        uc.hook_add(UC_HOOK_MEM_READ, _on_read, user_data=state)
    uc.hook_add(UC_HOOK_INTR, _on_interrupt, user_data=state)


def _on_code(uc: Uc, address: int, size: int, state: _State) -> None:
    name = state.unknown_imports.get(address)
    if name is not None:
        _resume_unknown_import(uc, address, name, state)
        return
    state.history.append((address, int(size), _read_reg(uc, state.sp_reg, state.mask)))
    state.steps += 1
    if not state.trace_enabled:
        return
    if len(state.trace) >= TRACE_LIMIT:
        state.trace_truncated = True
        return
    try:
        blob = bytes(uc.mem_read(address, min(int(size), 15)))
    except UcError:
        blob = b""
    entry: dict[str, Any] = {
        "seq": len(state.trace),
        "rip" if state.bits == 64 else "eip": hex(address),
        "len": int(size),
        "bytes": blob.hex(),
    }
    watched: dict[str, str] = {}
    for name in state.watch_regs:
        register = _register(name, state.bits)
        if register is not None:
            watched[name] = hex(uc.reg_read(register) & state.mask)
    if watched:
        entry["regs"] = watched
    state.trace.append(entry)


def _resume_unknown_import(uc: Uc, address: int, name: str, state: _State) -> None:
    try:
        esp = _read_reg(uc, state.sp_reg, state.mask)
        ret = struct.unpack("<I", bytes(uc.mem_read(esp, 4)))[0]
        if ret == 0 or not _is_call_site(uc, state, esp):
            raise UcError(UC_ERR_FETCH_UNMAPPED)
        info = _infer_import(uc, state, name, address, esp, ret)
    except (UcError, struct.error):
        state.import_stop = name
        state.import_stop_address = address
        uc.emu_stop()
        return
    uc.reg_write(x86.UC_X86_REG_EAX, 0)
    uc.reg_write(x86.UC_X86_REG_EIP, info["ret"])
    uc.reg_write(x86.UC_X86_REG_ESP, info["esp_after"])
    key = (info["name"], info["argc"], info["source"])
    if len(state.inferred_imports) < INFERRED_LIMIT and all(
        (entry["name"], entry["argc"], entry["source"]) != key
        for entry in state.inferred_imports
    ):
        state.inferred_imports.append(_import_evidence(info))


def _is_call_site(uc: Uc, state: _State, esp: int) -> bool:
    if not state.history:
        return False
    address, _size, esp_before = state.history[-1]
    if esp_before != esp + 4:
        return False
    insn = _decode_at(uc, address, _disassembler(state.bits))
    return bool(insn and insn.group(capstone.CS_GRP_CALL))


def _import_evidence(info: dict[str, Any]) -> dict[str, Any]:
    entry = dict(info)
    for key in ("ret", "esp_entry", "esp_call", "esp_after"):
        entry[key] = hex(int(entry[key]))
    return entry


def _infer_import(
    uc: Uc, state: _State, name: str, stub: int, esp: int, ret: int
) -> dict[str, Any]:
    """Infer how a PE32 import cleans its stack from the call site.

    cdecl callers adjust esp after the call; stdcall/implicit-this callers leave
    it to the callee, so the callee cleanup comes from the bytes the caller
    pushed or reserved before the call. Pops of registers saved before the call
    are frame/register restores, not argument cleanup.
    """
    pushed = _pushed_registers(uc, state)
    caller_cleanup, restored = _caller_cleanup(uc, ret, state.bits, pushed)
    stack_argc, stack_source, confidence, run_regs = _callee_argc(uc, state, esp)
    saved = [reg for reg in run_regs if reg is not None and reg in restored]
    stack_argc = max(0, stack_argc - len(saved))
    if caller_cleanup is not None:
        if stack_argc and caller_cleanup == stack_argc * 4:
            argc = stack_argc
            confidence = "high"
        elif stack_argc:
            argc = min(caller_cleanup // 4, MAX_INFERRED_ARGS)
            confidence = "medium"
        else:
            argc = 0
            confidence = "medium"
        source = "caller_cleanup" if stack_argc else "caller_frame"
        cleanup = 0
    else:
        argc = stack_argc
        source = stack_source
        cleanup = stack_argc * 4
    md = _disassembler(state.bits)
    return {
        "name": name,
        "stub": hex(stub),
        "ret": ret,
        "argc": argc,
        "cleanup": cleanup,
        "source": source,
        "stack_source": stack_source,
        "confidence": confidence,
        "caller_cleanup": caller_cleanup or 0,
        "stack_argc": stack_argc,
        "saved_regs": [md.reg_name(reg) for reg in saved],
        "esp_entry": esp,
        "esp_call": esp + 4,
        "esp_after": esp + 4 + cleanup,
    }


def _pushed_registers(uc: Uc, state: _State) -> set[int]:
    if len(state.history) < 2:
        return set()
    md = _disassembler(state.bits)
    pushed: set[int] = set()
    for index in range(len(state.history) - 2, max(-1, len(state.history) - 2 - HISTORY_LIMIT), -1):
        insn = _decode_at(uc, state.history[index][0], md)
        if insn is None:
            break
        if insn.group(capstone.CS_GRP_CALL) or insn.group(capstone.CS_GRP_RET):
            break
        if insn.mnemonic == "push" and insn.operands:
            operand = insn.operands[0]
            if operand.type == capstone.x86.X86_OP_REG:
                pushed.add(operand.reg)
    return pushed


def _callee_argc(
    uc: Uc, state: _State, esp: int
) -> tuple[int, str, str, list[int | None]]:
    history = state.history
    if len(history) < 2:
        return 0, "none", "low", []
    call_index = len(history) - 1
    if history[call_index][2] != esp + 4:
        return 0, "none", "low", []
    md = _disassembler(state.bits)
    pushes = 0
    run_regs: list[int | None] = []
    index = call_index - 1
    while index >= 0:
        insn = _decode_at(uc, history[index][0], md)
        if insn is None or insn.mnemonic != "push":
            break
        delta = history[index][2] - history[index + 1][2]
        pushes += delta if delta > 0 else 4
        register = None
        if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_REG:
            register = insn.operands[0].reg
        run_regs.append(register)
        index -= 1
    if pushes:
        return min(pushes // 4, MAX_INFERRED_ARGS), "pushes", "high", run_regs

    slots = 0
    reserved = 0
    for index in range(call_index - 1, max(-1, call_index - 1 - ARG_SCAN), -1):
        insn = _decode_at(uc, history[index][0], md)
        if insn is None:
            break
        if insn.group(capstone.CS_GRP_CALL) or insn.group(capstone.CS_GRP_RET):
            break
        if insn.group(capstone.CS_GRP_JUMP):
            break
        if (
            index == call_index - 1
            and insn.mnemonic == "sub"
            and _reg_operand(insn, 0, capstone.x86.X86_REG_ESP)
        ):
            value = _imm_operand(insn, 1)
            if value is not None and value > 0:
                reserved = max(reserved, min(int(value), MAX_INFERRED_BYTES))
        slot = _esp_store_disp(insn)
        if slot is not None:
            slots = max(slots, min(slot + 4, MAX_INFERRED_BYTES))
    if slots:
        return min(slots // 4, MAX_INFERRED_ARGS), "esp_slots", "medium", []
    if reserved:
        return min(reserved // 4, MAX_INFERRED_ARGS), "sub_esp", "medium", []
    return 0, "none", "low", []


def _caller_cleanup(
    uc: Uc, address: int, bits: int, pushed: set[int]
) -> tuple[int | None, set[int]]:
    blob = _read_code(uc, address, 64)
    if not blob:
        return None, set()
    md = _disassembler(bits)
    instructions = list(md.disasm(blob, address))
    restored: set[int] = set()
    for index, insn in enumerate(instructions[:CLEANUP_SCAN]):
        if insn.group(capstone.CS_GRP_CALL) or insn.group(capstone.CS_GRP_RET):
            break
        if insn.group(capstone.CS_GRP_JUMP):
            break
        if insn.mnemonic == "add" and _reg_operand(insn, 0, capstone.x86.X86_REG_ESP):
            value = _imm_operand(insn, 1)
            if value is not None and value > 0:
                return int(value), restored
        if insn.mnemonic == "lea" and _reg_operand(insn, 0, capstone.x86.X86_REG_ESP):
            slot = _esp_mem_disp(insn, 1)
            if slot is not None and slot > 0:
                return min(slot, MAX_INFERRED_BYTES), restored
        if insn.mnemonic in ("pop", "popad", "popal"):
            total, saved = _pop_cleanup(instructions[index:index + CLEANUP_SCAN], pushed)
            restored |= saved
            if total:
                return total, restored
            continue
    return None, restored


_CALLEE_SAVED = {
    capstone.x86.X86_REG_EBX,
    capstone.x86.X86_REG_ESI,
    capstone.x86.X86_REG_EDI,
    capstone.x86.X86_REG_EBP,
    capstone.x86.X86_REG_ESP,
}


def _pop_cleanup(items: list[capstone.CsInsn], pushed: set[int]) -> tuple[int, set[int]]:
    """Count argument-discarding pops; saved-register pops are frame restores."""
    total = 0
    restored: set[int] = set()
    for insn in items:
        if insn.mnemonic == "pop":
            register = None
            if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_REG:
                register = insn.operands[0].reg
            if register is not None and (register in pushed or register in _CALLEE_SAVED):
                restored.add(register)
                continue
            total += 4
        elif insn.mnemonic in ("popad", "popal"):
            break
        else:
            break
    return total, restored


_DISASM_CACHE: dict[int, capstone.Cs] = {}


def _disassembler(bits: int) -> capstone.Cs:
    md = _DISASM_CACHE.get(bits)
    if md is None:
        md = capstone.Cs(
            capstone.CS_ARCH_X86,
            capstone.CS_MODE_32 if bits == 32 else capstone.CS_MODE_64,
        )
        md.detail = True
        _DISASM_CACHE[bits] = md
    return md


def _decode_at(uc: Uc, address: int, md: capstone.Cs) -> capstone.CsInsn | None:
    blob = _read_code(uc, address, 16)
    if not blob:
        return None
    for insn in md.disasm(blob, address):
        return insn if insn.address == address else None
    return None


def _read_code(uc: Uc, address: int, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        page_left = PAGE - (address & (PAGE - 1))
        take = min(remaining, page_left)
        try:
            chunks.append(bytes(uc.mem_read(address, take)))
        except UcError:
            break
        address += take
        remaining -= take
    return b"".join(chunks)


def _reg_operand(insn: capstone.CsInsn, index: int, register: int) -> bool:
    if len(insn.operands) <= index:
        return False
    operand = insn.operands[index]
    return operand.type == capstone.x86.X86_OP_REG and operand.reg == register


def _imm_operand(insn: capstone.CsInsn, index: int) -> int | None:
    if len(insn.operands) <= index:
        return None
    operand = insn.operands[index]
    return int(operand.imm) if operand.type == capstone.x86.X86_OP_IMM else None


def _esp_store_disp(insn: capstone.CsInsn) -> int | None:
    if not insn.operands:
        return None
    if not insn.mnemonic.startswith(("mov", "stos", "fst")):
        return None
    return _esp_mem_disp(insn, 0)


def _esp_mem_disp(insn: capstone.CsInsn, index: int) -> int | None:
    if len(insn.operands) <= index:
        return None
    target = insn.operands[index]
    if target.type != capstone.x86.X86_OP_MEM:
        return None
    if target.mem.base != capstone.x86.X86_REG_ESP or target.mem.index != 0:
        return None
    return max(0, int(target.mem.disp))


def _on_write(uc: Uc, access: int, address: int, size: int, value: int, state: _State) -> None:
    if len(state.writes) >= WRITE_LIMIT:
        return
    state.writes.append(
        {"seq": len(state.writes), "address": hex(address), "size": int(size), "value": int(value)}
    )


def _on_read(uc: Uc, access: int, address: int, size: int, value: int, state: _State) -> None:
    if len(state.reads) >= READ_LIMIT:
        return
    width = min(int(size), READ_CAPTURE)
    try:
        blob = bytes(uc.mem_read(address, width))
    except UcError:
        blob = b""
    state.reads.append(
        {
            "seq": len(state.reads),
            "address": hex(address),
            "size": int(size),
            "len": len(blob),
            "value": blob.hex(),
        }
    )


def _on_interrupt(uc: Uc, number: int, state: _State) -> None:
    state.interrupted = True
    uc.emu_stop()


def _read_reg(uc: Uc, register: int, mask: int) -> int:
    return uc.reg_read(register) & mask


def _collect_regs(uc: Uc, state: _State) -> dict[str, str]:
    table = _GPR32 if state.bits == 32 else _GPR64
    return {name: hex(_read_reg(uc, register, state.mask)) for name, register in table}


def _uc_error(exc: UcError, pc: int) -> tuple[str, dict[str, Any]]:
    errno = getattr(exc, "errno", None)
    if errno == UC_ERR_INSN_INVALID:
        reason, code = "invalid", "emu.invalid_instruction"
    elif errno in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_FETCH_UNMAPPED):
        reason, code = "error", "emu.memory"
    else:
        reason, code = "error", "emu.error"
    return reason, {"code": code, "message": str(exc), "address": hex(pc), "opcode": None}


def _dump_stack(uc: Uc, state: _State, path: Path) -> str | None:
    try:
        sp = _read_reg(uc, state.sp_reg, state.mask)
        low = min(state.stack_base, sp)
        start = sp - DUMP_LIMIT if sp - low > DUMP_LIMIT else low
        blob = bytes(uc.mem_read(start, sp - start)) if start < sp else b""
    except UcError:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)
    return hex(start)


def _write_jsonl(path: Path, entries: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _pack(value: int, bits: int) -> bytes:
    return struct.pack("<I" if bits == 32 else "<Q", value & (MASK32 if bits == 32 else MASK64))


def _align(value: int) -> int:
    return max(PAGE, (int(value) + PAGE - 1) // PAGE * PAGE)


def _overlaps(start: int, size: int, other_start: int, other_size: int) -> bool:
    return start < other_start + other_size and other_start < start + size
