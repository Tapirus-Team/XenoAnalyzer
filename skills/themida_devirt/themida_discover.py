#!/usr/bin/env python3
"""Extract a Themida 3.2.x x64 target profile.

Static: PE/section roles, .boot shell shape, chunk driver location.
Optional (Unicorn): off-line .boot aPLib unpacking into the zero-raw
protected section, chunk table, SecureEngine EP, and VM handler table scan.
Runtime-only fields (snapshot, sentinel context offsets, macro semantics,
golden outputs) are reported as NOT_RUN until a matching --dump is supplied
or the downstream stage runs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def i32(b: bytes, o: int) -> int:
    return struct.unpack_from("<i", b, o)[0]


def u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


@dataclass
class Section:
    index: int
    name: str
    rva: int
    vsize: int
    raw_ptr: int
    raw_size: int
    flags: int
    entropy: float

    @property
    def executable(self) -> bool:
        return bool(self.flags & 0x20000000)

    @property
    def readable(self) -> bool:
        return self.raw_size > 0

    def dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "va": self.rva,
            "vsize": self.vsize,
            "raw_ptr": self.raw_ptr,
            "raw_size": self.raw_size,
            "flags": self.flags,
            "entropy": round(self.entropy, 4),
        }


class Image:
    def __init__(self, path: Path, dump: Path | None = None) -> None:
        self.path = path
        self.raw = path.read_bytes()
        if len(self.raw) < 0x40 or self.raw[:2] != b"MZ":
            raise ValueError(f"{path}: not an MZ file")
        e_lfanew = u32(self.raw, 0x3C)
        if self.raw[e_lfanew : e_lfanew + 4] != b"PE\0\0":
            raise ValueError(f"{path}: missing PE signature")
        coff = e_lfanew + 4
        nsec = u16(self.raw, coff + 2)
        opt_size = u16(self.raw, coff + 16)
        opt = coff + 20
        magic = u16(self.raw, opt)
        if magic != 0x20B:
            raise ValueError(f"{path}: expected PE32+ x64, got magic {magic:#x}")
        self.image_base = u64(self.raw, opt + 0x18)
        self.entry_rva = u32(self.raw, opt + 0x10)
        self.size_of_image = u32(self.raw, opt + 0x38)
        self.size_of_headers = u32(self.raw, opt + 0x3C)
        dd_off = opt + 0x70
        self.data_dirs = [struct.unpack_from("<II", self.raw, dd_off + 8 * i) for i in range(16)]
        sec_off = opt + opt_size
        self.sections = []
        for i in range(nsec):
            base = sec_off + i * 40
            name = self.raw[base : base + 8].rstrip(b"\0").decode("latin-1")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", self.raw, base + 8)
            flags = u32(self.raw, base + 36)
            blob = self.raw[rptr : rptr + rsize] if rptr + rsize <= len(self.raw) else b""
            self.sections.append(Section(i, name, va, vsize, rptr, rsize, flags, entropy(blob)))
        self.dump = dump.read_bytes() if dump else None

    def read_rva(self, rva: int, size: int) -> bytes | None:
        if self.dump is not None:
            if rva < 0 or rva + size > len(self.dump):
                return None
            return self.dump[rva : rva + size]
        if rva < 0:
            return None
        if rva < self.size_of_headers and rva + size <= min(len(self.raw), self.size_of_headers):
            return self.raw[rva : rva + size]
        out = bytearray()
        cur, end = rva, rva + size
        while cur < end:
            hit = None
            for sec in self.sections:
                if sec.rva <= cur < sec.rva + sec.raw_size:
                    hit = sec
                    break
            if hit is None:
                return None
            off = hit.raw_ptr + (cur - hit.rva)
            take = min(end - cur, hit.rva + hit.raw_size - cur)
            if off + take > len(self.raw):
                return None
            out += self.raw[off : off + take]
            cur += take
        return bytes(out)

    def section_raw(self, sec: Section) -> bytes:
        if sec.raw_ptr + sec.raw_size > len(self.raw):
            return b""
        return self.raw[sec.raw_ptr : sec.raw_ptr + sec.raw_size]


def classify_sections(img: Image) -> tuple[Section | None, Section | None, list[Section]]:
    boot = None
    for sec in img.sections:
        if sec.raw_size and sec.executable and sec.rva <= img.entry_rva < sec.rva + max(sec.vsize, sec.raw_size):
            boot = sec
            break
    protected = None
    candidates = [s for s in img.sections if s.raw_size == 0 and s.vsize >= 0x10000]
    if candidates:
        protected = max(candidates, key=lambda s: s.vsize)
        if protected.name.lower() == ".boot":
            protected = None
    if protected is None:
        candidates = [s for s in img.sections if s.raw_size == 0 and s is not boot]
        if candidates:
            protected = max(candidates, key=lambda s: s.vsize)
    original = [s for s in img.sections if s is not boot and s is not protected]
    return boot, protected, original


def boot_static_shape(img: Image, boot: Section) -> dict[str, Any]:
    braw = img.section_raw(boot)
    bva = boot.rva
    ep_off = img.entry_rva - boot.rva
    info: dict[str, Any] = {
        "section": boot.name,
        "buffer_resolved": False,
        "depacker_range": None,
        "driver_range": None,
        "driver_entry_rva": None,
        "call_rax_rva": None,
        "aplib_like": False,
    }
    if ep_off < 0 or ep_off + 5 > len(braw):
        return info
    if braw[ep_off] == 0xE8:
        target = (bva + ep_off + 5 + i32(braw, ep_off + 1)) & 0xFFFFFFFF
        if boot.rva <= target < boot.rva + len(braw):
            info["driver_entry_rva"] = target
    if info["driver_entry_rva"] is None:
        info["driver_entry_rva"] = img.entry_rva + 5
    info["depacker_range"] = [img.entry_rva + 5, info["driver_entry_rva"]]
    call_addr = None
    start = (info["driver_entry_rva"] - bva) if info["driver_entry_rva"] is not None else 0
    for i in range(max(0, start), len(braw) - 10):
        if braw[i : i + 2] == b"\xff\xd0" and b"\x48\x01\xc7" in braw[i + 2 : i + 12]:
            call_addr = bva + i
            break
    if call_addr is None:
        for i in range(max(0, start), len(braw) - 2):
            if braw[i : i + 2] == b"\xff\xd0":
                call_addr = bva + i
                break
    info["call_rax_rva"] = call_addr
    info["aplib_like"] = braw[ep_off] == 0xE8 and info["call_rax_rva"] is not None
    return info


def emulate_boot(img: Image, boot: Section, protected: Section, max_insns: int) -> tuple[dict[str, Any] | None, bytes | None, str | None]:
    try:
        from unicorn import (UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, UC_HOOK_CODE,
                             Uc, UcError)
        from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RSI
    except Exception as exc:
        return None, None, f"unicorn unavailable: {exc}"

    shape = boot_static_shape(img, boot)
    call_addr = shape.get("call_rax_rva")
    if call_addr is None:
        return None, None, "boot driver call rax pattern not found"

    try:
        size = (img.size_of_image + 0xFFF) & ~0xFFF
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(img.image_base, size, UC_PROT_ALL)
        uc.mem_write(img.image_base, img.raw[: img.size_of_headers])
        for sec in img.sections:
            blob = img.section_raw(sec)
            if blob:
                uc.mem_write(img.image_base + sec.rva, blob)
        stack_top = 0x2000000
        stack_size = 0x200000
        uc.mem_map(stack_top - stack_size, stack_size, UC_PROT_ALL)
        uc.reg_write(UC_X86_REG_RSP, stack_top - 0x1000)
        ep = img.image_base + img.entry_rva
        calls: list[dict[str, int]] = []
        pending: dict[str, int] = {}
        stop: dict[str, Any] = {"target": None}

        def on_call_site(uc: Any, address: int, size_: int, user: Any) -> None:
            pending["rsi"] = uc.reg_read(UC_X86_REG_RSI)
            pending["rdi"] = uc.reg_read(UC_X86_REG_RDI)

        def on_call_return(uc: Any, address: int, size_: int, user: Any) -> None:
            rsi_after = uc.reg_read(UC_X86_REG_RSI)
            rax = uc.reg_read(UC_X86_REG_RAX)
            calls.append(
                {
                    "src_rva": pending.get("rsi", 0) - img.image_base,
                    "packed_size": rsi_after - pending.get("rsi", 0),
                    "dst_rva": pending.get("rdi", 0) - img.image_base,
                    "unpacked_size": rax & 0xFFFFFFFF,
                }
            )

        def on_protected(uc: Any, address: int, size_: int, user: Any) -> None:
            stop["target"] = address - img.image_base
            uc.emu_stop()

        call_va = img.image_base + call_addr

        def on_boot_code(uc: Any, address: int, size_: int, user: Any) -> None:
            if address == call_va:
                on_call_site(uc, address, size_, user)
            elif address == call_va + 2:
                on_call_return(uc, address, size_, user)

        uc.hook_add(UC_HOOK_CODE, on_boot_code, begin=call_va, end=call_va + 2)
        prot_begin = img.image_base + protected.rva
        prot_end = prot_begin + protected.vsize - 1
        uc.hook_add(UC_HOOK_CODE, on_protected, begin=prot_begin, end=prot_end)
        try:
            uc.emu_start(ep, 0, count=max_insns)
        except UcError as exc:
            return None, None, f"unicorn emulation stopped: {exc} (captured {len(calls)} chunks)"
        if stop["target"] is None:
            return None, None, f"emulation ended without entering {protected.name} (captured {len(calls)} chunks)"
        mem = bytes(uc.mem_read(img.image_base, size))
        chunks = calls
        if not chunks:
            return None, mem, "no boot chunk calls captured"
        first_src = chunks[0]["src_rva"]
        count_val = mem[first_src - 1] if 0 < first_src <= len(mem) else None
        result = {
            "ep_rva": img.entry_rva,
            "section": boot.name,
            "depacker_range": shape.get("depacker_range"),
            "driver_range": [shape.get("driver_entry_rva"), (first_src - 1) if first_src else None],
            "chunk_count": count_val if count_val and 0 < count_val <= 64 else len(chunks),
            "chunks": chunks,
            "secure_engine_ep_rva": stop["target"],
            "total_unpacked": sum(c["unpacked_size"] for c in chunks),
            "method": "unicorn-aplib-offline",
            "call_rax_rva": call_addr,
        }
        return result, mem, None
    except Exception as exc:
        return None, None, f"boot emulation failed: {exc}"


def scan_handler_tables(mem: bytes, protected: Section, img: Image) -> list[dict[str, Any]]:
    base_rva = protected.rva
    end_rva = base_rva + protected.vsize
    if base_rva < 0 or end_rva > len(mem):
        return []
    valid = bytearray(protected.vsize)
    for rva in range(base_rva, end_rva - 5):
        if mem[rva] == 0xE9:
            tgt = rva + 5 + i32(mem, rva + 1)
            if base_rva <= tgt < end_rva:
                valid[rva - base_rva] = 1

    def valid_entry(value: int) -> bool:
        idx = value - base_rva
        return 0 <= idx < len(valid) and bool(valid[idx])

    candidates: list[tuple[int, int]] = []
    limit = end_rva - 8 * 8
    pos = base_rva
    while pos < limit:
        first = u64(mem, pos)
        if not valid_entry(first) or not valid_entry(u64(mem, pos + 8)):
            pos += 1
            continue
        count = 1
        while count < 4096 and pos + count * 8 + 8 <= end_rva:
            v = u64(mem, pos + count * 8)
            if not valid_entry(v):
                break
            count += 1
        if count >= 16:
            candidates.append((pos, count))
            pos += count * 8
        else:
            pos += 1
    candidates.sort(key=lambda x: x[1], reverse=True)
    out = []
    for rva, count in candidates[:8]:
        vals = [u64(mem, rva + i * 8) for i in range(count)]
        out.append(
            {
                "base_rva": rva,
                "base_va": img.image_base + rva,
                "entries": count,
                "target_min_rva": min(vals),
                "target_max_rva": max(vals),
                "pair_plus5_ratio": round(
                    sum(1 for a, b in zip(vals, vals[1:]) if b == a + 5) / max(1, count - 1), 4
                ),
            }
        )
    return out


def scan_snapshot(img: Image, protect: Section | None, original: list[Section] | None = None) -> dict[str, Any]:
    if img.dump is None:
        return {
            "available": False,
            "pid": None,
            "base": img.image_base,
            "size": img.size_of_image,
            "method": "blocked-read",
            "original_text": None,
            "pdata": None,
            "functions": [],
            "macro_sites": [],
        }
    candidates = original if original is not None else img.sections
    text_sec = next((s for s in candidates if s.name == ".text" and s.executable), None)
    if text_sec is None:
        execs = sorted((s for s in candidates if s.executable), key=lambda s: s.rva)
        text_sec = execs[0] if execs else None
    pdata_sec = next((s for s in candidates if s.name == ".pdata"), None)
    funcs: list[dict[str, Any]] = []
    pdata_info = None
    if text_sec is not None and pdata_sec is None:
        t_lo = text_sec.rva
        t_hi = text_sec.rva + max(text_sec.vsize, text_sec.raw_size)
        best: tuple[int, Section | None] = (0, None)
        for sec in candidates:
            if sec.executable or sec is protect:
                continue
            raw = img.read_rva(sec.rva, sec.vsize)
            if not raw:
                continue
            count = 0
            for i in range(0, len(raw) - 11, 12):
                b, e, u = struct.unpack_from("<III", raw, i)
                if b == 0 and e == 0 and u == 0:
                    continue
                if t_lo <= b < t_hi and e > b and e <= t_hi:
                    count += 1
            if count > best[0]:
                best = (count, sec)
        pdata_sec = best[1]
    if pdata_sec is not None and text_sec is not None:
        raw = img.read_rva(pdata_sec.rva, pdata_sec.vsize)
        if raw:
            t_lo = text_sec.rva
            t_hi = text_sec.rva + max(text_sec.vsize, text_sec.raw_size)
            count = 0
            for i in range(0, len(raw) - 11, 12):
                b, e, u = struct.unpack_from("<III", raw, i)
                if b == 0 and e == 0 and u == 0:
                    continue
                if t_lo <= b < t_hi and e > b:
                    count += 1
                    funcs.append({"entry_rva": b, "end_rva": e, "unwind_rva": u, "role": "", "kind": "native"})
            if count:
                pdata_info = {"rva": pdata_sec.rva, "count": count}
    macros = []
    if protect is not None and text_sec is not None:
        blob = img.read_rva(text_sec.rva, text_sec.vsize)
        if blob:
            p_lo = protect.rva
            p_hi = protect.rva + protect.vsize
            for i in range(0, len(blob) - 5):
                if blob[i] in (0xE9, 0xE8):
                    tgt = text_sec.rva + i + 5 + i32(blob, i + 1)
                    if p_lo <= tgt < p_hi:
                        macros.append(
                            {
                                "site_rva": text_sec.rva + i,
                                "op": "jmp" if blob[i] == 0xE9 else "call",
                                "target_rva": tgt,
                                "kind": "macro_vm_or_flat",
                                "vm": None,
                                "ctx_base_rva": None,
                            }
                        )
    return {
        "available": True,
        "pid": None,
        "base": img.image_base,
        "size": img.size_of_image,
        "method": "flat-dump",
        "original_text": [text_sec.rva, text_sec.rva + max(text_sec.vsize, text_sec.raw_size)] if text_sec else None,
        "pdata": pdata_info,
        "functions": funcs,
        "macro_sites": macros,
    }


def build_profile(args: argparse.Namespace) -> dict[str, Any]:
    img = Image(Path(args.pe), Path(args.dump) if args.dump else None)
    not_run: list[str] = []
    boot, protected, original = classify_sections(img)
    shape = boot_static_shape(img, boot) if boot else None

    static_boot = {
        "ep_rva": img.entry_rva,
        "section": boot.name if boot else None,
        "depacker_range": shape.get("depacker_range") if shape else None,
        "driver_range": shape.get("driver_range") if shape else None,
        "chunk_count": None,
        "chunks": [],
        "secure_engine_ep_rva": None,
        "total_unpacked": 0,
    }
    mem = None
    if boot and protected and shape and shape.get("aplib_like"):
        boot_info, mem, err = emulate_boot(img, boot, protected, args.max_instructions)
        if boot_info:
            static_boot = boot_info
        else:
            not_run.append(f"boot.emulation: {err}")
    else:
        not_run.append("boot: .boot aPLib shell or zero-raw protected section not located")

    if mem is not None and args.boot_out:
        Path(args.boot_out).write_bytes(mem)
    handler_tables: list[dict[str, Any]] = []
    if mem is not None and protected is not None:
        handler_tables = scan_handler_tables(mem, protected, img)
    else:
        not_run.append("vm.handler_table: needs successful boot unpack (or --boot-out image scan)")

    snapshot = scan_snapshot(img, protected, original)
    if not snapshot.get("available"):
        not_run.append("snapshot: provide --dump <flat image at ImageBase> for runtime .pdata/functions/macros")
    else:
        not_run.append("snapshot.macros[].vm/ctx_base_rva: requires Unicorn per-macro RBP dispatch trace")
        not_run.append("snapshot.functions[].role/kind: needs runtime macro classification")

    vms: dict[str, Any] = {"white": {}, "red": {}, "lightning": {}}
    for vm in vms.values():
        vm.update({"handler_table": None, "context": None})
    if handler_tables:
        not_run.append("vms.*.handler_table: candidate tables are under vm_handler_tables; role mapping needs runtime dispatch trace")
    not_run.append("vms.*.fields/reg_map/context: per-VM context offsets require sentinel injection or downstream trace")
    not_run.append("vms.*.cond_exit: VM_COND_EXIT handler requires multi-path runtime trace")
    not_run.append("frame/rebuild/golden: runtime lifting and native validation are downstream stages")

    role_map = {}
    if boot:
        role_map[boot.index] = "boot"
    if protected:
        role_map[protected.index] = "themida"
    for sec in original:
        role_map[sec.index] = "original"
    roles = [{**sec.dict(), "role": role_map.get(sec.index, "other")} for sec in img.sections]

    fingerprint = {
        "family": "themida" if boot and protected else "unknown",
        "version": "3.2.x-like" if boot and protected else "unknown",
        "target": "x64",
        "confidence": "high" if static_boot.get("chunks") and handler_tables else ("medium" if boot and protected else "low"),
    }
    status = "ok" if static_boot.get("chunks") and handler_tables else ("partial" if boot and protected else "not_run")

    result = {
        "fingerprint": fingerprint,
        "status": status,
        "target": {
            "path": str(img.path),
            "size": len(img.raw),
            "sha256": hashlib.sha256(img.raw).hexdigest(),
            "dump": str(args.dump) if args.dump else None,
            "boot_out": args.boot_out,
        },
        "pe_protected": {
            "image_base": img.image_base,
            "size_of_image": img.size_of_image,
            "entry_rva": img.entry_rva,
            "sections": roles,
        },
        "boot": static_boot,
        "snapshot": snapshot,
        "macros": snapshot.get("macro_sites", []),
        "vms": vms,
        "vm_handler_tables": handler_tables,
        "frame": None,
        "rebuild": {},
        "golden": {"cases": []},
        "not_run": sorted(set(not_run)),
    }
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pe", help="protected PE file")
    ap.add_argument("--dump", help="optional flat runtime snapshot at ImageBase")
    ap.add_argument("-o", "--output", help="write profile JSON to file")
    ap.add_argument("--boot-out", help="write boot-unpacked flat image to this path")
    ap.add_argument("--max-instructions", type=int, default=500_000_000)
    ap.add_argument("--strict", action="store_true", help="exit non-zero unless profile status is ok")
    args = ap.parse_args()
    try:
        prof = build_profile(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(prof, indent=2, ensure_ascii=False)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        b = prof["boot"]
        print(
            f"{prof['fingerprint']['family']} status={prof['status']} chunks={len(b['chunks'])} "
            f"unpacked={b['total_unpacked']} sec_ep={b['secure_engine_ep_rva'] and hex(b['secure_engine_ep_rva'])} "
            f"handler_tables={len(prof['vm_handler_tables'])} not_run={len(prof['not_run'])}"
        )
    else:
        print(text)
    if args.strict and prof["status"] != "ok":
        return 1
    return 0 if prof["status"] != "not_run" else 1


if __name__ == "__main__":
    sys.exit(main())
