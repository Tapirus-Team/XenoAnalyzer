#!/usr/bin/env python3
"""Extract a Virbox Protector x64 target profile.

On the protected PE: decodes section roles, zero-raw original sections,
loader/state sections, and static (decoy) imports.
With --dump <flat image at ImageBase>: also scans original .pdata/functions,
5-byte e9 hooks into the VM section, qword handler table candidates,
table reference / dispatcher location, VMENTER frame-size candidates,
and IAT thunk wrapper slots. Dynamic fields (VIP per hook, sentinel context
offsets, handler semantics, API resolution) remain NOT_RUN until the
downstream emulator/lifter runs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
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
    def readable_raw(self) -> bool:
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
        if size < 0:
            return None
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

    def section_bytes(self, sec: Section) -> bytes | None:
        size = max(sec.vsize, sec.raw_size)
        if size <= 0:
            return None
        return self.read_rva(sec.rva, size)

    def section_at(self, rva: int) -> Section | None:
        for sec in self.sections:
            if sec.rva <= rva < sec.rva + max(sec.vsize, sec.raw_size):
                return sec
        return None


def read_cstr(img: Image, rva: int, limit: int = 256) -> str | None:
    cur = rva
    out = bytearray()
    while len(out) < limit:
        b = img.read_rva(cur, 1)
        if not b or b == b"\0":
            break
        out += b
        cur += 1
    return out.decode("ascii", "replace") if out else None


def parse_static_imports(img: Image) -> list[dict[str, Any]]:
    rva, size = img.data_dirs[1]
    raw = img.read_rva(rva, size) if size else None
    if not raw:
        return []
    out = []
    for i in range(0, len(raw) - 19, 20):
        oft, ts, fc, name_rva, ft = struct.unpack_from("<IIIII", raw, i)
        if not any((oft, ts, fc, name_rva, ft)):
            break
        dll = read_cstr(img, name_rva) if name_rva else None
        thunk_rva = oft or ft
        apis = []
        if thunk_rva:
            for j in range(256):
                b = img.read_rva(thunk_rva + j * 4, 4)
                if not b or u32(b, 0) == 0:
                    break
                hint_rva = u32(b, 0)
                if hint_rva & 0x80000000:
                    apis.append(f"ordinal:{hint_rva & 0xffff}")
                else:
                    name = read_cstr(img, hint_rva + 2) if 0 < hint_rva < img.size_of_image else None
                    apis.append(name or f"{hint_rva:#x}")
        out.append({"descriptor_rva": rva + i, "dll": dll, "apis": apis, "first_thunk_rva": ft})
    return out


def classify_sections(img: Image) -> dict[str, Section | None]:
    loader = None
    for sec in img.sections:
        if sec.raw_size and sec.executable and sec.rva <= img.entry_rva < sec.rva + max(sec.vsize, sec.raw_size):
            loader = sec
            break
    zero_exec = [s for s in img.sections if s.raw_size == 0 and s.executable and s is not loader]
    vm = None
    original_code = None
    if zero_exec:
        vm = max(zero_exec, key=lambda s: s.vsize)
        rest = [s for s in zero_exec if s is not vm]
        if rest:
            original_code = min(rest, key=lambda s: s.vsize)
    zero_other = [s for s in img.sections if s.raw_size == 0 and not s.executable and s is not loader]
    vm_data = None
    if zero_other:
        vm_data = max(zero_other, key=lambda s: s.vsize)
    pdata = next((s for s in zero_other if s.name == ".pdata"), None)
    idata = next((s for s in zero_other if s.name == ".idata"), None)
    rdata = next((s for s in zero_other if s.name == ".rdata"), None)
    reloc_rva, reloc_size = img.data_dirs[5]
    reloc = img.section_at(reloc_rva) if reloc_size else None
    loader_state = next((s for s in img.sections if s is not loader and s.readable_raw and not s.executable and s is not reloc), None)
    return {
        "loader": loader,
        "vm": vm,
        "original_code": original_code,
        "vm_data": vm_data,
        "original_pdata": pdata,
        "original_idata": idata,
        "original_rdata": rdata,
        "reloc": reloc,
        "loader_state": loader_state,
    }


def parse_pdata(img: Image, sec: Section | None, text_sec: Section | None) -> list[dict[str, Any]]:
    if sec is None:
        return []
    raw = img.section_bytes(sec)
    if not raw:
        return []
    lo = text_sec.rva if text_sec else 0
    hi = text_sec.rva + max(text_sec.vsize, text_sec.raw_size) if text_sec else 0
    out = []
    for i in range(0, len(raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", raw, i)
        if not (b or e or u):
            continue
        if text_sec and not (lo <= b < hi):
            continue
        if e <= b:
            continue
        out.append({"begin": b, "end": e, "unwind": u, "flags": 0})
    return out


def scan_hooks(img: Image, text_sec: Section | None, vm_sec: Section | None) -> list[dict[str, Any]]:
    if text_sec is None or vm_sec is None:
        return []
    blob = img.section_bytes(text_sec)
    if not blob:
        return []
    vm_lo = vm_sec.rva
    vm_hi = vm_sec.rva + max(vm_sec.vsize, vm_sec.raw_size)
    hooks = []
    for i in range(0, len(blob) - 5):
        if blob[i] == 0xE9:
            tgt = text_sec.rva + i + 5 + i32(blob, i + 1)
            if vm_lo <= tgt < vm_hi:
                hooks.append({"site_rva": text_sec.rva + i, "stub_rva": tgt})
    hooks.sort(key=lambda h: h["site_rva"])
    return hooks


def find_pointer_tables(
    img: Image, data_sec: Section | None, target_sec: Section | None
) -> list[dict[str, Any]]:
    if data_sec is None or target_sec is None:
        return []
    blob = img.section_bytes(data_sec)
    if not blob or len(blob) < 16:
        return []
    tlo = target_sec.rva
    thi = target_sec.rva + max(target_sec.vsize, target_sec.raw_size)
    results: list[dict[str, Any]] = []
    for kind in ("va", "rva"):
        def to_rva(value: int) -> int | None:
            if kind == "va":
                if img.image_base <= value < img.image_base + img.size_of_image:
                    return value - img.image_base
                return None
            if 0 < value < img.size_of_image:
                return value
            return None

        def valid(value: int) -> bool:
            r = to_rva(value)
            return r is not None and tlo <= r < thi

        runs = []
        for step in (8, 1):
            n = len(blob) - 8
            pos = 0
            while pos <= n:
                if not valid(u64(blob, pos)):
                    pos += step
                    continue
                start = pos
                valid_count = 1
                last_valid = pos
                gaps = 0
                pos += step
                while pos <= n:
                    q = u64(blob, pos)
                    if valid(q):
                        valid_count += 1
                        last_valid = pos
                        gaps = 0
                    elif q == 0 and gaps < 4:
                        gaps += 1
                    else:
                        break
                    pos += step
                if valid_count >= 16:
                    count = (last_valid - start) // step + 1
                    runs.append((valid_count, start, count, step))
            if runs:
                break
        if not runs:
            continue
        runs.sort(key=lambda x: x[0], reverse=True)
        best = runs[0]
        entries = []
        nulls = 0
        for idx in range(best[2]):
            q = u64(blob, best[1] + idx * best[3])
            tr = to_rva(q)
            if tr is not None and tlo <= tr < thi:
                entries.append({"op": idx, "rva": tr, "semantic": None, "length": None, "sp_delta": None, "exits": []})
            else:
                nulls += 1
        results.append(
            {
                "base_rva": data_sec.rva + best[1],
                "entries": best[2],
                "nonnull": best[0],
                "empty_slots": nulls,
                "unique_handlers": len({e["rva"] for e in entries}),
                "handler_min_rva": min(e["rva"] for e in entries) if entries else None,
                "handler_max_rva": max(e["rva"] for e in entries) if entries else None,
                "pointer_kind": kind,
                "handler_entries": entries,
            }
        )
    return results


def find_table_refs(img: Image, vm_sec: Section, table_rva: int) -> list[dict[str, Any]]:
    blob = img.section_bytes(vm_sec)
    if not blob:
        return []
    refs = []
    for i in range(0, len(blob) - 7):
        if 0x48 <= blob[i] <= 0x4F and blob[i + 1] == 0x8D and (blob[i + 2] & 0xC7) == 0x05:
            rva = vm_sec.rva + i
            target = rva + 7 + i32(blob, i + 3)
            if target == table_rva:
                refs.append({"ref_rva": rva, "lea_target_rva": target})
                continue
            window = blob[i + 7 : i + 19]
            for j in range(0, len(window) - 6):
                # add r64, imm32: REX.W 81 /0
                if 0x48 <= window[j] <= 0x4F and window[j + 1] == 0x81 and (window[j + 2] & 0xF8) == 0xC0:
                    imm = u32(window, j + 3)
                    if target + imm == table_rva:
                        refs.append({"ref_rva": rva, "lea_target_rva": target, "add_imm32": imm})
                        break
                if 0x48 <= window[j] <= 0x4F and window[j + 1] == 0x05:
                    imm = u32(window, j + 2)
                    if target + imm == table_rva:
                        refs.append({"ref_rva": rva, "lea_target_rva": target, "add_imm32": imm})
                        break
    return refs


def find_dispatcher(img: Image, vm_sec: Section, ref_rva: int | None) -> dict[str, Any] | None:
    blob = img.section_bytes(vm_sec)
    if not blob:
        return None
    if ref_rva is not None:
        rel = ref_rva - vm_sec.rva
        lo = max(0, rel - 0x40)
        hi = min(len(blob), rel + 0x80)
        around = blob[lo:hi]
        if around:
            for pat in (b"\x0f\xb6", b"\xff\x24", b"\xff\x64"):
                pos = around.find(pat)
                if pos >= 0:
                    return {"dispatcher_rva": vm_sec.rva + lo + pos, "evidence": f"{pat.hex()} near table ref", "table_ref_rva": ref_rva}
        return {"dispatcher_rva": ref_rva, "evidence": "table ref fallback", "table_ref_rva": ref_rva}
    for i in range(0, len(blob) - 6):
        if blob[i] == 0x0F and blob[i + 1] == 0xB6:
            window = blob[i : i + 0x40]
            if b"\xff\x24" in window or b"\xff\xa4" in window:
                return {"dispatcher_rva": vm_sec.rva + i, "evidence": "movzx + indirect jmp scan", "table_ref_rva": None}
    return None


def find_frame_size(img: Image, vm_sec: Section) -> dict[str, Any] | None:
    blob = img.section_bytes(vm_sec)
    if not blob:
        return None
    cands: Counter[int] = Counter()
    evidence: dict[int, str] = {}
    insn_rvas: dict[int, int] = {}
    for i in range(0, len(blob) - 7):
        if blob[i] == 0x48 and blob[i + 1] == 0x8D and blob[i + 2] == 0xA4 and blob[i + 3] == 0x24:
            disp = i32(blob, i + 4)
            if disp < 0:
                size = -disp
                if size >= 0x40:
                    cands[size] += 1
                    evidence.setdefault(size, f"lea rsp,[rsp-{size:#x}] at {vm_sec.rva + i:#x}")
                    insn_rvas.setdefault(size, vm_sec.rva + i)
        elif blob[i] == 0x48 and blob[i + 1] == 0x8D and blob[i + 2] == 0x64 and blob[i + 3] == 0x24:
            disp = struct.unpack_from("<b", blob, i + 4)[0]
            if disp < 0:
                size = -disp
                if size >= 0x40:
                    cands[size] += 1
                    evidence.setdefault(size, f"lea rsp,[rsp{disp:#x}] at {vm_sec.rva + i:#x}")
                    insn_rvas.setdefault(size, vm_sec.rva + i)
        elif blob[i] == 0x48 and blob[i + 1] == 0x81 and blob[i + 2] == 0xEC:
            size = u32(blob, i + 3)
            if size >= 0x40:
                cands[size] += 1
                evidence.setdefault(size, f"sub rsp,{size:#x} at {vm_sec.rva + i:#x}")
                insn_rvas.setdefault(size, vm_sec.rva + i)
    if not cands:
        return None
    size, count = cands.most_common(1)[0]
    return {
        "frame_size": size,
        "candidate_count": count,
        "candidates": dict(cands),
        "evidence": evidence[size],
        "insn_rva": insn_rvas[size],
    }


def scan_thunks(img: Image, text_sec: Section | None, idata_sec: Section | None) -> list[dict[str, Any]]:
    if text_sec is None or idata_sec is None:
        return []
    blob = img.section_bytes(text_sec)
    if not blob:
        return []
    lo = idata_sec.rva
    hi = idata_sec.rva + max(idata_sec.vsize, idata_sec.raw_size)
    found = {}
    for i in range(0, len(blob) - 6):
        if blob[i] == 0xFF and blob[i + 1] == 0x25:
            site = text_sec.rva + i
            slot = site + 6 + i32(blob, i + 2)
            if lo <= slot < hi:
                if slot not in found:
                    ptr = img.read_rva(slot, 8)
                    wrapper = (u64(ptr, 0) - img.image_base) if ptr and u64(ptr, 0) >= img.image_base else (u64(ptr, 0) if ptr else None)
                    found[slot] = {
                        "slot_rva": slot,
                        "thunk_rva": site,
                        "wrapper_rva": wrapper,
                        "dll": None,
                        "api": None,
                        "status": "API resolution NOT_RUN (needs loaded-module export map)",
                    }
    return sorted(found.values(), key=lambda x: x["slot_rva"])


def build_profile(args: argparse.Namespace) -> dict[str, Any]:
    img = Image(Path(args.pe), Path(args.dump) if args.dump else None)
    roles = classify_sections(img)
    role_by_idx: dict[int, str] = {}
    if roles["loader"]:
        role_by_idx[roles["loader"].index] = "unpacker"
    if roles["vm"]:
        role_by_idx[roles["vm"].index] = "vm"
    if roles["original_code"]:
        role_by_idx[roles["original_code"].index] = "original"
    if roles["vm_data"]:
        role_by_idx[roles["vm_data"].index] = "vm"
    if roles["reloc"]:
        role_by_idx[roles["reloc"].index] = "reloc"
    if roles["loader_state"]:
        role_by_idx[roles["loader_state"].index] = "loader_state"
    for sec in img.sections:
        if sec.index not in role_by_idx:
            role_by_idx[sec.index] = "original" if sec.raw_size == 0 else "loader_state"

    not_run: list[str] = []
    evidence: list[dict[str, Any]] = []
    static_imports = parse_static_imports(img)
    if static_imports:
        evidence.append({"field": "protected_imports", "descriptors": len(static_imports), "apis": [a for x in static_imports for a in x["apis"]]})

    zero_raw = [s for s in img.sections if s.raw_size == 0]
    original_like = [s for s in zero_raw if s.name in (".text", ".rdata", ".pdata", ".idata")]
    fingerprint = {
        "family": "virbox-protector" if len(original_like) >= 3 and roles["vm"] else "unknown",
        "target": "x64",
        "confidence": "high" if len(original_like) >= 4 and roles["vm"] and roles["vm_data"] else ("medium" if roles["vm"] else "low"),
        "evidence": [
            f"zero_raw_sections={len(zero_raw)}",
            f"loader_ep={img.entry_rva:#x}",
            f"static_import_descriptors={len(static_imports)}",
        ],
    }

    pdata_records = parse_pdata(img, roles["original_pdata"], roles["original_code"])
    functions = []
    hooks = scan_hooks(img, roles["original_code"], roles["vm"])
    if pdata_records:
        hooks = [
            h
            for h in hooks
            if any(rec["begin"] <= h["site_rva"] < rec["end"] for rec in pdata_records)
        ]
    for rec in sorted(pdata_records, key=lambda r: r["begin"]):
        function_hooks = [(idx, h) for idx, h in enumerate(hooks) if rec["begin"] <= h["site_rva"] < rec["end"]]
        ranges = []
        cur = rec["begin"]
        for _idx, h in function_hooks:
            if h["site_rva"] > cur:
                ranges.append([cur, h["site_rva"]])
            cur = max(cur, h["site_rva"] + 5)
        if cur < rec["end"]:
            ranges.append([cur, rec["end"]])
        functions.append(
            {
                "entry_rva": rec["begin"],
                "slot_end_rva": rec["end"],
                "entry_thunk": None,
                "role": None,
                "native_ranges": ranges,
                "hook_ids": [idx for idx, _h in function_hooks],
            }
        )
    hook_objs = []
    for idx, h in enumerate(hooks):
        parent = next((f for f in functions if f["entry_rva"] <= h["site_rva"] < f["slot_end_rva"]), None)
        hook_objs.append(
            {
                "id": idx,
                "site_rva": h["site_rva"],
                "stub_rva": h["stub_rva"],
                "vip": None,
                "parent_fn": str(parent["entry_rva"]) if parent else None,
                "guard": None,
                "status": "VIP NOT_RUN (stub arithmetic emulation downstream)",
            }
        )

    tables = find_pointer_tables(img, roles["vm_data"], roles["vm"])
    table = tables[0] if tables else None
    table_refs = find_table_refs(img, roles["vm"], table["base_rva"]) if table and roles["vm"] else []
    dispatcher = find_dispatcher(img, roles["vm"], table_refs[0]["ref_rva"] if table_refs else None) if roles["vm"] else None
    frame = find_frame_size(img, roles["vm"]) if roles["vm"] else None
    thunk_slots = scan_thunks(img, roles["original_code"], roles["original_idata"])
    if dispatcher:
        dispatcher["table_refs"] = table_refs
    if not (img.dump is not None and roles["original_code"] is not None):
        not_run.append("unpacked/scans: --dump <flat image at ImageBase> required for zero-raw .text/.pdata/.idata bytes")
    else:
        if not hooks:
            not_run.append("hooks: no e9 rel32 -> vm section found in original .text")
        if not functions:
            not_run.append("functions: original .pdata empty/unavailable in dump")
        if table is None:
            not_run.append("vm.handler_table: no qword pointer array into vm section found in vm_data")
        if dispatcher is None:
            not_run.append("vm.dispatcher: table ref / indirect dispatch not found")
        if frame is None:
            not_run.append("vm.frame_size: no lea rsp/sub rsp candidate found")
        if not thunk_slots:
            not_run.append("unpacked.imports: no ff25 thunk slots into .idata found")
    not_run.extend(
        [
            "unpacked.imports[].dll/api: needs loaded-module export map",
            "vm.context_reg_offsets/context_shift_op/guard/registers: sentinel execution downstream",
            "vm.handler_entries[].semantic/length/sp_delta/exits: parameterized probes downstream",
            "flags predicates / CFG lifting / golden cases: downstream stages",
        ]
    )

    oep = args.oep
    if oep is None and roles["original_code"] is not None:
        lo = roles["original_code"].rva
        hi = lo + max(roles["original_code"].vsize, roles["original_code"].raw_size)
        if lo <= img.entry_rva < hi:
            oep = img.entry_rva
    if oep is None:
        not_run.append("oep: not inferable from protected PE entry; provide --oep")

    unpacked = {
        "oep_rva": oep,
        "method": "flat-dump" if img.dump is not None else None,
        "original_text_range": [roles["original_code"].rva, roles["original_code"].rva + max(roles["original_code"].vsize, roles["original_code"].raw_size)] if roles["original_code"] else None,
        "imports": thunk_slots,
    }
    vm = {
        "dispatcher_rva": dispatcher["dispatcher_rva"] if dispatcher else None,
        "handler_table_rva": table["base_rva"] if table else None,
        "handler_count": table["entries"] if table else None,
        "handler_entries": table["handler_entries"] if table else [],
        "handler_tables": [{k: v for k, v in t.items() if k != "handler_entries"} for t in tables],
        "table_refs": table_refs,
        "vmenter_builder_rva": frame["insn_rva"] if frame else None,
        "frame_size": frame["frame_size"] if frame else None,
        "frame_evidence": frame,
        "context_reg_offsets": None,
        "context_shift_op": None,
        "guard": None,
        "registers": {"vip": "rsi", "vsp": "rsp", "handler_index": "rax", "prefetch": "rbx", "table_base": "rdx"} if table else {},
    }
    rebuild = {
        "new_import_dir_rva": None,
        "first_thunk_groups": [],
        "pdata_records": pdata_records,
        "strip_sections": [s.name for s in (roles.get("loader"), roles.get("vm"), roles.get("vm_data")) if s is not None],
    }
    status = "ok" if fingerprint["family"] != "unknown" and img.dump is not None and hooks and table else ("partial" if fingerprint["family"] != "unknown" else "not_run")
    result = {
        "fingerprint": fingerprint,
        "status": status,
        "target": {
            "path": str(img.path),
            "size": len(img.raw),
            "sha256": hashlib.sha256(img.raw).hexdigest(),
            "dump": str(args.dump) if args.dump else None,
        },
        "pe": {
            "image_base": img.image_base,
            "size_of_image": img.size_of_image,
            "entry_rva": img.entry_rva,
            "sections": [{**sec.dict(), "role": role_by_idx.get(sec.index, "other")} for sec in img.sections],
        },
        "protected_imports": static_imports,
        "unpacked": unpacked,
        "vm": vm,
        "hooks": hook_objs,
        "functions": functions,
        "rebuild": rebuild,
        "golden": {"cases": []},
        "evidence": evidence,
        "not_run": sorted(set(not_run)),
    }
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pe", help="protected PE file")
    ap.add_argument("--dump", help="flat runtime/unpacked image at ImageBase")
    ap.add_argument("--oep", type=lambda s: int(s, 0), help="explicit OEP RVA (or use --dump with patched EP)")
    ap.add_argument("-o", "--output", help="write profile JSON to file")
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
        print(
            f"{prof['fingerprint']['family']} status={prof['status']} sections={len(prof['pe']['sections'])} "
            f"hooks={len(prof['hooks'])} functions={len(prof['functions'])} "
            f"handler_table={prof['vm']['handler_table_rva'] and hex(prof['vm']['handler_table_rva'])} "
            f"handlers={prof['vm']['handler_count']} not_run={len(prof['not_run'])}"
        )
    else:
        print(text)
    if args.strict and prof["status"] != "ok":
        return 1
    return 0 if prof["status"] != "not_run" else 1


if __name__ == "__main__":
    sys.exit(main())
