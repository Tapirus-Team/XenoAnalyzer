#!/usr/bin/env python3
"""Extract a VMProtect 3.x target profile without hard-coded sample addresses.

The script consumes the target PE plus optional flat memory dump and emits
target_profile.json. Sample-specific values only appear in the calibration
regression checks documented in references/discovery.md, never as lookup
fallbacks. Stdlib only; Capstone is optional and only enriches CRC handler and
function-start classification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import struct
import sys
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM
except Exception:
    Cs = None
    X86_OP_IMM = None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def i32(data: bytes, off: int) -> int:
    return struct.unpack_from("<i", data, off)[0]


def u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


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

    def as_dict(self) -> dict[str, Any]:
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
        self.machine = u16(self.raw, coff)
        nsec = u16(self.raw, coff + 2)
        opt_size = u16(self.raw, coff + 16)
        opt = coff + 20
        magic = u16(self.raw, opt)
        if magic not in (0x20B, 0x10B):
            raise ValueError(f"{path}: unsupported optional header magic {magic:#x}")
        self.is_x64 = magic == 0x20B
        self.image_base = u64(self.raw, opt + 0x18) if self.is_x64 else u32(self.raw, opt + 0x1C)
        self.entry_rva = u32(self.raw, opt + 0x10)
        self.size_of_image = u32(self.raw, opt + 0x38)
        self.size_of_headers = u32(self.raw, opt + 0x3C)
        dd_off = opt + (0x70 if self.is_x64 else 0x60)
        self.data_dirs = [struct.unpack_from("<II", self.raw, dd_off + 8 * i) for i in range(16)]
        sec_off = opt + opt_size
        self.sections: list[Section] = []
        for i in range(nsec):
            base = sec_off + i * 40
            name = self.raw[base : base + 8].rstrip(b"\0").decode("latin-1")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", self.raw, base + 8)
            flags = u32(self.raw, base + 36)
            blob = self.raw[rptr : rptr + rsize] if rptr + rsize <= len(self.raw) else b""
            self.sections.append(Section(i, name, va, vsize, rptr, rsize, flags, entropy(blob)))
        self.dump = dump.read_bytes() if dump else None
        self._flat: bytearray | None = None
        self._flat_valid: bytearray | None = None

    def section_at(self, rva: int) -> Section | None:
        for sec in self.sections:
            span = max(sec.vsize, sec.raw_size)
            if sec.rva <= rva < sec.rva + span:
                return sec
        return None

    def section_bytes(self, sec: Section) -> bytes | None:
        size = sec.vsize if self.dump is not None else sec.raw_size
        if size <= 0:
            return None
        return self.read_rva(sec.rva, size)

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

    def read_u32(self, rva: int) -> int | None:
        b = self.read_rva(rva, 4)
        return u32(b, 0) if b else None

    def read_u64(self, rva: int) -> int | None:
        b = self.read_rva(rva, 8)
        return u64(b, 0) if b else None

    def flat_image(self) -> bytearray:
        if self._flat is not None:
            return self._flat
        flat = bytearray(self.size_of_image)
        valid = bytearray(self.size_of_image)
        for sec in self.sections:
            blob = self.read_rva(sec.rva, min(sec.vsize, sec.raw_size) if self.dump is None else sec.vsize)
            if blob:
                end = min(len(flat), sec.rva + len(blob))
                flat[sec.rva : end] = blob[: end - sec.rva]
                valid[sec.rva : end] = b"\x01" * (end - sec.rva)
        self._flat = flat
        self._flat_valid = valid
        return flat

    def flat_read(self, rva: int, size: int) -> bytes | None:
        if rva < 0 or rva + size > self.size_of_image:
            return None
        self.flat_image()
        assert self._flat_valid is not None
        if not all(self._flat_valid[rva : rva + size]):
            return self.read_rva(rva, size)
        assert self._flat is not None
        return bytes(self._flat[rva : rva + size])

    def executable_ranges(self) -> list[tuple[int, int]]:
        out = []
        for sec in self.sections:
            if sec.executable:
                out.append((sec.rva, sec.rva + max(sec.vsize, sec.raw_size)))
        return out


def in_ranges(rva: int, ranges: list[tuple[int, int]]) -> bool:
    return any(a <= rva < b for a, b in ranges)


def scan_lea_rip(img: Image) -> list[dict[str, int]]:
    refs: list[dict[str, int]] = []
    for sec in img.sections:
        if not sec.executable:
            continue
        blob = img.section_bytes(sec)
        if not blob or len(blob) < 7:
            continue
        for i in range(0, len(blob) - 6):
            if 0x48 <= blob[i] <= 0x4F and blob[i + 1] == 0x8D and (blob[i + 2] & 0xC7) == 0x05:
                rva = sec.rva + i
                target = (rva + 7 + i32(blob, i + 3)) & 0xFFFFFFFF
                refs.append({"code_rva": rva, "target_rva": target})
    return refs


def scan_tables(img: Image) -> list[dict[str, Any]]:
    ex_ranges = img.executable_ranges()
    lea_refs = scan_lea_rip(img)
    by_target: dict[int, list[int]] = defaultdict(list)
    for ref in lea_refs:
        by_target[ref["target_rva"]].append(ref["code_rva"])

    call_counts: Counter[int] = Counter()
    for sec in img.sections:
        if not sec.executable:
            continue
        blob = img.section_bytes(sec)
        if not blob:
            continue
        for i in range(0, len(blob) - 5):
            if blob[i] == 0xE8:
                tgt = (sec.rva + i + 5 + i32(blob, i + 1)) & 0xFFFFFFFF
                if in_ranges(tgt, ex_ranges):
                    call_counts[tgt] += 1

    engines: list[dict[str, Any]] = []
    for base_rva, refs in by_target.items():
        if not in_ranges(base_rva, ex_ranges):
            continue
        table = img.read_rva(base_rva, 256 * 4)
        if not table:
            continue
        vals = struct.unpack_from("<256i", table, 0)
        targets = [(base_rva + v) & 0xFFFFFFFF for v in vals]
        if len(set(targets)) < 128 or not all(in_ranges(t, ex_ranges) for t in targets):
            continue
        ref = None
        dispatch_rva = None
        for cand_ref in sorted(refs):
            window = img.read_rva(cand_ref + 7, 0x20)
            if window and b"\x0f\xb6" in window:
                ref = cand_ref
                pos = window.find(b"\x0f\xb6")
                dispatch_rva = cand_ref + 7 + pos
                break
        if ref is None or dispatch_rva is None:
            continue
        enter = None
        enter_score = -1
        for target, count in call_counts.items():
            if target <= ref < target + 0x1000 and dispatch_rva - 0x800 <= target < dispatch_rva:
                if count > enter_score:
                    enter = target
                    enter_score = count
        decrypt = None
        if enter is not None:
            window = img.read_rva(enter, max(1, dispatch_rva - enter))
            if window:
                decrypt = parse_vip_decrypt(window, enter)
        sec = img.section_at(base_rva)
        engines.append(
            {
                "section": sec.name if sec else None,
                "section_index": sec.index if sec else None,
                "section_entropy": round(sec.entropy, 4) if sec else None,
                "enter_rva": enter,
                "dispatch_rva": dispatch_rva,
                "handler_table_rva": base_rva,
                "handler_slots": 256,
                "handler_variants": len(set(targets)),
                "handler_min_rva": min(targets),
                "handler_max_rva": max(targets),
                "handler_targets": targets,
                "lea_ref_rva": ref,
                "vip_decrypt": decrypt,
                "enter_call_score": enter_score,
            }
        )
    engines.sort(key=lambda e: (-e["handler_variants"], e["handler_table_rva"]))
    return engines


def parse_vip_decrypt(blob: bytes, base_rva: int) -> dict[str, Any] | None:
    candidates: list[tuple[int, int, int, int, int]] = []
    for i in range(0, len(blob) - 6):
        if blob[i] == 0x2D:
            candidates.append((i, 0, u32(blob, i + 1), 0, 1))
        elif blob[i] == 0x81 and (blob[i + 1] & 0xF8) == 0xE8:
            reg = blob[i + 1] & 7
            candidates.append((i, reg, u32(blob, i + 2), 1, 5))
        elif 0x40 <= blob[i] <= 0x4F and blob[i + 1] == 0x81 and (blob[i + 2] & 0xF8) == 0xE8:
            reg = (blob[i + 2] & 7) + (8 if blob[i] & 1 else 0)
            candidates.append((i, reg, u32(blob, i + 3), 2, 6))
    results = []
    for off, reg, sub_const, prefix, insn_len in candidates:
        win_start = max(0, off - 0x20)
        win_end = min(len(blob), off + 0x90)
        win = blob[win_start:win_end]
        reg_low = reg & 7
        has_bswap = bytes([0x0F, 0xC8 + reg_low]) in win
        has_dec = bytes([0xFF, 0xC8 + reg_low]) in win
        if has_bswap and has_dec:
            score = 2
        elif has_bswap or has_dec:
            score = 1
        else:
            score = 0
        base = 0
        for j in range(win_start, win_end - 9):
            if 0x48 <= blob[j] <= 0x4F and blob[j + 1] in range(0xB8, 0xC0):
                imm = u64(blob, j + 2)
                if imm >= 0x100000000:
                    base = imm
                    break
        results.append((score, -off, off, reg, sub_const, has_bswap, has_dec, base))
    if not results:
        return None
    results.sort(reverse=True)
    _, _, off, reg, sub_const, has_bswap, has_dec, base = results[0]
    return {
        "sub_const": sub_const,
        "bswap": has_bswap,
        "dec": has_dec,
        "base": base,
        "reg_index": reg,
        "insn_rva": base_rva + off,
    }


def decrypt_vip(imm32: int, params: dict[str, Any] | None) -> int | None:
    if not params:
        return None
    value = ((~imm32) & 0xFFFFFFFF)
    value = (value - params["sub_const"]) & 0xFFFFFFFF
    if params.get("bswap"):
        value = int.from_bytes(value.to_bytes(4, "little"), "big")
    if params.get("dec"):
        value = (value - 1) & 0xFFFFFFFF
    return (params.get("base") or 0) + value


def load_functions(img: Image, sec: Section, enter_rva: int, decrypt: dict[str, Any] | None) -> list[dict[str, Any]]:
    blob = img.section_bytes(sec)
    if not blob:
        return []
    start_rva = sec.rva
    end_rva = sec.rva + len(blob)
    ex_ranges = img.executable_ranges()

    pdata_entries: list[tuple[int, int, int]] = []
    pdata_rva, pdata_size = img.data_dirs[3]
    if pdata_size:
        raw = img.read_rva(pdata_rva, pdata_size)
        if raw:
            for i in range(0, len(raw) - 11, 12):
                b, e, u = struct.unpack_from("<III", raw, i)
                if b or e or u:
                    pdata_entries.append((b, e, u))
    pdata_begins = {b for b, _e, _u in pdata_entries if start_rva <= b < end_rva}
    pdata_ends = {b: e for b, e, _u in pdata_entries if start_rva <= b < end_rva}
    called_targets: set[int] = set()
    for i in range(0, len(blob) - 5):
        if blob[i] == 0xE8:
            tgt = (start_rva + i + 5 + i32(blob, i + 1)) & 0xFFFFFFFF
            if start_rva <= tgt < end_rva:
                called_targets.add(tgt)

    def resolve(start: int) -> tuple[int, int, int] | None:
        cur = start
        for _ in range(8):
            b = img.read_rva(cur, 10)
            if not b or len(b) < 10:
                return None
            if b[0] == 0xE9:
                cur = (cur + 5 + i32(b, 1)) & 0xFFFFFFFF
                if not in_ranges(cur, ex_ranges):
                    return None
                continue
            if b[0] == 0x68 and b[5] == 0xE8:
                tgt = (cur + 10 + i32(b, 6)) & 0xFFFFFFFF
                if tgt == enter_rva:
                    return cur, u32(b, 1), cur
            return None
        return None

    candidates: list[tuple[int, int, int, int]] = []
    for off in range(0, len(blob)):
        if blob[off] not in (0xE9, 0x68):
            continue
        rva = start_rva + off
        hit = resolve(rva)
        if not hit:
            continue
        stub, imm, _ = hit
        prev = blob[off - 1] if off > 0 else 0xCC
        is_start = (
            rva in pdata_begins
            or rva in called_targets
            or prev in (0xCC, 0xC3, 0x90)
            or rva == start_rva
        )
        if is_start:
            candidates.append((rva, stub, imm, prev))
    candidates.sort()
    functions = []
    for i, (entry, stub, imm, _prev) in enumerate(candidates):
        slot_end = pdata_ends.get(entry)
        if not slot_end or slot_end <= entry:
            slot_end = candidates[i + 1][0] if i + 1 < len(candidates) else end_rva
        vip = decrypt_vip(imm, decrypt) if decrypt else None
        functions.append(
            {
                "entry_rva": entry,
                "slot_end_rva": slot_end,
                "wrapper_stub_rva": stub,
                "wrapper_imm32": imm,
                "wrapper_vip": vip,
                "real_stub_rva": None,
                "real_vip": None,
                "status": "real stub/VIP NOT_RUN (requires static VM bytecode trace)",
            }
        )
    return functions


def find_import_sites(img: Image, text_sec: Section, app_section: Section, enter_rva: int) -> list[dict[str, Any]]:
    blob = img.section_bytes(text_sec)
    if not blob:
        return []
    vm_lo = app_section.rva
    vm_hi = app_section.rva + max(app_section.vsize, app_section.raw_size)
    sites = []
    for i in range(0, len(blob) - 6):
        rva = text_sec.rva + i
        if blob[i] == 0xE8 and blob[i + 5] == 0xC3:
            tgt = (rva + 5 + i32(blob, i + 1)) & 0xFFFFFFFF
            if vm_lo <= tgt < vm_hi and tgt != enter_rva:
                sites.append(
                    {
                        "site_rva": rva,
                        "type": 1,
                        "template": "call_rel32;ret",
                        "stub_rva": tgt,
                        "iat_slot": None,
                        "api": None,
                    }
                )
        elif 0x50 <= blob[i] <= 0x57 and blob[i + 1] == 0xE8 and (i + 6 >= len(blob) or blob[i + 6] != 0xC3):
            tgt = (rva + 6 + i32(blob, i + 2)) & 0xFFFFFFFF
            if vm_lo <= tgt < vm_hi and tgt != enter_rva:
                sites.append(
                    {
                        "site_rva": rva,
                        "type": 2,
                        "template": "push_reg;call_rel32",
                        "stub_rva": tgt,
                        "iat_slot": None,
                        "api": None,
                    }
                )
    sites.sort(key=lambda s: s["site_rva"])
    return sites


def extract_core(img: Image) -> dict[str, Any] | None:
    for sec in img.sections:
        if "vmpctx" not in sec.name.lower() and not (0x100 <= sec.vsize <= 0x4000 and not sec.executable):
            continue
        blob = img.section_bytes(sec)
        if not blob or len(blob) < 0xA0:
            continue
        core_va = img.image_base + sec.rva
        pair = None
        for off in range(0, min(len(blob) - 16, 0x300) + 1, 8):
            q1, q2 = u64(blob, off), u64(blob, off + 8)
            if q1 and q2 and (q1 ^ core_va) == (q2 ^ (core_va ^ 0x10)):
                magic = q1 ^ core_va
                if magic:
                    pair = (off, magic)
                    break
        if pair is None:
            continue
        off, magic = pair
        startupinfo_ptr = u64(blob, 8) if len(blob) >= 16 else 0
        startup_off = startupinfo_ptr - core_va if core_va <= startupinfo_ptr < core_va + len(blob) else None
        core_size = startup_off - 8 if startup_off and startup_off > 8 else len(blob)
        global_ptr_rva = None
        for s in img.sections:
            data = img.section_bytes(s)
            if not data:
                continue
            needle = struct.pack("<Q", core_va)
            pos = data.find(needle)
            if pos >= 0:
                global_ptr_rva = s.rva + pos
                break
        return {
            "section": sec.name,
            "core_rva": sec.rva,
            "core_va": core_va,
            "core_size": core_size,
            "global_ptr_rva": global_ptr_rva,
            "startupinfo_off": startup_off,
            "startupinfo_size": 0x68 if startup_off is not None else None,
            "self_xor": [
                {
                    "offset": off,
                    "offset2": off + 8,
                    "magic": magic,
                    "variant": "p ^ magic; (p ^ 0x10) ^ magic",
                }
            ],
        }
    return None


def find_record_run_candidates(img: Image) -> list[tuple[int, int, int]]:
    candidates: list[tuple[int, int, int]] = []
    for sec in img.sections:
        blob = img.section_bytes(sec)
        if not blob or len(blob) < 12 * 8:
            continue
        n = len(blob)
        runs: list[dict[str, Any]] = []
        for off in range(0, n - 12 * 8, 4):
            kh = u32(blob, off + 4) >> 16
            if (u32(blob, off + 16) >> 16) != kh:
                continue
            ok = True
            for k in range(2, 8):
                if (u32(blob, off + 12 * k + 4) >> 16) != kh:
                    ok = False
                    break
            if not ok:
                continue
            if runs and runs[-1]["last"] == off - 12 and runs[-1]["kh"] == kh:
                runs[-1]["last"] = off
                runs[-1]["count"] += 1
            else:
                runs.append({"start": off, "last": off, "kh": kh, "count": 1})
        for r in runs:
            if r["count"] >= 8:
                candidates.append((sec.rva + r["start"], r["kh"], r["count"]))
    candidates.sort(key=lambda x: x[2], reverse=True)
    return candidates[:5]


def auto_crc_table(img: Image) -> dict[str, Any] | None:
    candidates = find_record_run_candidates(img)
    if not candidates:
        return None
    flat = img.flat_image()
    size = img.size_of_image
    for table_rva, kh, _run_count in candidates:
        head = img.read_rva(table_rva, 12)
        if not head:
            continue
        enc_rva, enc_len, neg_crc = struct.unpack("<III", head)
        key = None
        for klo in range(65536):
            cand_key = (kh << 16) | klo
            real_rva = enc_rva ^ cand_key
            real_len = enc_len ^ cand_key
            if not (0 < real_len <= 0x100000 and real_rva + real_len <= size):
                continue
            data = img.flat_read(real_rva, real_len)
            if data is None:
                continue
            if (zlib.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF) != ((-neg_crc) & 0xFFFFFFFF):
                continue
            second = img.read_rva(table_rva + 12, 12)
            if second:
                a2, b2, c2 = struct.unpack("<III", second)
                r2, l2 = a2 ^ cand_key, b2 ^ cand_key
                d2 = img.flat_read(r2, l2) if 0 < l2 <= 0x100000 and r2 + l2 <= size else None
                if d2 is None or (zlib.crc32(d2, 0xFFFFFFFF) & 0xFFFFFFFF) != ((-c2) & 0xFFFFFFFF):
                    continue
            key = cand_key
            break
        if key is None:
            continue
        records = []
        i = 0
        stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        covered = 0
        while True:
            rec = img.read_rva(table_rva + i * 12, 12)
            if not rec or len(rec) < 12:
                break
            a, b, c = struct.unpack("<III", rec)
            if a == 0 and b == 0 and c == 0:
                break
            real_rva, real_len = a ^ key, b ^ key
            expected = (-c) & 0xFFFFFFFF
            if not (0 < real_len <= 0x100000 and real_rva + real_len <= size):
                break
            data = img.flat_read(real_rva, real_len)
            if data is None:
                break
            actual = zlib.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF
            if actual != expected:
                break
            sec = img.section_at(real_rva)
            sec_name = sec.name if sec else "?"
            stats[sec_name][0] += 1
            stats[sec_name][1] += real_len
            covered += real_len
            i += 1
        if i >= 8:
            trailing_zero = 0
            while True:
                rec = img.read_rva(table_rva + (i + trailing_zero) * 12, 12)
                if rec and rec == b"\0" * 12:
                    trailing_zero += 1
                else:
                    break
            return {
                "rva": table_rva,
                "count": i,
                "populated": i,
                "xor_key": key,
                "crc_variant": {"poly": 0xEDB88320, "init": 0, "xor_out": 0xFFFFFFFF},
                "regions_covered": [
                    {"section": k, "chunks": v[0], "bytes": v[1]}
                    for k, v in sorted(stats.items())
                ],
                "covered_bytes": covered,
                "trailing_zero_slots": trailing_zero,
                "evidence": f"record run kh={kh:#06x}, key brute-forced low16 over first record + zlib CRC32(data,0xffffffff)",
            }
    return None


def find_crc_handlers(img: Image, engine: dict[str, Any]) -> list[dict[str, Any]]:
    if Cs is None:
        return []
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ex_ranges = img.executable_ranges()
    targets = engine.get("handler_targets") or []
    found: list[dict[str, Any]] = []
    seen_targets: set[int] = set()
    for op, start in enumerate(targets):
        if start in seen_targets:
            continue
        seen_targets.add(start)
        seen_blocks: set[int] = set()
        seen_insns: set[int] = set()
        stack = [start]
        lea_candidates: list[tuple[int, int]] = []
        xor_imms: set[int] = set()
        count = 0
        while stack and count < 500:
            pc = stack.pop()
            if pc in seen_blocks or not in_ranges(pc, ex_ranges):
                continue
            seen_blocks.add(pc)
            blob = img.read_rva(pc, 256)
            if not blob:
                continue
            for ins in md.disasm(blob, img.image_base + pc):
                rva = ins.address - img.image_base
                if rva in seen_insns:
                    break
                seen_insns.add(rva)
                count += 1
                if ins.mnemonic == "lea" and "rip" in ins.op_str:
                    m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
                    if m:
                        disp = int(m.group(2), 16)
                        tgt = rva + ins.size + (disp if m.group(1) == "+" else -disp)
                        if in_ranges(tgt, ex_ranges):
                            lea_candidates.append((tgt, rva))
                if ins.mnemonic == "xor" and len(ins.operands) >= 2 and ins.operands[1].type == X86_OP_IMM:
                    xor_imms.add(ins.operands[1].imm & 0xFFFFFFFF)
                if ins.mnemonic == "jmp":
                    if ins.operands and ins.operands[0].type == X86_OP_IMM:
                        stack.append(ins.operands[0].imm - img.image_base)
                    break
                if ins.mnemonic.startswith("j"):
                    if ins.operands and ins.operands[0].type == X86_OP_IMM:
                        stack.append(ins.operands[0].imm - img.image_base)
                    stack.append(rva + ins.size)
                    break
                if ins.mnemonic in ("ret", "int3"):
                    break
                if count >= 500:
                    break
        for table_rva, ref_rva in lea_candidates:
            table = img.read_rva(table_rva, 0x400)
            if not table or len(table) < 16:
                continue
            salt = u32(table, 0)
            if not salt or salt not in xor_imms:
                continue
            if any(h["handler_rva"] == start and h["table_rva"] == table_rva for h in found):
                continue
            found.append(
                {
                    "opcode": op,
                    "handler_rva": start,
                    "table_rva": table_rva,
                    "salt": salt,
                    "lea_rva": ref_rva,
                }
            )
    return found


def classify_engines(img: Image, engines: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    for eng in engines:
        sec = img.section_at(eng["handler_table_rva"])
        eng["_section_entropy"] = sec.entropy if sec else 0.0
    ordered = sorted(engines, key=lambda e: e["_section_entropy"], reverse=True)
    packer = None
    app = None
    if len(ordered) >= 2:
        packer = ordered[0]
        app = sorted(ordered[1:], key=lambda e: e["_section_entropy"])[0]
    elif ordered:
        if ordered[0]["_section_entropy"] >= 7.3:
            packer = ordered[0]
        else:
            app = ordered[0]
    return packer, app


def profile(args: argparse.Namespace) -> dict[str, Any]:
    img = Image(Path(args.pe), Path(args.dump) if args.dump else None)
    not_run: list[str] = []
    evidence: list[dict[str, Any]] = []

    pe_sections = []
    for sec in img.sections:
        role = "data"
        if sec.name == ".text" and sec.raw_size > 0 and sec.executable:
            role = "text"
        elif sec.executable and sec.raw_size == 0:
            role = "packed_blob"
        elif sec.executable and sec.entropy >= 7.3:
            role = "packer"
        elif sec.executable:
            role = "app_vm"
        elif sec.name in (".rdata", ".data", ".pdata", ".rsrc", ".reloc"):
            role = "data"
        pe_sections.append({**sec.as_dict(), "role": role})

    engines = scan_tables(img)
    packer_eng, app_eng = classify_engines(img, engines)

    zones = []
    for sec in img.sections:
        blob = img.section_bytes(sec)
        if not blob or len(blob) < 0x20000:
            continue
        for off in range(0, len(blob), 0x20000):
            chunk = blob[off : off + 0x20000]
            if len(chunk) < 0x1000:
                continue
            ent = entropy(chunk)
            if ent >= 7.5:
                zones.append(
                    {
                        "kind": "high_entropy_blob",
                        "va": img.image_base + sec.rva + off,
                        "rva": sec.rva + off,
                        "size": len(chunk),
                        "entropy": round(ent, 4),
                    }
                )

    packer = {
        "entry_rva": img.entry_rva,
        "zones": zones,
        "vm": None,
        "vip0": None,
        "vip_decrypt": None,
    }
    if packer_eng:
        pd = packer_eng.get("vip_decrypt")
        packer["vm"] = {
            "enter_rva": packer_eng["enter_rva"],
            "dispatch_rva": packer_eng["dispatch_rva"],
            "handler_table_rva": packer_eng["handler_table_rva"],
            "handler_slots": packer_eng["handler_slots"],
            "handler_variants": packer_eng["handler_variants"],
            "lea_ref_rva": packer_eng["lea_ref_rva"],
            "section": packer_eng["section"],
        }
        packer["vip_decrypt"] = pd
        ep_bytes = img.read_rva(img.entry_rva, 10)
        if ep_bytes and ep_bytes[0] == 0x68 and ep_bytes[5] == 0xE8:
            imm = u32(ep_bytes, 1)
            tgt = (img.entry_rva + 10 + i32(ep_bytes, 6)) & 0xFFFFFFFF
            if tgt == packer_eng["enter_rva"]:
                packer["vip0"] = decrypt_vip(imm, pd)
                packer["entry_imm32"] = imm
                evidence.append({"field": "packer.vip0", "entry_rva": img.entry_rva, "imm32": imm, "call_target": tgt})
            else:
                not_run.append(f"packer.vip0: entry call target {tgt:#x} != detected VM_ENTER")
        else:
            packer["entry_kind"] = "native_oep_or_other"
            not_run.append("packer.vip0: PE entry is not push imm32; call VM_ENTER (image may already be unpacked)")
        if packer_eng.get("enter_rva") is None:
            not_run.append("packer.vm.enter_rva: no call reference found near handler-table lea")
    else:
        not_run.append("packer.vm: no 256-slot relative handler table referenced by RIP-relative LEA")

    dump = {
        "oep_rva": None,
        "text_rx_after_rw_rva": None,
        "vmp_core": None,
    }
    not_run.append("dump.oep_rva: requires runtime NtProtectVirtualMemory PAGE_READONLY guard")
    core = extract_core(img)
    if core:
        dump["vmp_core"] = core
        evidence.append({"field": "dump.vmp_core", "section": core["section"], "core_rva": core["core_rva"], "magic": core["self_xor"][0]["magic"]})
    else:
        not_run.append("dump.vmp_core: no .vmpctx-like section with self-XOR pair in image")

    app_vm: dict[str, Any] = {
        "enter_rva": None,
        "dispatch_rva": None,
        "handler_table_rva": None,
        "handler_slots": None,
        "handler_variants": None,
        "dispatch_regs": {"vip": "rsi", "vsp": "rbp", "vregs": "rsp", "table": "r11"} if app_eng else {},
        "frame": None,
        "functions": [],
    }
    funcs: list[dict[str, Any]] = []
    sites: list[dict[str, Any]] = []
    text_sec = next((s for s in img.sections if s.name == ".text" and s.executable), None)
    if app_eng:
        it = app_eng
        app_vm.update(
            {
                "enter_rva": it["enter_rva"],
                "dispatch_rva": it["dispatch_rva"],
                "handler_table_rva": it["handler_table_rva"],
                "handler_slots": it["handler_slots"],
                "handler_variants": it["handler_variants"],
                "vip_decrypt": it["vip_decrypt"],
                "section": it["section"],
                "lea_ref_rva": it["lea_ref_rva"],
            }
        )
        if it["enter_rva"] is None:
            not_run.append("app_vm.enter_rva: no call reference found near handler-table lea")
        if text_sec is not None:
            funcs = load_functions(img, text_sec, it["enter_rva"], it.get("vip_decrypt"))
            app_vm["functions"] = funcs
            if not funcs:
                not_run.append("app_vm.functions: no .text wrapper resolved to VM_ENTER")
            handler_sec = img.section_at(it["handler_min_rva"])
            if handler_sec is None:
                handler_sec = img.section_at(it["handler_table_rva"])
            if handler_sec is not None:
                sites = find_import_sites(img, text_sec, handler_sec, it["enter_rva"] or -1)
        if len(funcs) > 0:
            not_run.append("app_vm.functions[].real_stub_rva/real_vip: requires static VM bytecode trace")
        not_run.append("app_vm.frame: VM_ENTER stack layout requires disassembly/slicing; not guessed")
        not_run.append("app_vm.handler_semantics: 13-class liveness classification not run by discovery script")
        not_run.append("app_vm.functions[].role: requires recovered CFG/semantics")
    else:
        not_run.append("app_vm: no App VM handler table found (packed image using zero-raw .oPe needs runtime dump)")
        app_vm["functions"] = []
        app_vm["dispatch_regs"] = {}

    imports = {
        "sites": sites,
        "total": len(sites),
        "unique_apis": None,
    }
    if sites:
        evidence.append({"field": "imports.sites", "total": len(sites), "type1": sum(1 for s in sites if s["type"] == 1), "type2": sum(1 for s in sites if s["type"] == 2)})
        not_run.append("imports.sites[].api/iat_slot: static trampoline decode requires clean IAT mapping")
    else:
        not_run.append("imports.sites: no trivially matched E8/5x import templates in readable .text")

    crc_table = auto_crc_table(img)
    crc_handlers = find_crc_handlers(img, app_eng) if app_eng else []
    if app_eng and not crc_handlers:
        crc_handlers = find_crc_handlers(img, packer_eng) if packer_eng else []
    if not crc_table:
        not_run.append("integrity.crc_table: no 12-byte salted-CRC descriptor table candidate validated")
    if not crc_handlers:
        not_run.append("integrity.crc_handlers: handler reachability/salt scan found no candidates (Capstone optional)")
    integrity = {
        "crc_handlers": crc_handlers,
        "crc_table": crc_table,
        "regions_covered": crc_table.get("regions_covered", []) if crc_table else [],
        "anti_bp": None,
    }
    not_run.append("integrity.anti_bp: symbolic exit-byte checks not executed by discovery")
    not_run.append("integrity.crc_handlers[].opcode semantics: only reachable lea+salt candidates reported")

    rebuild = {
        "new_sections": [],
        "stripped_sections": [s.name for s in img.sections if s.executable and s.entropy >= 7.3 and s.raw_size > 0],
        "zero_wipe_ranges": [],
        "pe_dirs": {"exception": list(img.data_dirs[3]), "import": list(img.data_dirs[1]), "iat": list(img.data_dirs[12])},
    }
    golden = {"stdout_sha256": None, "exit_code": None, "compute_ms": None, "inputs": []}
    not_run.extend(
        [
            "golden: run native baseline separately and record stdout/exit code",
            "trace/CFG/frame: runtime trace and static bytecode lifting are downstream stages",
        ]
    )

    fingerprint = {
        "family": "vmprotect" if (packer_eng or app_eng) else "unknown",
        "version": "3.12-like" if (packer_eng or app_eng) and (packer["vip_decrypt"] or app_vm.get("vip_decrypt")) else "unknown",
        "target": "x64" if img.is_x64 else "x86",
        "confidence": "high" if app_eng and packer_eng else ("medium" if (packer_eng or app_eng) else "low"),
    }
    status = "ok" if (packer_eng or app_eng) and (crc_table is not None or app_eng is not None) else ("partial" if packer_eng or app_eng else "not_run")
    if fingerprint["family"] == "unknown":
        status = "not_run"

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
            "sections": pe_sections,
        },
        "packer": packer,
        "dump": dump,
        "app_vm": app_vm,
        "integrity": integrity,
        "imports": imports,
        "rebuild": rebuild,
        "golden": golden,
        "evidence": evidence,
        "not_run": sorted(set(not_run)),
    }
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pe", help="target PE file")
    ap.add_argument("--dump", help="optional flat memory dump at ImageBase RVA offsets")
    ap.add_argument("-o", "--output", help="write profile JSON to this file")
    ap.add_argument("--strict", action="store_true", help="exit non-zero unless profile status is ok")
    args = ap.parse_args()
    try:
        prof = profile(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(prof, indent=2, ensure_ascii=False)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        fp = prof["fingerprint"]
        ct = prof["integrity"]["crc_table"]
        print(
            f"{fp['family']} status={prof['status']} sections={len(prof['pe']['sections'])} "
            f"packer_vm={bool(prof['packer']['vm'])} app_vm={bool(prof['app_vm']['handler_table_rva'])} "
            f"crc_table={(hex(ct['rva']) + ':' + str(ct['count'])) if ct else 'NOT_RUN'} "
            f"imports={prof['imports']['total']} not_run={len(prof['not_run'])}"
        )
    else:
        print(text)
    if args.strict and prof["status"] != "ok":
        return 1
    return 0 if prof["status"] != "not_run" else 1


if __name__ == "__main__":
    sys.exit(main())
