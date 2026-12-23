#!/usr/bin/env python3
"""Extract a Code Virtualizer 4.x profile from a PE or flat memory dump.

Static: 64-byte .cvc1 header (validated by the Stafford32 tag), 32-byte LZMA
chunk descriptors + 14-byte stream frames, section roles, reloc blocks.
With --dump <flat image at ImageBase>: virtualized call-site stubs, original
.pdata functions, Outer/Inner pointer tables, pool/lock hints, and rebuild
inputs. Runtime-only fields (VIP, trace, /Od frame, golden outputs) are
reported as NOT_RUN.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from collections import Counter, defaultdict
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


def ror32(x: int, n: int) -> int:
    n &= 31
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def stafford_tag(seed: int, hdr_rva: int) -> int:
    x = (seed ^ ror32(hdr_rva, 21) ^ 0xA7D39E51) & 0xFFFFFFFF
    x ^= x >> 16
    x = (x * 0x7FEB352D) & 0xFFFFFFFF
    x ^= x >> 15
    x = (x * 0x846CA68B) & 0xFFFFFFFF
    x ^= x >> 16
    return x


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
        size = max(sec.vsize, sec.raw_size) if self.dump is not None else sec.raw_size
        if size <= 0:
            return None
        return self.read_rva(sec.rva, size)

    def section_at(self, rva: int) -> Section | None:
        for sec in self.sections:
            if sec.rva <= rva < sec.rva + max(sec.vsize, sec.raw_size):
                return sec
        return None


def find_loader_header(img: Image) -> tuple[Section | None, dict[str, Any] | None]:
    candidates = []
    for sec in img.sections:
        blob = img.section_bytes(sec)
        if not blob or len(blob) < 64:
            continue
        n = len(blob)
        for off in range(0, n - 64 + 1, 4):
            if u16(blob, off + 4) != 4 or u16(blob, off + 6) != 0x40:
                continue
            if u32(blob, off + 0x0C) != img.size_of_image or u64(blob, off + 0x10) != img.image_base:
                continue
            chunk_count = u32(blob, off + 0x18)
            if not 1 <= chunk_count <= 64:
                continue
            chunk_tbl = u32(blob, off + 0x20)
            call_tbl = u32(blob, off + 0x24)
            scratch_rva = u32(blob, off + 0x28)
            scratch_size = u32(blob, off + 0x2C)
            bound_rva = u32(blob, off + 0x30)
            bound_len = u32(blob, off + 0x34)
            sec_lo = sec.rva
            sec_hi = sec.rva + max(sec.vsize, sec.raw_size)
            if not (sec_lo <= chunk_tbl < sec_hi and sec_lo <= call_tbl < sec_hi):
                continue
            if not (0 < scratch_size <= 0x1000000):
                continue
            if bound_rva != sec.rva or bound_len not in (sec.vsize, sec.raw_size):
                continue
            hdr_rva = sec.rva + off
            seed = u32(blob, off)
            tag = u32(blob, off + 0x3C)
            expected = stafford_tag(seed, hdr_rva)
            hdr = {
                "header_rva": hdr_rva,
                "seed": seed,
                "version": 4,
                "bits": 0x40,
                "state": u32(blob, off + 0x08),
                "size_of_image": u32(blob, off + 0x0C),
                "image_base": u64(blob, off + 0x10),
                "chunk_count": chunk_count,
                "reloc_count": u32(blob, off + 0x1C),
                "chunk_table_rva": chunk_tbl,
                "callsite_table_rva": call_tbl,
                "scratch_rva": scratch_rva,
                "scratch_size": scratch_size,
                "bound_rva": bound_rva,
                "bound_len": bound_len,
                "hdr_tag": tag,
                "hdr_tag_valid": tag == expected,
                "hdr_tag_expected": expected,
            }
            candidates.append((sec, hdr))
    if not candidates:
        return None, None
    candidates.sort(key=lambda x: (not x[1]["hdr_tag_valid"],), reverse=False)
    return candidates[0]


def classify_sections(img: Image, loader: Section | None, header: dict[str, Any] | None) -> dict[str, Any]:
    vmcode = None
    zero_exec = [s for s in img.sections if s.raw_size == 0 and s.executable]
    if zero_exec:
        vmcode = max(zero_exec, key=lambda s: s.vsize)
    table = None
    if loader:
        cand = [
            s
            for s in img.sections
            if s is not loader and not s.executable and s.raw_size > 0 and s.index not in (vmcode.index if vmcode else -1,)
        ]
        cand = [s for s in cand if s.name not in (".reloc",)]
        if cand:
            table = max(cand, key=lambda s: s.vsize)
    exc_rva, exc_size = img.data_dirs[3]
    exception = img.section_at(exc_rva) if exc_size else None
    rel_rva, rel_size = img.data_dirs[5]
    reloc = img.section_at(rel_rva) if rel_size else None
    return {"loader": loader, "vmcode": vmcode, "table": table, "exception": exception, "reloc": reloc}


def parse_chunks(img: Image, header: dict[str, Any], loader: Section | None, vmcode: Section | None) -> dict[str, Any]:
    chunk_count = header.get("chunk_count", 0)
    chunk_table = header.get("chunk_table_rva") or 0
    raw = img.read_rva(chunk_table, chunk_count * 32)
    chunks = []
    lzma_meta: dict[str, Any] = {"stream_prefix_len": 14, "props": None, "lc": None, "lp": None, "pb": None, "dict_size": None, "probs_size": None}
    if raw:
        for i in range(chunk_count):
            base = i * 32
            if base + 32 > len(raw):
                break
            dst_rva, dst_vsize, unpacked, src_rva, packed, flags, tag, reserved = struct.unpack_from("<8I", raw, base)
            rec: dict[str, Any] = {
                "index": i,
                "dst_rva": dst_rva,
                "dst_vsize": dst_vsize,
                "unpacked_size": unpacked,
                "src_rva": src_rva,
                "packed_size": packed,
                "flags": flags,
                "tag": tag,
                "reserved": reserved,
                "frame": None,
            }
            frame = img.read_rva(src_rva, 14)
            if frame and len(frame) == 14:
                props = frame[1]
                lc = props % 9
                lp = (props // 9) % 5
                pb = props // 45
                dict_size = u32(frame, 2)
                frame_unpacked = u64(frame, 6)
                rec["frame"] = {
                    "version": frame[0],
                    "props": props,
                    "lc": lc,
                    "lp": lp,
                    "pb": pb,
                    "dict_size": dict_size,
                    "unpacked_size": frame_unpacked,
                    "size_matches_descriptor": frame_unpacked == unpacked,
                }
                if lzma_meta["props"] is None:
                    lzma_meta.update(
                        {
                            "props": props,
                            "lc": lc,
                            "lp": lp,
                            "pb": pb,
                            "dict_size": dict_size,
                            "probs_size": 1984 + (768 << (lc + lp)),
                        }
                    )
            chunks.append(rec)
    return {"lzma": lzma_meta, "chunks": chunks}


def parse_pdata(img: Image, exception_sec: Section | None) -> list[dict[str, Any]]:
    if exception_sec is None:
        return []
    raw = img.section_bytes(exception_sec)
    if not raw:
        return []
    out = []
    for i in range(0, len(raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", raw, i)
        if b == 0 and e == 0 and u == 0:
            continue
        if e <= b:
            continue
        out.append({"begin": b, "end": e, "unwind": u})
    return out


def find_original_text(img: Image, roles: dict[str, Any]) -> Section | None:
    used = {s.index for k in ("loader", "vmcode", "table", "exception", "reloc") if (s := roles.get(k)) is not None}
    for sec in img.sections:
        if sec.index in used:
            continue
        if sec.name == ".text" and sec.executable:
            return sec
    for sec in img.sections:
        if sec.index not in used and sec.executable:
            return sec
    return None


def scan_sites(img: Image, text_sec: Section | None, loader: Section | None, vmcode: Section | None) -> list[dict[str, Any]]:
    if text_sec is None or loader is None or vmcode is None:
        return []
    blob = img.section_bytes(text_sec)
    if not blob:
        return []
    l_lo, l_hi = loader.rva, loader.rva + max(loader.vsize, loader.raw_size)
    v_lo, v_hi = vmcode.rva, vmcode.rva + max(vmcode.vsize, vmcode.raw_size)
    sites = []
    for i in range(0, len(blob) - 10):
        if blob[i] != 0xE8 or blob[i + 5] != 0xE9:
            continue
        site = text_sec.rva + i
        call_tgt = site + 5 + i32(blob, i + 1)
        jmp_tgt = site + 10 + i32(blob, i + 6)
        if l_lo <= call_tgt < l_hi and v_lo <= jmp_tgt < v_hi:
            sites.append(
                {
                    "site_rva": site,
                    "stub_target_rva": call_tgt,
                    "vm_target_rva": jmp_tgt,
                    "implies_start_or_func": None,
                    "vip_stub": None,
                    "vip_real": None,
                    "status": "VIP stub/real NOT_RUN (stub emulation and VM bytecode trace downstream)",
                }
            )
    return sites


def decode_pointer_tables(img: Image, table: Section | None, vmcode: Section | None) -> list[dict[str, Any]]:
    if table is None or vmcode is None:
        return []
    blob = img.section_bytes(table)
    if not blob or len(blob) < 8 * 8:
        return []
    v_lo = vmcode.rva
    v_hi = vmcode.rva + max(vmcode.vsize, vmcode.raw_size)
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

        def valid(value: int) -> int | None:
            r = to_rva(value)
            if r is not None and v_lo <= r < v_hi:
                return r
            return None

        valid_positions: dict[int, int] = {}
        max_span = 0x2000
        for step in (8, 1):
            valid_positions = {}
            for pos in range(0, len(blob) - 8 + 1, step):
                r = valid(u64(blob, pos))
                if r is not None:
                    valid_positions[pos] = r
            runs: list[list[int]] = []
            for pos in sorted(valid_positions):
                if runs and pos - runs[-1][-1] <= 17 * 8:
                    runs[-1].append(pos)
                else:
                    runs.append([pos])
            # cluster run entries by target address gap (Outer vs Inner handler ranges)
            split_runs: list[tuple[int, list[tuple[int, int]]]] = []
            for run in runs:
                entries = [(pos, valid_positions[pos]) for pos in run]
                if len(entries) < 16:
                    continue
                targets = sorted(t for _p, t in entries)
                split = None
                best_gap = 0
                for a, b in zip(targets, targets[1:]):
                    if b - a > best_gap:
                        best_gap = b - a
                        split = (a, b)
                if best_gap > 0x4000 and split is not None:
                    cut = (split[0] + split[1]) // 2
                    groups = [[e for e in entries if e[1] < cut], [e for e in entries if e[1] >= cut]]
                else:
                    groups = [entries]
                for g in groups:
                    if len(g) >= 16:
                        split_runs.append((run[0], g))
            for _run_start, entries in split_runs:
                slots_pos = sorted(p for p, _t in entries)
                start_pos, end_pos = slots_pos[0], slots_pos[-1]
                slots = (end_pos - start_pos) // 8 + 1
                if slots > 8192:
                    continue
                targets = [t for _p, t in entries]
                nulls = slots - len(targets)
                results.append(
                    {
                        "pointer_kind": kind,
                        "table_rva": table.rva + start_pos,
                        "slots": slots,
                        "nonnull": len(targets),
                        "empty_slots": nulls,
                        "unique_handlers": len(set(targets)),
                        "handler_min_rva": min(targets),
                        "handler_max_rva": max(targets),
                        "target_lo": min(targets),
                        "target_hi": max(targets),
                    }
                )
            if results:
                break
    # de-duplicate and rank by nonnull
    uniq = {}
    for r in results:
        key = (r["pointer_kind"], r["table_rva"], r["slots"])
        uniq[key] = r
    return sorted(uniq.values(), key=lambda r: r["nonnull"], reverse=True)


def find_pool_hints(img: Image, table: Section | None) -> list[dict[str, Any]]:
    if table is None:
        return []
    blob = img.section_bytes(table)
    if not blob:
        return []
    hits = []
    for pos in range(0, len(blob) - 8 + 1, 8):
        value = u64(blob, pos)
        if value & 0xFFF:
            continue
        if img.image_base <= value < img.image_base + img.size_of_image:
            rva = value - img.image_base
            sec = img.section_at(rva)
            if sec is not None and sec.rva == rva and sec is table:
                hits.append({"global_rva": table.rva + pos, "page_rva": rva})
    return hits


def find_lock_displacements(img: Image, vmcode: Section | None) -> list[dict[str, Any]]:
    if vmcode is None:
        return []
    blob = img.section_bytes(vmcode)
    if not blob:
        return []
    found = []
    pos = 0
    while True:
        idx = blob.find(b"\xf0\x0f\xb1", pos)
        if idx < 0 or idx + 4 >= len(blob):
            break
        modrm = blob[idx + 3]
        mod = modrm >> 6
        rm = modrm & 7
        cur = idx + 4
        disp = 0
        if rm == 4 and cur < len(blob):
            sib = blob[cur]
            cur += 1
            if mod == 0 and (sib & 7) == 5:
                if cur + 4 <= len(blob):
                    disp = i32(blob, cur)
            elif mod == 1 and cur < len(blob):
                disp = struct.unpack_from("<b", blob, cur)[0]
            elif mod == 2 and cur + 4 <= len(blob):
                disp = i32(blob, cur)
        else:
            if mod == 1 and cur < len(blob):
                disp = struct.unpack_from("<b", blob, cur)[0]
            elif mod == 2 and cur + 4 <= len(blob):
                disp = i32(blob, cur)
        if mod != 0 or disp:
            found.append({"rva": vmcode.rva + idx, "disp": disp & 0xFFFFFFFF})
        pos = idx + 3
    return found


def parse_reloc_blocks(img: Image, sec: Section | None) -> list[dict[str, Any]]:
    if sec is None:
        return []
    blob = img.section_bytes(sec)
    if not blob:
        return []
    blocks = []
    pos = 0
    while pos + 8 <= len(blob):
        page_rva, size = struct.unpack_from("<II", blob, pos)
        if page_rva == 0 and size == 0:
            break
        if size < 8 or pos + size > len(blob):
            break
        entries = []
        for j in range(pos + 8, pos + size, 2):
            val = u16(blob, j)
            entries.append({"type": val >> 12, "offset": val & 0xFFF})
        blocks.append({"block_rva": sec.rva + pos, "page_rva": page_rva, "size": size, "entries": len(entries)})
        pos += size
    return blocks


def build_profile(args: argparse.Namespace) -> dict[str, Any]:
    img = Image(Path(args.pe), Path(args.dump) if args.dump else None)
    loader, header = find_loader_header(img)
    roles = classify_sections(img, loader, header)
    not_run: list[str] = []
    evidence: list[dict[str, Any]] = []

    role_by_idx: dict[int, str] = {}
    if loader:
        role_by_idx[loader.index] = "loader"
    if roles["vmcode"]:
        role_by_idx[roles["vmcode"].index] = "vmcode"
    if roles["table"]:
        role_by_idx[roles["table"].index] = "table"
    if roles["exception"]:
        role_by_idx[roles["exception"].index] = "exception"
    if roles["reloc"]:
        role_by_idx[roles["reloc"].index] = "reloc"
    for sec in img.sections:
        role_by_idx.setdefault(sec.index, "original")

    chunk_info = {"lzma": {"stream_prefix_len": 14}, "chunks": []}
    if header:
        chunk_info = parse_chunks(img, header, loader, roles["vmcode"])
        evidence.append(
            {
                "field": "loader.header",
                "header_rva": header["header_rva"],
                "hdr_tag_valid": header["hdr_tag_valid"],
                "chunk_count": header["chunk_count"],
                "chunk_table_rva": header["chunk_table_rva"],
                "callsite_table_rva": header["callsite_table_rva"],
            }
        )
        if not header["hdr_tag_valid"]:
            not_run.append("loader.header.hdr_tag: Stafford32 tag mismatch; header fields may be false candidate")
        if not chunk_info["chunks"]:
            not_run.append("loader.lzma.chunks: chunk descriptors unavailable/unreadable")
    else:
        not_run.append("loader.header: no 64-byte .cvc1-style header candidate matched PE image fields")
        if any(s.name == ".cvc1" for s in img.sections):
            not_run.append("loader.header: .cvc1 section present but header validation failed")

    text_sec = find_original_text(img, roles)
    sites = scan_sites(img, text_sec, loader, roles["vmcode"])
    pdata = []
    seen_pdata = set()
    for psec in [roles.get("exception"), next((s for s in img.sections if s.name == ".pdata"), None)]:
        if psec is None:
            continue
        for rec in parse_pdata(img, psec):
            key = (rec["begin"], rec["end"], rec["unwind"])
            if key not in seen_pdata:
                seen_pdata.add(key)
                pdata.append(rec)
    functions = []
    for rec in sorted(pdata, key=lambda r: r["begin"]):
        if text_sec is None or not (text_sec.rva <= rec["begin"] < text_sec.rva + max(text_sec.vsize, text_sec.raw_size)):
            continue
        functions.append(
            {
                "entry_rva": rec["begin"],
                "slot_end_rva": rec["end"],
                "vip_stub": None,
                "vip_real": None,
                "role": None,
                "status": "VIP/role NOT_RUN",
            }
        )
    for site in sites:
        fn = next((f for f in functions if f["entry_rva"] <= site["site_rva"] < f["slot_end_rva"]), None)
        site["implies_start_or_func"] = "func" if fn else None
        if fn and fn["entry_rva"] == site["site_rva"]:
            site["implies_start_or_func"] = "start"
    if not sites:
        not_run.append("sites: no E8->loader + E9->vmcode 10-byte stubs found in readable original .text")
    if not functions:
        not_run.append("functions: original exception/.pdata unavailable or empty")
    for site in sites:
        if site["implies_start_or_func"] is None:
            not_run.append(f"sites[{site['site_rva']:#x}].implies_start_or_func: no enclosing function range")

    tables = decode_pointer_tables(img, roles["table"], roles["vmcode"])
    outer = inner = None
    if tables:
        sorted_tables = sorted(tables, key=lambda t: t["slots"])
        outer = sorted_tables[0]
        if len(sorted_tables) >= 2:
            inner = sorted_tables[1]
    if not tables:
        not_run.append("vm.outer/inner tables: no qword pointer cluster into vmcode found in table section")
    vm_outer = None
    vm_inner = None
    if outer:
        vm_outer = {
            "table_rva": outer["table_rva"],
            "slots": outer["slots"],
            "nonnull": outer["nonnull"],
            "empty_slots": outer["empty_slots"],
            "unique_handlers": outer["unique_handlers"],
            "handler_min_rva": outer["handler_min_rva"],
            "handler_max_rva": outer["handler_max_rva"],
            "pointer_kind": outer["pointer_kind"],
            "pool_global_rva": None,
            "pool_pages": [],
            "lock_off": None,
        }
    if inner:
        vm_inner = {
            "table_rva": inner["table_rva"],
            "slots": inner["slots"],
            "nonnull": inner["nonnull"],
            "empty_slots": inner["empty_slots"],
            "unique_handlers": inner["unique_handlers"],
            "handler_min_rva": inner["handler_min_rva"],
            "handler_max_rva": inner["handler_max_rva"],
            "pointer_kind": inner["pointer_kind"],
            "pool_global_rva": None,
            "pool_pages": [],
            "lock_off": None,
        }
    locks = find_lock_displacements(img, roles["vmcode"])
    if locks:
        evidence.append({"field": "vm.lock_candidates", "locks": locks[:16]})
        lock_counts = Counter(x["disp"] for x in locks)
        top = [d for d, _c in lock_counts.most_common(2)]
        if vm_outer and top:
            vm_outer["lock_off"] = top[0]
        if vm_inner and len(top) > 1:
            vm_inner["lock_off"] = top[1]
    else:
        not_run.append("vm.*.lock_off: no lock cmpxchg displacement found in vmcode")
    pools = find_pool_hints(img, roles["table"])
    if pools:
        evidence.append({"field": "vm.pool_candidates", "pools": pools[:16]})
    else:
        not_run.append("vm.*.pool_global_rva/pool_pages: no direct page-aligned pool pointer qwords in table")
    not_run.append("vm.inner_VIP/rolling keys/cache way: handler slices or live trace required")

    reloc_blocks = parse_reloc_blocks(img, roles["reloc"])
    strip_sections = [
        s.name
        for s in (roles.get("loader"), roles.get("vmcode"), roles.get("table"), roles.get("exception"), roles.get("reloc"))
        if s is not None
    ]
    keep_reloc = []
    if reloc_blocks:
        vm_ranges = [(s.rva, s.rva + max(s.vsize, s.raw_size)) for s in (roles.get("vmcode"), roles.get("table"), roles.get("loader")) if s]
        for b in reloc_blocks:
            page = b["page_rva"]
            if any(lo <= page < hi for lo, hi in vm_ranges):
                continue
            keep_reloc.append(b["block_rva"])
    not_run.extend(
        [
            "trace/segments/frame: runtime cut #1/#2 replay downstream",
            "golden/verify: native comparison downstream",
        ]
    )

    known_names = {".cvc1", ".rtdat", ".rtcod", ".ehx", ".rtreloc"}
    name_hits = sum(1 for s in img.sections if s.name in known_names)
    fingerprint = {
        "family": "code-virtualizer" if header or name_hits >= 2 else "unknown",
        "version": "4.x" if header and header.get("hdr_tag_valid") else ("4.x-like" if header else "unknown"),
        "target": "x64",
        "confidence": "high" if header and header.get("hdr_tag_valid") else ("medium" if name_hits >= 2 else "low"),
        "evidence": [
            f"header_rva={header['header_rva']:#x}" if header else "header_rva=none",
            f"hdr_tag_valid={header['hdr_tag_valid']}" if header else "hdr_tag_valid=none",
            f"named_sections={name_hits}",
        ],
    }
    status = (
        "ok"
        if header and header.get("hdr_tag_valid") and chunk_info.get("chunks") and (sites or img.dump is not None)
        else ("partial" if header or name_hits >= 2 else "not_run")
    )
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
            "sections": [{**sec.dict(), "role": role_by_idx.get(sec.index, "original")} for sec in img.sections],
        },
        "loader": {
            "section_rva": loader.rva if loader else None,
            "section_size": loader.vsize if loader else None,
            "header_rva": header["header_rva"] if header else None,
            "header": header,
            "lzma": chunk_info["lzma"] | {"chunks": chunk_info["chunks"]},
        },
        "sites": sites,
        "vm": {"outer": vm_outer, "inner": vm_inner, "lock_candidates": locks},
        "trace": {"dispatch_count": 0, "unique_vips": 0, "active_opcodes": [], "loops": [], "diamonds": [], "segments": []},
        "frame": None,
        "functions": functions,
        "rebuild": {
            "reloc_blocks_keep": keep_reloc,
            "unwind_slot_rva": None,
            "start_bytes": None,
            "strip_sections": strip_sections,
        },
        "golden": {"command": None, "stdout_sha256": None, "exit_code": None, "input_outputs": []},
        "evidence": evidence,
        "not_run": sorted(set(not_run)),
    }
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pe", help="target PE file")
    ap.add_argument("--dump", help="flat runtime/unpacked image at ImageBase")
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
            f"chunks={len(prof['loader']['lzma']['chunks'])} sites={len(prof['sites'])} "
            f"outer={(hex(prof['vm']['outer']['table_rva']) + ':' + str(prof['vm']['outer']['slots'])) if prof['vm']['outer'] else 'NOT_RUN'} "
            f"inner={(hex(prof['vm']['inner']['table_rva']) + ':' + str(prof['vm']['inner']['slots'])) if prof['vm']['inner'] else 'NOT_RUN'} "
            f"not_run={len(prof['not_run'])}"
        )
    else:
        print(text)
    if args.strict and prof["status"] != "ok":
        return 1
    return 0 if prof["status"] != "not_run" else 1


if __name__ == "__main__":
    sys.exit(main())
