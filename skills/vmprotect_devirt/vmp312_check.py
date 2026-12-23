#!/usr/bin/env python3
"""Calibration checks for the VMProtect 3.12 devirtualization skill.

Defaults match swapgs64's crackme sample; pass the flags to point at another
image. Stdlib only (Python 3.10+).
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

VIP_SUB = 0x36198322
VMP_CORE_MAGIC = 0x81B2D129C45DA18E
CRC_TABLE_RVA = 0x22B7E8
CRC_TABLE_COUNT = 3251
CRC_XOR_KEY = 0x3B377D0B
CRC_SALT = 0
VMP_CORE_RVA = 0x37D000

_CRC32_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ (0xEDB88320 if _c & 1 else 0)
    _CRC32_TABLE.append(_c)


def decrypt_vip(imm32: int) -> int:
    esi = (~imm32) & 0xFFFFFFFF
    esi = (esi - VIP_SUB) & 0xFFFFFFFF
    esi = int.from_bytes(esi.to_bytes(4, "little"), "big")
    esi = (esi - 1) & 0xFFFFFFFF
    return 0x100000000 + esi


def vmp_crc32(data: bytes, salt: int = 0) -> int:
    h = 0
    for byte in data:
        h = (h >> 8) ^ _CRC32_TABLE[(byte ^ (h & 0xFF)) & 0xFF] ^ salt
    return (~h) & 0xFFFFFFFF


class PE:
    def __init__(self, path: Path) -> None:
        self.data = path.read_bytes()
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise ValueError(f"{path}: not an MZ file")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
            raise ValueError(f"{path}: missing PE signature")
        coff = e_lfanew + 4
        nsec = struct.unpack_from("<H", data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic == 0x20B:
            self.image_base = struct.unpack_from("<Q", data, opt + 0x18)[0]
            dd_off = opt + 0x70
        elif magic == 0x10B:
            self.image_base = struct.unpack_from("<I", data, opt + 0x1C)[0]
            dd_off = opt + 0x60
        else:
            raise ValueError(f"{path}: unsupported optional header magic {magic:#x}")
        self.ep = struct.unpack_from("<I", data, opt + 0x10)[0]
        self.data_dirs = [struct.unpack_from("<II", data, dd_off + i * 8) for i in range(16)]
        sec_off = opt + opt_size
        self.sections: list[tuple[str, int, int, int, int]] = []
        for i in range(nsec):
            base = sec_off + i * 40
            name = data[base : base + 8].rstrip(b"\0").decode("latin-1")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, base + 8)
            self.sections.append((name, va, vsize, rsize, rptr))

    def _walk_raw(self, rva: int, size: int):
        cur, end = rva, rva + size
        while cur < end:
            for name, va, _vsize, rsize, rptr in self.sections:
                if va <= cur < va + rsize:
                    take = min(end - cur, va + rsize - cur)
                    yield name, rptr + (cur - va), take
                    cur += take
                    break
            else:
                raise ValueError(f"RVA {cur:#x} is outside section raw data")

    def read_rva(self, rva: int, size: int) -> bytes:
        if size < 0:
            raise ValueError("negative size")
        out = bytearray()
        for _name, off, take in self._walk_raw(rva, size):
            if off + take > len(self.data):
                raise ValueError(f"RVA {rva:#x}: file truncated at offset {off:#x}")
            out += self.data[off : off + take]
        return bytes(out)

    def sections_for(self, rva: int, size: int) -> list[str]:
        names: list[str] = []
        for name, _off, _take in self._walk_raw(rva, size):
            if name not in names:
                names.append(name)
        return names


def cmd_vip(args: argparse.Namespace) -> int:
    for raw in args.imm32:
        try:
            imm = int(raw, 0)
        except ValueError:
            print(f"invalid imm32: {raw}", file=sys.stderr)
            return 2
        if not 0 <= imm <= 0xFFFFFFFF:
            print(f"imm32 out of range: {raw}", file=sys.stderr)
            return 2
        print(f"{imm:#010x} -> {decrypt_vip(imm):#x}")
    return 0


def cmd_crc(args: argparse.Namespace) -> int:
    if args.count <= 0:
        print("--count must be positive", file=sys.stderr)
        return 2
    pe = PE(Path(args.pe))
    raw = pe.read_rva(args.table_rva, args.count * 12)
    zero = populated = matched = 0
    trailing_nonzero = 0
    seen_zero = False
    covered_bytes = 0
    stats: dict[str, list[int]] = {}
    mismatches: list[str] = []
    for i in range(args.count):
        enc_rva, enc_len, neg_crc = struct.unpack_from("<III", raw, i * 12)
        if enc_rva == 0 and enc_len == 0 and neg_crc == 0:
            zero += 1
            seen_zero = True
            continue
        if seen_zero:
            trailing_nonzero += 1
            continue
        populated += 1
        rva = enc_rva ^ args.xor_key
        length = enc_len ^ args.xor_key
        expected = (-neg_crc) & 0xFFFFFFFF
        try:
            data = pe.read_rva(rva, length)
        except ValueError as exc:
            mismatches.append(f"entry {i}: rva={rva:#x} len={length:#x} unreadable ({exc})")
            continue
        secs = "+".join(pe.sections_for(rva, length))
        st = stats.setdefault(secs, [0, 0])
        st[0] += 1
        st[1] += length
        covered_bytes += length
        actual = vmp_crc32(data, args.crc_salt)
        if actual == expected:
            matched += 1
        else:
            mismatches.append(
                f"entry {i}: rva={rva:#x} len={length:#x} got={actual:#010x} expected={expected:#010x}"
            )
    print(
        f"table_rva={args.table_rva:#x} scan={args.count} populated={populated} "
        f"zero_slots={zero} padding_nonzero={trailing_nonzero} matched={matched} "
        f"mismatched={populated - matched} covered_bytes={covered_bytes}"
    )
    for secs, (count, size) in sorted(stats.items()):
        print(f"  {secs:<12} {count:5d} chunks {size:9d} B")
    for line in mismatches[:8]:
        print(f"  MISMATCH {line}")
    if len(mismatches) > 8:
        print(f"  ... {len(mismatches) - 8} more mismatches")
    ok = populated > 0 and matched == populated
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


def cmd_vmpcore(args: argparse.Namespace) -> int:
    pe = PE(Path(args.pe))
    core_va = pe.image_base + args.rva
    blob = pe.read_rva(args.rva, 0xA0)
    startupinfo = struct.unpack_from("<Q", blob, 0x08)[0]
    word90 = struct.unpack_from("<Q", blob, 0x90)[0]
    word98 = struct.unpack_from("<Q", blob, 0x98)[0]
    magic90 = word90 ^ core_va
    magic98 = word98 ^ (core_va + 0x10)
    ok90 = magic90 == args.magic
    ok98 = magic98 == args.magic
    print(
        f"vmp_core={core_va:#x} startupinfo={startupinfo:#x} "
        f"magic={args.magic:#x}"
    )
    print(f"  +0x90={word90:#x} ^ core = {magic90:#x} {'OK' if ok90 else 'BAD'}")
    print(f"  +0x98={word98:#x} ^ (core+0x10) = {magic98:#x} {'OK' if ok98 else 'BAD'}")
    ok = ok90 and ok98
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_vip = sub.add_parser("vip", help="decrypt VMProtect 3.12 VIP imm32")
    p_vip.add_argument("imm32", nargs="+", help="imm32 values, e.g. 0xA165469D")
    p_vip.set_defaults(func=cmd_vip)

    p_crc = sub.add_parser("crc", help="decode and verify the global CRC descriptor table")
    p_crc.add_argument("pe")
    p_crc.add_argument("--table-rva", type=lambda s: int(s, 0), default=CRC_TABLE_RVA)
    p_crc.add_argument("--count", type=lambda s: int(s, 0), default=CRC_TABLE_COUNT)
    p_crc.add_argument("--xor-key", type=lambda s: int(s, 0), default=CRC_XOR_KEY)
    p_crc.add_argument("--crc-salt", type=lambda s: int(s, 0), default=CRC_SALT)
    p_crc.set_defaults(func=cmd_crc)

    p_core = sub.add_parser("vmpcore", help="verify VMP_CORE self-XOR tokens")
    p_core.add_argument("pe")
    p_core.add_argument("--rva", type=lambda s: int(s, 0), default=VMP_CORE_RVA)
    p_core.add_argument("--magic", type=lambda s: int(s, 0), default=VMP_CORE_MAGIC)
    p_core.set_defaults(func=cmd_vmpcore)
    return ap


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
