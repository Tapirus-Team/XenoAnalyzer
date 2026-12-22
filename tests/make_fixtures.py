"""Generate deterministic fixtures used by the test suite.

Run directly: ``python tests/make_fixtures.py``.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

MOV_RAX_42 = bytes.fromhex("48C7C02A000000C3")
MOV_EAX_42 = bytes.fromhex("B82A000000C3")
UD2 = bytes.fromhex("0F0B")
# mov rax, 0x2a; push rax; pop rax; ret  (reads and writes memory)
PUSH_POP_RAX = bytes.fromhex("48C7C02A0000005058C3")
# xor rax, rax; ret  (sets ZF, clears CF)
XOR_RAX = bytes.fromhex("4831C0C3")
# movups xmm0, xmm0; mov eax, 42; ret  (SSE op that xa-emu reports unsupported)
SSE_MOV_EAX_42 = bytes.fromhex("0F10C0B82A000000C3")
MARKER = b"XA_UNIQUE_MARKER_7f3c9a1e"

PE32_ENTRY = bytes.fromhex("6A00FF1550204000B82A000000C3")
# mov ebp, esp; push 0; call [IAT]; mov eax, esp; sub eax, ebp; mov esp, ebp; ret
# Returns 0 only when the stdcall import stub pops its one argument.
PE32_STDCALL_ENTRY = bytes.fromhex("89E56A00FF155020400089E029E889ECC3")
# push 0; call [IAT]; add esp, 4; mov eax, 42; ret  (cdecl caller cleanup)
PE32_CDECL_ENTRY = bytes.fromhex("6A00FF155020400083C404B82A000000C3")
# push 0; call [IAT]; pop ecx; mov eax, 42; ret  (cdecl cleanup via pop)
PE32_POP_ENTRY = bytes.fromhex("6A00FF155020400059B82A000000C3")
# jmp [IAT]: no return address, so the dynamic import resume must refuse
PE32_TAIL_ENTRY = bytes.fromhex("FF2550204000")
# push ebp; mov ebp,esp; push 0; call [IAT]; pop ebp; ret
# pop ebp is a frame restore, not argument cleanup.
PE32_FRAME_ENTRY = bytes.fromhex("5589E56A00FF15502040005DC3")
# push ecx; push 0; call [IAT]; pop ecx; ret
# pop ecx restores the saved register; the callee must still pop one argument.
PE32_SAVED_ENTRY = bytes.fromhex("516A00FF155020400059C3")
# mov ebp, esp; call [IAT]; mov eax, esp; sub eax, ebp; mov esp, ebp; ret
PE32_NOARG_ENTRY = bytes.fromhex("89E5FF155020400089E029E889ECC3")
# mov ebp, esp; sub esp, 4; mov [esp], 0; call [IAT]; balance; ret
PE32_SLOT_ENTRY = bytes.fromhex("89E583EC04C7042400000000FF155020400089E029E889ECC3")
# mov ebp, esp; push 0; call; push 0; push 0; call; balance; ret
PE32_MULTI_ENTRY = bytes.fromhex("89E56A00FF15502040006A006A00FF155020400089E029E889ECC3")


def build_pe32(entry: bytes = PE32_ENTRY, import_name: str = "NtClose") -> bytes:
    """Minimal PE32 whose entry calls the imported ``import_name`` stub."""
    if len(entry) > 0x200:
        raise ValueError("PE32 entry code does not fit .text")
    encoded_name = import_name.encode("ascii")
    if not encoded_name or len(encoded_name) > 64:
        raise ValueError("PE32 import name must be 1..64 ASCII bytes")
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf[0x40:0x44] = b"PE\0\0"
    buf[0x44:0x58] = struct.pack("<HHIIIHH", 0x14C, 2, 0, 0, 0, 0xE0, 0x0102)
    oh = bytearray(0xE0)
    struct.pack_into("<H", oh, 0x00, 0x10B)
    oh[0x02], oh[0x03] = 6, 0
    struct.pack_into("<I", oh, 0x04, 0x200)  # SizeOfCode
    struct.pack_into("<I", oh, 0x08, 0x200)  # SizeOfInitializedData
    struct.pack_into("<I", oh, 0x10, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", oh, 0x14, 0x1000)  # BaseOfCode
    struct.pack_into("<I", oh, 0x18, 0x2000)  # BaseOfData
    struct.pack_into("<I", oh, 0x1C, 0x400000)  # ImageBase
    struct.pack_into("<I", oh, 0x20, 0x1000)  # SectionAlignment
    struct.pack_into("<I", oh, 0x24, 0x200)  # FileAlignment
    struct.pack_into("<HHHHHH", oh, 0x28, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", oh, 0x38, 0x3000)  # SizeOfImage
    struct.pack_into("<I", oh, 0x3C, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", oh, 0x44, 3)  # Subsystem
    struct.pack_into("<I", oh, 0x48, 0x100000)
    struct.pack_into("<I", oh, 0x4C, 0x1000)
    struct.pack_into("<I", oh, 0x50, 0x100000)
    struct.pack_into("<I", oh, 0x54, 0x1000)
    struct.pack_into("<I", oh, 0x5C, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", oh, 0x60 + 8, 0x2000, 0x28)  # import directory
    buf[0x58:0x58 + 0xE0] = oh
    sections = 0x58 + 0xE0
    buf[sections:sections + 40] = struct.pack(
        "<8sIIIIIIHHI", b".text\0\0\0", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020
    )
    buf[sections + 40:sections + 80] = struct.pack(
        "<8sIIIIIIHHI", b".idata\0\0", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0xC0000040
    )
    # call [0x402050] (the IAT slot)
    buf[0x200:0x200 + len(entry)] = entry
    struct.pack_into("<IIIII", buf, 0x400, 0x2040, 0, 0, 0x2060, 0x2050)
    struct.pack_into("<II", buf, 0x400 + 0x40, 0x2070, 0)
    struct.pack_into("<II", buf, 0x400 + 0x50, 0x2070, 0)
    buf[0x460:0x46A] = b"NTDLL.dll\0"
    buf[0x470:0x472] = b"\0\0"  # hint/name table ordinal
    buf[0x472:0x472 + len(encoded_name) + 1] = encoded_name + b"\0"
    return bytes(buf)


def build_pe64() -> bytes:
    """Minimal PE32+ with eight sections, entry code in .text and a .reloc section."""
    section_names = (
        b".text\0\0\0",
        b".data\0\0\0",
        b".rdata\0\0",
        b".pdata\0\0",
        b".xdata\0\0",
        b".idata\0\0",
        b".reloc\0\0",
        b".bss\0\0\0\0",
    )
    header_size = 0x400
    raw_size = 0x200
    size = header_size + raw_size * len(section_names)
    buf = bytearray(size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", buf, 0x44, 0x8664, len(section_names), 0, 0, 0, 0xF0, 0x0022)
    oh = bytearray(0xF0)
    struct.pack_into("<H", oh, 0x00, 0x20B)
    oh[0x02], oh[0x03] = 6, 0
    struct.pack_into("<I", oh, 0x04, raw_size)
    struct.pack_into("<I", oh, 0x08, raw_size * (len(section_names) - 1))
    struct.pack_into("<I", oh, 0x10, 0x1000)
    struct.pack_into("<I", oh, 0x14, 0x1000)
    struct.pack_into("<Q", oh, 0x18, 0x140000000)
    struct.pack_into("<I", oh, 0x20, 0x1000)
    struct.pack_into("<I", oh, 0x24, raw_size)
    struct.pack_into("<HHHHHH", oh, 0x28, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", oh, 0x38, 0x1000 * (len(section_names) + 1))
    struct.pack_into("<I", oh, 0x3C, header_size)
    struct.pack_into("<H", oh, 0x44, 3)
    struct.pack_into("<I", oh, 0x48, 0x100000)
    struct.pack_into("<I", oh, 0x50, 0x1000)
    struct.pack_into("<I", oh, 0x58, 0x100000)
    struct.pack_into("<I", oh, 0x60, 0x1000)
    struct.pack_into("<I", oh, 0x6C, 16)
    buf[0x58:0x58 + 0xF0] = oh
    table = 0x58 + 0xF0
    characteristics = (
        0x60000020,
        0xC0000040,
        0x40000040,
        0x40000040,
        0x40000040,
        0xC0000040,
        0x42000040,
        0xC0000080,
    )
    for index, (name, flags) in enumerate(zip(section_names, characteristics)):
        va = 0x1000 * (index + 1)
        raw = header_size + raw_size * index
        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            table + 40 * index,
            name,
            raw_size,
            va,
            raw_size,
            raw,
            0,
            0,
            0,
            0,
            flags,
        )
    entry = bytes.fromhex("4883EC2831C04883C428C3")
    buf[header_size:header_size + len(entry)] = entry
    return bytes(buf)


def main() -> int:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "mov_rax_42.bin").write_bytes(MOV_RAX_42)
    (FIXTURES / "mov_eax_42.bin").write_bytes(MOV_EAX_42)
    (FIXTURES / "ud2.bin").write_bytes(UD2)
    (FIXTURES / "push_pop_rax.bin").write_bytes(PUSH_POP_RAX)
    (FIXTURES / "xor_rax.bin").write_bytes(XOR_RAX)
    (FIXTURES / "mov_eax_42_sse.bin").write_bytes(SSE_MOV_EAX_42)
    (FIXTURES / "pe32-synthetic.exe").write_bytes(build_pe32())
    (FIXTURES / "pe32-stdcall.exe").write_bytes(build_pe32(PE32_STDCALL_ENTRY))
    (FIXTURES / "pe32-unknown.exe").write_bytes(build_pe32(import_name="MysteryApi"))
    (FIXTURES / "pe32-unknown-cdecl.exe").write_bytes(
        build_pe32(PE32_CDECL_ENTRY, import_name="MysteryApi")
    )
    (FIXTURES / "pe32-unknown-pop.exe").write_bytes(
        build_pe32(PE32_POP_ENTRY, import_name="MysteryApi")
    )
    (FIXTURES / "pe32-unknown-noargs.exe").write_bytes(
        build_pe32(PE32_NOARG_ENTRY, import_name="MysteryApi")
    )
    (FIXTURES / "pe32-unknown-frame.exe").write_bytes(
        build_pe32(PE32_FRAME_ENTRY, import_name="MysteryApi")
    )
    (FIXTURES / "pe32-unknown-saved.exe").write_bytes(
        build_pe32(PE32_SAVED_ENTRY, import_name="MysteryApi")
    )
    (FIXTURES / "pe32-unknown-tail.exe").write_bytes(
        build_pe32(PE32_TAIL_ENTRY, import_name="MysteryApi")
    )
    (FIXTURES / "pe32-unknown-slot.exe").write_bytes(
        build_pe32(PE32_SLOT_ENTRY, import_name="MysteryApi")
    )
    (FIXTURES / "pe32-unknown-multi.exe").write_bytes(
        build_pe32(PE32_MULTI_ENTRY, import_name="MysteryApi")
    )

    data = build_pe64()
    marker_exe = FIXTURES / "pe-gnu-marker.exe"
    marker_exe.write_bytes(data + MARKER)

    # Section-name variants: replace the 8-byte ".reloc" name in place so the
    # file stays a valid PE while triage sees the protector section.
    for name, replacement in (("fake_pe_vmp0.exe", b".vmp0"), ("fake_pe_tvm0.exe", b".tvm0")):
        patched = data.replace(b".reloc\0\0", replacement + b"\0\0")
        if patched == data:
            print(f"could not patch .reloc for {name}", file=sys.stderr)
            return 1
        (FIXTURES / name).write_bytes(patched)

    print(f"fixtures written to {FIXTURES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
