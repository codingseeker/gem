#!/usr/bin/env python3
"""Generate small, harmless PE32 and PE32+ fixtures for GEM parser tests.

Each fixture contains a single executable section, one export, two imports from
KERNEL32.dll, and one COFF symbol. They are assembled byte by byte so that tests
do not depend on a Windows cross-compiler being installed.

The only code in these fixtures is `mov eax, 0; ret`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "binaries"

FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
SECTION_RVA = 0x1000
SECTION_RAW = 0x400
SECTION_RAW_SIZE = 0x400
PE_HEADER_OFFSET = 0x80
OPTIONAL_HEADER_OFFSET = 0x98


@dataclass(frozen=True)
class PeVariant:
    output_name: str
    is_64: bool
    machine: int
    magic: int
    characteristics: int
    optional_header_size: int
    image_base: int
    thunk_size: int
    stack_reserve: int
    stack_commit: int
    heap_reserve: int
    heap_commit: int

    @property
    def data_directories_offset(self) -> int:
        return OPTIONAL_HEADER_OFFSET + (112 if self.is_64 else 96)

    @property
    def section_table_offset(self) -> int:
        return OPTIONAL_HEADER_OFFSET + self.optional_header_size

    @property
    def iat_size(self) -> int:
        return 3 * self.thunk_size

    @property
    def image_base_offset(self) -> int:
        return OPTIONAL_HEADER_OFFSET + (24 if self.is_64 else 28)


VARIANTS = [
    PeVariant(
        output_name="pe_x86_64.exe",
        is_64=True,
        machine=0x8664,
        magic=0x20B,
        characteristics=0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        optional_header_size=0xF0,
        image_base=0x140000000,
        thunk_size=8,
        stack_reserve=0x100000,
        stack_commit=0x1000,
        heap_reserve=0x100000,
        heap_commit=0x1000,
    ),
    PeVariant(
        output_name="pe_x86_32.exe",
        is_64=False,
        machine=0x14C,
        magic=0x10B,
        characteristics=0x0102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE
        optional_header_size=0xE0,
        image_base=0x400000,
        thunk_size=4,
        stack_reserve=0x100000,
        stack_commit=0x1000,
        heap_reserve=0x100000,
        heap_commit=0x1000,
    ),
]


def u16(buf: bytearray, offset: int, value: int) -> None:
    buf[offset : offset + 2] = struct.pack("<H", value)


def u32(buf: bytearray, offset: int, value: int) -> None:
    buf[offset : offset + 4] = struct.pack("<I", value)


def u64(buf: bytearray, offset: int, value: int) -> None:
    buf[offset : offset + 8] = struct.pack("<Q", value)


def raw_offset(rva: int) -> int:
    return SECTION_RAW + (rva - SECTION_RVA)


def write_thunk(variant: PeVariant, buf: bytearray, offset: int, value: int) -> None:
    if variant.thunk_size == 8:
        u64(buf, offset, value)
    else:
        u32(buf, offset, value)


def build(variant: PeVariant) -> bytes:
    buf = bytearray(0x816)

    # DOS header: only the magic and PE pointer are meaningful for this fixture.
    u16(buf, 0x00, 0x5A4D)  # MZ
    u32(buf, 0x3C, PE_HEADER_OFFSET)  # e_lfanew
    # DOS stub area 0x40..0x80 is left as zeros.

    buf[PE_HEADER_OFFSET : PE_HEADER_OFFSET + 4] = b"PE\0\0"

    # COFF header.
    u16(buf, 0x84, variant.machine)
    u16(buf, 0x86, 1)  # NumberOfSections
    u32(buf, 0x88, 0x65000000)  # TimeDateStamp
    u32(buf, 0x8C, 0x800)  # PointerToSymbolTable
    u32(buf, 0x90, 1)  # NumberOfSymbols
    u16(buf, 0x94, variant.optional_header_size)
    u16(buf, 0x96, variant.characteristics)

    opt = OPTIONAL_HEADER_OFFSET
    u16(buf, opt + 0, variant.magic)
    buf[opt + 2] = 14  # MajorLinkerVersion
    buf[opt + 3] = 0  # MinorLinkerVersion
    u32(buf, opt + 4, 0x200)  # SizeOfCode
    u32(buf, opt + 8, 0x200)  # SizeOfInitializedData
    u32(buf, opt + 12, 0)  # SizeOfUninitializedData
    u32(buf, opt + 16, SECTION_RVA)  # AddressOfEntryPoint
    u32(buf, opt + 20, SECTION_RVA)  # BaseOfCode

    if variant.is_64:
        u64(buf, opt + 24, variant.image_base)
    else:
        u32(buf, opt + 24, SECTION_RVA)  # BaseOfData
        u32(buf, opt + 28, variant.image_base)

    u32(buf, opt + 32, SECTION_ALIGNMENT)
    u32(buf, opt + 36, FILE_ALIGNMENT)
    u16(buf, opt + 40, 6)  # MajorOperatingSystemVersion
    u16(buf, opt + 42, 0)
    u16(buf, opt + 44, 0)  # MajorImageVersion
    u16(buf, opt + 46, 0)
    u16(buf, opt + 48, 6)  # MajorSubsystemVersion
    u16(buf, opt + 50, 0)
    u32(buf, opt + 52, 0)  # Win32VersionValue
    u32(buf, opt + 56, 0x2000)  # SizeOfImage
    u32(buf, opt + 60, 0x400)  # SizeOfHeaders
    u32(buf, opt + 64, 0)  # CheckSum
    u16(buf, opt + 68, 3)  # IMAGE_SUBSYSTEM_WINDOWS_CUI
    u16(buf, opt + 70, 0)  # DllCharacteristics

    if variant.is_64:
        u64(buf, opt + 72, variant.stack_reserve)
        u64(buf, opt + 80, variant.stack_commit)
        u64(buf, opt + 88, variant.heap_reserve)
        u64(buf, opt + 96, variant.heap_commit)
        u32(buf, opt + 104, 0)  # LoaderFlags
        u32(buf, opt + 108, 16)  # NumberOfRvaAndSizes
    else:
        u32(buf, opt + 72, variant.stack_reserve)
        u32(buf, opt + 76, variant.stack_commit)
        u32(buf, opt + 80, variant.heap_reserve)
        u32(buf, opt + 84, variant.heap_commit)
        u32(buf, opt + 88, 0)  # LoaderFlags
        u32(buf, opt + 92, 16)  # NumberOfRvaAndSizes

    # Data directories.
    dirs = variant.data_directories_offset
    u32(buf, dirs + 0, 0x1080)  # Export table RVA
    u32(buf, dirs + 4, 0x28)  # Export table size
    u32(buf, dirs + 8, 0x10A8)  # Import table RVA
    u32(buf, dirs + 12, 0x28)  # Import table size
    u32(buf, dirs + 12 * 8, 0x10E0)  # IAT RVA
    u32(buf, dirs + 12 * 8 + 4, variant.iat_size)  # IAT size

    # Section table.
    sec = variant.section_table_offset
    buf[sec : sec + 8] = b".text\0\0\0"
    u32(buf, sec + 8, 0x200)  # VirtualSize
    u32(buf, sec + 12, SECTION_RVA)  # VirtualAddress
    u32(buf, sec + 16, SECTION_RAW_SIZE)  # SizeOfRawData
    u32(buf, sec + 20, SECTION_RAW)  # PointerToRawData
    u32(buf, sec + 36, 0x60000020)  # CODE | EXECUTE | READ

    # Section contents (RVA-relative offsets).
    code = raw_offset(0x1000)
    buf[code : code + 6] = b"\xb8\x00\x00\x00\x00\xc3"  # mov eax, 0; ret

    export_dir = raw_offset(0x1080)
    u32(buf, export_dir + 0, 0)  # ExportFlags
    u32(buf, export_dir + 4, 0)  # TimeDateStamp
    u16(buf, export_dir + 8, 0)  # MajorVersion
    u16(buf, export_dir + 10, 0)  # MinorVersion
    u32(buf, export_dir + 12, 0x1150)  # NameRVA -> "fixture.dll"
    u32(buf, export_dir + 16, 1)  # OrdinalBase
    u32(buf, export_dir + 20, 1)  # NumberOfFunctions
    u32(buf, export_dir + 24, 1)  # NumberOfNames
    u32(buf, export_dir + 28, 0x1188)  # AddressOfFunctions
    u32(buf, export_dir + 32, 0x1180)  # AddressOfNames
    u32(buf, export_dir + 36, 0x1184)  # AddressOfNameOrdinals

    import_dir = raw_offset(0x10A8)
    u32(buf, import_dir + 0, 0x1100)  # ImportLookupTableRVA
    u32(buf, import_dir + 4, 0)  # TimeDateStamp
    u32(buf, import_dir + 8, 0)  # ForwarderChain
    u32(buf, import_dir + 12, 0x1140)  # NameRVA -> "KERNEL32.dll"
    u32(buf, import_dir + 16, 0x10E0)  # ImportAddressTableRVA
    # The next 20 bytes are the zero terminator.

    iat = raw_offset(0x10E0)
    write_thunk(variant, buf, iat + 0, 0x1130)  # Sleep hint/name RVA
    write_thunk(variant, buf, iat + variant.thunk_size, 0x1120)  # GetTickCount
    write_thunk(variant, buf, iat + 2 * variant.thunk_size, 0)  # Terminator

    ilt = raw_offset(0x1100)
    write_thunk(variant, buf, ilt + 0, 0x1130)
    write_thunk(variant, buf, ilt + variant.thunk_size, 0x1120)
    write_thunk(variant, buf, ilt + 2 * variant.thunk_size, 0)

    hint_sleep = raw_offset(0x1130)
    u16(buf, hint_sleep, 0)
    buf[hint_sleep + 2 : hint_sleep + 2 + 6] = b"Sleep\0"

    hint_tick = raw_offset(0x1120)
    u16(buf, hint_tick, 0)
    buf[hint_tick + 2 : hint_tick + 2 + 13] = b"GetTickCount\0"

    dll_name = raw_offset(0x1140)
    buf[dll_name : dll_name + 13] = b"KERNEL32.dll\0"

    export_dll_name = raw_offset(0x1150)
    buf[export_dll_name : export_dll_name + 12] = b"fixture.dll\0"

    export_name = raw_offset(0x1160)
    buf[export_name : export_name + 19] = b"gem_fixture_export\0"

    name_ptr = raw_offset(0x1180)
    u32(buf, name_ptr, 0x1160)

    ordinal = raw_offset(0x1184)
    u16(buf, ordinal, 0)

    address_table = raw_offset(0x1188)
    u32(buf, address_table, SECTION_RVA)

    # COFF symbol table at 0x800 plus an empty string table at 0x812.
    sym = 0x800
    buf[sym : sym + 8] = b"gem_code"
    u32(buf, sym + 8, SECTION_RVA)  # Value
    u16(buf, sym + 12, 1)  # SectionNumber
    u16(buf, sym + 14, 0x20)  # Function
    buf[sym + 16] = 2  # IMAGE_SYM_CLASS_EXTERNAL
    buf[sym + 17] = 0  # NumberOfAuxSymbols
    u32(buf, 0x812, 4)  # COFF string table length (including this field)

    return bytes(buf)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for variant in VARIANTS:
        output = OUT_DIR / variant.output_name
        content = build(variant)
        output.write_bytes(content)
        print(f"wrote {output} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
