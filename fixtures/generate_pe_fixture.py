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



def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def append_aligned(content: bytearray, data: bytes, alignment: int = 4) -> int:
    while len(content) % alignment:
        content.append(0)
    offset = len(content)
    content.extend(data)
    return offset


def write_u16_at(content: bytearray, offset: int, value: int) -> None:
    content[offset : offset + 2] = struct.pack("<H", value)


def write_u32_at(content: bytearray, offset: int, value: int) -> None:
    content[offset : offset + 4] = struct.pack("<I", value)


def write_u64_at(content: bytearray, offset: int, value: int) -> None:
    content[offset : offset + 8] = struct.pack("<Q", value)


def put_thunk(content: bytearray, offset: int, width: int, value: int) -> None:
    if width == 8:
        write_u64_at(content, offset, value)
    else:
        write_u32_at(content, offset, value)


def add_imports(
    content: bytearray,
    base_rva: int,
    is_64: bool,
    descriptors: list[tuple[str, list[str | int]]],
) -> tuple[int, int, int, int]:
    width = 8 if is_64 else 4
    ordinal_flag = (1 << 63) if is_64 else (1 << 31)
    while len(content) % 4:
        content.append(0)
    desc_offset = len(content)
    content.extend(b"\0" * (20 * (len(descriptors) + 1)))
    first_iat_offset = None
    first_iat_count = 0
    for desc_index, (dll_name, symbols) in enumerate(descriptors):
        while len(content) % width:
            content.append(0)
        ilt_offset = len(content)
        content.extend(b"\0" * (width * (len(symbols) + 1)))
        iat_offset = len(content)
        content.extend(b"\0" * (width * (len(symbols) + 1)))
        if first_iat_offset is None:
            first_iat_offset = iat_offset
            first_iat_count = len(symbols)
        for symbol_index, symbol in enumerate(symbols):
            if isinstance(symbol, int):
                value = ordinal_flag | (symbol & 0xFFFF)
            else:
                name_offset = append_aligned(content, b"\0\0" + symbol.encode("ascii") + b"\0", 2)
                value = base_rva + name_offset
            put_thunk(content, ilt_offset + symbol_index * width, width, value)
            put_thunk(content, iat_offset + symbol_index * width, width, value)
        dll_offset = append_aligned(content, dll_name.encode("ascii") + b"\0", 2)
        desc = desc_offset + desc_index * 20
        write_u32_at(content, desc + 0, base_rva + ilt_offset)
        write_u32_at(content, desc + 4, 0)
        write_u32_at(content, desc + 8, 0)
        write_u32_at(content, desc + 12, base_rva + dll_offset)
        write_u32_at(content, desc + 16, base_rva + iat_offset)
    return (
        base_rva + desc_offset,
        20 * (len(descriptors) + 1),
        base_rva + (first_iat_offset or desc_offset),
        width * (first_iat_count + 1),
    )


def add_tls_callbacks(
    content: bytearray,
    base_rva: int,
    image_base: int,
    is_64: bool,
    callback_rvas: list[int],
) -> tuple[int, int]:
    width = 8 if is_64 else 4
    struct_size = 40 if is_64 else 24
    while len(content) % 4:
        content.append(0)
    struct_offset = len(content)
    content.extend(b"\0" * struct_size)
    array_offset = len(content)
    content.extend(b"\0" * (width * (len(callback_rvas) + 1)))
    for index, callback_rva in enumerate(callback_rvas):
        put_thunk(
            content,
            array_offset + index * width,
            width,
            image_base + callback_rva,
        )
    callback_va = image_base + base_rva + array_offset
    if is_64:
        write_u64_at(content, struct_offset + 0, image_base + base_rva)
        write_u64_at(content, struct_offset + 8, image_base + base_rva + 4)
        write_u64_at(content, struct_offset + 16, image_base + base_rva + 8)
        write_u64_at(content, struct_offset + 24, callback_va)
    else:
        write_u32_at(content, struct_offset + 0, image_base + base_rva)
        write_u32_at(content, struct_offset + 4, image_base + base_rva + 4)
        write_u32_at(content, struct_offset + 8, image_base + base_rva + 8)
        write_u32_at(content, struct_offset + 12, callback_va & 0xFFFFFFFF)
    return base_rva + struct_offset, struct_size


def add_delay_imports(
    content: bytearray,
    base_rva: int,
    is_64: bool,
    dll_name: str,
    symbols: list[str | int],
) -> tuple[int, int]:
    width = 8 if is_64 else 4
    ordinal_flag = (1 << 63) if is_64 else (1 << 31)
    while len(content) % 4:
        content.append(0)
    desc_offset = len(content)
    content.extend(b"\0" * 64)
    int_offset = len(content)
    content.extend(b"\0" * (width * (len(symbols) + 1)))
    iat_offset = len(content)
    content.extend(b"\0" * (width * (len(symbols) + 1)))
    for symbol_index, symbol in enumerate(symbols):
        if isinstance(symbol, int):
            value = ordinal_flag | (symbol & 0xFFFF)
        else:
            name_offset = append_aligned(content, b"\0\0" + symbol.encode("ascii") + b"\0", 2)
            value = base_rva + name_offset
        put_thunk(content, int_offset + symbol_index * width, width, value)
        put_thunk(content, iat_offset + symbol_index * width, width, value)
    dll_offset = append_aligned(content, dll_name.encode("ascii") + b"\0", 2)
    write_u32_at(content, desc_offset + 0, 1)  # RVA-based fields
    write_u32_at(content, desc_offset + 4, base_rva + dll_offset)
    write_u32_at(content, desc_offset + 8, 0)
    write_u32_at(content, desc_offset + 12, base_rva + iat_offset)
    write_u32_at(content, desc_offset + 16, base_rva + int_offset)
    write_u32_at(content, desc_offset + 20, 0)
    write_u32_at(content, desc_offset + 24, 0)
    write_u32_at(content, desc_offset + 28, 0x01020304)
    return base_rva + desc_offset, 64


def add_resources(
    content: bytearray,
    base_rva: int,
    data: bytes,
    *,
    cycle: bool = False,
) -> tuple[int, int]:
    while len(content) % 4:
        content.append(0)
    root_offset = len(content)
    if cycle:
        block = bytearray(0x18)
        write_u16_at(block, 14, 1)
        write_u32_at(block, 0x10, 10)  # RT_RCDATA
        write_u32_at(block, 0x14, 0x80000000 | 0)  # points back at root
    else:
        block = bytearray(0x58)
        # Root directory: one ID entry of type 10 (RT_RCDATA).
        write_u16_at(block, 14, 1)
        write_u32_at(block, 0x10, 10)
        write_u32_at(block, 0x14, 0x80000000 | 0x18)
        # Second level: one ID entry 7.
        write_u16_at(block, 0x18 + 14, 1)
        write_u32_at(block, 0x28, 7)
        write_u32_at(block, 0x2C, 0x80000000 | 0x30)
        # Third level: one language ID 1033 with a data entry.
        write_u16_at(block, 0x30 + 14, 1)
        write_u32_at(block, 0x40, 1033)
        write_u32_at(block, 0x44, 0x48)
        data_rva = base_rva + root_offset + 0x58
        write_u32_at(block, 0x48, data_rva)
        write_u32_at(block, 0x4C, len(data))
        write_u32_at(block, 0x50, 0)
        write_u32_at(block, 0x54, 0)
        block.extend(data)
    content.extend(block)
    return base_rva + root_offset, len(block)


def build_rich_header(
    key: int,
    entries: list[tuple[int, int, int]],
    *,
    tampered: bool = False,
) -> bytes:
    dans = 0x536E6144
    raw = bytearray()
    raw.extend(struct.pack("<I", dans ^ key))
    raw.extend(struct.pack("<I", key))
    raw.extend(struct.pack("<I", key))
    raw.extend(struct.pack("<I", key))
    for product_id, build_id, count in entries:
        component = ((product_id & 0xFFFF) << 16) | (build_id & 0xFFFF)
        raw.extend(struct.pack("<I", component ^ key))
        raw.extend(struct.pack("<I", count ^ key))
    footer_key = (key ^ 0xFFFFFFFF) if tampered else key
    raw.extend(b"Rich")
    raw.extend(struct.pack("<I", footer_key))
    return bytes(raw)


class PeImage:
    def __init__(
        self,
        *,
        is_64: bool = True,
        pe_offset: int = 0x80,
        image_base: int = 0x140000000,
        timestamp: int = 0x65000000,
        checksum: int = 0,
        entry_rva: int = 0x1000,
        rich_bytes: bytes | None = None,
    ) -> None:
        self.is_64 = is_64
        self.pe_offset = pe_offset
        self.image_base = image_base
        self.timestamp = timestamp
        self.checksum = checksum
        self.entry_rva = entry_rva
        self.rich_bytes = rich_bytes
        self.sections: list[dict] = []
        self.directories: dict[int, tuple[int, int]] = {}
        self.security: tuple[int, bytes] | None = None
        self.overlay = b""
        self.truncate_to: int | None = None

    @property
    def optional_size(self) -> int:
        return 0xF0 if self.is_64 else 0xE0

    def add_section(
        self,
        name: bytes | str,
        rva: int,
        raw_offset: int,
        raw_size: int,
        virtual_size: int,
        characteristics: int,
        content: bytes | bytearray = b"",
    ) -> None:
        raw_name = name.encode("ascii") if isinstance(name, str) else bytes(name)
        if len(raw_name) > 8:
            raise ValueError("section name too long")
        if len(content) > raw_size:
            raise ValueError("section content exceeds raw size")
        self.sections.append(
            {
                "name": raw_name,
                "rva": rva,
                "raw_offset": raw_offset,
                "raw_size": raw_size,
                "virtual_size": virtual_size,
                "characteristics": characteristics,
                "content": bytes(content),
            }
        )

    def build(self) -> bytes:
        opt_size = self.optional_size
        machine = 0x8664 if self.is_64 else 0x14C
        magic = 0x20B if self.is_64 else 0x10B
        characteristics = 0x0022 if self.is_64 else 0x0102
        section_table_offset = self.pe_offset + 24 + opt_size
        headers_end = align_up(section_table_offset + 40 * len(self.sections), 0x200)
        ends = [headers_end]
        for section in self.sections:
            ends.append(section["raw_offset"] + section["raw_size"])
        if self.security is not None:
            ends.append(self.security[0] + len(self.security[1]))
        file_end = max(ends)
        buf = bytearray(file_end)
        buf[0:2] = b"MZ"
        write_u32_at(buf, 0x3C, self.pe_offset)
        if self.rich_bytes is not None:
            rich_end = 0x80 + len(self.rich_bytes)
            if rich_end > self.pe_offset:
                raise ValueError("Rich header does not fit before PE header")
            buf[0x80:rich_end] = self.rich_bytes
        buf[self.pe_offset : self.pe_offset + 4] = b"PE\0\0"
        coff = self.pe_offset + 4
        write_u16_at(buf, coff + 0, machine)
        write_u16_at(buf, coff + 2, len(self.sections))
        write_u32_at(buf, coff + 4, self.timestamp)
        write_u32_at(buf, coff + 8, 0)
        write_u32_at(buf, coff + 12, 0)
        write_u16_at(buf, coff + 16, opt_size)
        write_u16_at(buf, coff + 18, characteristics)

        opt = self.pe_offset + 24
        write_u16_at(buf, opt + 0, magic)
        buf[opt + 2] = 14
        write_u32_at(buf, opt + 4, 0x200)
        write_u32_at(buf, opt + 8, 0x200)
        write_u32_at(buf, opt + 12, 0)
        write_u32_at(buf, opt + 16, self.entry_rva)
        write_u32_at(buf, opt + 20, 0x1000)
        if self.is_64:
            write_u64_at(buf, opt + 24, self.image_base)
        else:
            write_u32_at(buf, opt + 24, 0x1000)
            write_u32_at(buf, opt + 28, self.image_base)
        write_u32_at(buf, opt + 32, 0x1000)
        write_u32_at(buf, opt + 36, 0x200)
        write_u16_at(buf, opt + 40, 6)
        write_u16_at(buf, opt + 48, 6)
        size_of_image = 0x2000
        for section in self.sections:
            span = max(section["virtual_size"], section["raw_size"])
            size_of_image = max(size_of_image, align_up(section["rva"] + span, 0x1000))
        write_u32_at(buf, opt + 56, size_of_image)
        write_u32_at(buf, opt + 60, headers_end)
        write_u32_at(buf, opt + 64, self.checksum)
        write_u16_at(buf, opt + 68, 3)
        write_u16_at(buf, opt + 70, 0x8160)
        if self.is_64:
            write_u64_at(buf, opt + 72, 0x100000)
            write_u64_at(buf, opt + 80, 0x1000)
            write_u64_at(buf, opt + 88, 0x100000)
            write_u64_at(buf, opt + 96, 0x1000)
            write_u32_at(buf, opt + 108, 16)
            dirs = opt + 112
        else:
            write_u32_at(buf, opt + 72, 0x100000)
            write_u32_at(buf, opt + 76, 0x1000)
            write_u32_at(buf, opt + 80, 0x100000)
            write_u32_at(buf, opt + 84, 0x1000)
            write_u32_at(buf, opt + 92, 16)
            dirs = opt + 96
        for index, (rva, size) in self.directories.items():
            if not 0 <= index < 16:
                raise ValueError("invalid data directory index")
            write_u32_at(buf, dirs + index * 8, rva)
            write_u32_at(buf, dirs + index * 8 + 4, size)

        for index, section in enumerate(self.sections):
            table = section_table_offset + index * 40
            raw_name = section["name"].ljust(8, b"\0")[:8]
            buf[table : table + 8] = raw_name
            write_u32_at(buf, table + 8, section["virtual_size"])
            write_u32_at(buf, table + 12, section["rva"])
            write_u32_at(buf, table + 16, section["raw_size"])
            write_u32_at(buf, table + 20, section["raw_offset"])
            write_u32_at(buf, table + 36, section["characteristics"])
            raw = section["raw_offset"]
            content = section["content"]
            buf[raw : raw + len(content)] = content

        if self.security is not None:
            raw_offset, cert = self.security
            buf[raw_offset : raw_offset + len(cert)] = cert
        result = bytes(buf) + self.overlay
        if self.truncate_to is not None:
            result = result[: self.truncate_to]
        return result


def make_win_certificate(payload: bytes) -> bytes:
    length = 8 + len(payload)
    aligned = align_up(length, 8)
    return struct.pack("<IHH", aligned, 0x0200, 0x0002) + payload + b"\0" * (aligned - length)


def simple_pe(
    *,
    pe_offset: int = 0x80,
    rich_bytes: bytes | None = None,
    timestamp: int = 0x65000000,
    checksum: int = 0,
    overlay: bytes = b"",
    section_raw_size: int = 0x400,
    section_virtual_size: int = 0x400,
) -> bytes:
    content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    import_rva, import_size, iat_rva, iat_size = add_imports(
        content,
        0x1000,
        True,
        [("KERNEL32.dll", ["Sleep", "GetTickCount"])],
    )
    image = PeImage(
        is_64=True,
        pe_offset=pe_offset,
        timestamp=timestamp,
        checksum=checksum,
        rich_bytes=rich_bytes,
    )
    image.add_section(
        ".text",
        0x1000,
        0x400,
        section_raw_size,
        section_virtual_size,
        0x60000020,
        content,
    )
    image.directories[1] = (import_rva, import_size)
    image.directories[12] = (iat_rva, iat_size)
    image.overlay = overlay
    return image.build()


def build_new_fixtures() -> dict[str, bytes]:
    fixtures: dict[str, bytes] = {}

    rich_valid = build_rich_header(
        0x1A2B3C4D,
        [(0x0100, 40219, 7), (0x00FF, 40219, 3)],
    )
    fixtures["pe_rich_valid.exe"] = simple_pe(pe_offset=0x100, rich_bytes=rich_valid)
    rich_tampered = build_rich_header(
        0x1A2B3C4D,
        [(0x0100, 40219, 7), (0x00FF, 40219, 3)],
        tampered=True,
    )
    fixtures["pe_rich_tampered.exe"] = simple_pe(pe_offset=0x100, rich_bytes=rich_tampered)

    sections_content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    import_rva, import_size, iat_rva, iat_size = add_imports(
        sections_content,
        0x1000,
        True,
        [("KERNEL32.dll", ["Sleep", "GetTickCount"])],
    )
    high_entropy = bytes(range(256)) * 2
    sections_image = PeImage(is_64=True)
    sections_image.add_section(
        ".text", 0x1000, 0x400, 0x200, 0x100,
        0x60000020, sections_content,
    )
    sections_image.add_section(
        ".zero", 0x2000, 0x600, 0, 0x400,
        0xC0000080, b"",
    )
    sections_image.add_section(
        ".high", 0x3000, 0x600, 0x200, 0x200,
        0x40000040, high_entropy,
    )
    sections_image.add_section(
        ".data", 0x4000, 0x800, 0x200, 0x100,
        0xC0000040, b"deterministic data\0" * 8,
    )
    sections_image.directories[1] = (import_rva, import_size)
    sections_image.directories[12] = (iat_rva, iat_size)
    fixtures["pe_sections_edge.exe"] = sections_image.build()

    fixtures["pe_overlay.exe"] = simple_pe(
        overlay=b"GEM_UNADJUDICATED_OVERLAY_BYTES_V1\n",
    )

    ordinal_content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    ordinal_import_rva, ordinal_import_size, ordinal_iat_rva, ordinal_iat_size = add_imports(
        ordinal_content,
        0x1000,
        True,
        [
            ("WS2_32.dll", [115]),
            ("UNKNOWN.dll", [42]),
            ("OLEAUT32.DLL", [2]),
        ],
    )
    ordinal_image = PeImage(is_64=True)
    ordinal_image.add_section(
        ".text", 0x1000, 0x400, 0x400, 0x400,
        0x60000020, ordinal_content,
    )
    ordinal_image.directories[1] = (ordinal_import_rva, ordinal_import_size)
    ordinal_image.directories[12] = (ordinal_iat_rva, ordinal_iat_size)
    fixtures["pe_ordinal_imports.exe"] = ordinal_image.build()

    tls_content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    import_rva, import_size, iat_rva, iat_size = add_imports(
        tls_content,
        0x1000,
        True,
        [("KERNEL32.dll", ["Sleep", "GetTickCount"])],
    )
    tls_rva, tls_size = add_tls_callbacks(
        tls_content,
        0x1000,
        0x140000000,
        True,
        [0x1040, 0x1050],
    )
    delay_rva, delay_size = add_delay_imports(
        tls_content,
        0x1000,
        True,
        "WS2_32.dll",
        ["WSAStartup", 115],
    )
    tls_image = PeImage(is_64=True)
    tls_image.add_section(
        ".text", 0x1000, 0x400, 0x800, 0x800,
        0x60000020, tls_content,
    )
    tls_image.directories[1] = (import_rva, import_size)
    tls_image.directories[9] = (tls_rva, tls_size)
    tls_image.directories[12] = (iat_rva, iat_size)
    tls_image.directories[13] = (delay_rva, delay_size)
    fixtures["pe_tls_delay.exe"] = tls_image.build()

    wx_content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    import_rva, import_size, iat_rva, iat_size = add_imports(
        wx_content,
        0x1000,
        True,
        [("KERNEL32.dll", ["Sleep", "GetTickCount"])],
    )
    resource_content = bytearray()
    resource_rva, resource_size = add_resources(
        resource_content,
        0x2000,
        b"GEM_RESOURCE_LEAF_DATA",
    )
    wx_image = PeImage(is_64=True, timestamp=0, checksum=0x12345678)
    wx_image.add_section(
        ".text", 0x1000, 0x400, 0x400, 0x400,
        0x60000020, wx_content,
    )
    wx_image.add_section(
        ".rsrc", 0x2000, 0x800, 0x400, 0x400,
        0x40000040, resource_content,
    )
    wx_image.add_section(
        ".wx", 0x3000, 0xC00, 0x200, 0x200,
        0xE0000020, b"\x90" * 32,
    )
    wx_image.add_section(
        b"\0\0\0\0\0\0\0\0", 0x4000, 0, 0, 0x100,
        0xC0000080, b"",
    )
    wx_image.directories[1] = (import_rva, import_size)
    wx_image.directories[12] = (iat_rva, iat_size)
    wx_image.directories[2] = (resource_rva, resource_size)
    fixtures["pe_anomalies_resource.exe"] = wx_image.build()

    cyclic_content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    import_rva, import_size, iat_rva, iat_size = add_imports(
        cyclic_content,
        0x1000,
        True,
        [("KERNEL32.dll", ["Sleep"])],
    )
    cycle_rva, cycle_size = add_resources(cyclic_content, 0x1000, b"", cycle=True)
    cyclic_image = PeImage(is_64=True)
    cyclic_image.add_section(
        ".text", 0x1000, 0x400, 0x200, 0x200,
        0x60000020, cyclic_content,
    )
    cyclic_image.add_section(
        ".rsrc", 0x2000, 0x600, 0x400, 0x400,
        0x40000040, b"",
    )
    cyclic_image.directories[1] = (import_rva, import_size)
    cyclic_image.directories[12] = (iat_rva, iat_size)
    cyclic_image.directories[2] = (cycle_rva, cycle_size)
    cyclic_file = cyclic_image.build()
    # Truncate inside the declared raw range of .rsrc: triage clamps the raw
    # range with a diagnostic while the cyclic resource remains inspectable.
    cyclic_file = cyclic_file[: 0x600 + 0x100]
    fixtures["pe_cyclic_truncated.exe"] = cyclic_file

    cert_payload = b"GEM_SYNTHETIC_PKCS7_METADATA_ONLY_000000"
    cert = make_win_certificate(cert_payload)
    security_image = PeImage(is_64=True)
    security_content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    import_rva, import_size, iat_rva, iat_size = add_imports(
        security_content,
        0x1000,
        True,
        [("KERNEL32.dll", ["Sleep", "GetTickCount"])],
    )
    security_image.add_section(
        ".text", 0x1000, 0x400, 0x400, 0x400,
        0x60000020, security_content,
    )
    security_image.directories[1] = (import_rva, import_size)
    security_image.directories[12] = (iat_rva, iat_size)
    cert_offset = 0x800
    security_image.security = (cert_offset, cert)
    security_image.directories[4] = (cert_offset, len(cert))
    fixtures["pe_security_directory.exe"] = security_image.build()

    security_overlay_image = PeImage(is_64=True)
    security_overlay_image.add_section(
        ".text", 0x1000, 0x400, 0x400, 0x400,
        0x60000020, security_content,
    )
    security_overlay_image.directories[1] = (import_rva, import_size)
    security_overlay_image.directories[12] = (iat_rva, iat_size)
    security_overlay_image.security = (cert_offset, cert)
    security_overlay_image.directories[4] = (cert_offset, len(cert))
    security_overlay_image.overlay = b"GEM_OVERLAY_AFTER_SECURITY\n"
    fixtures["pe_security_overlay.exe"] = security_overlay_image.build()

    debug_content = bytearray(b"\xb8\x00\x00\x00\x00\xc3")
    import_rva, import_size, iat_rva, iat_size = add_imports(
        debug_content,
        0x1000,
        True,
        [("KERNEL32.dll", ["Sleep", "GetTickCount"])],
    )
    debug_dir_offset = append_aligned(debug_content, b"\0" * 28, 4)
    debug_dir_rva = 0x1000 + debug_dir_offset
    guid_bytes = bytes.fromhex("4433221166558877" + "99aabbccddeeff00")
    codeview_payload = (
        b"RSDS"
        + guid_bytes
        + struct.pack("<I", 1)
        + b"C:\\build\\gem_fixture.pdb\0"
    )
    payload_offset = append_aligned(debug_content, codeview_payload, 4)
    payload_rva = 0x1000 + payload_offset
    write_u32_at(debug_content, debug_dir_offset + 12, 2)  # IMAGE_DEBUG_TYPE_CODEVIEW
    write_u32_at(debug_content, debug_dir_offset + 16, len(codeview_payload))
    write_u32_at(debug_content, debug_dir_offset + 20, payload_rva)
    write_u32_at(debug_content, debug_dir_offset + 24, 0x400 + payload_offset)
    fixture_strings = (
        b"\0UPX!\0"
        b"http://example.invalid/c2\0"
        b"HKLM\\Software\\TestKey\0"
        b"C:\\build\\gem_fixture.pdb\0"
        b"C:\\Users\\analyst\\sample.dat\0"
        b"198.51.100.42\0"
    )
    assert len(fixture_strings) <= 0x200
    packed_high_entropy = bytes(range(256)) * 2
    debug_image = PeImage(is_64=True)
    debug_image.add_section(
        ".text", 0x1000, 0x400, 0x600, 0x600,
        0x60000020, debug_content,
    )
    debug_image.add_section(
        "UPX0", 0x2000, 0xA00, 0x200, 0x200,
        0x60000020, fixture_strings,
    )
    debug_image.add_section(
        "UPX1", 0x3000, 0xC00, 0x200, 0x200,
        0x60000020, packed_high_entropy,
    )
    debug_image.directories[1] = (import_rva, import_size)
    debug_image.directories[6] = (debug_dir_rva, 28)
    debug_image.directories[12] = (iat_rva, iat_size)
    fixtures["pe_debug_iocs_upx.exe"] = debug_image.build()

    # Two harmless near-identical PE fixtures for deterministic TLSH tests.
    # The section data is deterministic pseudo-random filler with no code;
    # fixture B differs from A in only eight bytes.
    tlsh_content = bytearray()
    state = 0xC0FFEE01
    for _ in range(0x1000):
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        tlsh_content.append((state >> 16) & 0xFF)
    tlsh_image_a = PeImage(is_64=True, timestamp=0x65000000)
    tlsh_image_a.add_section(
        ".text", 0x1000, 0x400, 0x1000, 0x1000,
        0x60000020, tlsh_content,
    )
    fixtures["pe_tlsh_similar_a.exe"] = tlsh_image_a.build()
    tlsh_content_b = bytearray(tlsh_content)
    for offset in range(0x180, 0x188):
        tlsh_content_b[offset] ^= 0x5A
    tlsh_image_b = PeImage(is_64=True, timestamp=0x65000000)
    tlsh_image_b.add_section(
        ".text", 0x1000, 0x400, 0x1000, 0x1000,
        0x60000020, tlsh_content_b,
    )
    fixtures["pe_tlsh_similar_b.exe"] = tlsh_image_b.build()

    return fixtures


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for variant in VARIANTS:
        output = OUT_DIR / variant.output_name
        content = build(variant)
        output.write_bytes(content)
        print(f"wrote {output} ({len(content)} bytes)")
    for name, content in build_new_fixtures().items():
        output = OUT_DIR / name
        output.write_bytes(content)
        print(f"wrote {output} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
