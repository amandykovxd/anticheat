#!/usr/bin/env python3
"""Generate the PE compatibility fixtures used by the portable tests.

The fixtures are small, synthetic images that reproduce the runtime metadata
layouts of representative toolchains, byte for byte where the collector
depends on it:

  msvc_x64_cfg_tls.bin         MSVC x64 /guard:cf /guard:ehcont image: load
                               configuration with CFG, long-jump and EH
                               continuation tables (5-byte entries), guard
                               check/dispatch slots, security cookie, a TLS
                               directory with one callback, a RUNTIME_FUNCTION
                               exception directory, an import table, a
                               hot-patchable function and DIR64 relocations.
  msvc_x86_safeseh_hotpatch.bin
                               MSVC x86 /SAFESEH /hotpatch /guard:cf image:
                               SafeSEH handler table, CFG table with 4-byte
                               entries, a guard check slot, `mov edi, edi`
                               entries behind 0xCC and 0x90 padding, and
                               HIGHLOW relocations.
  mingw_x64_tls.bin            MinGW-w64 style image without a load
                               configuration: two TLS callbacks in a writable
                               .CRT section, TLS index slot, exception
                               directory.
  hostile_metadata_x64.bin     Every runtime directory malformed: load config
                               Size 0xffffffff with a CFG table outside the
                               image, 300 TLS callbacks with no terminator and
                               an exception directory larger than the image.

  pe64_imports_relocs_exports.bin
                               Fuzz seed only: the minimal PE32+ image that
                               ac_test_build_pe() in tests/test_portable.c
                               builds (an import descriptor, a two-slot IAT
                               and one DIR64 relocation).

The output is a pure function of this script: no timestamps, no randomness.
No image is checked in. The build generates them (CMake target
ac_pe_fixtures, and .clusterfuzzlite/build.sh for the fuzz seeds):

    python3 tests/fixtures/pe/generate_pe_fixtures.py --out-dir DIR

writes every image to DIR, rewriting only files whose bytes changed. The
portable tests read them from <build>/tests/fixtures/pe/, and the fuzz_pe
seed corpus is that same directory.

The RVAs and file offsets the C tests use are checked in as pe_fixtures.h.
Regenerate it after editing this script:

    python3 tests/fixtures/pe/generate_pe_fixtures.py

and verify it (this is what CTest runs as portable.pe_fixtures_reproducible):

    python3 tests/fixtures/pe/generate_pe_fixtures.py --check
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HEADER = HERE / "pe_fixtures.h"

FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
HEADERS_SIZE = 0x400
NT_OFFSET = 0x80

SCN_CODE = 0x60000020  # CNT_CODE | MEM_EXECUTE | MEM_READ
SCN_RDATA = 0x40000040  # CNT_INITIALIZED_DATA | MEM_READ
SCN_DATA = 0xC0000040  # CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE
SCN_RELOC = 0x42000040  # ... | MEM_DISCARDABLE

REL_HIGHLOW = 3
REL_DIR64 = 10

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_EXCEPTION = 3
DIR_BASERELOC = 5
DIR_TLS = 9
DIR_LOAD_CONFIG = 10
DIR_IAT = 12


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


class Section:
    def __init__(self, name: str, rva: int, size: int, characteristics: int,
                 fill: int = 0) -> None:
        self.name = name
        self.rva = rva
        self.data = bytearray([fill]) * size
        self.characteristics = characteristics

    def put(self, offset: int, payload: bytes) -> None:
        if offset + len(payload) > len(self.data):
            raise ValueError(f"{self.name}: write past end at {offset:#x}")
        self.data[offset:offset + len(payload)] = payload


class Image:
    """Lays out a PE32 or PE32+ image with deterministic contents."""

    def __init__(self, is64: bool, machine: int, image_base: int) -> None:
        self.is64 = is64
        self.machine = machine
        self.image_base = image_base
        self.sections: list[Section] = []
        self.directories: dict[int, tuple[int, int]] = {}
        self.relocations: list[int] = []

    @property
    def pointer(self) -> int:
        return 8 if self.is64 else 4

    def section(self, name: str, rva: int, size: int, characteristics: int,
                fill: int = 0) -> Section:
        section = Section(name, rva, size, characteristics, fill)
        self.sections.append(section)
        return section

    def va(self, rva: int) -> int:
        return self.image_base + rva

    def pack_pointer(self, value: int) -> bytes:
        return struct.pack("<Q" if self.is64 else "<I", value)

    def put_va(self, section: Section, offset: int, rva: int) -> None:
        """Store an absolute address and register its base relocation."""
        section.put(offset, self.pack_pointer(self.va(rva)))
        self.relocations.append(section.rva + offset)

    def build_relocations(self, rva: int) -> None:
        kind = REL_DIR64 if self.is64 else REL_HIGHLOW
        blocks = bytearray()
        pages = sorted({target & ~0xFFF for target in self.relocations})
        for page in pages:
            entries = sorted(t - page for t in self.relocations if t & ~0xFFF == page)
            if len(entries) % 2:
                entries.append(None)  # IMAGE_REL_BASED_ABSOLUTE padding
            body = b"".join(
                struct.pack("<H", 0 if entry is None else (kind << 12) | entry)
                for entry in entries)
            blocks += struct.pack("<II", page, 8 + len(body)) + body
        section = self.section(".reloc", rva, max(len(blocks), 1), SCN_RELOC)
        section.put(0, bytes(blocks))
        self.directories[DIR_BASERELOC] = (rva, len(blocks))

    def build(self) -> bytes:
        optional_size = 240 if self.is64 else 224
        last = max(self.sections, key=lambda s: s.rva)
        size_of_image = align(last.rva + len(last.data), SECTION_ALIGNMENT)

        layout = []
        raw = HEADERS_SIZE
        for section in self.sections:
            raw_size = align(len(section.data), FILE_ALIGNMENT)
            layout.append((section, raw, raw_size))
            raw += raw_size

        out = bytearray(raw)
        out[0:2] = b"MZ"
        struct.pack_into("<I", out, 0x3C, NT_OFFSET)
        out[NT_OFFSET:NT_OFFSET + 4] = b"PE\0\0"
        characteristics = 0x0022 if self.is64 else 0x0102
        struct.pack_into(
            "<HHIIIHH", out, NT_OFFSET + 4,
            self.machine, len(self.sections), 0, 0, 0, optional_size,
            characteristics)

        opt = NT_OFFSET + 24
        code_size = sum(len(s.data) for s in self.sections
                        if s.characteristics & 0x20)
        entry = self.sections[0].rva
        if self.is64:
            struct.pack_into("<HBBIIIII", out, opt, 0x20B, 14, 0,
                             align(code_size, FILE_ALIGNMENT), 0, 0, entry,
                             self.sections[0].rva)
            struct.pack_into("<Q", out, opt + 24, self.image_base)
            dll_flags = 0x4160  # DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA | GUARD_CF
            struct.pack_into("<II", out, opt + 32, SECTION_ALIGNMENT, FILE_ALIGNMENT)
            struct.pack_into("<HHHHHH", out, opt + 40, 6, 0, 0, 0, 6, 0)
            struct.pack_into("<IIII", out, opt + 52, 0, size_of_image, HEADERS_SIZE, 0)
            struct.pack_into("<HH", out, opt + 68, 3, dll_flags)
            struct.pack_into("<QQQQ", out, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
            struct.pack_into("<II", out, opt + 104, 0, 16)
            directories = opt + 112
        else:
            struct.pack_into("<HBBIIIIII", out, opt, 0x10B, 14, 0,
                             align(code_size, FILE_ALIGNMENT), 0, 0, entry,
                             self.sections[0].rva, 0)
            struct.pack_into("<I", out, opt + 28, self.image_base)
            dll_flags = 0x4140  # DYNAMIC_BASE | NX_COMPAT | GUARD_CF
            struct.pack_into("<II", out, opt + 32, SECTION_ALIGNMENT, FILE_ALIGNMENT)
            struct.pack_into("<HHHHHH", out, opt + 40, 6, 0, 0, 0, 6, 0)
            struct.pack_into("<IIII", out, opt + 52, 0, size_of_image, HEADERS_SIZE, 0)
            struct.pack_into("<HH", out, opt + 68, 3, dll_flags)
            struct.pack_into("<IIII", out, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
            struct.pack_into("<II", out, opt + 88, 0, 16)
            directories = opt + 96
        for index, (rva, size) in self.directories.items():
            struct.pack_into("<II", out, directories + index * 8, rva, size)

        headers = opt + optional_size
        for index, (section, raw_offset, raw_size) in enumerate(layout):
            entry_offset = headers + index * 40
            out[entry_offset:entry_offset + 8] = section.name.encode().ljust(8, b"\0")
            struct.pack_into(
                "<IIII", out, entry_offset + 8,
                len(section.data), section.rva, raw_size, raw_offset)
            struct.pack_into("<I", out, entry_offset + 36, section.characteristics)
            out[raw_offset:raw_offset + len(section.data)] = section.data

        self.layout = {section.name: (raw_offset, raw_size)
                       for section, raw_offset, raw_size in layout}
        self.load_config_offset = None
        return bytes(out)


def write_import(image: Image, rdata: Section, descriptor: int, iat: int,
                 lookup: int, names: int, dll: str, functions: list[str]) -> None:
    """One import descriptor whose IAT holds hint/name RVAs on disk."""
    cursor = names
    rdata.put(cursor, dll.encode() + b"\0")
    dll_rva = rdata.rva + cursor
    cursor = align(cursor + len(dll) + 1, 2)
    for index, name in enumerate(functions):
        hint_rva = rdata.rva + cursor
        rdata.put(cursor, struct.pack("<H", index) + name.encode() + b"\0")
        cursor = align(cursor + 3 + len(name), 2)
        rdata.put(iat + index * image.pointer, image.pack_pointer(hint_rva))
        rdata.put(lookup + index * image.pointer, image.pack_pointer(hint_rva))
    rdata.put(descriptor, struct.pack(
        "<IIIII", rdata.rva + lookup, 0, 0, dll_rva, rdata.rva + iat))
    image.directories[DIR_IMPORT] = (rdata.rva + descriptor, 40)
    image.directories[DIR_IAT] = (rdata.rva + iat, (len(functions) + 1) * image.pointer)


def msvc_x64_cfg_tls() -> tuple[bytes, dict[str, int]]:
    image = Image(True, 0x8664, 0x140000000)
    text = image.section(".text", 0x1000, 0x300, SCN_CODE, fill=0xCC)
    rdata = image.section(".rdata", 0x2000, 0x400, SCN_RDATA)
    data = image.section(".data", 0x3000, 0x100, SCN_DATA)
    pdata = image.section(".pdata", 0x4000, 36, SCN_RDATA)

    func_a, func_hot, check_stub, dispatch_stub = 0x10, 0x40, 0x80, 0x90
    tls_callback, ehcont_target, longjump_target = 0xA0, 0xB0, 0xC0
    text.put(func_a, bytes.fromhex("4883ec28"))
    # mov rax, imm64 pointing at .data: a DIR64 relocation inside .text.
    text.put(0x20, bytes.fromhex("48b8"))
    image.put_va(text, 0x22, data.rva + 0x40)
    text.put(0x2A, bytes.fromhex("4883c428c3"))
    # Hot-patchable function: 6 bytes of 0xCC padding (x64 /FUNCTIONPADMIN).
    text.put(func_hot, bytes.fromhex("4053 4883ec20 488bd9 c3".replace(" ", "")))
    text.put(check_stub, bytes.fromhex("c3"))
    text.put(dispatch_stub, bytes.fromhex("ffe0"))
    text.put(tls_callback, bytes.fromhex("c3"))
    text.put(ehcont_target, bytes.fromhex("90c3"))
    text.put(longjump_target, bytes.fromhex("90c3"))

    write_import(image, rdata, descriptor=0x180, iat=0x000, lookup=0x1B0,
                 names=0x1D0, dll="KERNEL32.dll", functions=["Sleep", "GetTickCount64"])

    load_config, slots, cfg_table = 0x40, 0x200, 0x280
    longjump_table, ehcont_table, tls_directory, tls_callbacks = 0x2C0, 0x2D0, 0x300, 0x340
    unwind = 0x3A0
    guard_flags = 0x00000100 | 0x00000400 | 0x00010000 | 0x00400000 | (1 << 28)
    rdata.put(load_config, struct.pack("<I", 320))
    image.put_va(rdata, load_config + 88, data.rva + 0x00)  # SecurityCookie
    image.put_va(rdata, load_config + 112, rdata.rva + slots)  # GuardCFCheckFunctionPointer
    image.put_va(rdata, load_config + 120, rdata.rva + slots + 8)  # GuardCFDispatchFunctionPointer
    image.put_va(rdata, load_config + 128, rdata.rva + cfg_table)
    rdata.put(load_config + 136, struct.pack("<Q", 4))
    rdata.put(load_config + 144, struct.pack("<I", guard_flags))
    image.put_va(rdata, load_config + 176, rdata.rva + longjump_table)
    rdata.put(load_config + 184, struct.pack("<Q", 1))
    image.put_va(rdata, load_config + 264, rdata.rva + ehcont_table)
    rdata.put(load_config + 272, struct.pack("<Q", 1))
    image.directories[DIR_LOAD_CONFIG] = (rdata.rva + load_config, 320)

    # Guard slots hold the image's own no-op stubs until the loader writes them.
    image.put_va(rdata, slots, text.rva + check_stub)
    image.put_va(rdata, slots + 8, text.rva + dispatch_stub)

    for index, target in enumerate((func_a, func_hot, check_stub, tls_callback)):
        rdata.put(cfg_table + index * 5, struct.pack("<IB", text.rva + target, 0))
    rdata.put(longjump_table, struct.pack("<IB", text.rva + longjump_target, 0))
    rdata.put(ehcont_table, struct.pack("<IB", text.rva + ehcont_target, 0))

    data.put(0x00, struct.pack("<Q", 0x00002B992DDFA232))
    image.put_va(rdata, tls_directory + 0, data.rva + 0x10)
    image.put_va(rdata, tls_directory + 8, data.rva + 0x20)
    image.put_va(rdata, tls_directory + 16, data.rva + 0x30)
    image.put_va(rdata, tls_directory + 24, rdata.rva + tls_callbacks)
    image.put_va(rdata, tls_callbacks, text.rva + tls_callback)
    image.directories[DIR_TLS] = (rdata.rva + tls_directory, 40)

    rdata.put(unwind, bytes.fromhex("0104010004420000"))
    for index, (begin, end) in enumerate(
            ((func_a, 0x2F), (func_hot, 0x4C), (tls_callback, 0xA1))):
        pdata.put(index * 12, struct.pack(
            "<III", text.rva + begin, text.rva + end, rdata.rva + unwind))
    image.directories[DIR_EXCEPTION] = (pdata.rva, 36)

    image.build_relocations(0x5000)
    blob = image.build()
    constants = {
        "IMAGE_BASE": image.image_base,
        "TEXT_RVA": text.rva,
        "TEXT_SIZE": len(text.data),
        "TEXT_RAW": image.layout[".text"][0],
        "RDATA_RVA": rdata.rva,
        "RDATA_RAW": image.layout[".rdata"][0],
        "IAT_RVA": rdata.rva,
        "TEXT_RELOC_RVA": text.rva + 0x22,
        "HOTPATCH_ENTRY_RVA": text.rva + func_hot,
        "LOAD_CONFIG_RVA": rdata.rva + load_config,
        "LOAD_CONFIG_RAW": image.layout[".rdata"][0] + load_config,
        "GUARD_FLAGS": guard_flags,
        "SECURITY_COOKIE_RVA": data.rva,
        "GUARD_CHECK_SLOT_RVA": rdata.rva + slots,
        "GUARD_DISPATCH_SLOT_RVA": rdata.rva + slots + 8,
        "GUARD_CHECK_STUB_RVA": text.rva + check_stub,
        "CFG_TABLE_RVA": rdata.rva + cfg_table,
        "CFG_TABLE_RAW": image.layout[".rdata"][0] + cfg_table,
        "LONGJUMP_TABLE_RVA": rdata.rva + longjump_table,
        "EHCONT_TABLE_RVA": rdata.rva + ehcont_table,
        "TLS_DIRECTORY_RAW": image.layout[".rdata"][0] + tls_directory,
        "TLS_INDEX_RVA": data.rva + 0x30,
        "TLS_CALLBACKS_RVA": rdata.rva + tls_callbacks,
        "TLS_CALLBACKS_RAW": image.layout[".rdata"][0] + tls_callbacks,
        "TLS_CALLBACK_RVA": text.rva + tls_callback,
        "PDATA_RVA": pdata.rva,
        "PDATA_RAW": image.layout[".pdata"][0],
        "SIZE_OF_IMAGE": 0x6000,
    }
    return blob, constants


def msvc_x86_safeseh_hotpatch() -> tuple[bytes, dict[str, int]]:
    image = Image(False, 0x014C, 0x00400000)
    text = image.section(".text", 0x1000, 0x200, SCN_CODE, fill=0xCC)
    rdata = image.section(".rdata", 0x2000, 0x200, SCN_RDATA)
    data = image.section(".data", 0x3000, 0x40, SCN_DATA)

    hot_cc, hot_nop, handler_a, handler_b, check_stub = 0x40, 0x60, 0x80, 0x84, 0x90
    text.put(0x10, bytes.fromhex("558bec"))
    # mov eax, [abs32]: a HIGHLOW relocation inside .text.
    text.put(0x20, bytes.fromhex("a1"))
    image.put_va(text, 0x21, data.rva + 0x10)
    text.put(0x25, bytes.fromhex("5dc3"))
    # /hotpatch: `mov edi, edi` entries behind 5 bytes of linker padding.
    text.put(hot_cc, bytes.fromhex("8bff558bec5dc3"))
    text.put(hot_nop - 5, bytes.fromhex("9090909090"))
    text.put(hot_nop, bytes.fromhex("8bff558bec5dc3"))
    text.put(handler_a, bytes.fromhex("c3"))
    text.put(handler_b, bytes.fromhex("c3"))
    text.put(check_stub, bytes.fromhex("c3"))

    load_config, safeseh, slot, cfg_table = 0x40, 0x140, 0x150, 0x160
    guard_flags = 0x00000100 | 0x00000400
    rdata.put(load_config, struct.pack("<I", 192))
    image.put_va(rdata, load_config + 60, data.rva)  # SecurityCookie
    image.put_va(rdata, load_config + 64, rdata.rva + safeseh)
    rdata.put(load_config + 68, struct.pack("<I", 2))
    image.put_va(rdata, load_config + 72, rdata.rva + slot)
    image.put_va(rdata, load_config + 80, rdata.rva + cfg_table)
    rdata.put(load_config + 84, struct.pack("<I", 3))
    rdata.put(load_config + 88, struct.pack("<I", guard_flags))
    image.directories[DIR_LOAD_CONFIG] = (rdata.rva + load_config, 192)

    rdata.put(safeseh, struct.pack("<II", text.rva + handler_a, text.rva + handler_b))
    image.put_va(rdata, slot, text.rva + check_stub)
    for index, target in enumerate((0x10, hot_cc, hot_nop)):
        rdata.put(cfg_table + index * 4, struct.pack("<I", text.rva + target))
    data.put(0, struct.pack("<I", 0xBB40E64E))

    image.build_relocations(0x4000)
    blob = image.build()
    constants = {
        "IMAGE_BASE": image.image_base,
        "TEXT_RVA": text.rva,
        "TEXT_SIZE": len(text.data),
        "TEXT_RAW": image.layout[".text"][0],
        "TEXT_RELOC_RVA": text.rva + 0x21,
        "HOTPATCH_CC_ENTRY_RVA": text.rva + hot_cc,
        "HOTPATCH_NOP_ENTRY_RVA": text.rva + hot_nop,
        "LOAD_CONFIG_RAW": image.layout[".rdata"][0] + load_config,
        "SAFESEH_RVA": rdata.rva + safeseh,
        "GUARD_CHECK_SLOT_RVA": rdata.rva + slot,
        "GUARD_CHECK_STUB_RVA": text.rva + check_stub,
        "CFG_TABLE_RVA": rdata.rva + cfg_table,
        "SECURITY_COOKIE_RVA": data.rva,
    }
    return blob, constants


def mingw_x64_tls() -> tuple[bytes, dict[str, int]]:
    image = Image(True, 0x8664, 0x6FFFFF000000)
    text = image.section(".text", 0x1000, 0x100, SCN_CODE, fill=0x90)
    crt = image.section(".CRT", 0x2000, 0x40, SCN_DATA)
    tls = image.section(".tls", 0x3000, 0x80, SCN_DATA)
    pdata = image.section(".pdata", 0x4000, 24, SCN_RDATA)

    first, second = 0x10, 0x20
    text.put(first, bytes.fromhex("c3"))
    text.put(second, bytes.fromhex("c3"))
    image.put_va(crt, 0x08, text.rva + first)
    image.put_va(crt, 0x10, text.rva + second)

    image.put_va(tls, 0x40, tls.rva + 0x00)
    image.put_va(tls, 0x48, tls.rva + 0x08)
    image.put_va(tls, 0x50, tls.rva + 0x70)
    image.put_va(tls, 0x58, crt.rva + 0x08)
    image.directories[DIR_TLS] = (tls.rva + 0x40, 40)

    for index, begin in enumerate((first, second)):
        pdata.put(index * 12, struct.pack(
            "<III", text.rva + begin, text.rva + begin + 1, text.rva + 0x80))
    text.put(0x80, bytes.fromhex("01000000"))
    image.directories[DIR_EXCEPTION] = (pdata.rva, 24)

    image.build_relocations(0x5000)
    blob = image.build()
    constants = {
        "IMAGE_BASE": image.image_base,
        "TLS_CALLBACKS_RVA": crt.rva + 0x08,
        "TLS_INDEX_RVA": tls.rva + 0x70,
        "PDATA_RVA": pdata.rva,
    }
    return blob, constants


def hostile_metadata_x64() -> tuple[bytes, dict[str, int]]:
    image = Image(True, 0x8664, 0x180000000)
    text = image.section(".text", 0x1000, 0x40, SCN_CODE, fill=0xC3)
    rdata = image.section(".rdata", 0x2000, 0xC00, SCN_RDATA)

    load_config = 0x00
    rdata.put(load_config, struct.pack("<I", 0xFFFFFFFF))
    # CFG table beyond SizeOfImage with an absurd count.
    rdata.put(load_config + 128, struct.pack("<Q", image.va(0x00FF0000)))
    rdata.put(load_config + 136, struct.pack("<Q", 0x4000000000000000))
    # Guard check slot below the image base.
    rdata.put(load_config + 112, struct.pack("<Q", 0x1000))
    image.directories[DIR_LOAD_CONFIG] = (rdata.rva + load_config, 0x140)

    tls_directory, callbacks = 0x140, 0x180
    rdata.put(tls_directory + 24, struct.pack("<Q", image.va(rdata.rva + callbacks)))
    for index in range(300):
        rdata.put(callbacks + index * 8, struct.pack("<Q", image.va(text.rva)))
    image.directories[DIR_TLS] = (rdata.rva + tls_directory, 40)

    image.directories[DIR_EXCEPTION] = (rdata.rva, 0x7FFFFFF0)
    blob = image.build()
    return blob, {"IMAGE_BASE": image.image_base}


def pe64_imports_relocs_exports() -> bytes:
    """The image ac_test_build_pe() in tests/test_portable.c builds."""
    blob = bytearray(0x800)
    nt, optional = 0x40, 0x58
    directories, sections = optional + 112, optional + 240
    text_raw, text_rva = 0x200, 0x1000
    rdata_raw, rdata_rva = 0x400, 0x2000
    reloc_raw, reloc_rva = 0x600, 0x3000
    iat_rva, reloc_target, image_base = 0x2100, 0x10, 0x140000000

    struct.pack_into("<H", blob, 0, 0x5A4D)
    struct.pack_into("<I", blob, 0x3C, nt)
    struct.pack_into("<IHH", blob, nt, 0x00004550, 0x8664, 3)
    struct.pack_into("<H", blob, nt + 20, 240)
    struct.pack_into("<H", blob, optional, 0x020B)
    struct.pack_into("<I", blob, optional + 16, text_rva)
    struct.pack_into("<Q", blob, optional + 24, image_base)
    struct.pack_into("<II", blob, optional + 56, 0x4000, 0x200)
    struct.pack_into("<I", blob, optional + 108, 16)
    struct.pack_into("<II", blob, directories + DIR_IMPORT * 8, rdata_rva, 40)
    struct.pack_into("<II", blob, directories + DIR_BASERELOC * 8, reloc_rva, 12)
    struct.pack_into("<II", blob, directories + DIR_IAT * 8, iat_rva, 16)
    for index, (name, rva, raw, characteristics) in enumerate((
            (b".text", text_rva, text_raw, 0x20000020),  # CNT_CODE | MEM_EXECUTE
            (b".rdata", rdata_rva, rdata_raw, SCN_RDATA),
            (b".reloc", reloc_rva, reloc_raw, SCN_RELOC))):
        header = sections + index * 40
        struct.pack_into("<8sIIII", blob, header, name, 0x200, rva, 0x200, raw)
        struct.pack_into("<I", blob, header + 36, characteristics)

    blob[text_raw:text_raw + 0x200] = bytes(0x90 + (i & 0x0F) for i in range(0x200))
    struct.pack_into("<Q", blob, text_raw + reloc_target, image_base + text_rva)
    # Import descriptor followed by the terminating zero descriptor.
    struct.pack_into("<II", blob, rdata_raw + 12, rdata_rva + 0x80, iat_rva)
    struct.pack_into("<QQ", blob, rdata_raw + 0x100, 0x7FF800001234, 0x7FF800005678)
    struct.pack_into("<IIHH", blob, reloc_raw, text_rva, 12,
                     (REL_DIR64 << 12) | reloc_target, 0)
    return bytes(blob)


FIXTURES = {
    "msvc_x64_cfg_tls": msvc_x64_cfg_tls,
    "msvc_x86_safeseh_hotpatch": msvc_x86_safeseh_hotpatch,
    "mingw_x64_tls": mingw_x64_tls,
    "hostile_metadata_x64": hostile_metadata_x64,
}

PREFIX = {
    "msvc_x64_cfg_tls": "AC_FX_X64",
    "msvc_x86_safeseh_hotpatch": "AC_FX_X86",
    "mingw_x64_tls": "AC_FX_MINGW",
    "hostile_metadata_x64": "AC_FX_HOSTILE",
}


def render() -> tuple[dict[str, bytes], bytes]:
    """Return the images by file name and the text of pe_fixtures.h."""
    images: dict[str, bytes] = {}
    header = [
        "/* Generated by tests/fixtures/pe/generate_pe_fixtures.py. Do not edit. */",
        "#ifndef AC_PE_FIXTURES_H",
        "#define AC_PE_FIXTURES_H",
        "",
    ]
    for name, builder in FIXTURES.items():
        blob, constants = builder()
        images[f"{name}.bin"] = blob
        prefix = PREFIX[name]
        header.append(f'#define {prefix}_FILE "{name}.bin"')
        header.append(f"#define {prefix}_FILE_SIZE {len(blob):#x}u")
        for key, value in constants.items():
            suffix = "ull" if value > 0xFFFFFFFF else "u"
            header.append(f"#define {prefix}_{key} {value:#x}{suffix}")
        header.append("")
    header.append("#endif")
    images["pe64_imports_relocs_exports.bin"] = pe64_imports_relocs_exports()
    return images, ("\n".join(header) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true",
                      help="fail if the checked-in pe_fixtures.h differs from the generator")
    mode.add_argument("--out-dir", type=Path, metavar="DIR",
                      help="write the images to DIR instead of writing pe_fixtures.h")
    arguments = parser.parse_args()

    images, header = render()
    if arguments.check:
        if not HEADER.exists() or HEADER.read_bytes() != header:
            print(f"stale or missing: {HEADER.relative_to(ROOT)}", file=sys.stderr)
            print("run: python3 tests/fixtures/pe/generate_pe_fixtures.py",
                  file=sys.stderr)
            return 1
        print(f"{HEADER.relative_to(ROOT)} matches the generator")
        return 0

    if arguments.out_dir is None:
        HEADER.write_bytes(header)
        print(f"wrote {HEADER.relative_to(ROOT)} ({len(header)} bytes)")
        return 0

    # Rewrite only changed files, so an unchanged image keeps its timestamp.
    arguments.out_dir.mkdir(parents=True, exist_ok=True)
    for name, content in images.items():
        path = arguments.out_dir / name
        if not path.exists() or path.read_bytes() != content:
            path.write_bytes(content)
    print(f"{len(images)} PE images in {arguments.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
