#!/usr/bin/env python3
"""Generate tiny deterministic synthetic ELF64 fixtures for cross-architecture evaluation.

These are not compiled programs and are never executed. They contain a bounded ELF header,
one PT_LOAD segment, a .text section with architecture-specific harmless fill bytes, dynamic
symbol/library metadata, compiler comment and section names so FirmwareScope's static ELF parser
and binary feature model can exercise cross-architecture metadata/interface boundaries.
"""
import argparse
import pathlib
import struct


def shstr_section():
    names = b"\0.text\0.dynstr\0.dynsym\0.dynamic\0.comment\0.shstrtab\0"
    offsets = {}
    for name in (b".text", b".dynstr", b".dynsym", b".dynamic", b".comment", b".shstrtab"):
        offsets[name.decode()] = names.index(name + b"\0")
    return names, offsets


def build_elf(machine, fill, needed_lib, imports, exports, compiler):
    dynstr = bytearray(b"\0")
    def addstr(s):
        off = len(dynstr)
        dynstr.extend(s.encode("ascii") + b"\0")
        return off
    need_off = addstr(needed_lib)
    imp_offs = [addstr(x) for x in imports]
    exp_offs = [addstr(x) for x in exports]
    comment = compiler.encode("ascii") + b"\0"

    # dynsym: null, imports (SHN_UNDEF, global function), exports (section 1 defined global functions)
    dynsym = bytearray()
    dynsym += struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    for off in imp_offs:
        dynsym += struct.pack("<IBBHQQ", off, 0x12, 0, 0, 0, 0)
    for off in exp_offs:
        dynsym += struct.pack("<IBBHQQ", off, 0x12, 0, 1, 0x400100, 16)

    dynamic = bytearray()
    dynamic += struct.pack("<qQ", 1, need_off)  # DT_NEEDED
    dynamic += struct.pack("<qQ", 0, 0)         # DT_NULL

    shstr, name_off = shstr_section()
    code = bytes(((fill + i * 37) & 0xFF) for i in range(96))
    ehdr_size = 64
    phdr_size = 56
    text_off = 0x100
    cursor = (text_off + len(code) + 7) & ~7
    dynstr_off = cursor; cursor = (cursor + len(dynstr) + 7) & ~7
    dynsym_off = cursor; cursor = (cursor + len(dynsym) + 7) & ~7
    dynamic_off = cursor; cursor = (cursor + len(dynamic) + 7) & ~7
    comment_off = cursor; cursor = (cursor + len(comment) + 7) & ~7
    shstr_off = cursor; cursor = (cursor + len(shstr) + 7) & ~7
    shoff = cursor
    # sections: null, .text(1), .dynstr(2), .dynsym(3), .dynamic(4), .comment(5), .shstrtab(6)
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (name_off[".text"], 1, 0x6, 0x400100, text_off, len(code), 0, 0, 16, 0),
        (name_off[".dynstr"], 3, 0x2, 0x400000, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (name_off[".dynsym"], 11, 0x2, 0x400000, dynsym_off, len(dynsym), 2, 1, 8, 24),
        (name_off[".dynamic"], 6, 0x3, 0x400000, dynamic_off, len(dynamic), 2, 0, 8, 16),
        (name_off[".comment"], 1, 0x30, 0, comment_off, len(comment), 0, 0, 1, 0),
        (name_off[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    total = shoff + len(sections) * 64
    out = bytearray(total)
    # ELF64 header
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    out[0:16] = ident
    out[16:64] = struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0x400100, ehdr_size, shoff, 0,
                             ehdr_size, phdr_size, 1, 64, 7, 6)
    # PT_LOAD covering the code bytes
    out[64:120] = struct.pack("<IIQQQQQQ", 1, 5, text_off, 0x400100, 0x400100, len(code), len(code), 0x1000)
    out[text_off:text_off + len(code)] = code
    out[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    out[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    out[dynamic_off:dynamic_off + len(dynamic)] = dynamic
    out[comment_off:comment_off + len(comment)] = comment
    out[shstr_off:shstr_off + len(shstr)] = shstr
    for i, sec in enumerate(sections):
        off = shoff + i * 64
        out[off:off + 64] = struct.pack("<IIQQQQIIQQ", *sec)
    return bytes(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output-dir", required=True)
    args = ap.parse_args()
    outdir = pathlib.Path(args.output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    specs = {
        "eval_arch_aarch64.elf": build_elf(183, 0x11, "libshared.so", ["memcpy", "malloc"], ["shared_api_init", "shared_api_close"], "Synthetic CrossArch Compiler 1.0"),
        "eval_arch_riscv64.elf": build_elf(243, 0x22, "libshared.so", ["memcpy", "malloc"], ["shared_api_init", "shared_api_close"], "Synthetic CrossArch Compiler 1.0"),
        "eval_arch_mips64.elf": build_elf(8, 0x33, "libother.so", ["free", "read"], ["other_api_entry"], "Other Compiler 9.9"),
    }
    for name, data in specs.items():
        (outdir / name).write_bytes(data)


if __name__ == "__main__":
    main()
