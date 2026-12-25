#!/usr/bin/env python3
"""Create deterministic small seed files for the libFuzzer harness."""

import lzma
import pathlib
import struct
import sys
import uuid


def put16(b, off, v):
    b[off:off + 2] = struct.pack("<H", v)


def put32(b, off, v):
    b[off:off + 4] = struct.pack("<I", v)


def put64(b, off, v):
    b[off:off + 8] = struct.pack("<Q", v)


def guid_bytes(text):
    return uuid.UUID(text).bytes_le


def section(kind, payload):
    body = bytes([(4 + len(payload)) & 0xFF, ((4 + len(payload)) >> 8) & 0xFF,
                  ((4 + len(payload)) >> 16) & 0xFF, kind]) + payload
    return body + b"\x00" * ((4 - len(body) % 4) % 4)


def ffs_file(guid, kind, payload):
    header = bytearray(24)
    header[0:16] = guid_bytes(guid)
    header[18] = kind
    header[19] = 0
    size = 24 + len(payload)
    header[20:23] = bytes([size & 0xFF, (size >> 8) & 0xFF, (size >> 16) & 0xFF])
    header[23] = 0x07
    hsum = sum(header[i] for i in range(24) if i not in (16, 17, 23)) & 0xFF
    header[16] = (256 - hsum) & 0xFF
    header[17] = (256 - (sum(payload) & 0xFF)) & 0xFF
    return bytes(header) + payload


def firmware_volume(files, block=0x1000):
    header_len = 0x48
    cursor = header_len
    content = bytearray()
    for f in files:
        while (cursor + len(content)) % 8 != 0:
            content.append(0)
        content += f
        while len(content) % 8 != 0:
            content.append(0)
    total = ((header_len + len(content) + block - 1) // block) * block
    image = bytearray(total)
    image[:header_len + len(content)] = bytes(header_len) + content
    image[0x10:0x20] = guid_bytes("8C8CE578-8A3D-4F1C-9935-896185C32DD3")
    put64(image, 0x20, total)
    image[0x28:0x2C] = b"_FVH"
    put32(image, 0x2C, 0x0004FEFF)
    put16(image, 0x30, header_len)
    put16(image, 0x34, 0)
    image[0x37] = 2
    put32(image, 0x38, total // block)
    put32(image, 0x3C, block)
    put32(image, 0x40, 0)
    put32(image, 0x44, 0)
    total16 = sum(image[i] | (image[i + 1] << 8) for i in range(0, header_len - 1, 2)) & 0xFFFF
    put16(image, 0x32, (0x10000 - total16) & 0xFFFF)
    return bytes(image)


def lz4_frame(data):
    """LZ4 frame with one block that encodes runs of a byte as overlapping matches."""
    def length(value):
        out = b""
        while value >= 255:
            out += b"\xff"
            value -= 255
        return out + bytes([value])

    block = b""
    start = pos = 0
    while pos < len(data):
        end = pos
        while end < len(data) and data[end] == data[pos]:
            end += 1
        # The last five bytes of a block are always literals.
        match = min(end, len(data) - 5) - pos - 1
        if match >= 19:
            literals = data[start:pos + 1]
            block += bytes([(min(len(literals), 15) << 4) | 15])
            block += (length(len(literals) - 15) if len(literals) >= 15 else b"") + literals
            block += struct.pack("<H", 1) + length(match - 19)
            start = pos = pos + 1 + match
        else:
            pos = end
    literals = data[start:]
    block += bytes([min(len(literals), 15) << 4])
    block += (length(len(literals) - 15) if len(literals) >= 15 else b"") + literals
    return bytes.fromhex("04224d18604000") + struct.pack("<I", len(block)) + block + bytes(4)


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/fuzz-corpus")
    out.mkdir(parents=True, exist_ok=True)
    seeds = {}
    seeds["empty"] = b""
    seeds["known_marker"] = b"FSCOPE-SEARCH-MARK" + bytes(range(64))

    # UEFI volume with an empty section-bearing file and a malformed section.
    seeds["fv_minimal"] = firmware_volume([
        ffs_file("AA000000-1111-2222-3333-444444444444", 0x07, section(0x19, b"FUZZ RAW") + section(0x15, "UZ".encode("utf-16le") + b"\x00\x00")),
        ffs_file("BB000000-1111-2222-3333-444444444444", 0x02, b"\x00\x00\x00\x19"),
    ])

    # Known UEFI standard and Tiano compressed streams produced by EDK2 compressors.
    efi_stream = bytes.fromhex(
        "780000003802000000745272b5b5fef08c263b0187a4fc172aab12b77a858175c5fff0c64161a282"
        "2f1dabca27860c30080d5a06715d88220222c0a3d8e83c0eb53eaa6c121e6afe0ee3b7dea19720d1"
        "08d25cdd428af9e0531308a3e72c28554dc8a5ed19de8c559307331a5e9a755baf66dddbf8717727"
        "dc619bfc27e84000")
    tiano_stream = bytes.fromhex(
        "780000003802000000745272b5b5fef08c263b0187a4fc172aab12b77a858175c5fff0c64161a282"
        "2f1dabca27860a180406ad0338aec41101116051ec741e075a9f5536090f357f0771dbef50cb9068"
        "84692e6ea1457cf029898451f396142aa6e452f68cef462ac983998d2f4d3aadd7b36eedfc38bb93"
        "ee30cdfe13f42000")
    std_payload = struct.pack("<IB", 568, 1) + efi_stream
    tiano_payload = guid_bytes("A31280AD-481E-41B6-95E8-127F4C984779") + struct.pack("<HH", 24, 1) + tiano_stream
    seeds["fv_uefi_compressed"] = firmware_volume([
        ffs_file("CC000000-1111-2222-3333-444444444444", 0x02, section(0x01, std_payload)),
        ffs_file("DD000000-1111-2222-3333-444444444444", 0x02, section(0x02, tiano_payload)),
    ])

    # Capsule-like header followed by bytes.
    cap = bytearray(guid_bytes("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A") + bytes(12))
    put32(cap, 16, 28)
    put32(cap, 20, 0x00010000)
    put32(cap, 24, 36)
    cap += bytes(36)
    seeds["capsule_minimal"] = bytes(cap)

    # Volumes reached through an FMP capsule, a raw file, an LZMA section and coreboot files.
    small = firmware_volume([ffs_file("EE000000-1111-2222-3333-444444444444", 0x07,
                                      section(0x15, "IN".encode("utf-16le") + b"\x00\x00") + section(0x19, b"INNER"))], 0x200)
    item = struct.pack("<I", 3) + guid_bytes("11111111-2222-3333-4444-555555555555") + struct.pack("<IIIQQ", 1, len(small), 0, 0, 0)
    auth = struct.pack("<QIHH", 1, 57, 0x0200, 0x0EF1) + guid_bytes("4AAFD29D-68DF-49EE-8AA9-347D375665A7") + bytes(33)
    signed = auth + b"MSS1" + struct.pack("<III", 16, 1, 1) + small
    signed_item = item[:24] + struct.pack("<I", len(signed)) + item[28:]
    parts = [b"DRIVER", item + small, signed_item + signed]
    offsets = [8 + 8 * len(parts) + sum(len(p) for p in parts[:i]) for i in range(len(parts))]
    fmp = struct.pack("<IHH", 1, 1, 2) + struct.pack("<3Q", *offsets) + b"".join(parts)
    seeds["capsule_fmp"] = (guid_bytes("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A") +
                            struct.pack("<III", 28, 0x00010000, 28 + len(fmp)) + fmp)

    lzma_small = lzma.compress(small, format=lzma.FORMAT_ALONE)
    guided = guid_bytes("EE4E5898-3914-4259-9D6E-DC7BD79403CF") + struct.pack("<HH", 24, 1)
    seeds["fv_nested"] = firmware_volume([
        ffs_file("EF000000-1111-2222-3333-444444444444", 0x01, small),
        ffs_file("F0000000-1111-2222-3333-444444444444", 0x0B,
                 section(0x02, guided + lzma.compress(section(0x17, small), format=lzma.FORMAT_ALONE))),
    ], 0x200)

    def cbfs_compressed(name, kind, algorithm, stored, size):
        padded = name.ljust(24, b"\x00")
        attribute = b"BCZL" + struct.pack(">III", 16, algorithm, size)
        return (b"LARCHIVE" + struct.pack(">IIII", len(stored), kind, 48, 64) + padded + attribute + stored)

    def segment(kind, compression, offset, stored, size):
        return kind + struct.pack(">IIQII", compression, offset, 0, stored, size)

    table = (segment(b"CODE", 1, 84, len(lzma_small), len(small)) +
             segment(b"DATA", 0, 84 + len(lzma_small), len(small), len(small)) + segment(b"ENTR", 0, 0, 0, 0))
    payload = table + lzma_small + small
    seeds["cbfs_volumes"] = (
        small + cbfs_compressed(b"fsps.bin", 0x60, 2, lz4_frame(small), len(small)) +
        cbfs_compressed(b"fspm.bin", 0x60, 1, lzma_small, len(small)) +
        b"LARCHIVE" + struct.pack(">IIII", len(payload), 0x20, 0, 48) + b"fallback/payload".ljust(24, b"\x00") + payload)

    # ACPI RSDP and MADT-like records.
    rsdp = bytearray(36)
    rsdp[0:8] = b"RSD PTR "
    rsdp[9:15] = b"FSTEST"
    rsdp[15] = 2
    put32(rsdp, 20, 36)
    rsdp[35] = (-sum(rsdp[:20])) & 0xFF
    madt = bytearray(44)
    madt[0:4] = b"APIC"
    put32(madt, 4, len(madt))
    madt[8] = 4
    madt[10:16] = b"FSTEST"
    madt[16:24] = b"FSTEST01"
    put32(madt, 36, 0)
    put32(madt, 40, 0)
    madt[9] = (-sum(madt)) & 0xFF
    seeds["acpi_rsdp_madt"] = bytes(rsdp) + bytes(madt)

    # Minimal executable headers for parser fuzzing.
    pe = bytearray(0x200)
    pe[0:2] = b"MZ"
    put32(pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\x00\x00"
    put16(pe, 0x44, 0x8664)
    put16(pe, 0x46, 0)
    put16(pe, 0x44 + 16, 240)
    put16(pe, 0x44 + 18, 0x22)
    put16(pe, 0x58, 0x20B)
    seeds["pe32plus_header"] = bytes(pe)
    elf = bytearray(0x80)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2
    elf[5] = 1
    elf[6] = 1
    put16(elf, 16, 2)
    put16(elf, 18, 62)
    put32(elf, 20, 1)
    put64(elf, 24, 0x401000)
    put64(elf, 40, 0)
    put16(elf, 52, 64)
    put16(elf, 54, 56)
    put16(elf, 58, 64)
    seeds["elf64_header"] = bytes(elf)
    te = bytearray(0x60)
    te[0:2] = b"VZ"
    put16(te, 2, 0x8664)
    te[4] = 0
    te[5] = 10
    put16(te, 6, 0x1F0)
    put32(te, 8, 0xE38)
    put32(te, 12, 0x1000)
    put64(te, 16, 0x140000000)
    seeds["te_header"] = bytes(te)

    # Intel flash descriptor with one bounded region.
    ifd = bytearray(0x1000)
    ifd[0x10:0x14] = struct.pack("<I", 0x0FF0A55A)
    ifd[0x14:0x18] = struct.pack("<I", 3)
    ifd[0x54:0x58] = struct.pack("<I", 0x000F0000)
    seeds["intel_ifd"] = bytes(ifd)

    # AMD PSP directory candidate with a valid bounded table and zero-sum checksum.
    psp = bytearray(0x100)
    psp[0:4] = b"$PSP"
    psp[4:8] = struct.pack("<I", 0)
    psp[8:12] = struct.pack("<I", 1)
    psp[12:16] = struct.pack("<I", 0x10)
    psp[16:32] = struct.pack("<IIII", 1, 0, 0x40, 0x80)
    s = sum(struct.unpack_from("<I", psp, i)[0] for i in range(0, len(psp), 4)) & 0xFFFFFFFF
    psp[4:8] = struct.pack("<I", (-s) & 0xFFFFFFFF)
    seeds["amd_psp_directory"] = bytes(psp)

    # Minimal CPIO newc archive with one directory, one file, one symlink and trailer.
    def cpio_record(name, mode, body, ino):
        raw = name.encode() + b"\x00"
        header = b"070701" + b"".join(
            f"{v:08x}".encode() for v in [ino, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(raw), 0]
        )
        rec = header + raw
        rec += b"\x00" * ((4 - len(rec) % 4) % 4)
        rec += body
        rec += b"\x00" * ((4 - len(rec) % 4) % 4)
        return rec

    seed_cpio = b""
    seed_cpio += cpio_record("./etc", 0o040755, b"", 2)
    seed_cpio += cpio_record("./etc/config", 0o100644, b"fuzz=1\n", 3)
    seed_cpio += cpio_record("./link", 0o120777, b"/etc/config", 4)
    seed_cpio += cpio_record("TRAILER!!!", 0, b"", 0)
    seeds["cpio_newc"] = seed_cpio
    import gzip as _gzip
    seeds["cpio_newc_gzip"] = _gzip.compress(seed_cpio)

    # Minimal valid FDT blob.
    strings = b"model\x00compatible\x00"
    structure = struct.pack(">I", 1) + b"\x00\x00\x00\x00"
    val = b"Fuzz Board"
    structure += struct.pack(">III", 3, len(val), 0) + val + b"\x00" * ((4 - len(val) % 4) % 4)
    val2 = b"fuzz,board"
    structure += struct.pack(">III", 3, len(val2), 6) + val2 + b"\x00" * ((4 - len(val2) % 4) % 4)
    structure += struct.pack(">I", 2) + struct.pack(">I", 9)
    off_struct = 56
    off_strings = off_struct + len(structure)
    total = off_strings + len(strings)
    fdt = bytearray(total)
    fdt[0:40] = struct.pack(">IIIIIIIIII", 0xD00DFEED, total, off_struct, off_strings, 40, 17, 16, 0, len(strings), len(structure))
    fdt[off_struct:off_struct + len(structure)] = structure
    fdt[off_strings:] = strings
    seeds["fdt_minimal"] = bytes(fdt)

    # Valid uImage wrapping compressed CPIO payload.
    gz = _gzip.compress(seed_cpio)
    hdr = bytearray(64)
    hdr[0:4] = struct.pack(">I", 0x27051956)
    hdr[8:12] = struct.pack(">I", 1)
    hdr[12:16] = struct.pack(">I", len(gz))
    hdr[16:20] = struct.pack(">I", 0x80008000)
    hdr[20:24] = struct.pack(">I", 0x80008000)
    import zlib as _zlib
    hdr[24:28] = struct.pack(">I", _zlib.crc32(gz) & 0xFFFFFFFF)
    hdr[28] = 5
    hdr[29] = 2
    hdr[30] = 2
    hdr[31] = 1
    hdr[32:36] = b"fuzz"
    crc = _zlib.crc32(bytes(hdr)) & 0xFFFFFFFF
    hdr[4:8] = struct.pack(">I", crc)
    seeds["uimage_gzip_cpio"] = bytes(hdr) + gz

    # 1.1.0 seeds: properly bounded Intel flash descriptor, CBFS, MBR and GPT.
    ifd = bytearray(0x2800)
    ifd[0x10:0x14] = struct.pack("<I", 0x0FF0A55A)
    put32(ifd, 0x14, 0x00050002)  # FCBA=2 -> 0x20, FRBA=5 -> 0x50
    put32(ifd, 0x18, 0x00060003)
    put32(ifd, 0x1C, 0x00070004)
    put32(ifd, 0x20, 0x12345678)
    put32(ifd, 0x50, 0x00000000)  # FD descriptor region
    put32(ifd, 0x54, 0x00010001)  # BIOS region 0x1000..0x1FFF
    put32(ifd, 0x58, 0x00020002)  # ME region clipped at end
    put32(ifd, 0x5C, 0xFFFFFFFF)
    seeds["intel_ifd_v2"] = bytes(ifd)

    def cbfs_entry(name, typ, body, with_attrs=False):
        nb = name.encode() + b"\x00"
        attr_off = ((24 + len(nb) + 3) & ~3) if with_attrs else 0
        attrs = b""
        if with_attrs:
            comp = struct.pack(">IIII", 0x42435A4C, 16, 0, len(body))
            stage = struct.pack(">IIQII", 0x53746748, 24, 0x82000000, 0x20, len(body) + 0x1000)
            attrs = comp + stage
        data_off = attr_off + len(attrs) + 24 + len(nb)
        data_off = (data_off + 3) & ~3
        head = b"LARCHIVE" + struct.pack(">IIII", len(body), typ, attr_off, data_off)
        out_entry = bytearray(data_off + len(body))
        out_entry[0:24] = head
        out_entry[24:24 + len(nb)] = nb
        if attrs:
            out_entry[attr_off:attr_off + len(attrs)] = attrs
        out_entry[data_off:] = body
        return bytes(out_entry)

    cbfs = bytearray(0x400)
    cbfs[0:32] = struct.pack(">IIIIIII", 0x4F524243, 0x31313132, 0x400, 0x40, 64, 0x40, 0xAA64) + b"\x00\x00\x00\x00"
    e1 = cbfs_entry("bootblock", 0x01, b"BOOTBLOCK-DATA")
    cbfs[0x40:0x40 + len(e1)] = e1
    nxt = 0x40 + ((len(e1) + 63) & ~63)
    e2 = cbfs_entry("stage1", 0x11, b"STAGE-DATA", True)
    cbfs[nxt:nxt + len(e2)] = e2
    seeds["cbfs_minimal"] = bytes(cbfs)

    mbr = bytearray(4096)
    mbr[446] = 0x80
    mbr[450] = 0x83
    put32(mbr, 454, 1)
    put32(mbr, 458, 2)
    mbr[462 + 4] = 0x07
    put32(mbr, 462 + 8, 3)
    put32(mbr, 462 + 12, 2)
    mbr[510:512] = b"\x55\xAA"
    seeds["mbr_partitioned"] = bytes(mbr)

    # GPT with protective MBR, valid header/entry CRC and a backup header.
    gpt = bytearray(64 * 512)
    gpt[446 + 4] = 0xEE
    put32(gpt, 446 + 8, 1)
    put32(gpt, 446 + 12, 63)
    gpt[510:512] = b"\x55\xAA"
    entries = bytearray(4 * 128)
    entries[0:16] = bytes(range(1, 17))
    entries[16:32] = bytes(range(33, 49))
    entries[32:40] = struct.pack("<Q", 34)
    entries[40:48] = struct.pack("<Q", 40)
    nm = "FuzzPart".encode("utf-16le")
    entries[56:56 + len(nm)] = nm
    ecrc = _zlib.crc32(bytes(entries)) & 0xFFFFFFFF

    def write_gpt_header(buf, off, cur, alt, elba, ecrc_value):
        h = bytearray(92)
        h[0:8] = b"EFI PART"
        put32(h, 8, 0x00010000)
        put32(h, 12, 92)
        put64(h, 24, cur)
        put64(h, 32, alt)
        put64(h, 40, 34)
        put64(h, 48, 62)
        h[56:72] = bytes(range(0x10, 0x20))
        put64(h, 72, elba)
        put32(h, 80, 4)
        put32(h, 84, 128)
        put32(h, 88, ecrc_value)
        put32(h, 16, _zlib.crc32(bytes(h)) & 0xFFFFFFFF)
        buf[off:off + 92] = h

    gpt[2 * 512:2 * 512 + len(entries)] = entries
    write_gpt_header(gpt, 512, 1, 63, 2, ecrc)
    write_gpt_header(gpt, 63 * 512, 63, 1, 2, ecrc)
    seeds["gpt_partitioned"] = bytes(gpt)

    # Optional golden fixtures from the repository (exchange contracts, legacy conversion).
    fixture_root = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "interop"
    if fixture_root.is_dir():
        for fixture in sorted(fixture_root.glob("*.json")):
            seeds["interop_" + fixture.stem] = fixture.read_bytes()

    for name, data in seeds.items():
        (out / name).write_bytes(data)
    print(f"wrote {len(seeds)} fuzz seeds to {out}")


if __name__ == "__main__":
    main()
