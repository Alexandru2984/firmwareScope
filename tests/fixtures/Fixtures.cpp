#include "Fixtures.h"

#include "core/Guid.h"

#include <QFile>
#include <lzma.h>
#include <zlib.h>

#include <cstring>

namespace fs::test {

void putU16(QByteArray &out, qsizetype offset, quint16 value)
{
    out[offset] = static_cast<char>(value & 0xFF);
    out[offset + 1] = static_cast<char>((value >> 8) & 0xFF);
}

void putU32(QByteArray &out, qsizetype offset, quint32 value)
{
    for (int i = 0; i < 4; ++i)
        out[offset + i] = static_cast<char>((value >> (8 * i)) & 0xFF);
}

void putU64(QByteArray &out, qsizetype offset, quint64 value)
{
    for (int i = 0; i < 8; ++i)
        out[offset + i] = static_cast<char>((value >> (8 * i)) & 0xFF);
}

QByteArray guidBytes(const char *canonical)
{
    const auto g = fs::Guid::parse(canonical);
    if (!g)
        return QByteArray(16, '\0');
    return QByteArray(reinterpret_cast<const char *>(g->bytes().data()), 16);
}

QByteArray makeSection(quint8 type, const QByteArray &payload)
{
    QByteArray sec;
    const int total = 4 + payload.size();
    if (total > 0xFFFFFF) {
        sec.resize(8);
        sec[0] = sec[1] = sec[2] = static_cast<char>(0xFF);
        sec[3] = static_cast<char>(type);
        putU32(sec, 4, static_cast<quint32>(total));
    } else {
        sec.resize(4);
        sec[0] = static_cast<char>(total & 0xFF);
        sec[1] = static_cast<char>((total >> 8) & 0xFF);
        sec[2] = static_cast<char>((total >> 16) & 0xFF);
        sec[3] = static_cast<char>(type);
    }
    sec.append(payload);
    while (sec.size() % 4 != 0)
        sec.append('\0');
    return sec;
}

QByteArray makeUiSection(const QString &name)
{
    QByteArray payload;
    const ushort *units = name.utf16();
    for (qsizetype i = 0; i < name.size(); ++i) {
        const uint16_t u = units[i];
        payload.append(static_cast<char>(u & 0xFF));
        payload.append(static_cast<char>((u >> 8) & 0xFF));
    }
    payload.append('\0');
    payload.append('\0');
    return makeSection(0x15, payload);
}

QByteArray patchFileChecksums(QByteArray file, bool dataChecksum)
{
    if (file.size() < 24)
        return file;
    const quint8 attrs = static_cast<quint8>(file[19]);
    qsizetype headerSize = 24;
    qsizetype fileSize = 0;
    if (attrs & 0x01) {
        headerSize = 32;
        quint64 ext = 0;
        for (int i = 0; i < 8; ++i)
            ext |= quint64(static_cast<quint8>(file[24 + i])) << (8 * i);
        fileSize = static_cast<qsizetype>(ext);
    } else {
        fileSize = (quint8(file[20])) | (int(quint8(file[21])) << 8) | (int(quint8(file[22])) << 16);
    }
    if (fileSize > file.size() || headerSize > file.size())
        return file;
    file[16] = 0;
    file[17] = 0;
    file[23] = 0;
    quint32 hsum = 0;
    for (qsizetype i = 0; i < headerSize; ++i) {
        if (i == 16 || i == 17 || i == 23)
            continue;
        hsum += static_cast<quint8>(file[i]);
    }
    file[16] = static_cast<char>((256 - (hsum & 0xFF)) & 0xFF);
    file[23] = 0x07;
    quint8 fsum = 0xAA;
    if (dataChecksum) {
        quint32 dsum = 0;
        for (qsizetype i = headerSize; i < fileSize; ++i)
            dsum += static_cast<quint8>(file[i]);
        fsum = static_cast<quint8>((256 - (dsum & 0xFF)) & 0xFF);
    }
    file[17] = static_cast<char>(fsum);
    return file;
}

QByteArray makeFfsFile(const char *guid, quint8 type, quint8 attributes, const QByteArray &payload, bool useExtendedSizeHeader)
{
    const qsizetype headerSize = useExtendedSizeHeader ? 32 : 24;
    QByteArray file(headerSize, '\0');
    const QByteArray g = guidBytes(guid);
    for (int i = 0; i < 16; ++i)
        file[i] = g[i];
    file[18] = static_cast<char>(type);
    if (useExtendedSizeHeader) {
        attributes = static_cast<quint8>(attributes | 0x01);
        file[19] = static_cast<char>(attributes);
        // Size[3] must be zero for large files.
        putU64(file, 24, static_cast<quint64>(headerSize + payload.size()));
    } else {
        file[19] = static_cast<char>(attributes);
        const qsizetype total = headerSize + payload.size();
        if (total > 0xFFFFFF)
            return {};
        file[20] = static_cast<char>(total & 0xFF);
        file[21] = static_cast<char>((total >> 8) & 0xFF);
        file[22] = static_cast<char>((total >> 16) & 0xFF);
    }
    file[23] = 0x07;
    file.append(payload);
    return patchFileChecksums(file, (attributes & 0x40) != 0);
}

QByteArray makeFirmwareVolume(const QList<QByteArray> &files, const char *fsGuid, bool validChecksum, quint32 blockSize,
                              const char *extFvNameGuid, int trailingFreeSpace)
{
    const qsizetype baseHeaderLen = 0x38 + 8 + 8; // header + one block map entry + terminator
    const bool hasExt = extFvNameGuid != nullptr;
    const qsizetype headerLen = baseHeaderLen + (hasExt ? 20 : 0);

    // Lay out files after the header, each 8-byte aligned.
    qsizetype cursor = ((headerLen + 7) / 8) * 8;
    QByteArray content(cursor, '\0');
    for (const QByteArray &file : files) {
        QByteArray copy = file;
        while (copy.size() % 8 != 0)
            copy.append('\0');
        content.append(copy);
        cursor += copy.size();
    }
    qsizetype total = ((cursor + trailingFreeSpace + blockSize - 1) / blockSize) * blockSize;
    if (total <= cursor)
        total = cursor + blockSize;
    QByteArray image(total, static_cast<char>(0xFF));
    for (qsizetype i = 0; i < content.size() && i < image.size(); ++i)
        image[i] = content[i];

    image.replace(0, headerLen, QByteArray(headerLen, '\0'));
    const QByteArray fg = guidBytes(fsGuid);
    for (int i = 0; i < 16; ++i)
        image[0x10 + i] = fg[i];
    putU64(image, 0x20, static_cast<quint64>(total));
    std::memcpy(image.data() + 0x28, "_FVH", 4);
    putU32(image, 0x2C, 0x0004FEFFu);
    putU16(image, 0x30, static_cast<quint16>(headerLen));
    putU16(image, 0x32, 0);
    putU16(image, 0x34, hasExt ? static_cast<quint16>(baseHeaderLen) : 0);
    image[0x36] = 0;
    image[0x37] = 2;
    putU32(image, 0x38, static_cast<quint32>(total / blockSize));
    putU32(image, 0x3C, blockSize);
    putU32(image, 0x40, 0);
    putU32(image, 0x44, 0);
    if (hasExt) {
        const QByteArray eg = guidBytes(extFvNameGuid);
        for (int i = 0; i < 16; ++i)
            image[baseHeaderLen + i] = eg[i];
        putU32(image, baseHeaderLen + 16, 20);
    }
    quint32 sum = 0;
    for (qsizetype i = 0; i + 1 < headerLen; i += 2)
        sum += static_cast<quint8>(image[i]) | (quint32(static_cast<quint8>(image[i + 1])) << 8);
    quint16 checksum = static_cast<quint16>((0x10000u - (sum & 0xFFFFu)) & 0xFFFFu);
    if (!validChecksum)
        checksum = static_cast<quint16>(checksum ^ 0x5A5Au);
    putU16(image, 0x32, checksum);
    return image;
}

QByteArray lzmaAloneCompress(const QByteArray &input, int preset)
{
    lzma_options_lzma options{};
    if (lzma_lzma_preset(&options, static_cast<uint32_t>(preset)))
        return {};
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_alone_encoder(&strm, &options) != LZMA_OK)
        return {};
    strm.next_in = reinterpret_cast<const uint8_t *>(input.constData());
    strm.avail_in = static_cast<size_t>(input.size());
    QByteArray out;
    uint8_t buf[65536];
    lzma_ret ret = LZMA_OK;
    do {
        strm.next_out = buf;
        strm.avail_out = sizeof(buf);
        ret = lzma_code(&strm, LZMA_FINISH);
        const size_t produced = sizeof(buf) - strm.avail_out;
        out.append(reinterpret_cast<const char *>(buf), static_cast<qsizetype>(produced));
    } while (ret == LZMA_OK);
    lzma_end(&strm);
    if (ret != LZMA_STREAM_END)
        return {};
    return out;
}

QByteArray makeStandardCompressionSection(const QByteArray &compressedPayload, quint32 uncompressedLength)
{
    QByteArray payload(5, '\0');
    putU32(payload, 0, uncompressedLength);
    payload[4] = 1;
    payload.append(compressedPayload);
    return makeSection(0x01, payload);
}

QByteArray makeUncompressedCompressionSection(const QByteArray &nestedSections)
{
    QByteArray payload(5, '\0');
    putU32(payload, 0, static_cast<quint32>(nestedSections.size()));
    payload[4] = 0;
    payload.append(nestedSections);
    return makeSection(0x01, payload);
}

QByteArray knownNestedSections()
{
    const QByteArray pattern("FIRMWARE-SCOPE-UEFI-COMPRESSED-SECTION-TEST-PATTERN-0123456789ABCDEF\n");
    QByteArray rawPayload;
    while (rawPayload.size() < 512)
        rawPayload.append(pattern);
    rawPayload.truncate(512);
    // The recorded streams below were generated from a UI section with four leading zero bytes.
    const QString name = QStringLiteral("UEFI Standard Module");
    const QByteArray ucs2 = makeUiSection(name).mid(4, 2 * (name.size() + 1)); // without header and padding
    return makeSection(0x15, QByteArray(4, '\0') + ucs2) + makeSection(0x19, rawPayload);
}

// Known-answer streams generated with EDK2 BaseTools EfiCompress/TianoCompress from
// knownNestedSections() (568 bytes -> 128-byte compressed stream including 8-byte header).
QByteArray knownUefiCompressedStream()
{
    return QByteArray::fromHex(
        "780000003802000000745272b5b5fef08c263b0187a4fc172aab12b77a858175c5fff0c64161a282"
        "2f1dabca27860c30080d5a06715d88220222c0a3d8e83c0eb53eaa6c121e6afe0ee3b7dea19720d1"
        "08d25cdd428af9e0531308a3e72c28554dc8a5ed19de8c559307331a5e9a755baf66dddbf8717727"
        "dc619bfc27e84000");
}

QByteArray knownTianoCompressedStream()
{
    return QByteArray::fromHex(
        "780000003802000000745272b5b5fef08c263b0187a4fc172aab12b77a858175c5fff0c64161a282"
        "2f1dabca27860a180406ad0338aec41101116051ec741e075a9f5536090f357f0771dbef50cb9068"
        "84692e6ea1457cf029898451f396142aa6e452f68cef462ac983998d2f4d3aadd7b36eedfc38bb93"
        "ee30cdfe13f42000");
}

QByteArray makeTianoGuidSection(const QByteArray &compressedStream, bool corruptCompressedData)
{
    QByteArray stream = compressedStream;
    if (corruptCompressedData && !stream.isEmpty()) {
        stream[stream.size() / 2] = static_cast<char>(stream[stream.size() / 2] ^ 0xFF);
        stream[stream.size() - 1] = static_cast<char>(stream[stream.size() - 1] ^ 0xFF);
    }
    QByteArray payload;
    payload.append(guidBytes("A31280AD-481E-41B6-95E8-127F4C984779"));
    payload.append('\x18');
    payload.append('\0');
    payload.append('\x01');
    payload.append('\0');
    payload.append(stream);
    return makeSection(0x02, payload);
}

QByteArray makeLzmaGuidSection(const QByteArray &nestedSections, bool corruptCompressedData, int lzmaPreset)
{
    QByteArray compressed = lzmaAloneCompress(nestedSections, lzmaPreset);
    if (corruptCompressedData && !compressed.isEmpty()) {
        compressed[compressed.size() / 2] = static_cast<char>(compressed[compressed.size() / 2] ^ 0xFF);
        compressed[compressed.size() - 1] = static_cast<char>(compressed[compressed.size() - 1] ^ 0xFF);
    }
    QByteArray payload;
    payload.append(guidBytes("EE4E5898-3914-4259-9D6E-DC7BD79403CF"));
    payload.append('\x18'); // dataOffset low = 24
    payload.append('\0');
    payload.append('\x01'); // processing required
    payload.append('\0');
    payload.append(compressed);
    return makeSection(0x02, payload);
}

QByteArray zlibCompress(const QByteArray &input, int level)
{
    uLongf bound = compressBound(static_cast<uLong>(input.size()));
    QByteArray out(static_cast<qsizetype>(bound), '\0');
    const int rc = compress2(reinterpret_cast<Bytef *>(out.data()), &bound,
                             reinterpret_cast<const Bytef *>(input.constData()), static_cast<uLong>(input.size()), level);
    if (rc != Z_OK)
        return {};
    out.resize(static_cast<qsizetype>(bound));
    return out;
}

QByteArray makeAmdZlibGuidSection(const QByteArray &nestedSections, bool corruptCompressedData,
                                  bool corruptDeclaredSize, const char *guid)
{
    QByteArray compressed = zlibCompress(nestedSections);
    if (corruptCompressedData && !compressed.isEmpty()) {
        compressed[compressed.size() / 2] = static_cast<char>(compressed[compressed.size() / 2] ^ 0xFF);
        compressed[compressed.size() - 1] = static_cast<char>(compressed[compressed.size() - 1] ^ 0xFF);
    }
    QByteArray payload;
    payload.append(guidBytes(guid));
    payload.append('\x18'); // dataOffset low = 24
    payload.append('\0');
    payload.append('\x01'); // processing required
    payload.append('\0');
    QByteArray header(0x100, '\0');
    const quint32 declared = static_cast<quint32>(compressed.size() + (corruptDeclaredSize ? 1 : 0));
    putU32(header, 20, declared);
    payload.append(header);
    payload.append(compressed);
    return makeSection(0x02, payload);
}

QByteArray makeUnsupportedGuidSection(const QByteArray &payload, const char *guid, quint16 attributes)
{
    QByteArray body;
    body.append(guidBytes(guid));
    body.append('\x18');
    body.append('\0');
    body.append(static_cast<char>(attributes & 0xFF));
    body.append(static_cast<char>((attributes >> 8) & 0xFF));
    body.append(payload);
    return makeSection(0x02, body);
}

QByteArray makeAcpiTable(const char *signature, quint8 revision, const QByteArray &payload, bool validChecksum,
                         const QByteArray &oemId, const QByteArray &oemTableId)
{
    QByteArray t(36, '\0');
    std::memcpy(t.data(), signature, 4);
    putU32(t, 4, static_cast<quint32>(36 + payload.size()));
    t[8] = static_cast<char>(revision);
    t[9] = 0;
    for (int i = 0; i < 6; ++i)
        t[10 + i] = i < oemId.size() ? oemId[i] : ' ';
    for (int i = 0; i < 8; ++i)
        t[16 + i] = i < oemTableId.size() ? oemTableId[i] : ' ';
    putU32(t, 24, 1);
    std::memcpy(t.data() + 28, "FSCO", 4);
    putU32(t, 32, 1);
    t.append(payload);
    quint32 sum = 0;
    for (char c : t)
        sum += static_cast<quint8>(c);
    quint8 checksum = static_cast<quint8>((256 - (sum & 0xFF)) & 0xFF);
    if (!validChecksum)
        checksum = static_cast<quint8>(checksum ^ 0x3C);
    t[9] = static_cast<char>(checksum);
    return t;
}

QByteArray makeRsdp(quint8 revision, bool validChecksum)
{
    const int size = revision >= 2 ? 36 : 20;
    QByteArray r(size, '\0');
    std::memcpy(r.data(), "RSD PTR ", 8);
    std::memcpy(r.data() + 9, "FSTEST", 6);
    r[15] = static_cast<char>(revision);
    putU32(r, 16, 0x12345000u);
    if (revision >= 2) {
        putU32(r, 20, 36);
        putU64(r, 24, 0x12346000ULL);
    }
    quint32 sum = 0;
    for (int i = 0; i < 20; ++i)
        sum += static_cast<quint8>(r[i]);
    r[8] = static_cast<char>((256 - (sum & 0xFF)) & 0xFF);
    if (!validChecksum)
        r[8] = static_cast<char>(r[8] ^ 0x55);
    if (revision >= 2) {
        quint32 sum2 = 0;
        for (char c : r)
            sum2 += static_cast<quint8>(c);
        r[32] = static_cast<char>((256 - (sum2 & 0xFF)) & 0xFF);
    }
    return r;
}

QByteArray makeMadt()
{
    QByteArray payload;
    QByteArray hdr(8, '\0');
    putU32(hdr, 0, 0xFEE00000u);
    putU32(hdr, 4, 1);
    payload.append(hdr);
    // Two processor local APIC entries (one enabled, one disabled).
    for (int i = 0; i < 2; ++i) {
        QByteArray e(8, '\0');
        e[0] = 0;
        e[1] = 8;
        e[2] = static_cast<char>(i);
        e[3] = static_cast<char>(i);
        putU32(e, 4, i == 0 ? 1u : 0u);
        payload.append(e);
    }
    QByteArray io(12, '\0');
    io[0] = 1;
    io[1] = 12;
    io[2] = 0;
    putU32(io, 4, 0xFEC00000u);
    putU32(io, 8, 0);
    payload.append(io);
    return makeAcpiTable("APIC", 4, payload, true, "FSTEST", "MADT0001");
}

QByteArray makePe64()
{
    QByteArray pe(0x610, '\0');
    pe[0] = 'M';
    pe[1] = 'Z';
    putU32(pe, 0x3C, 0x40);
    std::memcpy(pe.data() + 0x40, "PE\0\0", 4);
    const qsizetype coff = 0x44;
    putU16(pe, coff + 0, 0x8664);
    putU16(pe, coff + 2, 2);
    putU32(pe, coff + 4, 0x12345678u); // TimeDateStamp
    putU32(pe, coff + 8, 0);
    putU32(pe, coff + 12, 0);
    putU16(pe, coff + 16, 240);
    putU16(pe, coff + 18, 0x0022);
    const qsizetype opt = 0x58;
    putU16(pe, opt + 0, 0x20B);
    pe[opt + 2] = 14; // linker major
    pe[opt + 3] = 30; // linker minor
    putU32(pe, opt + 4, 0x200);
    putU32(pe, opt + 8, 0x200);
    putU32(pe, opt + 16, 0x1000);
    putU32(pe, opt + 20, 0x1000); // BaseOfCode
    putU64(pe, opt + 24, 0x180000000ULL);
    putU32(pe, opt + 32, 0x1000);
    putU32(pe, opt + 36, 0x200);
    putU32(pe, opt + 56, 0x3000);
    putU32(pe, opt + 60, 0x200);
    putU16(pe, opt + 68, 10);
    putU16(pe, opt + 70, 0x8160); // high entropy VA, dynamic base, NX compatible, terminal server aware
    putU32(pe, opt + 108, 16);
    const qsizetype dirs = opt + 112;
    putU32(pe, dirs + 0, 0x2100);
    putU32(pe, dirs + 4, 0x28);
    putU32(pe, dirs + 8, 0x2000);
    putU32(pe, dirs + 12, 0x28);
    // Directory 4 (certificate table) is at index 4 -> offset 32.
    putU32(pe, dirs + 32, 0x600);
    putU32(pe, dirs + 36, 0x10);
    // Directory 5 (base relocations) and 6 (debug).
    putU32(pe, dirs + 40, 0x2180);
    putU32(pe, dirs + 44, 16);
    putU32(pe, dirs + 48, 0x21A0);
    putU32(pe, dirs + 52, 28);

    const qsizetype sec = opt + 240; // 0x148
    std::memcpy(pe.data() + sec, ".text\0\0\0", 8);
    putU32(pe, sec + 8, 0x20);
    putU32(pe, sec + 12, 0x1000);
    putU32(pe, sec + 16, 0x200);
    putU32(pe, sec + 20, 0x200);
    putU32(pe, sec + 36, 0x60000020);
    const qsizetype sec2 = sec + 40;
    std::memcpy(pe.data() + sec2, ".rdata\0\0", 8);
    putU32(pe, sec2 + 8, 0x200);
    putU32(pe, sec2 + 12, 0x2000);
    putU32(pe, sec2 + 16, 0x200);
    putU32(pe, sec2 + 20, 0x400);
    putU32(pe, sec2 + 36, 0x40000040);

    const unsigned char code[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B,
                                  0xD9, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3};
    std::memcpy(pe.data() + 0x200, code, sizeof(code));
    for (qsizetype i = 0x200 + qsizetype(sizeof(code)); i < 0x400; ++i)
        pe[i] = static_cast<char>(0xCC);

    // Import directory at RVA 0x2000 / file 0x400.
    putU32(pe, 0x400, 0x2060);
    putU32(pe, 0x400 + 12, 0x2080);
    putU32(pe, 0x400 + 16, 0x2070);
    putU64(pe, 0x460, 0x2090);
    putU64(pe, 0x468, 0);
    putU64(pe, 0x470, 0x2090);
    putU64(pe, 0x478, 0);
    std::memcpy(pe.data() + 0x480, "KERNEL32.dll", 13);
    putU16(pe, 0x490, 42); // import hint
    std::memcpy(pe.data() + 0x492, "ExitProcess", 12); // 11 chars + NUL

    // Export directory at RVA 0x2100 / file 0x500.
    putU32(pe, 0x500 + 12, 0x2160);
    putU32(pe, 0x500 + 16, 1);
    putU32(pe, 0x500 + 20, 1);
    putU32(pe, 0x500 + 24, 1);
    putU32(pe, 0x500 + 28, 0x2130);
    putU32(pe, 0x500 + 32, 0x2140);
    putU32(pe, 0x500 + 36, 0x2150);
    putU32(pe, 0x530, 0x1000);
    putU32(pe, 0x540, 0x2170);
    putU16(pe, 0x550, 0);
    std::memcpy(pe.data() + 0x560, "sample.dll", 11);
    std::memcpy(pe.data() + 0x570, "DummyExport", 12);

    // Base relocation directory at RVA 0x2180 / file 0x580: one block, four entries.
    putU32(pe, 0x580, 0x1000);
    putU32(pe, 0x584, 16);
    putU16(pe, 0x588, 0x300A);
    putU16(pe, 0x58A, 0x3103);
    putU16(pe, 0x58C, 0x320A);
    putU16(pe, 0x58E, 0x3304);
    // Debug directory at RVA 0x21A0 / file 0x5A0 with one CodeView entry.
    putU32(pe, 0x5A0 + 12, 2); // IMAGE_DEBUG_TYPE_CODEVIEW
    putU32(pe, 0x5A0 + 16, 16); // SizeOfData
    putU32(pe, 0x5A0 + 24, 0x5C0); // PointerToRawData
    std::memcpy(pe.data() + 0x5C0, "RSDS1234567890AB", 16);

    std::memcpy(pe.data() + 0x600, "FSCERTTABLE0001", 16);
    return pe;
}

QByteArray makeElf64()
{
    QByteArray elf(0x2C0, '\0');
    elf[0] = '\x7F';
    elf[1] = 'E';
    elf[2] = 'L';
    elf[3] = 'F';
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little endian
    elf[6] = 1;
    putU16(elf, 16, 2); // ET_EXEC
    putU16(elf, 18, 62); // EM_X86_64
    putU32(elf, 20, 1);
    putU64(elf, 24, 0x401000);
    putU64(elf, 32, 0x80); // program header table at 0x80
    putU64(elf, 40, 0x200);
    putU16(elf, 52, 64);
    putU16(elf, 54, 56);
    putU16(elf, 56, 1);
    putU16(elf, 58, 64);
    putU16(elf, 60, 3);
    putU16(elf, 62, 2);
    // Program header 0: PT_LOAD R|X, file 0x100, vaddr 0x401000, 7 bytes.
    putU32(elf, 0x80 + 0, 1);
    putU32(elf, 0x80 + 4, 5);
    putU64(elf, 0x80 + 8, 0x100);
    putU64(elf, 0x80 + 16, 0x401000);
    putU64(elf, 0x80 + 24, 0x401000);
    putU64(elf, 0x80 + 32, 7);
    putU64(elf, 0x80 + 40, 7);
    putU64(elf, 0x80 + 48, 0x1000);
    const unsigned char code[] = {0x31, 0xC0, 0x48, 0x83, 0xC0, 0x01, 0xC3};
    std::memcpy(elf.data() + 0x100, code, sizeof(code));
    const QByteArray names("\0.text\0.shstrtab\0", 17);
    std::memcpy(elf.data() + 0x180, names.constData(), static_cast<size_t>(names.size()));
    // Section 1: .text
    putU32(elf, 0x240, 1);
    putU32(elf, 0x240 + 4, 1);
    putU64(elf, 0x240 + 8, 0x6);
    putU64(elf, 0x240 + 16, 0x401000);
    putU64(elf, 0x240 + 24, 0x100);
    putU64(elf, 0x240 + 32, sizeof(code));
    putU64(elf, 0x240 + 48, 16);
    // Section 2: .shstrtab
    putU32(elf, 0x280, 7);
    putU32(elf, 0x280 + 4, 3);
    putU64(elf, 0x280 + 24, 0x180);
    putU64(elf, 0x280 + 32, 17);
    putU64(elf, 0x280 + 48, 1);
    return elf;
}

QByteArray makeElf64WithRelocations()
{
    QByteArray elf = makeElf64();
    elf.resize(0x340);
    // Extend .shstrtab with ".rela.text" (offset 17) and update its size.
    std::memcpy(elf.data() + 0x180 + 17, ".rela.text", 11);
    putU64(elf, 0x280 + 32, 28);
    // Fourth section header: SHT_RELA at file offset 0x300, one RELATIVE relocation.
    putU16(elf, 60, 4);
    putU32(elf, 0x2C0 + 0, 17);
    putU32(elf, 0x2C0 + 4, 4);
    putU64(elf, 0x2C0 + 8, 0);
    putU64(elf, 0x2C0 + 16, 0);
    putU64(elf, 0x2C0 + 24, 0x300);
    putU64(elf, 0x2C0 + 32, 24);
    putU32(elf, 0x2C0 + 40, 0);
    putU32(elf, 0x2C0 + 44, 1);
    putU64(elf, 0x2C0 + 48, 8);
    putU64(elf, 0x2C0 + 56, 24);
    // Elf64_Rela entry 0 at 0x300: offset 0x401000, r_info = R_X86_64_RELATIVE (8), addend 0.
    putU64(elf, 0x300 + 0, 0x401000);
    putU64(elf, 0x300 + 8, 8);
    putU64(elf, 0x300 + 16, 0);
    return elf;
}

QByteArray makeTeImage()
{
    const unsigned char code[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B,
                                  0xD9, 0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3};
    QByteArray te(0x50 + qsizetype(sizeof(code)), '\0');
    te[0] = 'V';
    te[1] = 'Z';
    putU16(te, 2, 0x8664);
    te[4] = 1; // number of sections
    te[5] = 10; // EFI application
    putU16(te, 6, 0x1F0);
    putU32(te, 8, 0xE38); // adjusted entry point RVA
    putU32(te, 12, 0x1000); // BaseOfCode
    putU64(te, 16, 0x140000000ULL);
    // Data directories (BaseReloc, Debug) left zero.
    const qsizetype sec = 40;
    std::memcpy(te.data() + sec, ".text\0\0\0", 8);
    putU32(te, sec + 8, sizeof(code));
    putU32(te, sec + 12, 0x1000); // original VA; parser subtracts (StrippedSize - 40) = 0x1C8 -> 0xE38
    putU32(te, sec + 16, sizeof(code));
    putU32(te, sec + 20, 0x218); // original raw pointer; parser subtracts 0x1C8 -> 0x50
    putU32(te, sec + 36, 0x60000020);
    std::memcpy(te.data() + 0x50, code, sizeof(code));
    return te;
}

QByteArray makeDepex(const QList<QByteArray> &tokens)
{
    QByteArray out;
    for (const QByteArray &t : tokens)
        out.append(t);
    return out;
}

bool writeFile(const QString &path, const QByteArray &bytes)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;
    return f.write(bytes) == bytes.size();
}

} // namespace fs::test
