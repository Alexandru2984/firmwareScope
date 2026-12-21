#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "core/Cancellation.h"
#include "core/Hash.h"
#include "formats/EmbeddedFirmware.h"
#include "formats/EmbeddedInternal.h"
#include "formats/EmbeddedResearch.h"
#include "intelligence/SecurityAnalysis.h"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>

#include <zlib.h>

#include <algorithm>
#include <cstring>

using namespace fs;
using Catch::Matchers::ContainsSubstring;

namespace {

void putLe16(QByteArray &out, qsizetype off, quint16 v)
{
    out[off] = static_cast<char>(v & 0xFF);
    out[off + 1] = static_cast<char>((v >> 8) & 0xFF);
}

void putLe32(QByteArray &out, qsizetype off, quint32 v)
{
    for (int i = 0; i < 4; ++i)
        out[off + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void putLe64(QByteArray &out, qsizetype off, quint64 v)
{
    for (int i = 0; i < 8; ++i)
        out[off + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void appendLe32(QByteArray &out, quint32 v)
{
    const qsizetype pos = out.size();
    out.append(QByteArray(4, '\0'));
    putLe32(out, pos, v);
}

void appendLe16(QByteArray &out, quint16 v)
{
    const qsizetype pos = out.size();
    out.append(QByteArray(2, '\0'));
    putLe16(out, pos, v);
}

quint32 crcOf(const QByteArray &data)
{
    uLong crc = crc32(0L, Z_NULL, 0);
    qsizetype done = 0;
    while (done < data.size()) {
        const qsizetype take = std::min<qsizetype>(data.size() - done, 1 << 20);
        crc = crc32(crc, reinterpret_cast<const Bytef *>(data.constData() + done), static_cast<uInt>(take));
        done += take;
    }
    return static_cast<quint32>(crc & 0xFFFFFFFFu);
}

QByteArray gzipCompress(const QByteArray &input)
{
    z_stream zs{};
    REQUIRE(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    QByteArray out(static_cast<qsizetype>(deflateBound(&zs, static_cast<uLong>(input.size()))) + 32, '\0');
    zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(input.constData()));
    zs.avail_in = static_cast<uInt>(input.size());
    zs.next_out = reinterpret_cast<Bytef *>(out.data());
    zs.avail_out = static_cast<uInt>(out.size());
    REQUIRE(deflate(&zs, Z_FINISH) == Z_STREAM_END);
    out.resize(static_cast<qsizetype>(zs.total_out));
    deflateEnd(&zs);
    return out;
}

struct CpioEntry {
    QString name;
    quint32 mode = 0100644;
    QByteArray data;
};

QByteArray cpioHex(quint64 v)
{
    return QByteArray::number(v, 16).rightJustified(8, '0');
}

QByteArray makeCpio(const QVector<CpioEntry> &entries)
{
    QByteArray out;
    quint32 ino = 1;
    auto append = [&](const CpioEntry &e, quint32 inode) {
        const QByteArray name = e.name.toUtf8() + QByteArray(1, '\0');
        QByteArray h = QByteArrayLiteral("070701");
        h += cpioHex(inode);
        h += cpioHex(e.mode);
        h += cpioHex(0) + cpioHex(0) + cpioHex(1);
        h += cpioHex(1700000000);
        h += cpioHex(static_cast<quint32>(e.data.size()));
        h += cpioHex(0) + cpioHex(0) + cpioHex(0) + cpioHex(0);
        h += cpioHex(static_cast<quint32>(name.size()));
        h += cpioHex(0);
        out += h + name;
        while (out.size() % 4 != 0)
            out.append('\0');
        out += e.data;
        while (out.size() % 4 != 0)
            out.append('\0');
    };
    for (const CpioEntry &e : entries)
        append(e, ino++);
    append(CpioEntry{QStringLiteral("TRAILER!!!"), 0, {}}, 0);
    return out;
}

QByteArray sampleRamdiskCpio()
{
    QVector<CpioEntry> entries;
    entries.append({QStringLiteral("./etc"), 0040755, {}});
    entries.append({QStringLiteral("./etc/android.conf"), 0100644, QByteArrayLiteral("ro.boot=fixture\n")});
    entries.append({QStringLiteral("./init"), 0100755, QByteArrayLiteral("#!/bin/sh\necho boot\n")});
    return makeCpio(entries);
}

QByteArray makeAndroidBoot(const QByteArray &kernel, const QByteArray &ramdisk, int version,
                           quint32 pageSize, const QByteArray &cmdline = QByteArrayLiteral("console=ttyS0"),
                           const QByteArray &second = {}, const QByteArray &recoveryDtbo = {}, const QByteArray &dtb = {},
                           const QByteArray &signature = {}, quint32 osVersionRaw = 0)
{
    const quint32 headerLen = version == 0 ? 1632u : version == 1 ? 1648u
                                                 : version == 2   ? 1660u
                                                 : version == 3   ? 1580u
                                                                  : 1584u;
    const quint32 page = version <= 2 ? pageSize : 4096u;
    auto alignPage = [&](quint64 v) { return (v + page - 1) & ~quint64(page - 1); };
    QByteArray h(static_cast<qsizetype>(page), '\0');
    std::memcpy(h.data(), "ANDROID!", 8);
    if (version <= 2) {
        putLe32(h, 8, static_cast<quint32>(kernel.size()));
        putLe32(h, 12, 0x80008000u);
        putLe32(h, 16, static_cast<quint32>(ramdisk.size()));
        putLe32(h, 20, 0x81000000u);
        putLe32(h, 24, static_cast<quint32>(second.size()));
        putLe32(h, 28, 0x80F00000u);
        putLe32(h, 32, 0x80000100u);
        putLe32(h, 36, page);
        putLe32(h, 40, static_cast<quint32>(version));
        putLe32(h, 44, osVersionRaw);
        std::memcpy(h.data() + 48, "fixtureboot", 11);
        const QByteArray cmd = cmdline.left(511);
        std::memcpy(h.data() + 64, cmd.constData(), static_cast<size_t>(cmd.size()));
        for (int i = 0; i < 32; ++i)
            h[576 + i] = static_cast<char>(i + 1);
        if (version >= 1) {
            putLe32(h, 1632, static_cast<quint32>(recoveryDtbo.size()));
            putLe32(h, 1644, headerLen);
            if (version >= 2) {
                putLe32(h, 1648, static_cast<quint32>(dtb.size()));
                putLe64(h, 1652, 0x81F00000ULL);
            }
        }
    } else {
        putLe32(h, 8, static_cast<quint32>(kernel.size()));
        putLe32(h, 12, static_cast<quint32>(ramdisk.size()));
        putLe32(h, 16, osVersionRaw);
        putLe32(h, 20, headerLen);
        putLe32(h, 40, static_cast<quint32>(version));
        const QByteArray cmd = cmdline.left(1535);
        std::memcpy(h.data() + 44, cmd.constData(), static_cast<size_t>(cmd.size()));
        if (version == 4)
            putLe32(h, 1580, static_cast<quint32>(signature.size()));
    }
    quint64 relKernel = page;
    quint64 relRamdisk = alignPage(relKernel + static_cast<quint64>(kernel.size()));
    quint64 relSecond = 0, relRecovery = 0, relDtb = 0, relSignature = 0, cursor = 0;
    if (version <= 2) {
        relSecond = alignPage(relRamdisk + static_cast<quint64>(ramdisk.size()));
        quint64 afterSecond = relSecond + static_cast<quint64>(second.size());
        if (version >= 1 && !recoveryDtbo.isEmpty()) {
            relRecovery = alignPage(afterSecond);
            putLe64(h, 1636, relRecovery);
            afterSecond = relRecovery + static_cast<quint64>(recoveryDtbo.size());
        }
        cursor = afterSecond;
        if (version >= 2 && !dtb.isEmpty()) {
            relDtb = alignPage(cursor);
            cursor = relDtb + static_cast<quint64>(dtb.size());
        }
    } else {
        cursor = relRamdisk + static_cast<quint64>(ramdisk.size());
        if (version == 4 && !signature.isEmpty()) {
            relSignature = alignPage(cursor);
            cursor = relSignature + static_cast<quint64>(signature.size());
        }
    }
    const quint64 total = alignPage(cursor);
    QByteArray out(static_cast<qsizetype>(total), '\0');
    out.replace(0, h.size(), h);
    auto place = [&](quint64 rel, const QByteArray &bytes) {
        if (bytes.isEmpty())
            return;
        std::memcpy(out.data() + rel, bytes.constData(), static_cast<size_t>(bytes.size()));
    };
    place(relKernel, kernel);
    place(relRamdisk, ramdisk);
    place(relSecond, second);
    place(relRecovery, recoveryDtbo);
    place(relDtb, dtb);
    place(relSignature, signature);
    return out;
}

struct SparseChunkSpec {
    quint32 type = 0xCAC1u;
    quint32 blocks = 0;
    QByteArray raw;
    quint32 fill = 0;
    quint32 crc = 0;
};

QByteArray makeSparse(quint32 blockSize, quint32 totalBlocks, const QVector<SparseChunkSpec> &chunks,
                      quint32 headerChecksum = 0)
{
    QByteArray out;
    out.append("", 0);
    QByteArray h(28, '\0');
    putLe32(h, 0, 0xED26FF3Au);
    putLe16(h, 4, 1);
    putLe16(h, 6, 0);
    putLe16(h, 8, 28);
    putLe16(h, 10, 12);
    putLe32(h, 12, blockSize);
    putLe32(h, 16, totalBlocks);
    putLe32(h, 20, static_cast<quint32>(chunks.size()));
    putLe32(h, 24, headerChecksum);
    out += h;
    for (const SparseChunkSpec &c : chunks) {
        appendLe16(out, static_cast<quint16>(c.type));
        appendLe16(out, 0);
        appendLe32(out, c.blocks);
        if (c.type == 0xCAC1u) {
            appendLe32(out, 12u + static_cast<quint32>(c.raw.size()));
            out += c.raw;
        } else if (c.type == 0xCAC2u) {
            appendLe32(out, 16);
            appendLe32(out, c.fill);
        } else if (c.type == 0xCAC3u) {
            appendLe32(out, 12);
        } else if (c.type == 0xCAC4u) {
            appendLe32(out, 16);
            appendLe32(out, c.crc);
        } else {
            appendLe32(out, 12);
        }
    }
    return out;
}

QByteArray sampleSparseImage(quint32 blockSize = 512)
{
    QByteArray cpio = sampleRamdiskCpio();
    const qsizetype rawBlocks = (cpio.size() + blockSize - 1) / blockSize;
    cpio.resize(static_cast<qsizetype>(rawBlocks * blockSize), '\0');
    const quint32 fillBlocks = 2;
    QByteArray expected = cpio;
    QByteArray fillChunk(static_cast<qsizetype>(fillBlocks * blockSize), '\0');
    const char fillBytes[4] = {0x44, 0x33, 0x22, 0x11};
    for (qsizetype i = 0; i < fillChunk.size(); ++i)
        fillChunk[i] = fillBytes[i % 4];
    expected += fillChunk;
    QVector<SparseChunkSpec> chunks;
    chunks.append({0xCAC1u, static_cast<quint32>(rawBlocks), cpio, 0, 0});
    chunks.append({0xCAC2u, fillBlocks, {}, 0x11223344u, 0});
    chunks.append({0xCAC4u, 0, {}, 0, crcOf(expected)});
    return makeSparse(blockSize, static_cast<quint32>(rawBlocks + fillBlocks), chunks, crcOf(expected));
}

const EmbeddedNode *findNodePathEnding(const EmbeddedImageResult &r, const QString &suffix)
{
    for (const EmbeddedNode &n : r.nodes) {
        if (n.path.endsWith(suffix) || n.name == suffix)
            return &n;
    }
    return nullptr;
}

} // namespace

TEST_CASE("Android boot image parser validates v0-v4 layout, components and hashes", "[embedded][android-boot]")
{
    const QByteArray kernel = QByteArrayLiteral("KERNEL") + QByteArray(2048, 'K') + QByteArrayLiteral("Linux version 6.1.0-fixture");
    const QByteArray cpio = sampleRamdiskCpio();
    const QByteArray ramdisk = gzipCompress(cpio);
    const quint32 osRaw = (14u << 25) | (0u << 18) | (0u << 11) | (26u << 4) | 12u;
    const QByteArray img = makeAndroidBoot(kernel, ramdisk, 0, 4096, QByteArrayLiteral("console=ttyS0 androidboot.selinux=permissive"), {}, {}, {}, {}, osRaw);

    const AndroidBootInfo info = parseAndroidBootImage(VectorByteSource(img), 0, static_cast<uint64_t>(img.size()));
    INFO(info.error.toStdString());
    REQUIRE(info.ok);
    REQUIRE(info.layoutValid);
    REQUIRE(info.headerVersion == 0);
    REQUIRE(info.pageSize == 4096);
    REQUIRE(info.headerSize == 1632);
    REQUIRE(info.pageSizeValid);
    REQUIRE_FALSE(info.truncated);
    REQUIRE(info.name == QStringLiteral("fixtureboot"));
    REQUIRE_THAT(info.cmdline.toStdString(), ContainsSubstring("androidboot.selinux=permissive"));
    REQUIRE(info.osVersion == QStringLiteral("14.0.0"));
    REQUIRE(info.securityPatchLevel == QStringLiteral("2026-12"));
    REQUIRE(info.storedIdHex.size() == 64);
    REQUIRE(info.components.size() == 2);
    REQUIRE(info.components[0].key == QStringLiteral("kernel"));
    REQUIRE(info.components[0].offset == 4096);
    REQUIRE(info.components[0].inBounds);
    REQUIRE(info.components[0].sha256.size() == 64);
    REQUIRE(info.components[1].key == QStringLiteral("ramdisk"));
    REQUIRE(info.components[1].offset == 8192);

    const QJsonObject json = androidBootInfoToJson(info);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.android-boot.v1"));
    REQUIRE(json.value(QStringLiteral("components")).toArray().size() == 2);
    REQUIRE(json.value(QStringLiteral("limitations")).toString().contains(QStringLiteral("static declarations"), Qt::CaseInsensitive));

    // v1/v2 components: second stage, recovery DTBO and DTB offsets/layout.
    const QByteArray dtbo = QByteArrayLiteral("DTBO-FIXTURE");
    const QByteArray dtb = QByteArrayLiteral("DTB-FIXTURE");
    const QByteArray v2 = makeAndroidBoot(kernel, ramdisk, 2, 2048, QByteArrayLiteral("androidboot.vbmeta.disabled=1"), {}, dtbo, dtb);
    const AndroidBootInfo info2 = parseAndroidBootImage(VectorByteSource(v2), 0, static_cast<uint64_t>(v2.size()));
    REQUIRE(info2.ok);
    REQUIRE(info2.headerVersion == 2);
    REQUIRE(info2.headerSize == 1660);
    REQUIRE(info2.pageSize == 2048);
    REQUIRE(info2.components.size() == 4);
    REQUIRE(info2.components[2].key == QStringLiteral("recovery_dtbo"));
    REQUIRE(info2.components[3].key == QStringLiteral("dtb"));
    REQUIRE(info2.recoveryDtboDeclaredOffset != 0);
    REQUIRE(info2.components[3].offset % 2048 == 0);

    // v3/v4 headers lack second/dtbo/dtb and v4 adds an explicit signature component.
    const QByteArray sig(64, 'S');
    const QByteArray v4 = makeAndroidBoot(kernel, ramdisk, 4, 4096, QByteArrayLiteral("ro.debuggable=1"), {}, {}, {}, sig);
    const AndroidBootInfo info4 = parseAndroidBootImage(VectorByteSource(v4), 0, static_cast<uint64_t>(v4.size()));
    REQUIRE(info4.ok);
    REQUIRE(info4.headerVersion == 4);
    REQUIRE(info4.headerSize == 1584);
    REQUIRE(info4.components.size() == 3);
    REQUIRE(info4.components[2].key == QStringLiteral("signature"));
    REQUIRE(info4.signatureSize == 64);

    // Truncated boot image retains valid header metadata and marks components out of bounds.
    QByteArray truncated = img.left(/* kernel page + partial ramdisk */ 8192 + 8);
    const AndroidBootInfo tr = parseAndroidBootImage(VectorByteSource(truncated), 0, static_cast<uint64_t>(truncated.size()));
    REQUIRE(tr.ok);
    REQUIRE(tr.truncated);
    REQUIRE_FALSE(tr.components[1].inBounds);
    REQUIRE(tr.warnings.join(QLatin1Char(' ')).contains(QStringLiteral("truncated")));

    // Invalid page size, unsupported header version and short header are rejected.
    QByteArray badPage = img;
    putLe32(badPage, 36, 1234);
    const AndroidBootInfo badPageInfo = parseAndroidBootImage(VectorByteSource(badPage), 0, static_cast<uint64_t>(badPage.size()));
    REQUIRE_FALSE(badPageInfo.ok);
    REQUIRE(badPageInfo.error.contains(QStringLiteral("page_size")));
    QByteArray badVersion = img;
    putLe32(badVersion, 40, 99);
    REQUIRE_FALSE(parseAndroidBootImage(VectorByteSource(badVersion), 0, static_cast<uint64_t>(badVersion.size())).ok);
    QByteArray shortHeader(32, '\0');
    std::memcpy(shortHeader.data(), "ANDROID!", 8);
    REQUIRE_FALSE(parseAndroidBootImage(VectorByteSource(shortHeader), 0, static_cast<uint64_t>(shortHeader.size())).ok);
}

TEST_CASE("Android boot images are detected, recursively parsed and included in embedded research", "[embedded][android-boot]")
{
    const QByteArray kernel = QByteArrayLiteral("KERNEL") + QByteArrayLiteral("Linux version 6.1.0-fixture");
    const QByteArray ramdisk = gzipCompress(sampleRamdiskCpio());
    const QByteArray img = makeAndroidBoot(kernel, ramdisk, 0, 4096,
                                           QByteArrayLiteral("console=ttyS0 androidboot.selinux=permissive"));
    auto src = std::make_shared<VectorByteSource>(img);
    const FormatProbeResult probe = probeEmbeddedFormats(*src);
    REQUIRE(probe.primary.id == QStringLiteral("container.android-boot"));
    REQUIRE(probe.primary.confidence == Confidence::Confirmed);
    REQUIRE(probe.primary.details.value(QStringLiteral("headerVersion")).toInt() == 0);
    REQUIRE(probe.primary.details.value(QStringLiteral("cmdline")).toString().contains(QStringLiteral("androidboot.selinux=permissive")));

    const EmbeddedImageResult embedded = analyzeEmbeddedImage(src);
    INFO(embedded.summary.toStdString());
    REQUIRE(embedded.ok);
    REQUIRE(embedded.formatKey == QStringLiteral("container.android-boot"));
    REQUIRE(embedded.formatCounts.value(QStringLiteral("container.android-boot")) >= 1);
    const EmbeddedNode *ramdiskNode = nullptr;
    for (const EmbeddedNode &n : embedded.nodes) {
        if (n.formatId == QStringLiteral("container.android-boot-ramdisk") || n.path == QStringLiteral("ramdisk")) {
            ramdiskNode = &n;
            break;
        }
    }
    REQUIRE(ramdiskNode != nullptr);
    const EmbeddedNode *conf = findNodePathEnding(embedded, QStringLiteral("android.conf"));
    REQUIRE(conf != nullptr);
    const EmbeddedNode *initNode = findNodePathEnding(embedded, QStringLiteral("init"));
    REQUIRE(initNode != nullptr);
    REQUIRE((initNode->executable || initNode->mode == 0100755));
    const EmbeddedNode *root = nullptr;
    for (const EmbeddedNode &n : embedded.nodes) {
        if (n.formatId == QStringLiteral("container.android-boot") && n.attributes.contains(QStringLiteral("cmdline"))) {
            root = &n;
            break;
        }
    }
    REQUIRE(root != nullptr);
    REQUIRE(root->attributes.value(QStringLiteral("cmdline")).toString().contains(QStringLiteral("selinux=permissive")));
    REQUIRE(embedded.formatKey != QStringLiteral("container.raw"));

    // Magic-only and malformed inputs are not accepted as Android boot images.
    QByteArray magicOnly(64, '\0');
    std::memcpy(magicOnly.data(), "ANDROID!", 8);
    const EmbeddedImageResult rawMagic = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(magicOnly));
    REQUIRE(rawMagic.formatKey == QStringLiteral("container.raw"));
    REQUIRE(rawMagic.warnings.join(QLatin1Char(' ')).contains(QStringLiteral("rejected by structural validation")));

    EmbeddedResearchOptions ropts;
    ropts.probe = EmbeddedProbeOptions{};
    const EmbeddedResearchResult research = analyzeEmbeddedResearch(src, ropts);
    REQUIRE(research.ok);
    REQUIRE(research.androidBootImages.size() == 1);
    REQUIRE(research.androidBootImages.front().components.size() == 2);
    REQUIRE(research.androidBootImages.front().cmdline.contains(QStringLiteral("selinux=permissive")));
    bool sawBootRange = false;
    for (const AddressRangeRecord &r : research.addressRanges) {
        if (r.kind == QStringLiteral("android-boot-component"))
            sawBootRange = true;
    }
    REQUIRE(sawBootRange);
    bool sawBootComponent = false;
    for (const BootComponent &c : research.bootComponents) {
        if (c.id.startsWith(QStringLiteral("androidboot:")))
            sawBootComponent = true;
    }
    REQUIRE(sawBootComponent);
    const QJsonObject researchJson = embeddedResearchToJson(research);
    REQUIRE(researchJson.value(QStringLiteral("androidBootImages")).toArray().size() == 1);
    REQUIRE(researchJson.value(QStringLiteral("supportMatrix")).toObject().value(QStringLiteral("formats")).toArray().size() >= 2);
    bool sawSupport = false;
    for (const QJsonValue &v : researchJson.value(QStringLiteral("supportMatrix")).toObject().value(QStringLiteral("formats")).toArray()) {
        if (v.toObject().value(QStringLiteral("formatKey")).toString() == QStringLiteral("container.android-boot"))
            sawSupport = true;
    }
    REQUIRE(sawSupport);
}

TEST_CASE("Android sparse image validates chunks, checksums, bounds and bounded expansion", "[embedded][android-sparse]")
{
    const QByteArray sparse = sampleSparseImage(512);
    auto src = std::make_shared<VectorByteSource>(sparse);
    const FormatProbeResult probe = probeEmbeddedFormats(*src);
    REQUIRE(probe.primary.id == QStringLiteral("container.android-sparse"));
    REQUIRE(probe.primary.confidence == Confidence::Confirmed);
    REQUIRE(probe.primary.details.value(QStringLiteral("blockSize")).toInt() == 512);
    REQUIRE(probe.primary.details.value(QStringLiteral("totalChunks")).toInt() == 3);

    const AndroidSparseInfo info = parseAndroidSparseImage(*src, 0, static_cast<uint64_t>(sparse.size()));
    INFO(info.error.toStdString());
    REQUIRE(info.ok);
    REQUIRE(info.layoutValid);
    REQUIRE_FALSE(info.truncated);
    REQUIRE(info.chunks.size() == 3);
    REQUIRE(info.chunkTypeCounts.value(QStringLiteral("raw")) == 1);
    REQUIRE(info.chunkTypeCounts.value(QStringLiteral("fill")) == 1);
    REQUIRE(info.chunkTypeCounts.value(QStringLiteral("crc32")) == 1);
    REQUIRE(info.expandedSize == info.totalBlocks * 512ULL);
    const QJsonObject json = androidSparseInfoToJson(info);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.android-sparse.v1"));
    REQUIRE(json.value(QStringLiteral("chunks")).toArray().size() == 3);

    QByteArray expanded;
    QString err;
    AndroidSparseInfo expandedInfo;
    REQUIRE(expandAndroidSparseImage(*src, 0, static_cast<uint64_t>(sparse.size()), 4 * 1024 * 1024, 512.0, expanded, {}, &err, &expandedInfo));
    REQUIRE(err.isEmpty());
    REQUIRE(expanded.size() == static_cast<qsizetype>(info.expandedSize));
    REQUIRE(expandedInfo.imageChecksumChecked);
    REQUIRE(expandedInfo.imageChecksumValid);
    REQUIRE(expandedInfo.chunkCrcChecked);
    REQUIRE(expandedInfo.chunkCrcValid);
    REQUIRE(expanded.startsWith("070701"));

    // Expansion bounds: output byte cap and ratio cap both fail safely without unbounded memory.
    QByteArray refused;
    QString errOut;
    REQUIRE_FALSE(expandAndroidSparseImage(*src, 0, static_cast<uint64_t>(sparse.size()), 128, 512.0, refused, {}, &errOut));
    REQUIRE_FALSE(errOut.isEmpty());
    errOut.clear();
    REQUIRE_FALSE(expandAndroidSparseImage(*src, 0, static_cast<uint64_t>(sparse.size()), 4 * 1024 * 1024, 0.01, refused, {}, &errOut));
    REQUIRE(errOut.contains(QStringLiteral("ratio")));

    // Corrupt header/checksum CRC chunk fails expansion explicitly.
    QByteArray badChunkCrc = sparse;
    badChunkCrc[badChunkCrc.size() - 1] = static_cast<char>(badChunkCrc.at(badChunkCrc.size() - 1) ^ 0x7F);
    REQUIRE_FALSE(expandAndroidSparseImage(VectorByteSource(badChunkCrc), 0, static_cast<uint64_t>(badChunkCrc.size()), 4 * 1024 * 1024, 512.0, refused, {}, &errOut));
    REQUIRE(errOut.contains(QStringLiteral("CRC32")));

    // Structural corruptions: unsupported chunk type, raw payload mismatch, total_blocks mismatch.
    QVector<SparseChunkSpec> chunks;
    chunks.append({0xCAC1u, 1, QByteArray(512, '\0'), 0, 0});
    QByteArray badType = makeSparse(512, 1, chunks);
    putLe16(badType, 28, 0xCAC9u);
    const AndroidSparseInfo badTypeInfo = parseAndroidSparseImage(VectorByteSource(badType), 0, static_cast<uint64_t>(badType.size()));
    REQUIRE_FALSE(badTypeInfo.ok);
    REQUIRE(badTypeInfo.error.contains(QStringLiteral("unsupported type")));

    QVector<SparseChunkSpec> badRawChunks;
    badRawChunks.append({0xCAC1u, 1, QByteArray(256, '\0'), 0, 0});
    const QByteArray badRaw = makeSparse(512, 1, badRawChunks);
    const AndroidSparseInfo badRawInfo = parseAndroidSparseImage(VectorByteSource(badRaw), 0, static_cast<uint64_t>(badRaw.size()));
    REQUIRE_FALSE(badRawInfo.ok);
    REQUIRE(badRawInfo.error.contains(QStringLiteral("RAW")));

    QVector<SparseChunkSpec> badBlocksChunks;
    badBlocksChunks.append({0xCAC2u, 1, {}, 0, 0});
    const QByteArray badBlocks = makeSparse(512, 2, badBlocksChunks);
    const AndroidSparseInfo badBlocksInfo = parseAndroidSparseImage(VectorByteSource(badBlocks), 0, static_cast<uint64_t>(badBlocks.size()));
    REQUIRE_FALSE(badBlocksInfo.ok);
    REQUIRE(badBlocksInfo.error.contains(QStringLiteral("output blocks")));

    const QByteArray truncated = sparse.left(sparse.size() - 8);
    const AndroidSparseInfo truncInfo = parseAndroidSparseImage(VectorByteSource(truncated), 0, static_cast<uint64_t>(truncated.size()));
    REQUIRE(truncInfo.ok);
    REQUIRE(truncInfo.truncated);
    REQUIRE_FALSE(expandAndroidSparseImage(VectorByteSource(truncated), 0, static_cast<uint64_t>(truncated.size()), 4096, 512.0, refused, {}, &errOut));

    QByteArray magicOnly(64, '\0');
    putLe32(magicOnly, 0, 0xED26FF3Au);
    const EmbeddedImageResult rawMagic = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(magicOnly));
    REQUIRE(rawMagic.formatKey == QStringLiteral("container.raw"));
}

TEST_CASE("Android sparse images expand into recursively parsed embedded filesystems", "[embedded][android-sparse]")
{
    const QByteArray sparse = sampleSparseImage(512);
    const EmbeddedImageResult embedded = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(sparse));
    INFO(embedded.summary.toStdString());
    REQUIRE(embedded.ok);
    REQUIRE(embedded.formatKey == QStringLiteral("container.android-sparse"));
    REQUIRE(embedded.bytesDecompressed == static_cast<uint64_t>(parseAndroidSparseImage(VectorByteSource(sparse), 0, static_cast<uint64_t>(sparse.size())).expandedSize));
    const EmbeddedNode *conf = findNodePathEnding(embedded, QStringLiteral("android.conf"));
    REQUIRE(conf != nullptr);
    const EmbeddedNode *root = nullptr;
    for (const EmbeddedNode &n : embedded.nodes) {
        if (n.formatId == QStringLiteral("container.android-sparse") && n.attributes.contains(QStringLiteral("decoded"))) {
            root = &n;
            break;
        }
    }
    REQUIRE(root != nullptr);
    REQUIRE(root->attributes.value(QStringLiteral("decoded")).toBool());
    REQUIRE(root->attributes.value(QStringLiteral("imageChecksumChecked")).toBool());
    REQUIRE(root->attributes.value(QStringLiteral("imageChecksumValid")).toBool());
    REQUIRE(root->attributes.value(QStringLiteral("chunkCrcChecked")).toBool());

    const EmbeddedResearchResult research = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(sparse));
    REQUIRE(research.ok);
    REQUIRE(research.androidSparseImages.size() == 1);
    REQUIRE(research.androidSparseImages.front().totalChunks == 3);
    bool sawSparseRange = false;
    for (const AddressRangeRecord &r : research.addressRanges) {
        if (r.kind == QStringLiteral("android-sparse-chunk") && r.space == QStringLiteral("expanded-sparse-image"))
            sawSparseRange = true;
    }
    REQUIRE(sawSparseRange);
    REQUIRE(embeddedResearchToJson(research).value(QStringLiteral("androidSparseImages")).toArray().size() == 1);

    // Expansion ratio bomb (large fill chunk) is refused explicitly during embedded parsing.
    QVector<SparseChunkSpec> huge;
    huge.append({0xCAC2u, 1024, {}, 0, 0});
    const QByteArray bomb = makeSparse(4096, 1024, huge);
    const EmbeddedImageResult bombResult = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(bomb));
    REQUIRE(bombResult.ok);
    REQUIRE(bombResult.truncated);
    REQUIRE(bombResult.warnings.join(QLatin1Char(' ')).contains(QStringLiteral("not expanded"), Qt::CaseInsensitive));
}

TEST_CASE("Android boot command-line security rules are evidence-backed and non-claiming", "[embedded][android-boot][security]")
{
    const QByteArray kernel = QByteArrayLiteral("KERNEL") + QByteArrayLiteral("Linux version 6.1.0-fixture");
    const QByteArray ramdisk = gzipCompress(sampleRamdiskCpio());
    const QByteArray cmdline = QByteArrayLiteral("console=ttyS0 androidboot.selinux=permissive androidboot.veritymode=disabled androidboot.vbmeta.disabled=1 ro.debuggable=1 ro.secure=0 ro.adb.secure=0");
    const QByteArray img = makeAndroidBoot(kernel, ramdisk, 0, 4096, cmdline);
    const EmbeddedImageResult embedded = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
    REQUIRE(embedded.ok);
    const EmbeddedAnalysisResult analysis = analyzeEmbeddedLinux(embedded, EmbeddedLimits{});
    SecurityAuditInput input;
    input.imageName = QStringLiteral("android-boot-fixture.img");
    input.imageSha256 = QString(64, QLatin1Char('a'));
    input.embedded = &embedded;
    input.embeddedAnalysis = &analysis;
    SecurityAuditOptions options;
    const SecurityAuditResult audit = runFirmwareSecurityAudit(input, options, SecurityRulePack{}, CancellationToken{});
    REQUIRE(audit.ok);
    REQUIRE(audit.rulesetVersion.contains(QStringLiteral("builtin-1.6.0-v3")));
    QStringList ruleIds;
    for (const FirmwareFinding &f : audit.findings) {
        if (f.ruleId.startsWith(QStringLiteral("FSI-BOOT-")))
            ruleIds.append(f.ruleId);
    }
    REQUIRE(ruleIds.contains(QStringLiteral("FSI-BOOT-001")));
    REQUIRE(ruleIds.contains(QStringLiteral("FSI-BOOT-002")));
    REQUIRE(ruleIds.contains(QStringLiteral("FSI-BOOT-003")));
    for (const FirmwareFinding &f : audit.findings) {
        if (!f.ruleId.startsWith(QStringLiteral("FSI-BOOT-")))
            continue;
        REQUIRE(f.confidence == QStringLiteral("confirmed"));
        REQUIRE(f.category == QStringLiteral("boot_configuration"));
        REQUIRE_FALSE(f.limitations.isEmpty());
        REQUIRE(f.explanation.contains(QStringLiteral("Android boot image")));
        REQUIRE_FALSE(f.evidence.isEmpty());
        REQUIRE(f.evidence.front().kind == QStringLiteral("android_boot_cmdline"));
        REQUIRE(f.evidence.front().confidence == QStringLiteral("confirmed"));
        REQUIRE(f.evidence.front().path == QStringLiteral("android-boot"));
    }

    // Clean cmdline produces no boot-configuration findings; disabling a rule removes only that rule.
    const QByteArray clean = makeAndroidBoot(kernel, ramdisk, 0, 4096, QByteArrayLiteral("console=ttyS0 androidboot.selinux=enforcing"));
    const EmbeddedImageResult cleanEmbedded = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(clean));
    REQUIRE(cleanEmbedded.ok);
    SecurityAuditInput cleanInput = input;
    cleanInput.embedded = &cleanEmbedded;
    const SecurityAuditResult cleanAudit = runFirmwareSecurityAudit(cleanInput, options, SecurityRulePack{}, CancellationToken{});
    REQUIRE(cleanAudit.ok);
    for (const FirmwareFinding &f : cleanAudit.findings)
        REQUIRE_FALSE(f.ruleId.startsWith(QStringLiteral("FSI-BOOT-")));

    SecurityAuditOptions disabled;
    disabled.disabledRules = QStringList{QStringLiteral("FSI-BOOT-001"), QStringLiteral("FSI-BOOT-002"), QStringLiteral("FSI-BOOT-003")};
    const SecurityAuditResult disabledAudit = runFirmwareSecurityAudit(input, disabled, SecurityRulePack{}, CancellationToken{});
    REQUIRE(disabledAudit.ok);
    for (const FirmwareFinding &f : disabledAudit.findings)
        REQUIRE_FALSE(f.ruleId.startsWith(QStringLiteral("FSI-BOOT-")));
}
