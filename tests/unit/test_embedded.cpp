#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "comparison/ExecutableCompare.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "formats/EmbeddedFirmware.h"
#include "formats/EmbeddedInternal.h"
#include "formats/EmbeddedResearch.h"
#include "security/SecurityInventory.h"

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <lzma.h>
#include <zlib.h>
#include <zstd.h>

#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using Catch::Matchers::ContainsSubstring;

namespace {

QString fixturePath(const QString &name)
{
    return QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/") + name;
}

QByteArray readAll(const QString &path)
{
    QFile f(path);
    REQUIRE(f.open(QIODevice::ReadOnly));
    return f.readAll();
}

void putBe32(QByteArray &out, qsizetype offset, quint32 v)
{
    out[offset] = static_cast<char>((v >> 24) & 0xFF);
    out[offset + 1] = static_cast<char>((v >> 16) & 0xFF);
    out[offset + 2] = static_cast<char>((v >> 8) & 0xFF);
    out[offset + 3] = static_cast<char>(v & 0xFF);
}

void appendBe32(QByteArray &out, quint32 v)
{
    const qsizetype pos = out.size();
    out.append(QByteArray(4, '\0'));
    putBe32(out, pos, v);
}

void putLe32(QByteArray &out, qsizetype offset, quint32 v)
{
    for (int i = 0; i < 4; ++i)
        out[offset + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void putLe16(QByteArray &out, qsizetype offset, quint16 v)
{
    out[offset] = static_cast<char>(v & 0xFF);
    out[offset + 1] = static_cast<char>((v >> 8) & 0xFF);
}

void putLe64(QByteArray &out, qsizetype offset, quint64 v)
{
    for (int i = 0; i < 8; ++i)
        out[offset + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void appendLe32(QByteArray &out, quint32 v)
{
    for (int i = 0; i < 4; ++i)
        out.append(static_cast<char>((v >> (8 * i)) & 0xFF));
}

quint32 crcOf(const QByteArray &data)
{
    return static_cast<quint32>(::crc32(0L, reinterpret_cast<const Bytef *>(data.constData()), static_cast<uInt>(data.size())));
}

// UBI/UBIFS use the kernel CRC-32 convention: initial value 0xffffffff and no final inversion.
quint32 rawCrcOf(const QByteArray &data)
{
    return crcOf(data) ^ 0xFFFFFFFFu;
}

qsizetype align4(qsizetype v)
{
    return (v + 3) & ~qsizetype(3);
}

struct CpioEntry {
    QString name;
    quint32 mode = 0100644;
    QByteArray data;
    quint32 ino = 1;
    quint32 nlink = 1;
    quint32 uid = 0;
    quint32 gid = 0;
    quint32 mtime = 1700000000;
};

QByteArray cpioHex(quint64 v)
{
    return QByteArray::number(v, 16).rightJustified(8, '0');
}

QByteArray makeCpio(const QVector<CpioEntry> &entries, bool crcFormat, const QVector<CpioEntry> &extraAfterTrailer = {})
{
    QByteArray out;
    auto appendRecord = [&](const CpioEntry &e) {
        const QByteArray name = e.name.toUtf8() + QByteArray(1, '\0');
        const quint32 namesize = static_cast<quint32>(name.size());
        quint32 check = 0;
        if (crcFormat) {
            for (char c : e.data)
                check = (check + static_cast<quint8>(c)) & 0xFFFFFFFFu;
        }
        QByteArray h;
        h += crcFormat ? QByteArrayLiteral("070702") : QByteArrayLiteral("070701");
        h += cpioHex(e.ino);
        h += cpioHex(e.mode);
        h += cpioHex(e.uid);
        h += cpioHex(e.gid);
        h += cpioHex(e.nlink);
        h += cpioHex(e.mtime);
        h += cpioHex(static_cast<quint32>(e.data.size()));
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(namesize);
        h += cpioHex(check);
        out += h;
        out += name;
        while (out.size() % 4 != 0)
            out.append('\0');
        out += e.data;
        while (out.size() % 4 != 0)
            out.append('\0');
    };
    for (const CpioEntry &e : entries)
        appendRecord(e);
    CpioEntry trailer;
    trailer.name = QStringLiteral("TRAILER!!!");
    trailer.mode = 0;
    trailer.ino = 0;
    trailer.nlink = 1;
    trailer.mtime = 0;
    appendRecord(trailer);
    for (const CpioEntry &e : extraAfterTrailer)
        appendRecord(e);
    return out;
}

QVector<CpioEntry> sampleCpioEntries()
{
    QVector<CpioEntry> e;
    e.append({QStringLiteral("./etc"), 0040755, {}, 2, 2});
    e.append({QStringLiteral("./etc/init.d"), 0040755, {}, 3, 2});
    e.append({QStringLiteral("./etc/init.d/rcS"), 0100755, QByteArrayLiteral("#!/bin/sh\necho boot\n"), 4, 1});
    CpioEntry cfg{QStringLiteral("./etc/config"), 0100644,
                  QByteArrayLiteral("daemon=/usr/sbin/missing-service\nscript=/etc/init.d/rcS\nlisten=192.168.1.1\n"), 5, 1};
    e.append(cfg);
    e.append({QStringLiteral("./etc/os-release"), 0100644,
              QByteArrayLiteral("PRETTY_NAME=\"Fixture Linux 1.2\"\nVERSION_ID=\"1.2\"\n"), 6, 1});
    e.append({QStringLiteral("./www/index.html"), 0100644, QByteArrayLiteral("<html>test</html>\n"), 7, 1});
    e.append({QStringLiteral("./init"), 0120777, QByteArrayLiteral("/etc/init.d/rcS"), 8, 1});
    e.append({QStringLiteral("./devnull"), 020666, {}, 9, 1});
    e.append({QStringLiteral("./a.txt"), 0100644, QByteArrayLiteral("hardlinked-content"), 10, 2});
    e.append({QStringLiteral("./b.txt"), 0100644, {}, 10, 2});
    return e;
}

QByteArray makeTrx(const QByteArray &part0, const QByteArray &part1 = {})
{
    const quint32 headerSize = 32;
    const quint32 off0 = headerSize;
    const quint32 off1 = part1.isEmpty() ? 0 : headerSize + static_cast<quint32>(part0.size());
    const quint32 total = headerSize + static_cast<quint32>(part0.size() + part1.size());
    QByteArray out(total, '\0');
    std::memcpy(out.data(), "HDR0", 4);
    putLe32(out, 4, total);
    putLe32(out, 12, 0x00010000u);
    putLe32(out, 16, off0);
    putLe32(out, 20, off1);
    putLe32(out, 24, 0);
    putLe32(out, 28, 1);
    std::memcpy(out.data() + headerSize, part0.constData(), static_cast<size_t>(part0.size()));
    if (!part1.isEmpty())
        std::memcpy(out.data() + headerSize + part0.size(), part1.constData(), static_cast<size_t>(part1.size()));
    const QByteArray body = out.mid(12);
    putLe32(out, 8, crcOf(body));
    return out;
}

QByteArray makeUImage(const QByteArray &payload, quint8 type, quint8 comp, const QByteArray &name, bool corruptPayloadCrc = false)
{
    QByteArray h(64, '\0');
    putBe32(h, 0, 0x27051956u);
    putBe32(h, 8, 1700000000u);
    putBe32(h, 12, static_cast<quint32>(payload.size()));
    putBe32(h, 16, 0x80008000u);
    putBe32(h, 20, 0x80008000u);
    putBe32(h, 24, corruptPayloadCrc ? (crcOf(payload) ^ 0x12345678u) : crcOf(payload));
    h[28] = 5;
    h[29] = 2;
    h[30] = static_cast<char>(type);
    h[31] = static_cast<char>(comp);
    for (int i = 0; i < std::min<qsizetype>(name.size(), 31); ++i)
        h[32 + i] = name[i];
    QByteArray zeroed = h;
    putBe32(zeroed, 4, 0);
    putBe32(h, 4, crcOf(zeroed));
    return h + payload;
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

QByteArray xzCompress(const QByteArray &input)
{
    const size_t bound = lzma_stream_buffer_bound(static_cast<size_t>(input.size()));
    QByteArray out(static_cast<qsizetype>(bound), '\0');
    size_t pos = 0;
    const lzma_ret rc = lzma_easy_buffer_encode(6, LZMA_CHECK_CRC64, nullptr,
                                                reinterpret_cast<const uint8_t *>(input.constData()),
                                                static_cast<size_t>(input.size()),
                                                reinterpret_cast<uint8_t *>(out.data()), &pos, bound);
    REQUIRE(rc == LZMA_OK);
    out.resize(static_cast<qsizetype>(pos));
    return out;
}

QByteArray zstdCompress(const QByteArray &input)
{
    const size_t bound = ZSTD_compressBound(static_cast<size_t>(input.size()));
    QByteArray out(static_cast<qsizetype>(bound), '\0');
    const size_t n = ZSTD_compress(out.data(), bound, input.constData(), static_cast<size_t>(input.size()), 3);
    REQUIRE(!ZSTD_isError(n));
    out.resize(static_cast<qsizetype>(n));
    return out;
}

struct FdtPropSpec {
    QString name;
    QByteArray value;
};

struct FdtNodeSpec {
    QString name;
    QVector<FdtPropSpec> props;
    QVector<FdtNodeSpec> children;
};

QByteArray makeFdt(const FdtNodeSpec &root)
{
    QByteArray strings;
    QHash<QString, quint32> stringOffsets;
    auto nameOffset = [&](const QString &name) -> quint32 {
        if (stringOffsets.contains(name))
            return stringOffsets.value(name);
        const quint32 off = static_cast<quint32>(strings.size());
        strings += name.toUtf8();
        strings.append('\0');
        stringOffsets.insert(name, off);
        return off;
    };
    QByteArray structure;
    auto addProp = [&](const FdtPropSpec &p) {
        appendBe32(structure, 3);
        appendBe32(structure, static_cast<quint32>(p.value.size()));
        appendBe32(structure, nameOffset(p.name));
        structure += p.value;
        while (structure.size() % 4 != 0)
            structure.append('\0');
    };
    std::function<void(const FdtNodeSpec &)> addNode = [&](const FdtNodeSpec &n) {
        appendBe32(structure, 1);
        structure += n.name.toUtf8();
        structure.append('\0');
        while (structure.size() % 4 != 0)
            structure.append('\0');
        for (const FdtPropSpec &p : n.props)
            addProp(p);
        for (const FdtNodeSpec &c : n.children)
            addNode(c);
        appendBe32(structure, 2);
    };
    addNode(root);
    appendBe32(structure, 9);
    const quint32 headerSize = 40;
    const quint32 offStruct = headerSize + 16; // 16-byte empty memory-reservation block
    const quint32 offStrings = offStruct + static_cast<quint32>(structure.size());
    const quint32 totalsize = offStrings + static_cast<quint32>(strings.size());
    QByteArray out(static_cast<qsizetype>(totalsize), '\0');
    putBe32(out, 0, 0xd00dfeedu);
    putBe32(out, 4, totalsize);
    putBe32(out, 8, offStruct);
    putBe32(out, 12, offStrings);
    putBe32(out, 16, headerSize);
    putBe32(out, 20, 17);
    putBe32(out, 24, 16);
    putBe32(out, 28, 0);
    putBe32(out, 32, static_cast<quint32>(strings.size()));
    putBe32(out, 36, static_cast<quint32>(structure.size()));
    std::memcpy(out.data() + offStruct, structure.constData(), static_cast<size_t>(structure.size()));
    std::memcpy(out.data() + offStrings, strings.constData(), static_cast<size_t>(strings.size()));
    return out;
}

QByteArray makeFit(const QByteArray &kernelPayload)
{
    FdtNodeSpec root;
    root.name = QString();
    root.props = {{QStringLiteral("model"), QByteArrayLiteral("Fixture FIT")},
                  {QStringLiteral("compatible"), QByteArrayLiteral("firmwarescope,test")}};
    FdtNodeSpec images;
    images.name = QStringLiteral("images");
    FdtNodeSpec kernel;
    kernel.name = QStringLiteral("kernel@1");
    kernel.props = {{QStringLiteral("type"), QByteArrayLiteral("kernel")},
                    {QStringLiteral("arch"), QByteArrayLiteral("arm")},
                    {QStringLiteral("compression"), QByteArrayLiteral("none")},
                    {QStringLiteral("data"), kernelPayload}};
    images.children.append(kernel);
    root.children.append(images);
    return makeFdt(root);
}

QByteArray makeFdtPlain()
{
    FdtNodeSpec root;
    root.name = QString();
    root.props = {{QStringLiteral("model"), QByteArrayLiteral("Fixture Board")},
                  {QStringLiteral("compatible"), QByteArrayLiteral("firmwarescope,fixture")}};
    return makeFdt(root);
}

QByteArray makeUbiPeb(quint32 volId, quint32 lnum, quint8 volType, const QByteArray &data, quint32 pebSize, bool layout)
{
    QByteArray peb(static_cast<qsizetype>(pebSize), '\0');
    std::memcpy(peb.data(), "UBI#", 4);
    peb[4] = 1;
    const quint32 vidOff = 64;
    const quint32 dataOff = 128;
    putBe32(peb, 16, vidOff);
    putBe32(peb, 20, dataOff);
    putBe32(peb, 24, 0);
    putBe32(peb, 60, rawCrcOf(peb.left(60)));
    QByteArray vid(64, '\0');
    std::memcpy(vid.data(), "UBI!", 4);
    vid[4] = 1;
    vid[5] = static_cast<char>(volType);
    putBe32(vid, 8, layout ? 0x7FFFEFFFu : volId);
    putBe32(vid, 12, lnum);
    putBe32(vid, 20, static_cast<quint32>(data.size()));
    putBe32(vid, 60, rawCrcOf(vid.left(60)));
    std::memcpy(peb.data() + vidOff, vid.constData(), 64);
    std::memcpy(peb.data() + dataOff, data.constData(), static_cast<size_t>(data.size()));
    return peb;
}

QByteArray makeUbiLayoutRecord(const QString &name)
{
    QByteArray rec(172, '\0');
    putBe32(rec, 0, 1); // reserved PEBs
    putBe32(rec, 4, 1); // alignment
    putBe32(rec, 8, 0); // data pad
    rec[12] = 1; // dynamic volume
    const QByteArray n = name.toUtf8().left(127);
    rec[14] = static_cast<char>((n.size() >> 8) & 0xFF);
    rec[15] = static_cast<char>(n.size() & 0xFF);
    std::memcpy(rec.data() + 16, n.constData(), static_cast<size_t>(n.size()));
    putBe32(rec, 168, rawCrcOf(rec.left(168)));
    return rec;
}

QByteArray makeUbi()
{
    const quint32 pebSize = 128 * 1024;
    QByteArray image;
    image += makeUbiPeb(0, 0, 1, makeUbiLayoutRecord(QStringLiteral("rootfs")), pebSize, true);
    QByteArray data(64, 'X');
    image += makeUbiPeb(0, 0, 1, data, pebSize, false);
    return image;
}

enum UbifsFixtureFlags : int {
    UbifsClean = 0,
    UbifsUnsafeNamesAndCycle = 1 << 0,
    UbifsCorruptInodeCrc = 1 << 1,
    UbifsCorruptDataCrc = 1 << 2,
    UbifsUnsupportedCompression = 1 << 3,
    UbifsBadSuperblockCrc = 1 << 4,
    UbifsBadLzoPayload = 1 << 5,
    UbifsZlibBomb = 1 << 6,
};

QByteArray ubifsPackNode(quint8 type, quint64 sqnum, const QByteArray &payloadAfterHeader)
{
    QByteArray node(24 + payloadAfterHeader.size(), '\0');
    putLe32(node, 0, 0x06101831u);
    putLe64(node, 8, sqnum);
    putLe32(node, 16, static_cast<quint32>(node.size()));
    node[20] = static_cast<char>(type);
    node[21] = 0;
    std::memcpy(node.data() + 24, payloadAfterHeader.constData(), static_cast<size_t>(payloadAfterHeader.size()));
    putLe32(node, 4, rawCrcOf(node.mid(8)));
    return node;
}

QByteArray ubifsSuperblockNode(quint32 lebSize, quint32 lebCount)
{
    QByteArray payload(4096 - 24, '\0');
    payload[2] = 0; // key hash R5
    payload[3] = 0; // simple key format
    putLe32(payload, 4, 0); // flags
    putLe32(payload, 8, 2048); // min I/O
    putLe32(payload, 12, lebSize);
    putLe32(payload, 16, lebCount);
    putLe32(payload, 20, 64); // max LEB count
    putLe64(payload, 24, 4ULL * 1024 * 1024); // max BUD bytes
    putLe32(payload, 32, 2); // log LEBs
    putLe32(payload, 36, 2); // LPT LEBs
    putLe32(payload, 40, 1); // orphan LEBs
    putLe32(payload, 44, 1); // journal heads
    putLe32(payload, 48, 8); // fanout
    putLe32(payload, 52, 16); // lsave count
    putLe32(payload, 56, 4); // format version
    putLe16(payload, 60, 1); // default compression LZO
    putLe32(payload, 64, 0); // rp uid
    putLe32(payload, 68, 0); // rp gid
    putLe64(payload, 72, 0); // rp size
    putLe32(payload, 80, 1); // time granularity
    for (int i = 0; i < 16; ++i)
        payload[84 + i] = static_cast<char>(0x10 + i); // deterministic UUID
    putLe32(payload, 100, 0); // ro compat version
    const QByteArray node = ubifsPackNode(6, 1, payload);
    REQUIRE(node.size() == 4096);
    return node;
}

QByteArray ubifsInodeNode(quint64 sqnum, quint32 inum, quint32 mode, quint64 size, quint32 uid, quint32 gid,
                          quint32 nlink, quint64 mtime, const QByteArray &inlineData = {})
{
    QByteArray payload(136, '\0');
    putLe32(payload, 0, inum);
    putLe32(payload, 4, 0); // inode key type
    putLe64(payload, 16, 1); // creation sqnum
    putLe64(payload, 24, size);
    putLe64(payload, 48, mtime);
    putLe32(payload, 68, nlink);
    putLe32(payload, 72, uid);
    putLe32(payload, 76, gid);
    putLe32(payload, 80, mode);
    putLe32(payload, 84, 0); // inode flags
    putLe32(payload, 88, static_cast<quint32>(inlineData.size()));
    payload[108] = 0;
    payload[109] = 0; // no compression metadata
    payload.append(inlineData);
    return ubifsPackNode(0, sqnum, payload);
}

QByteArray ubifsDentNode(quint64 sqnum, quint32 parent, const QByteArray &name, quint64 target, quint8 itype)
{
    QByteArray payload(32, '\0');
    putLe32(payload, 0, parent);
    putLe32(payload, 4, (2u << 29) | 0x1234u); // dentry key type + synthetic hash
    putLe64(payload, 16, target);
    payload[24] = 0;
    payload[25] = static_cast<char>(itype);
    putLe16(payload, 26, static_cast<quint16>(name.size()));
    putLe32(payload, 28, 0);
    payload.append(name);
    return ubifsPackNode(2, sqnum, payload);
}

QByteArray ubifsDataNode(quint64 sqnum, quint32 inum, quint32 blockIndex, quint32 declaredSize, quint16 compr,
                         const QByteArray &payloadBytes)
{
    QByteArray payload(24, '\0');
    putLe32(payload, 0, inum);
    putLe32(payload, 4, (1u << 29) | (blockIndex & 0x1FFFFFFFu));
    putLe32(payload, 16, declaredSize);
    putLe16(payload, 20, compr);
    putLe16(payload, 22, 0);
    payload.append(payloadBytes);
    return ubifsPackNode(1, sqnum, payload);
}

QByteArray rawDeflate(const QByteArray &input)
{
    z_stream zs{};
    REQUIRE(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    QByteArray out(static_cast<qsizetype>(deflateBound(&zs, static_cast<uLong>(input.size()))) + 16, '\0');
    zs.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(input.constData()));
    zs.avail_in = static_cast<uInt>(input.size());
    zs.next_out = reinterpret_cast<Bytef *>(out.data());
    zs.avail_out = static_cast<uInt>(out.size());
    const int rc = deflate(&zs, Z_FINISH);
    REQUIRE(rc == Z_STREAM_END);
    out.truncate(static_cast<qsizetype>(zs.total_out));
    deflateEnd(&zs);
    return out;
}

QByteArray makeUbifsImage(int flags = UbifsClean)
{
    const quint32 lebSize = 16384;
    const quint32 lebCount = 4;
    QByteArray image(static_cast<qsizetype>(lebSize) * lebCount, '\0');
    auto place = [&](int leb, qsizetype &offs, const QByteArray &node) -> qsizetype {
        const qsizetype abs = static_cast<qsizetype>(leb) * lebSize + offs;
        REQUIRE(abs + node.size() <= static_cast<qsizetype>(lebSize) * (leb + 1));
        std::memcpy(image.data() + abs, node.constData(), static_cast<size_t>(node.size()));
        offs += (node.size() + 7) & ~qsizetype(7);
        return abs;
    };
    qsizetype metaOff = 0;
    const qsizetype superOffset = place(0, metaOff, ubifsSuperblockNode(lebSize, lebCount));
    QByteArray metaNodes;
    qsizetype inode3Rel = -1;
    auto addMeta = [&](const QByteArray &node) -> qsizetype {
        const qsizetype rel = metaNodes.size();
        metaNodes.append(node);
        metaNodes.append(QByteArray(static_cast<qsizetype>(((node.size() + 7) & ~qsizetype(7)) - node.size()), '\0'));
        return rel;
    };
    addMeta(ubifsInodeNode(2, 1, 0040755, 512, 0, 0, 4, 1700000000));
    addMeta(ubifsInodeNode(3, 2, 0040750, 512, 1000, 1001, 2, 1700000010));
    inode3Rel = addMeta(ubifsInodeNode(4, 3, 0100644, 12, 1000, 1000, 2, 1700000020));
    addMeta(ubifsInodeNode(5, 4, 0120777, 9, 1000, 1000, 1, 1700000030, QByteArrayLiteral("hello.txt")));
    QByteArray devBytes(4, '\0');
    putLe32(devBytes, 0, (3u & 0xFFu) | (1u << 8)); // major 1, minor 3 new encoding
    addMeta(ubifsInodeNode(6, 5, 0020600, 4, 0, 0, 1, 1700000040, devBytes));
    addMeta(ubifsInodeNode(7, 6, 0100644, 4096, 1000, 1000, 1, 1700000050));
    addMeta(ubifsInodeNode(8, 7, 0100644, 904, 1000, 1000, 1, 1700000060));
    addMeta(ubifsInodeNode(9, 8, 0100644, 3000, 1000, 1000, 1, 1700000070));
    addMeta(ubifsInodeNode(10, 9, 0100644, 5, 1000, 1000, 1, 1700000080));
    const qsizetype metaAbsBase = static_cast<qsizetype>(lebSize);
    std::memcpy(image.data() + metaAbsBase, metaNodes.constData(), static_cast<size_t>(metaNodes.size()));
    if (flags & UbifsCorruptInodeCrc) {
        const qsizetype abs = static_cast<qsizetype>(lebSize) + inode3Rel;
        image[abs + 4] = static_cast<char>(static_cast<unsigned char>(image[abs + 4]) ^ 0x5Au);
    }

    // LEB 2: directory entries.
    qsizetype dentOff = 0;
    auto putDent = [&](quint64 sqnum, quint32 parent, const QByteArray &name, quint64 target, quint8 itype) {
        place(2, dentOff, ubifsDentNode(sqnum, parent, name, target, itype));
    };
    putDent(20, 1, QByteArrayLiteral("dev"), 5, 4);
    putDent(21, 1, QByteArrayLiteral("file.txt"), 3, 0);
    putDent(22, 1, QByteArrayLiteral("link"), 4, 2);
    putDent(23, 1, QByteArrayLiteral("sub"), 2, 1);
    putDent(24, 1, QByteArrayLiteral("z-hardlink"), 3, 0);
    putDent(25, 2, QByteArrayLiteral("nested.txt"), 9, 0);
    putDent(26, 2, QByteArrayLiteral("zlib.bin"), 6, 0);
    putDent(27, 2, QByteArrayLiteral("lzo.bin"), 7, 0);
    putDent(28, 2, QByteArrayLiteral("zstd.bin"), 8, 0);
    if (flags & UbifsUnsafeNamesAndCycle) {
        putDent(29, 1, QByteArrayLiteral("../escape"), 9, 0);
        putDent(30, 2, QByteArrayLiteral("loop"), 1, 1);
    }

    // LEB 3: data nodes.
    qsizetype dataOff = 0;
    place(3, dataOff, ubifsDataNode(40, 3, 0, 12, 0, QByteArrayLiteral("hello ubifs\n")));
    const QByteArray zlibStored = (flags & UbifsZlibBomb) ? rawDeflate(QByteArray(65536, 'A'))
                                                          : rawDeflate(QByteArray(4096, 'Z'));
    const qsizetype zlibNode = place(3, dataOff, ubifsDataNode(41, 6, 0, 4096, 2, zlibStored));
    QByteArray lzoPayload = QByteArray::fromHex("125820000000690000110000");
    if (flags & UbifsBadLzoPayload) {
        // Keep a valid node CRC but corrupt the compressed stream itself.
        lzoPayload[2] = static_cast<char>(0xFF);
    }
    const QByteArray lzoNode = ubifsDataNode(42, 7, 0, 904, 1, lzoPayload);
    const qsizetype lzoNodeAbs = place(3, dataOff, lzoNode);
    if (flags & UbifsBadLzoPayload) {
        const qsizetype abs = lzoNodeAbs;
        putLe32(image, abs + 4, rawCrcOf(image.mid(abs + 8, lzoNode.size() - 8)));
    }
    QByteArray zstdInput(3000, 'Q');
    QByteArray zstdCompressed(static_cast<qsizetype>(ZSTD_compressBound(static_cast<size_t>(zstdInput.size()))), '\0');
    const size_t zstdSize = ZSTD_compress(zstdCompressed.data(), static_cast<size_t>(zstdCompressed.size()),
                                          zstdInput.constData(), static_cast<size_t>(zstdInput.size()), 1);
    REQUIRE(!ZSTD_isError(zstdSize));
    zstdCompressed.truncate(static_cast<qsizetype>(zstdSize));
    place(3, dataOff, ubifsDataNode(43, 8, 0, 3000, 3, zstdCompressed));
    place(3, dataOff, ubifsDataNode(44, 9, 0, 5, 0, QByteArrayLiteral("nest\n")));
    if (flags & UbifsCorruptDataCrc) {
        const qsizetype abs = zlibNode;
        image[abs + 4] = static_cast<char>(static_cast<unsigned char>(image[abs + 4]) ^ 0x11u);
    }
    if (flags & UbifsUnsupportedCompression) {
        // Rebuild the zlib node with unsupported compression id 7.
        const QByteArray bad = ubifsDataNode(41, 6, 0, 4096, 7, rawDeflate(QByteArray(4096, 'Z')));
        std::memcpy(image.data() + zlibNode, bad.constData(), static_cast<size_t>(bad.size()));
    }
    if (flags & UbifsBadSuperblockCrc)
        image[superOffset + 4] = static_cast<char>(static_cast<unsigned char>(image[superOffset + 4]) ^ 0x77u);
    return image;
}

QByteArray wrapUbifsInUbi(const QByteArray &ubifs, quint32 lebSize = 16384)
{
    const quint32 pebSize = 32 * 1024;
    const quint32 pebCount = static_cast<quint32>(ubifs.size()) / lebSize;
    QByteArray layout(172, '\0');
    putBe32(layout, 0, pebCount);
    putBe32(layout, 4, 1);
    putBe32(layout, 8, 0);
    layout[12] = 1; // dynamic
    const QByteArray volName = QByteArrayLiteral("rootfs");
    layout[14] = 0;
    layout[15] = static_cast<char>(volName.size());
    std::memcpy(layout.data() + 16, volName.constData(), static_cast<size_t>(volName.size()));
    putBe32(layout, 168, rawCrcOf(layout.left(168)));
    QByteArray image;
    image += makeUbiPeb(0, 0, 1, layout, pebSize, true);
    image += makeUbiPeb(0, 1, 1, layout, pebSize, true);
    for (quint32 l = 0; l < pebCount; ++l)
        image += makeUbiPeb(0, l, 1, ubifs.mid(static_cast<qsizetype>(l * lebSize), lebSize), pebSize, false);
    return image;
}

const EmbeddedNode *findPath(const EmbeddedImageResult &r, const QString &path)
{
    for (const EmbeddedNode &n : r.nodes) {
        if (n.path == path)
            return &n;
    }
    return nullptr;
}

} // namespace

TEST_CASE("embedded probe requires structural validation and reports unsupported bytes honestly", "[embedded][formats]")
{
    SECTION("random and magic-only inputs remain raw")
    {
        QByteArray random(4096, '\x5A');
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(random));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("container.raw"));
        REQUIRE(r.filesystemCount == 0);
        REQUIRE(r.nodes.size() >= 1);

        QByteArray fakeTrx(128, '\0');
        std::memcpy(fakeTrx.data(), "HDR0", 4);
        auto trx = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(fakeTrx));
        REQUIRE(trx.ok);
        REQUIRE(trx.formatKey == QStringLiteral("container.raw"));

        QByteArray fakeCpio(200, '\0');
        std::memcpy(fakeCpio.data(), "070701", 6);
        auto cpio = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(fakeCpio));
        REQUIRE(cpio.formatKey == QStringLiteral("container.raw"));

        QByteArray fakeFdt(64, '\0');
        putBe32(fakeFdt, 0, 0xd00dfeedu);
        putBe32(fakeFdt, 4, 4); // absurd totalsize
        auto fdt = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(fakeFdt));
        REQUIRE(fdt.formatKey == QStringLiteral("container.raw"));
    }
    SECTION("uImage header CRC mismatch is rejected as malformed")
    {
        QByteArray img = makeUImage(QByteArrayLiteral("payload"), 2, 0, QByteArrayLiteral("bad"));
        img[10] = static_cast<char>(img[10] ^ 0x55);
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("container.raw"));
        REQUIRE(r.warnings.join(QLatin1Char(' ')) != QString());
    }
    SECTION("cancellation is propagated")
    {
        CancellationToken token;
        token.cancel();
        REQUIRE_THROWS_AS(analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeCpio(sampleCpioEntries(), false)), {}, token),
                          Cancelled);
    }
    SECTION("missing source is reported")
    {
        auto r = analyzeEmbeddedImage(nullptr);
        REQUIRE_FALSE(r.ok);
        REQUIRE_FALSE(r.error.isEmpty());
    }
}

TEST_CASE("TRX container validates CRC and recursively parses partitions", "[embedded][formats]")
{
    const QByteArray cpio = makeCpio(sampleCpioEntries(), false);
    QByteArray trx = makeTrx(cpio, QByteArrayLiteral("RAWTAIL"));
    auto good = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(trx));
    REQUIRE(good.ok);
    REQUIRE(good.formatKey == QStringLiteral("container.trx"));
    REQUIRE(good.filesystemCount >= 1);
    REQUIRE(findPath(good, QStringLiteral("etc/init.d/rcS")) != nullptr);
    auto *fsNode = [&]() -> const EmbeddedNode * {
        for (const auto &n : good.nodes)
            if (n.kind == EmbeddedNodeKind::Filesystem)
                return &n;
        return nullptr;
    }();
    REQUIRE(fsNode != nullptr);

    // Valid structure with wrong CRC is reported as probable/malformed evidence, never confirmed.
    QByteArray badCrc = trx;
    badCrc[8] = static_cast<char>(badCrc[8] ^ 0xAA);
    const detail::ProbeHit hit = detail::probeFormatAt(VectorByteSource(badCrc), 0, EmbeddedLimits{}, CancellationToken{}, true);
    REQUIRE(hit.valid);
    REQUIRE(hit.format == EmbeddedFormat::Trx);
    REQUIRE_FALSE(hit.details.value(QStringLiteral("crc32Valid")).toBool());
    REQUIRE(hit.confidence != Confidence::Confirmed);
}

TEST_CASE("CPIO newc and CRC archives preserve paths, links, devices and reject traversal", "[embedded][cpio]")
{
    const QVector<CpioEntry> entries = sampleCpioEntries();
    for (bool crc : {false, true}) {
        QByteArray archive = makeCpio(entries, crc);
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(archive));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == (crc ? QStringLiteral("archive.cpio-crc") : QStringLiteral("archive.cpio-newc")));
        REQUIRE(r.filesystemCount == 1);
        REQUIRE(r.executableCandidateCount == 0);
        const EmbeddedNode *cfg = findPath(r, QStringLiteral("etc/config"));
        REQUIRE(cfg != nullptr);
        REQUIRE(cfg->kind == EmbeddedNodeKind::File);
        QString err;
        REQUIRE(readEmbeddedNodeAll(*cfg, &err) == entries[3].data);
        const EmbeddedNode *sym = findPath(r, QStringLiteral("init"));
        REQUIRE(sym != nullptr);
        REQUIRE(sym->kind == EmbeddedNodeKind::Symlink);
        REQUIRE(sym->linkTarget == QStringLiteral("/etc/init.d/rcS"));
        const EmbeddedNode *dev = findPath(r, QStringLiteral("devnull"));
        REQUIRE(dev != nullptr);
        REQUIRE(dev->kind == EmbeddedNodeKind::CharDevice);
        const EmbeddedNode *hard = findPath(r, QStringLiteral("b.txt"));
        REQUIRE(hard != nullptr);
        REQUIRE(hard->kind == EmbeddedNodeKind::Hardlink);
        REQUIRE(hard->linkTarget == QStringLiteral("a.txt"));
    }
    // Malicious traversal components are skipped rather than materialized as paths.
    QVector<CpioEntry> evil = entries;
    evil.append({QStringLiteral("../../escape.txt"), 0100644, QByteArrayLiteral("evil"), 50, 1});
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeCpio(evil, false)));
    REQUIRE(r.ok);
    for (const auto &n : r.nodes) {
        REQUIRE_FALSE(n.path.contains(QStringLiteral("..")));
    }
    REQUIRE(findPath(r, QStringLiteral("escape.txt")) == nullptr);
    REQUIRE_FALSE(r.warnings.isEmpty());

    // Corrupt CRC variant entry is still parsed but carries explicit warning.
    QByteArray badCrc = makeCpio({entries[3]}, true);
    const qsizetype checkPos = 6 + 12 * 8;
    badCrc[checkPos] = 'f';
TEST_CASE("SquashFS superblocks with an out-of-range block log are rejected", "[embedded][filesystems]")
{
    QByteArray image = readAll(fixturePath(QStringLiteral("embedded/fixture.sqfs")));
    REQUIRE(fs::detail::probeFormatAt(VectorByteSource(image), 0, EmbeddedLimits{}, CancellationToken{}).format == EmbeddedFormat::SquashFs);
    // 4353 is congruent to a small shift modulo 32, so an unchecked shift is undefined and may even match.
    image[22] = static_cast<char>(0x01);
    image[23] = static_cast<char>(0x11);
    REQUIRE(fs::detail::probeFormatAt(VectorByteSource(image), 0, EmbeddedLimits{}, CancellationToken{}).format != EmbeddedFormat::SquashFs);
}

    badCrc[checkPos + 1] = 'f';
    auto br = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(badCrc));
    REQUIRE(br.ok);
    REQUIRE(br.formatKey == QStringLiteral("archive.cpio-crc"));
    bool warned = false;
    for (const auto &n : br.nodes)
        if (n.warnings.join(QLatin1Char(' ')).contains(QStringLiteral("CRC")))
            warned = true;
    REQUIRE(warned);
}

TEST_CASE("SquashFS, CramFS and ext2 fixtures parse lazily and analyze embedded Linux metadata", "[embedded][filesystems]")
{
    const QStringList names = {QStringLiteral("embedded/fixture.sqfs"), QStringLiteral("embedded/fixture.cramfs"),
                               QStringLiteral("embedded/fixture.ext2")};
    for (const QString &name : names) {
        INFO(name.toStdString());
        const QByteArray bytes = readAll(fixturePath(name));
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(bytes));
        REQUIRE(r.ok);
        REQUIRE(r.filesystemCount >= 1);
        REQUIRE(r.fileCount >= 5);
        REQUIRE(findPath(r, QStringLiteral("etc/config.txt")) != nullptr);
        REQUIRE(findPath(r, QStringLiteral("etc/init.d/rcS")) != nullptr);
        REQUIRE(findPath(r, QStringLiteral("www/index.html")) != nullptr);
        const EmbeddedNode *sh = findPath(r, QStringLiteral("bin/sh"));
        REQUIRE(sh != nullptr);
        REQUIRE(sh->kind == EmbeddedNodeKind::Symlink);
        REQUIRE(sh->linkTarget.contains(QStringLiteral("busybox")));
        const EmbeddedNode *data = findPath(r, QStringLiteral("data.bin"));
        REQUIRE(data != nullptr);
        QString err;
        const QByteArray content = readEmbeddedNodeAll(*data, &err);
        REQUIRE(err.isEmpty());
        REQUIRE(content == QByteArray(4096, 'A'));

        const EmbeddedAnalysisResult a = analyzeEmbeddedLinux(r);
        REQUIRE(a.ok);
        REQUIRE(a.declaredFileCount >= 6);
        REQUIRE(a.executables.size() == 1);
        REQUIRE(a.executables.front().path == QStringLiteral("bin/sample"));
        REQUIRE(a.executables.front().arch == QStringLiteral("x86-64"));
        REQUIRE(a.executables.front().needed.contains(QStringLiteral("libc.so.6")));
        REQUIRE(a.sharedLibraries.size() == 1);
        REQUIRE(a.sharedLibraries.front().soname == QStringLiteral("libsample.so.1"));
        REQUIRE(a.webAssets.size() == 1);
        REQUIRE(a.startupScripts.size() == 1);
        REQUIRE_FALSE(a.configs.isEmpty());
        REQUIRE(a.references.size() >= 1);
        REQUIRE_FALSE(a.summary.isEmpty());
        // Analysis JSON is valid and preserves honest limitation text.
        const QJsonObject aj = embeddedAnalysisToJson(a);
        REQUIRE(aj.value(QStringLiteral("ok")).toBool());
        REQUIRE(aj.value(QStringLiteral("limits")).toString().contains(QStringLiteral("never executed")));
    }
}

TEST_CASE("FDT and FIT images validate tokens and extract nested image payloads", "[embedded][fit]")
{
    const QByteArray plain = makeFdtPlain();
    auto pr = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(plain));
    REQUIRE(pr.ok);
    INFO(pr.formatKey.toStdString());
    INFO(pr.summary.toStdString());
    REQUIRE(pr.formatKey == QStringLiteral("firmware.fdt"));
    REQUIRE(pr.filesystemCount == 0);
    REQUIRE(pr.nodes.size() >= 1);
    bool sawModel = false;
    for (const auto &n : pr.nodes) {
        if (n.formatId == QStringLiteral("firmware.fdt") && n.attributes.value(QStringLiteral("model")).toString().contains(QStringLiteral("Fixture Board")))
            sawModel = true;
    }
    REQUIRE(sawModel);

    const QByteArray cpio = makeCpio(sampleCpioEntries(), false);
    const QByteArray fit = makeFit(cpio);
    auto fr = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(fit));
    REQUIRE(fr.ok);
    REQUIRE(fr.formatKey == QStringLiteral("container.fit"));
    REQUIRE(fr.filesystemCount >= 1);
    REQUIRE(findPath(fr, QStringLiteral("etc/config")) != nullptr);
    bool foundImageDescriptor = false;
    for (const auto &n : fr.nodes) {
        if (n.path == QStringLiteral("images/kernel@1") || n.attributes.value(QStringLiteral("fitType")).toString() == QStringLiteral("kernel")) {
            foundImageDescriptor = true;
            REQUIRE(n.attributes.value(QStringLiteral("fitArch")).toString() == QStringLiteral("arm"));
        }
    }
    REQUIRE(foundImageDescriptor);

    // Malformed/truncated FIT is rejected structurally.
    QByteArray trunc = fit.left(fit.size() / 2);
    auto bad = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(trunc));
    REQUIRE(bad.ok);
    REQUIRE(bad.formatKey != QStringLiteral("container.fit"));
}

TEST_CASE("uImage verifies CRCs, handles multi-file and decodes compressed payloads with bounds", "[embedded][uimage]")
{
    SECTION("multi-file container")
    {
        const QByteArray cpio = makeCpio(sampleCpioEntries(), false);
        const QByteArray second = QByteArrayLiteral("SECOND");
        QByteArray payload;
        appendBe32(payload, static_cast<quint32>(cpio.size()));
        appendBe32(payload, static_cast<quint32>(second.size()));
        payload += cpio;
        payload += second;
        const QByteArray img = makeUImage(payload, 4, 0, QByteArrayLiteral("multi"));
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("container.uimage"));
        REQUIRE(findPath(r, QStringLiteral("etc/config")) != nullptr);
        REQUIRE(r.filesystemCount == 1);
    }
    SECTION("compressed kernel payload")
    {
        const QByteArray kernel = QByteArrayLiteral("KERNEL DATA 1234567890 ") + QByteArray(2048, 'K');
        const QByteArray gz = gzipCompress(kernel);
        const QByteArray img = makeUImage(gz, 2, 1, QByteArrayLiteral("kernel"));
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("container.uimage"));
        REQUIRE(r.bytesDecompressed >= static_cast<uint64_t>(kernel.size()));
        bool foundKernel = false;
        for (const auto &n : r.nodes) {
            if (n.kind == EmbeddedNodeKind::Kernel && n.content) {
                QString err;
                const QByteArray decoded = readEmbeddedNodeAll(n, &err);
                if (err.isEmpty() && decoded == kernel) {
                    foundKernel = true;
                    REQUIRE(n.derived);
                }
            }
        }
        REQUIRE(foundKernel);
    }
    SECTION("payload CRC mismatch is flagged but preserved as malformed evidence")
    {
        const QByteArray img = makeUImage(QByteArrayLiteral("not-a-container-payload"), 3, 0, QByteArrayLiteral("badcrc"), true);
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("container.uimage"));
        REQUIRE(r.warnings.join(QLatin1Char(' ')).contains(QStringLiteral("CRC"), Qt::CaseInsensitive));
    }
    SECTION("decompression limits reject bombs")
    {
        const QByteArray zeros(2 * 1024 * 1024, '\0');
        const QByteArray gz = gzipCompress(zeros);
        const QByteArray img = makeUImage(gz, 2, 1, QByteArrayLiteral("bomb"));
        EmbeddedProbeOptions opts;
        opts.limits.maxSingleDecompressedBytes = 4096;
        opts.limits.maxTotalDecompressedBytes = 4096;
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img), opts);
        REQUIRE(r.ok);
        const QString warnText = r.warnings.join(QLatin1Char(' '));
        const bool sawLimit = warnText.contains(QStringLiteral("bound"), Qt::CaseInsensitive) ||
                              warnText.contains(QStringLiteral("limit"), Qt::CaseInsensitive) ||
                              warnText.contains(QStringLiteral("ratio"), Qt::CaseInsensitive);
        REQUIRE(sawLimit);
        REQUIRE(r.bytesDecompressed <= 4096);
    }
}

TEST_CASE("compressed wrappers decode bounded nested archives and report unsupported decoders", "[embedded][compression]")
{
    const QByteArray cpio = makeCpio(sampleCpioEntries(), false);
    for (const auto &pair : {QPair<QByteArray, QString>{gzipCompress(cpio), QStringLiteral("compressed.gzip")},
                             QPair<QByteArray, QString>{xzCompress(cpio), QStringLiteral("compressed.xz")},
                             QPair<QByteArray, QString>{zstdCompress(cpio), QStringLiteral("compressed.zstd")}}) {
        INFO(pair.second.toStdString());
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(pair.first));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == pair.second);
        REQUIRE(r.filesystemCount == 1);
        REQUIRE(findPath(r, QStringLiteral("etc/config")) != nullptr);
        const auto *cfg = findPath(r, QStringLiteral("etc/config"));
        REQUIRE(cfg != nullptr);
        QString err;
        REQUIRE(readEmbeddedNodeAll(*cfg, &err).contains(QByteArrayLiteral("192.168.1.1")));
        REQUIRE(cfg->derived);
    }
    // Direct bounded decompression API rejects corrupt/oversized streams.
    QByteArray out;
    QString err;
    REQUIRE_FALSE(decompressBounded(CompressionKind::Gzip, Bytes(reinterpret_cast<const uint8_t *>("notgzip"), 7), out, 1024, 10.0, CancellationToken{}, &err));
    REQUIRE_FALSE(err.isEmpty());
    const QByteArray gz = gzipCompress(QByteArray(100000, 'A'));
    REQUIRE_FALSE(decompressBounded(CompressionKind::Gzip, Bytes(reinterpret_cast<const uint8_t *>(gz.constData()), static_cast<size_t>(gz.size())), out, 4096, 1000.0, CancellationToken{}, &err));

    // Bzip2/LZ4 signatures are recognized but explicitly unsupported rather than guessed.
    QByteArray bz(64, '\0');
    std::memcpy(bz.data(), "BZh9", 4);
    auto br = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(bz));
    REQUIRE(br.ok);
    REQUIRE(br.formatKey == QStringLiteral("compressed.bzip2"));
    REQUIRE(br.warnings.join(QLatin1Char(' ')).contains(QStringLiteral("decoder"), Qt::CaseInsensitive));
}

TEST_CASE("UBI container validates erase-counter/VID headers and reports opaque volumes explicitly", "[embedded][ubi]")
{
    const QByteArray img = makeUbi();
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
    REQUIRE(r.ok);
    REQUIRE(r.formatKey == QStringLiteral("flash.ubi"));
    REQUIRE(r.nodes.size() >= 2);
    const EmbeddedNode *ubiRoot = nullptr;
    for (const auto &n : r.nodes) {
        if (n.formatId == QStringLiteral("flash.ubi") && n.attributes.contains(QStringLiteral("pebSize"))) {
            ubiRoot = &n;
            break;
        }
    }
    REQUIRE(ubiRoot != nullptr);
    REQUIRE(ubiRoot->attributes.value(QStringLiteral("pebSize")).toString() == QStringLiteral("131072"));
    bool foundRootfs = false;
    for (const auto &n : r.nodes) {
        if (n.kind == EmbeddedNodeKind::Filesystem && n.name == QStringLiteral("rootfs")) {
            foundRootfs = true;
            REQUIRE(n.attributes.value(QStringLiteral("volumeId")).toInt() == 0);
        }
    }
    REQUIRE(foundRootfs);
    bool warnedNoExtraction = false;
    for (const auto &n : r.nodes) {
        if (n.formatId == QStringLiteral("flash.ubi-volume") && !n.warnings.isEmpty())
            warnedNoExtraction = true;
    }
    REQUIRE(warnedNoExtraction);
}

TEST_CASE("UBIFS standalone parses inode, dentry and data nodes with bounded lazy reads", "[embedded][ubifs][embedded-format]")
{
    const QByteArray img = makeUbifsImage();
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
    REQUIRE(r.ok);
    REQUIRE(r.formatKey == QStringLiteral("filesystem.ubifs"));
    REQUIRE(r.warnings.isEmpty());
    REQUIRE_FALSE(r.truncated);
    REQUIRE(r.filesystemCount == 1);
    const EmbeddedNode *fs = nullptr;
    for (const EmbeddedNode &n : r.nodes) {
        if (n.formatId == QStringLiteral("filesystem.ubifs") && n.kind == EmbeddedNodeKind::Filesystem) {
            fs = &n;
            break;
        }
    }
    REQUIRE(fs != nullptr);
    REQUIRE(fs->attributes.value(QStringLiteral("ubifsLebSize")).toInt() == 16384);
    REQUIRE(fs->attributes.value(QStringLiteral("ubifsLebCount")).toInt() == 4);
    REQUIRE(fs->attributes.value(QStringLiteral("ubifsDefaultCompression")).toString() == QStringLiteral("lzo"));

    const EmbeddedNode *file = findPath(r, QStringLiteral("file.txt"));
    REQUIRE(file != nullptr);
    REQUIRE(file->kind == EmbeddedNodeKind::File);
    REQUIRE(file->size == 12);
    REQUIRE(file->mode == 0100644);
    REQUIRE(file->uid == 1000);
    REQUIRE(file->gid == 1000);
    REQUIRE(file->mtime == 1700000020);
    QString err;
    REQUIRE(readEmbeddedNodeAll(*file, &err, CancellationToken{}, 1024 * 1024) == QByteArrayLiteral("hello ubifs\n"));
    REQUIRE(err.isEmpty());

    const EmbeddedNode *hard = findPath(r, QStringLiteral("z-hardlink"));
    REQUIRE(hard != nullptr);
    REQUIRE(hard->kind == EmbeddedNodeKind::Hardlink);
    REQUIRE(hard->linkTarget == QStringLiteral("file.txt"));

    const EmbeddedNode *link = findPath(r, QStringLiteral("link"));
    REQUIRE(link != nullptr);
    REQUIRE(link->kind == EmbeddedNodeKind::Symlink);
    REQUIRE(link->linkTarget == QStringLiteral("hello.txt"));

    const EmbeddedNode *dev = findPath(r, QStringLiteral("dev"));
    REQUIRE(dev != nullptr);
    REQUIRE(dev->kind == EmbeddedNodeKind::CharDevice);
    REQUIRE(dev->attributes.value(QStringLiteral("deviceMajor")).toInt() == 1);
    REQUIRE(dev->attributes.value(QStringLiteral("deviceMinor")).toInt() == 3);

    const EmbeddedNode *nested = findPath(r, QStringLiteral("sub/nested.txt"));
    REQUIRE(nested != nullptr);
    REQUIRE(readEmbeddedNodeAll(*nested, &err, CancellationToken{}, 1024 * 1024) == QByteArrayLiteral("nest\n"));

    const EmbeddedNode *zlibFile = findPath(r, QStringLiteral("sub/zlib.bin"));
    REQUIRE(zlibFile != nullptr);
    REQUIRE(readEmbeddedNodeAll(*zlibFile, &err, CancellationToken{}, 1024 * 1024) == QByteArray(4096, 'Z'));
    const EmbeddedNode *lzoFile = findPath(r, QStringLiteral("sub/lzo.bin"));
    REQUIRE(lzoFile != nullptr);
    REQUIRE(readEmbeddedNodeAll(*lzoFile, &err, CancellationToken{}, 1024 * 1024) == QByteArray(904, 'X'));
    const EmbeddedNode *zstdFile = findPath(r, QStringLiteral("sub/zstd.bin"));
    REQUIRE(zstdFile != nullptr);
    REQUIRE(readEmbeddedNodeAll(*zstdFile, &err, CancellationToken{}, 1024 * 1024) == QByteArray(3000, 'Q'));
    // Lazy reads remain bounded.
    REQUIRE(readEmbeddedNode(*file, 0, 4096, &err, CancellationToken{}, 1024).isEmpty());
    REQUIRE((err.contains(QStringLiteral("outside"), Qt::CaseInsensitive) || !err.isEmpty()));

    // Support matrix reports the bounded UBIFS semantics explicitly.
    bool foundUbifs = false;
    for (const FormatSupportEntry &e : embeddedResearchSupportMatrix()) {
        if (e.formatKey == QStringLiteral("filesystem.ubifs")) {
            foundUbifs = true;
            REQUIRE(e.detection == QStringLiteral("confirmed"));
            REQUIRE(e.extraction == QStringLiteral("safe-lazy"));
            REQUIRE_FALSE(e.limitations.isEmpty());
        }
    }
    REQUIRE(foundUbifs);
}

TEST_CASE("UBI maps big-endian volume tables into bounded UBIFS filesystems", "[embedded][ubi][ubifs][embedded-format]")
{
    const QByteArray ubifs = makeUbifsImage();
    const QByteArray ubi = wrapUbifsInUbi(ubifs);
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(ubi));
    REQUIRE(r.ok);
    REQUIRE(r.formatKey == QStringLiteral("flash.ubi"));
    REQUIRE_FALSE(r.truncated);
    REQUIRE(r.warnings.isEmpty());
    REQUIRE(r.filesystemCount == 2);
    bool foundVolume = false;
    for (const EmbeddedNode &n : r.nodes) {
        if (n.formatId == QStringLiteral("flash.ubi-volume")) {
            foundVolume = true;
            REQUIRE(n.name == QStringLiteral("rootfs"));
            REQUIRE(n.attributes.value(QStringLiteral("volumeId")).toInt() == 0);
            REQUIRE(n.attributes.value(QStringLiteral("volumeType")).toString() == QStringLiteral("dynamic"));
            REQUIRE(n.attributes.value(QStringLiteral("lebCount")).toInt() == 4);
        }
    }
    REQUIRE(foundVolume);
    const EmbeddedNode *file = findPath(r, QStringLiteral("file.txt"));
    REQUIRE(file != nullptr);
    QString err;
    REQUIRE(readEmbeddedNodeAll(*file, &err, CancellationToken{}, 1024 * 1024) == QByteArrayLiteral("hello ubifs\n"));
    const EmbeddedNode *lzoFile = findPath(r, QStringLiteral("sub/lzo.bin"));
    REQUIRE(lzoFile != nullptr);
    REQUIRE(readEmbeddedNodeAll(*lzoFile, &err, CancellationToken{}, 1024 * 1024) == QByteArray(904, 'X'));

    bool foundUbiMatrix = false;
    for (const FormatSupportEntry &e : embeddedResearchSupportMatrix()) {
        if (e.formatKey == QStringLiteral("flash.ubi")) {
            foundUbiMatrix = true;
            REQUIRE(e.extraction == QStringLiteral("supports-regions"));
        }
    }
    REQUIRE(foundUbiMatrix);

    // Safe extraction materializes regular files/directories only; symlinks and devices are metadata.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    EmbeddedExtractionOptions opts;
    opts.rootName = QStringLiteral("out");
    const EmbeddedExtractionResult ex = extractEmbeddedFilesystem(r, temp.path(), QStringLiteral("out.ubi"), opts);
    REQUIRE(ex.ok);
    REQUIRE(ex.filesWritten >= 5);
    REQUIRE(ex.skippedSymlinks >= 1);
    REQUIRE(ex.skippedSpecial >= 1);
    QByteArray extractedHello;
    QDirIterator it(ex.destination, QDir::Files, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString path = it.next();
        const QFileInfo fi(path);
        REQUIRE(!fi.fileName().contains(QStringLiteral("..")));
        if (fi.fileName() == QStringLiteral("file.txt"))
            extractedHello = readAll(path);
    }
    REQUIRE(extractedHello == QByteArrayLiteral("hello ubifs\n"));
}

TEST_CASE("UBIFS malformed metadata, unsafe names and cycles are contained", "[embedded][ubifs][security]")
{
    SECTION("unsafe names and directory cycles are skipped")
    {
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeUbifsImage(UbifsUnsafeNamesAndCycle)));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("filesystem.ubifs"));
        REQUIRE(findPath(r, QStringLiteral("file.txt")) != nullptr);
        for (const EmbeddedNode &n : r.nodes) {
            REQUIRE_FALSE(n.path.contains(QStringLiteral("..")));
            REQUIRE_FALSE(n.path.contains(QStringLiteral("escape")));
        }
        const EmbeddedNode *loop = findPath(r, QStringLiteral("sub/loop"));
        REQUIRE(loop != nullptr);
        REQUIRE(loop->kind == EmbeddedNodeKind::Directory);
        const EmbeddedNode *fs = nullptr;
        for (const EmbeddedNode &n : r.nodes)
            if (n.formatId == QStringLiteral("filesystem.ubifs") && n.kind == EmbeddedNodeKind::Filesystem)
                fs = &n;
        REQUIRE(fs != nullptr);
        REQUIRE(fs->attributes.value(QStringLiteral("ubifsSkippedEntries")).toInt() >= 1);
        REQUIRE(fs->warnings.join(QLatin1Char(' ')).contains(QStringLiteral("skipped"), Qt::CaseInsensitive));
        REQUIRE(loop->warnings.join(QLatin1Char(' ')).contains(QStringLiteral("cyclic"), Qt::CaseInsensitive));
    }
    SECTION("corrupt inode CRC is skipped with warnings")
    {
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeUbifsImage(UbifsCorruptInodeCrc)));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("filesystem.ubifs"));
        REQUIRE(findPath(r, QStringLiteral("file.txt")) == nullptr);
        REQUIRE(findPath(r, QStringLiteral("z-hardlink")) == nullptr);
        REQUIRE(findPath(r, QStringLiteral("sub/zlib.bin")) != nullptr);
        const EmbeddedNode *fs = nullptr;
        for (const EmbeddedNode &n : r.nodes)
            if (n.formatId == QStringLiteral("filesystem.ubifs") && n.kind == EmbeddedNodeKind::Filesystem)
                fs = &n;
        REQUIRE(fs != nullptr);
        REQUIRE(fs->attributes.value(QStringLiteral("ubifsCrcFailures")).toInt() >= 1);
        REQUIRE(fs->warnings.join(QLatin1Char(' ')).contains(QStringLiteral("CRC-32"), Qt::CaseSensitive));
    }
    SECTION("corrupt data node CRC fails lazy reads")
    {
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeUbifsImage(UbifsCorruptDataCrc)));
        REQUIRE(r.ok);
        const EmbeddedNode *zlibFile = findPath(r, QStringLiteral("sub/zlib.bin"));
        REQUIRE(zlibFile != nullptr);
        QString err;
        REQUIRE(readEmbeddedNodeAll(*zlibFile, &err, CancellationToken{}, 1024 * 1024).isEmpty());
        REQUIRE(err.contains(QStringLiteral("CRC-32")));
        REQUIRE(zlibFile->warnings.join(QLatin1Char(' ')).contains(QStringLiteral("CRC-32")));
    }
    SECTION("unsupported compression is reported without decoding")
    {
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeUbifsImage(UbifsUnsupportedCompression)));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("filesystem.ubifs"));
        bool sawUnsupported = false;
        for (const EmbeddedNode &n : r.nodes) {
            if (n.formatId != QStringLiteral("filesystem.ubifs"))
                continue;
            for (const QString &w : n.warnings)
                if (w.contains(QStringLiteral("unsupported compression"), Qt::CaseInsensitive))
                    sawUnsupported = true;
        }
        REQUIRE(sawUnsupported);
        const EmbeddedNode *zlibFile = findPath(r, QStringLiteral("sub/zlib.bin"));
        REQUIRE(zlibFile != nullptr);
        QString err;
        REQUIRE(readEmbeddedNodeAll(*zlibFile, &err, CancellationToken{}, 1024 * 1024).isEmpty());
        REQUIRE(err.contains(QStringLiteral("unsupported compression")));
    }
    SECTION("corrupt LZO payload fails lazily without lookbehind access")
    {
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeUbifsImage(UbifsBadLzoPayload)));
        REQUIRE(r.ok);
        const EmbeddedNode *lzoFile = findPath(r, QStringLiteral("sub/lzo.bin"));
        REQUIRE(lzoFile != nullptr);
        QString err;
        REQUIRE(readEmbeddedNodeAll(*lzoFile, &err, CancellationToken{}, 1024 * 1024).isEmpty());
        REQUIRE(err.contains(QStringLiteral("LZO")));
    }
    SECTION("zlib expansion beyond declared size is refused")
    {
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeUbifsImage(UbifsZlibBomb)));
        REQUIRE(r.ok);
        const EmbeddedNode *zlibFile = findPath(r, QStringLiteral("sub/zlib.bin"));
        REQUIRE(zlibFile != nullptr);
        QString err;
        REQUIRE(readEmbeddedNodeAll(*zlibFile, &err, CancellationToken{}, 1024 * 1024).isEmpty());
        REQUIRE(err.contains(QStringLiteral("declared uncompressed size")));
    }
    SECTION("bad superblock CRC prevents UBIFS classification")
    {
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeUbifsImage(UbifsBadSuperblockCrc)));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey != QStringLiteral("filesystem.ubifs"));
        REQUIRE(r.filesystemCount == 0);
    }
}

TEST_CASE("UBI header corruption and truncation are reported explicitly", "[embedded][ubi][ubifs][security]")
{
    SECTION("magic-only and bad-CRC UBI headers are not confirmed")
    {
        QByteArray fake(4096, '\0');
        std::memcpy(fake.data(), "UBI#", 4);
        fake[4] = 1;
        auto raw = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(fake));
        REQUIRE(raw.ok);
        REQUIRE(raw.formatKey == QStringLiteral("container.raw"));

        const QByteArray ubi = wrapUbifsInUbi(makeUbifsImage());
        QByteArray bad = ubi;
        bad[60] = static_cast<char>(static_cast<unsigned char>(bad[60]) ^ 0x01u);
        auto res = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(bad));
        REQUIRE(res.ok);
        // Offset zero is no longer confirmed; a bounded scan may still report later valid blocks.
        REQUIRE(res.formatKey == QStringLiteral("container.raw"));
    }
    SECTION("corrupt VID header drops the mapping and truncated volume bytes are bounded")
    {
        const QByteArray ubi = wrapUbifsInUbi(makeUbifsImage());
        QByteArray vidBad = ubi;
        const qsizetype firstVolumePeb = 2 * 32 * 1024;
        vidBad[firstVolumePeb + 64 + 60] = static_cast<char>(static_cast<unsigned char>(vidBad[firstVolumePeb + 64 + 60]) ^ 0x20u);
        auto dropped = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(vidBad));
        REQUIRE(dropped.ok);
        REQUIRE(dropped.formatKey == QStringLiteral("flash.ubi"));
        REQUIRE(dropped.filesystemCount == 1); // volume only; LEB 0 is not mapped when its VID CRC is corrupt
        REQUIRE_FALSE(dropped.warnings.isEmpty());

        QByteArray truncated = ubi;
        truncated.truncate(4 * 32 * 1024); // layout + 2 volume PEBs only
        auto tr = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(truncated));
        REQUIRE(tr.ok);
        REQUIRE(tr.formatKey == QStringLiteral("flash.ubi"));
        REQUIRE(tr.truncated);
        REQUIRE_FALSE(tr.warnings.isEmpty());
    }
    SECTION("truncated standalone UBIFS sets explicit truncation")
    {
        QByteArray img = makeUbifsImage();
        img.truncate(2 * 16384);
        auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(img));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("filesystem.ubifs"));
        REQUIRE(r.truncated);
        REQUIRE_FALSE(r.warnings.isEmpty());
        REQUIRE(findPath(r, QStringLiteral("file.txt")) == nullptr);
    }
}

TEST_CASE("ELF metadata extraction reports sections, needed libraries and symbols", "[embedded][elf]")
{
    const QByteArray elf = readAll(fixturePath(QStringLiteral("embedded/elf-sample.bin")));
    const ElfMetadata meta = parseElfMetadata(Bytes(reinterpret_cast<const uint8_t *>(elf.constData()), static_cast<size_t>(elf.size())));
    REQUIRE(meta.ok);
    REQUIRE(meta.elf64);
    REQUIRE(meta.arch == QStringLiteral("x86-64"));
    REQUIRE(meta.needed.contains(QStringLiteral("libc.so.6")));
    REQUIRE_FALSE(meta.sections.isEmpty());
    bool sawText = false;
    for (const auto &s : meta.sections) {
        if (s.name == QStringLiteral(".text")) {
            sawText = true;
            REQUIRE(s.executable);
            REQUIRE(s.sha256.size() >= 32);
        }
    }
    REQUIRE(sawText);
    const QByteArray sharedBytes = readAll(fixturePath(QStringLiteral("embedded/elf-sample.so")));
    const ElfMetadata shared = parseElfMetadata(Bytes(reinterpret_cast<const uint8_t *>(sharedBytes.constData()), static_cast<size_t>(sharedBytes.size())));
    REQUIRE(shared.ok);
    REQUIRE(shared.soname == QStringLiteral("libsample.so.1"));
    REQUIRE(shared.exportedSymbols.contains(QStringLiteral("helper")));
}

TEST_CASE("embedded extraction is bounded, no-clobber and never materializes symlinks or devices", "[embedded][extract]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QByteArray sf = readAll(fixturePath(QStringLiteral("embedded/fixture.sqfs")));
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(sf));
    REQUIRE(r.ok);
    REQUIRE(r.filesystemCount >= 1);

    EmbeddedExtractionOptions opts;
    opts.rootName = QStringLiteral("out");
    const EmbeddedExtractionResult ex = extractEmbeddedFilesystem(r, temp.path(), QStringLiteral("out.sqfs"), opts);
    REQUIRE(ex.ok);
    INFO(ex.error.toStdString());
    REQUIRE(ex.filesWritten >= 5);
    REQUIRE(ex.skippedSymlinks >= 1);
    REQUIRE(ex.destination == QDir(temp.path()).filePath(QStringLiteral("out")));
    REQUIRE(QFileInfo::exists(ex.metadataPath));
    struct stat st{};
    REQUIRE(::lstat(QFile::encodeName(QDir(ex.destination).filePath(QStringLiteral("squashfs/bin/sh"))).constData(), &st) != 0); // metadata only
    REQUIRE(::lstat(QFile::encodeName(QDir(ex.destination).filePath(QStringLiteral("squashfs/bin/sample"))).constData(), &st) == 0);
    REQUIRE(S_ISREG(st.st_mode));
    REQUIRE((st.st_mode & 0111) == 0); // never marks extracted content executable
    REQUIRE(readAll(QDir(ex.destination).filePath(QStringLiteral("squashfs/etc/config.txt"))) == QByteArrayLiteral("hello embedded world\n"));
    const QJsonObject manifest = QJsonDocument::fromJson(readAll(ex.metadataPath)).object();
    REQUIRE(manifest.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.filesystem-extraction.v1"));
    REQUIRE(manifest.value(QStringLiteral("entries")).toArray().size() >= 5);
    bool sawSkippedSymlink = false;
    for (const QJsonValue &v : manifest.value(QStringLiteral("entries")).toArray()) {
        const QJsonObject e = v.toObject();
        if (e.value(QStringLiteral("kind")).toString() == QStringLiteral("symlink")) {
            sawSkippedSymlink = true;
            REQUIRE(e.value(QStringLiteral("notMaterializedReason")).toString().contains(QStringLiteral("metadata only")));
        }
    }
    REQUIRE(sawSkippedSymlink);

    // Existing destination/symlink is refused, never overwritten or merged.
    const EmbeddedExtractionResult again = extractEmbeddedFilesystem(r, temp.path(), QStringLiteral("out.sqfs"), opts);
    REQUIRE_FALSE(again.ok);
    REQUIRE(again.error.contains(QStringLiteral("already exists")));
    const QString symlinkParent = temp.filePath(QStringLiteral("symdir"));
    REQUIRE(::symlink(QFile::encodeName(temp.path()).constData(), QFile::encodeName(symlinkParent).constData()) == 0);
    EmbeddedExtractionOptions symOpts;
    symOpts.rootName = QStringLiteral("other");
    const EmbeddedExtractionResult symEx = extractEmbeddedFilesystem(r, symlinkParent, QStringLiteral("x"), symOpts);
    REQUIRE_FALSE(symEx.ok);
    REQUIRE(symEx.error.contains(QStringLiteral("symbolic-link")));

    // Cancellation leaves no partial published directory.
    QTemporaryDir cancelTemp;
    REQUIRE(cancelTemp.isValid());
    CancellationToken cancelled;
    cancelled.cancel();
    const EmbeddedExtractionResult cancelEx = extractEmbeddedFilesystem(r, cancelTemp.path(), QStringLiteral("cancel.sqfs"), opts, cancelled);
    REQUIRE_FALSE(cancelEx.ok);
    REQUIRE(cancelEx.cancelled);
    REQUIRE_FALSE(QFileInfo::exists(QDir(cancelTemp.path()).filePath(QStringLiteral("out"))));

    // File-count bounds truncate rather than exceeding configured limits.
    QTemporaryDir limitTemp;
    REQUIRE(limitTemp.isValid());
    EmbeddedExtractionOptions limited;
    limited.rootName = QStringLiteral("limited");
    limited.limits.maxExtractFiles = 2;
    const EmbeddedExtractionResult limEx = extractEmbeddedFilesystem(r, limitTemp.path(), QStringLiteral("out.sqfs"), limited);
    REQUIRE(limEx.ok);
    REQUIRE(limEx.truncated);
    REQUIRE(limEx.filesWritten <= 2);
    REQUIRE(limEx.warnings.filter(QStringLiteral("count bound reached")).size() == 1);
}

TEST_CASE("extraction creates safe hardlinks and rejects unsafe CPIO names", "[embedded][extract]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeCpio(sampleCpioEntries(), false)));
    REQUIRE(r.ok);
    EmbeddedExtractionOptions opts;
    opts.rootName = QStringLiteral("cpio-out");
    const EmbeddedExtractionResult ex = extractEmbeddedFilesystem(r, temp.path(), QStringLiteral("cpio"), opts);
    REQUIRE(ex.ok);
    INFO(ex.error.toStdString());
    REQUIRE(ex.hardlinksCreated == 1);
    struct stat a{}, b{};
    const QString aPath = QDir(ex.destination).filePath(QStringLiteral("cpio-newc/a.txt"));
    const QString bPath = QDir(ex.destination).filePath(QStringLiteral("cpio-newc/b.txt"));
    REQUIRE(::lstat(QFile::encodeName(aPath).constData(), &a) == 0);
    REQUIRE(::lstat(QFile::encodeName(bPath).constData(), &b) == 0);
    REQUIRE(S_ISREG(a.st_mode));
    REQUIRE(S_ISREG(b.st_mode));
    REQUIRE(a.st_ino == b.st_ino);
    REQUIRE((b.st_mode & 0111) == 0);
    REQUIRE(readAll(bPath) == QByteArrayLiteral("hardlinked-content"));

    // Traversal-named entry results in no escaped file.
    QVector<CpioEntry> entries = sampleCpioEntries();
    entries.append({QStringLiteral("../../escaped.txt"), 0100644, QByteArrayLiteral("no"), 99, 1});
    auto evil = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeCpio(entries, false)));
    QTemporaryDir evilTemp;
    EmbeddedExtractionOptions eo;
    eo.rootName = QStringLiteral("evil-out");
    const EmbeddedExtractionResult evilEx = extractEmbeddedFilesystem(evil, evilTemp.path(), QStringLiteral("evil"), eo);
    REQUIRE_FALSE(QFileInfo::exists(evilTemp.filePath(QStringLiteral("../escaped.txt"))));
    REQUIRE_FALSE(QFileInfo::exists(QDir(evilTemp.path()).filePath(QStringLiteral("escaped.txt"))));
    if (evilEx.ok && QFileInfo::exists(evilEx.destination)) {
        // Ensure no file escaped into the parent of the extraction root.
        const QDir parent(evilTemp.path());
        REQUIRE_FALSE(parent.exists(QStringLiteral("../escaped.txt")));
    }
}

TEST_CASE("embedded Linux analysis separates present files from reference-only paths and parses packages/certificates", "[embedded][analysis]")
{
    QVector<CpioEntry> entries;
    entries.append({QStringLiteral("./etc/init.d/rcS"), 0100755, QByteArrayLiteral("#!/bin/sh\nstart-stop-daemon -S -x dnsmasq\n"), 2, 1});
    entries.append({QStringLiteral("./etc/config"), 0100644,
                    QByteArrayLiteral("missing=/usr/sbin/missing-service\npresent=/etc/init.d/rcS\nlisten=0.0.0.0:80\n"), 3, 1});
    entries.append({QStringLiteral("./etc/os-release"), 0100644,
                    QByteArrayLiteral("PRETTY_NAME=\"Fixture Linux 2.0\"\nVERSION_ID=\"2.0\"\n"), 4, 1});
    entries.append({QStringLiteral("./var/lib/opkg/status"), 0100644,
                    QByteArrayLiteral("Package: busybox\nVersion: 1.36.1\nArchitecture: arm\nStatus: install user installed\nDepends: libc\n\nPackage: libc\nVersion: 1.2.3\nArchitecture: arm\nStatus: install user installed\n\n"), 5, 1});
    entries.append({QStringLiteral("./etc/cert.pem"), 0100644, readAll(fixturePath(QStringLiteral("crypto/leaf.pem"))), 6, 1});
    entries.append({QStringLiteral("./usr/lib/libfoo.so.1"), 0100644, QByteArrayLiteral("not-elf"), 7, 1});
    entries.append({QStringLiteral("./bin/busybox"), 0100755, QByteArrayLiteral("BusyBox v1.36.1 (2026-01-01 00:00:00 UTC) multi-call binary.\n"), 8, 1});
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(makeCpio(entries, false)));
    REQUIRE(r.ok);
    const EmbeddedAnalysisResult a = analyzeEmbeddedLinux(r);
    REQUIRE(a.ok);
    REQUIRE(a.osReleasePrettyName == QStringLiteral("Fixture Linux 2.0"));
    REQUIRE(a.osReleaseVersion == QStringLiteral("2.0"));
    REQUIRE(a.busyboxVersion == QStringLiteral("1.36.1"));
    REQUIRE(a.packages.size() >= 3); // os-release + two opkg records
    int opkgCount = 0;
    for (const auto &p : a.packages) {
        if (p.manager == QStringLiteral("opkg") && p.name == QStringLiteral("busybox") && p.version == QStringLiteral("1.36.1"))
            ++opkgCount;
    }
    REQUIRE(opkgCount == 1);
    REQUIRE(a.certificates.size() == 1);
    REQUIRE(a.certificates.front().parsed);
    REQUIRE(a.certificates.front().subject.contains(QStringLiteral("FirmwareScope Test Signer")));
    REQUIRE_FALSE(a.certificates.front().signatureVerified);
    bool foundMissingRef = false;
    bool foundPresentRef = false;
    for (const auto &ref : a.references) {
        if (ref.reference == QStringLiteral("/usr/sbin/missing-service") && !ref.targetPresentInImage && ref.confidence == QStringLiteral("declared_in_config"))
            foundMissingRef = true;
        if (ref.reference == QStringLiteral("/etc/init.d/rcS") && ref.targetPresentInImage)
            foundPresentRef = true;
    }
    REQUIRE(foundMissingRef);
    REQUIRE(foundPresentRef);
    REQUIRE(a.referenceOnlyCount >= 1);
    REQUIRE_FALSE(a.initSystemHints.isEmpty());
    const QJsonObject json = embeddedAnalysisToJson(a);
    REQUIRE(json.value(QStringLiteral("referenceOnlyCount")).toInt() == a.referenceOnlyCount);
    const QJsonArray refs = json.value(QStringLiteral("references")).toArray();
    REQUIRE_FALSE(refs.isEmpty());
    for (const QJsonValue &v : refs) {
        REQUIRE(v.toObject().value(QStringLiteral("interpretationLimit")).toString().contains(QStringLiteral("not established")));
    }
}

TEST_CASE("PE embedded analysis classifies executable without executing it", "[embedded][analysis][pe]")
{
    const QByteArray pe = readAll(fixturePath(QStringLiteral("embedded/pe-sample.exe")));
    auto r = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(pe));
    REQUIRE(r.ok);
    REQUIRE(r.formatKey == QStringLiteral("executable.pe"));
    const EmbeddedAnalysisResult a = analyzeEmbeddedLinux(r);
    REQUIRE(a.ok);
    // A top-level exe is represented as an executable node; analyzer inspects it as a PE executable.
    REQUIRE(a.executables.size() == 1);
    REQUIRE(a.executables.front().format.contains(QStringLiteral("PE")));
}
