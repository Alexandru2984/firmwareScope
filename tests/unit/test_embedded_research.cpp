#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "component/ComponentInventory.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "formats/DeviceTree.h"
#include "formats/EmbeddedResearch.h"
#include "executables/Executable.h"

#include <QByteArray>
#include <QCryptographicHash>
#include <QFile>
#include <QTemporaryDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>

#include <zlib.h>

#include <cstring>
#include <functional>
#include <algorithm>

using namespace fs;
using Catch::Matchers::ContainsSubstring;

namespace {

void putBe32(QByteArray &out, qsizetype offset, quint32 v)
{
    out[offset] = static_cast<char>((v >> 24) & 0xFF);
    out[offset + 1] = static_cast<char>((v >> 16) & 0xFF);
    out[offset + 2] = static_cast<char>((v >> 8) & 0xFF);
    out[offset + 3] = static_cast<char>(v & 0xFF);
}

void putBe64(QByteArray &out, qsizetype offset, quint64 v)
{
    putBe32(out, offset, static_cast<quint32>(v >> 32));
    putBe32(out, offset + 4, static_cast<quint32>(v & 0xFFFFFFFFu));
}

void putLe32(QByteArray &out, qsizetype offset, quint32 v)
{
    for (int i = 0; i < 4; ++i)
        out[offset + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void putLe64(QByteArray &out, qsizetype offset, quint64 v)
{
    for (int i = 0; i < 8; ++i)
        out[offset + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void putLe16(QByteArray &out, qsizetype offset, quint16 v)
{
    out[offset] = static_cast<char>(v & 0xFF);
    out[offset + 1] = static_cast<char>((v >> 8) & 0xFF);
}

void appendBe32(QByteArray &out, quint32 v)
{
    const qsizetype pos = out.size();
    out.append(QByteArray(4, '\0'));
    putBe32(out, pos, v);
}

quint32 crc32Of(const QByteArray &data)
{
    return static_cast<quint32>(::crc32(0L, reinterpret_cast<const Bytef *>(data.constData()), static_cast<uInt>(data.size())));
}

QByteArray cells(std::initializer_list<quint32> values)
{
    QByteArray out;
    for (quint32 v : values)
        appendBe32(out, v);
    return out;
}

QByteArray cstr(const QString &s)
{
    return s.toUtf8() + QByteArray(1, '\0');
}

QByteArray sha256Raw(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}

struct TestProp {
    QString name;
    QByteArray value;
};

struct TestNode {
    QString name;
    QVector<TestProp> props;
    QVector<TestNode> children;
};

QByteArray makeTestFdt(const TestNode &root)
{
    QByteArray strings;
    QHash<QString, quint32> offsets;
    auto nameOff = [&](const QString &name) -> quint32 {
        if (offsets.contains(name))
            return offsets.value(name);
        const quint32 off = static_cast<quint32>(strings.size());
        strings += name.toUtf8();
        strings.append('\0');
        offsets.insert(name, off);
        return off;
    };
    QByteArray structure;
    auto addProp = [&](const TestProp &p) {
        appendBe32(structure, 3);
        appendBe32(structure, static_cast<quint32>(p.value.size()));
        appendBe32(structure, nameOff(p.name));
        structure += p.value;
        while (structure.size() % 4 != 0)
            structure.append('\0');
    };
    std::function<void(const TestNode &)> addNode = [&](const TestNode &n) {
        appendBe32(structure, 1);
        structure += n.name.toUtf8();
        structure.append('\0');
        while (structure.size() % 4 != 0)
            structure.append('\0');
        for (const TestProp &p : n.props)
            addProp(p);
        for (const TestNode &c : n.children)
            addNode(c);
        appendBe32(structure, 2);
    };
    addNode(root);
    appendBe32(structure, 9);
    const quint32 header = 40;
    const quint32 rsv = header;
    const quint32 offStruct = header + 16;
    const quint32 offStrings = offStruct + static_cast<quint32>(structure.size());
    const quint32 total = offStrings + static_cast<quint32>(strings.size());
    QByteArray out(static_cast<qsizetype>(total), '\0');
    putBe32(out, 0, 0xd00dfeedu);
    putBe32(out, 4, total);
    putBe32(out, 8, offStruct);
    putBe32(out, 12, offStrings);
    putBe32(out, 16, rsv);
    putBe32(out, 20, 17);
    putBe32(out, 24, 16);
    putBe32(out, 28, 0);
    putBe32(out, 32, static_cast<quint32>(strings.size()));
    putBe32(out, 36, static_cast<quint32>(structure.size()));
    std::memcpy(out.data() + offStruct, structure.constData(), static_cast<size_t>(structure.size()));
    std::memcpy(out.data() + offStrings, strings.constData(), static_cast<size_t>(strings.size()));
    return out;
}

TestNode makeRichFdt()
{
    TestNode root;
    root.name = QString();
    root.props = {{QStringLiteral("model"), cstr(QStringLiteral("FirmwareScope Test Board"))},
                  {QStringLiteral("compatible"), cstr(QStringLiteral("firmwarescope,board")) + cstr(QStringLiteral("simple-bus"))},
                  {QStringLiteral("#address-cells"), cells({2})},
                  {QStringLiteral("#size-cells"), cells({1})}};

    TestNode memory;
    memory.name = QStringLiteral("memory@40000000");
    memory.props = {{QStringLiteral("device_type"), cstr(QStringLiteral("memory"))},
                    {QStringLiteral("reg"), cells({0, 0x40000000u, 0x100000u})}};
    root.children.append(memory);

    TestNode reserved;
    reserved.name = QStringLiteral("reserved-memory");
    reserved.props = {{QStringLiteral("#address-cells"), cells({2})}, {QStringLiteral("#size-cells"), cells({1})}};
    TestNode sec;
    sec.name = QStringLiteral("secure@50000000");
    sec.props = {{QStringLiteral("reg"), cells({0, 0x50000000u, 0x10000u})}, {QStringLiteral("no-map"), {}}};
    reserved.children.append(sec);
    TestNode fw;
    fw.name = QStringLiteral("fw@51000000");
    fw.props = {{QStringLiteral("reg"), cells({0, 0x51000000u, 0x2000u})}, {QStringLiteral("reusable"), {}}};
    reserved.children.append(fw);
    root.children.append(reserved);

    TestNode cpus;
    cpus.name = QStringLiteral("cpus");
    cpus.props = {{QStringLiteral("#address-cells"), cells({1})}, {QStringLiteral("#size-cells"), cells({0})}};
    TestNode cpu;
    cpu.name = QStringLiteral("cpu@0");
    cpu.props = {{QStringLiteral("device_type"), cstr(QStringLiteral("cpu"))},
                 {QStringLiteral("compatible"), cstr(QStringLiteral("arm,cortex-a53"))},
                 {QStringLiteral("reg"), cells({0})}};
    cpus.children.append(cpu);
    root.children.append(cpus);

    TestNode intc;
    intc.name = QStringLiteral("intc@60000000");
    intc.props = {{QStringLiteral("compatible"), cstr(QStringLiteral("arm,gic-v3"))},
                  {QStringLiteral("interrupt-controller"), {}},
                  {QStringLiteral("#interrupt-cells"), cells({3})},
                  {QStringLiteral("reg"), cells({0, 0x60000000u, 0x10000u})},
                  {QStringLiteral("phandle"), cells({1})}};
    root.children.append(intc);

    TestNode clk;
    clk.name = QStringLiteral("clock@61000000");
    clk.props = {{QStringLiteral("compatible"), cstr(QStringLiteral("fixed-clock"))},
                 {QStringLiteral("#clock-cells"), cells({1})},
                 {QStringLiteral("reg"), cells({0, 0x61000000u, 0x100u})},
                 {QStringLiteral("phandle"), cells({2})}};
    root.children.append(clk);

    TestNode soc;
    soc.name = QStringLiteral("soc");
    soc.props = {{QStringLiteral("compatible"), cstr(QStringLiteral("simple-bus"))},
                 {QStringLiteral("#address-cells"), cells({1})},
                 {QStringLiteral("#size-cells"), cells({1})},
                 {QStringLiteral("ranges"), cells({0x1000u, 0, 0x20000000u, 0x10000u})}};
    TestNode serial;
    serial.name = QStringLiteral("serial@1000");
    serial.props = {{QStringLiteral("compatible"), cstr(QStringLiteral("ns16550a"))},
                    {QStringLiteral("reg"), cells({0x1000u, 0x100u})},
                    {QStringLiteral("interrupt-parent"), cells({1})},
                    {QStringLiteral("interrupts"), cells({0, 33, 4})},
                    {QStringLiteral("clocks"), cells({2, 5})},
                    {QStringLiteral("clock-names"), cstr(QStringLiteral("baud"))}};
    soc.children.append(serial);
    root.children.append(soc);

    TestNode aliases;
    aliases.name = QStringLiteral("aliases");
    aliases.props = {{QStringLiteral("serial0"), cstr(QStringLiteral("/soc/serial@1000"))}};
    root.children.append(aliases);

    TestNode chosen;
    chosen.name = QStringLiteral("chosen");
    chosen.props = {{QStringLiteral("stdout-path"), cstr(QStringLiteral("serial0:115200n8"))},
                    {QStringLiteral("bootargs"), cstr(QStringLiteral("console=ttyS0"))},
                    {QStringLiteral("linux,initrd-start"), cells({0x42000000u})},
                    {QStringLiteral("linux,initrd-end"), cells({0x42100000u})}};
    root.children.append(chosen);
    return root;
}

QByteArray makeUImagePayload(const QByteArray &payload, quint8 type, quint8 comp, bool corruptDataCrc = false)
{
    QByteArray img(64, '\0');
    putBe32(img, 0, 0x27051956u);
    putBe32(img, 8, 1700000000u);
    putBe32(img, 12, static_cast<quint32>(payload.size()));
    putBe32(img, 16, 0x80008000u);
    putBe32(img, 20, 0x80008000u);
    const quint32 dcrc = crc32Of(payload);
    putBe32(img, 24, corruptDataCrc ? (dcrc ^ 0x12345678u) : dcrc);
    img[28] = 5; // Linux
    img[29] = 2; // ARM
    img[30] = static_cast<char>(type);
    img[31] = static_cast<char>(comp);
    const QByteArray name = QByteArrayLiteral("test-kernel");
    std::memcpy(img.data() + 32, name.constData(), static_cast<size_t>(name.size()));
    QByteArray zeroed = img;
    putBe32(zeroed, 4, 0);
    putBe32(img, 4, crc32Of(zeroed));
    return img + payload;
}

QByteArray makeFitBlob(const QByteArray &kernel, const QByteArray &fdtPayload, bool corruptHash, bool missingConfigTarget)
{
    TestNode root;
    root.name = QString();
    root.props = {{QStringLiteral("description"), cstr(QStringLiteral("Fixture FIT"))},
                  {QStringLiteral("compatible"), cstr(QStringLiteral("firmwarescope,fit-test"))}};
    TestNode images;
    images.name = QStringLiteral("images");

    TestNode kernelNode;
    kernelNode.name = QStringLiteral("kernel@1");
    kernelNode.props = {{QStringLiteral("description"), cstr(QStringLiteral("Fixture kernel"))},
                        {QStringLiteral("type"), cstr(QStringLiteral("kernel"))},
                        {QStringLiteral("arch"), cstr(QStringLiteral("arm"))},
                        {QStringLiteral("os"), cstr(QStringLiteral("linux"))},
                        {QStringLiteral("compression"), cstr(QStringLiteral("none"))},
                        {QStringLiteral("load"), cells({0x80008000u})},
                        {QStringLiteral("entry"), cells({0x80008000u})},
                        {QStringLiteral("data"), kernel}};
    TestNode hash;
    hash.name = QStringLiteral("hash@1");
    QByteArray expected = sha256Raw(kernel);
    if (corruptHash)
        expected[0] = static_cast<char>(expected[0] ^ 0xFF);
    hash.props = {{QStringLiteral("algo"), cstr(QStringLiteral("sha256"))}, {QStringLiteral("value"), expected}};
    kernelNode.children.append(hash);
    TestNode crcHash;
    crcHash.name = QStringLiteral("hash@2");
    QByteArray crcValue(4, '\0');
    putBe32(crcValue, 0, crc32Of(kernel));
    crcHash.props = {{QStringLiteral("algo"), cstr(QStringLiteral("crc32"))}, {QStringLiteral("value"), crcValue}};
    kernelNode.children.append(crcHash);
    TestNode sig;
    sig.name = QStringLiteral("signature@1");
    sig.props = {{QStringLiteral("algo"), cstr(QStringLiteral("sha256,rsa2048"))},
                 {QStringLiteral("key-name-hint"), cstr(QStringLiteral("fixture-key"))},
                 {QStringLiteral("value"), QByteArray(32, '\x5A')}};
    kernelNode.children.append(sig);
    images.children.append(kernelNode);

    TestNode fdtNode;
    fdtNode.name = QStringLiteral("fdt@1");
    fdtNode.props = {{QStringLiteral("type"), cstr(QStringLiteral("flat_dt"))},
                     {QStringLiteral("arch"), cstr(QStringLiteral("arm"))},
                     {QStringLiteral("compression"), cstr(QStringLiteral("none"))},
                     {QStringLiteral("data"), fdtPayload}};
    images.children.append(fdtNode);
    root.children.append(images);

    TestNode configs;
    configs.name = QStringLiteral("configurations");
    configs.props = {{QStringLiteral("default"), cstr(QStringLiteral("config-1"))}};
    TestNode config;
    config.name = QStringLiteral("config-1");
    config.props = {{QStringLiteral("description"), cstr(QStringLiteral("Default config"))},
                    {QStringLiteral("kernel"), cstr(QStringLiteral("kernel@1"))},
                    {QStringLiteral("fdt"), cstr(missingConfigTarget ? QStringLiteral("missing@2") : QStringLiteral("fdt@1"))}};
    configs.children.append(config);
    root.children.append(configs);
    return makeTestFdt(root);
}

quint32 fdtU32(const QByteArray &bytes, qsizetype off)
{
    return (quint32(quint8(bytes[off])) << 24) | (quint32(quint8(bytes[off + 1])) << 16) |
           (quint32(quint8(bytes[off + 2])) << 8) | quint32(quint8(bytes[off + 3]));
}

QByteArray makeIfdFixture()
{
    QByteArray image(0x2800, '\0');
    putLe32(image, 0x10, 0x0FF0A55Au);
    // FCBA = 2 -> 0x20, FRBA = 5 -> 0x50.
    putLe32(image, 0x14, 0x00050002u);
    putLe32(image, 0x18, 0x00060003u);
    putLe32(image, 0x1C, 0x00070004u);
    putLe32(image, 0x20, 0x12345678u); // FLCOMP
    // Region 0 descriptor 0x0-0xFFF.
    putLe32(image, 0x50, 0x00000000u);
    // Region 1 BIOS 0x1000-0x1FFF.
    putLe32(image, 0x54, 0x00010001u);
    // Region 2 ME 0x2000-0x2FFF (extends beyond image and is clipped).
    putLe32(image, 0x58, 0x00020002u);
    // Region 3 erased/unused.
    putLe32(image, 0x5C, 0xFFFFFFFFu);
    // Region 4 starts at 0x10000, beyond image.
    putLe32(image, 0x60, 0x00130010u);
    // Region 5 reversed (base 0x20000 > limit 0x10000).
    putLe32(image, 0x64, 0x00100020u);
    // Region 8 EC 0x3000-0x3FFF.
    putLe32(image, 0x70, 0x00030003u);
    return image;
}

QByteArray cbfsFile(const QString &name, quint32 type, const QByteArray &data, bool withAttrs, bool corruptOffset = false)
{
    const int nameBytes = name.toUtf8().size() + 1;
    const int attrOff = withAttrs ? ((24 + nameBytes + 3) & ~3) : 0;
    QVector<QPair<quint32, QByteArray>> attrs;
    if (withAttrs) {
        QByteArray compression(16, '\0');
        putBe32(compression, 0, 0x42435A4Cu); // 'BCZL'
        putBe32(compression, 4, 16);
        putBe32(compression, 8, 0);
        putBe32(compression, 12, static_cast<quint32>(data.size()));
        attrs.append({0x42435A4Cu, compression});
        QByteArray stage(24, '\0');
        putBe32(stage, 0, 0x53746748u); // 'StgH'
        putBe32(stage, 4, 24);
        putBe64(stage, 8, 0x82000000ULL);
        putBe32(stage, 16, 0x20);
        putBe32(stage, 20, static_cast<quint32>(data.size() + 0x1000));
        attrs.append({0x53746748u, stage});
    }
    int dataOff = attrOff + 24 + nameBytes;
    if (withAttrs) {
        int attrBytes = 0;
        for (const auto &a : attrs)
            attrBytes += 8 + a.second.size();
        dataOff = attrOff + attrBytes;
    }
    while (dataOff % 4 != 0)
        ++dataOff;
    if (corruptOffset)
        dataOff = 8;
    QByteArray out(dataOff + data.size(), '\0');
    std::memcpy(out.data(), "LARCHIVE", 8);
    putBe32(out, 8, static_cast<quint32>(data.size()));
    putBe32(out, 12, type);
    putBe32(out, 16, static_cast<quint32>(attrOff));
    putBe32(out, 20, static_cast<quint32>(dataOff));
    std::memcpy(out.data() + 24, name.toUtf8().constData(), static_cast<size_t>(nameBytes));
    if (withAttrs) {
        int pos = attrOff;
        for (const auto &a : attrs) {
            std::memcpy(out.data() + pos, a.second.constData(), static_cast<size_t>(a.second.size()));
            pos += a.second.size();
        }
    }
    std::memcpy(out.data() + dataOff, data.constData(), static_cast<size_t>(data.size()));
    return out;
}

QByteArray makeCbfsFixture(bool withCorruptEntry = false)
{
    QByteArray image(0x400, '\0');
    putBe32(image, 0, 0x4F524243u); // ORBC
    putBe32(image, 4, 0x31313132u);
    putBe32(image, 8, 0x400); // romsize
    putBe32(image, 12, 0x40);
    putBe32(image, 16, 64);
    putBe32(image, 20, 0x40); // files start
    putBe32(image, 24, 0xAA64u);
    QByteArray f1 = cbfsFile(QStringLiteral("bootblock"), 0x01, QByteArrayLiteral("BOOTBLOCK-DATA"), false);
    std::memcpy(image.data() + 0x40, f1.constData(), static_cast<size_t>(f1.size()));
    qsizetype next = 0x40 + ((f1.size() + 63) & ~qsizetype(63));
    QByteArray f2 = cbfsFile(QStringLiteral("stage1"), 0x11, QByteArrayLiteral("STAGE-DATA-1234"), true);
    std::memcpy(image.data() + next, f2.constData(), static_cast<size_t>(f2.size()));
    next += (f2.size() + 63) & ~qsizetype(63);
    if (withCorruptEntry)
        std::memcpy(image.data() + next, "NOTLARCH", 8);
    else {
        QByteArray f3 = cbfsFile(QStringLiteral("raw"), 0x50, QByteArrayLiteral("RAWDATA"), false);
        std::memcpy(image.data() + next, f3.constData(), static_cast<size_t>(f3.size()));
    }
    return image;
}

QByteArray makeMbrFixture()
{
    QByteArray image(4096, '\0');
    // Entry 0: bootable Linux partition.
    image[446] = static_cast<char>(0x80);
    image[446 + 4] = static_cast<char>(0x83);
    putLe32(image, 446 + 8, 1);
    putLe32(image, 446 + 12, 2);
    // Entry 1: second primary partition.
    image[462 + 4] = static_cast<char>(0x07);
    putLe32(image, 462 + 8, 3);
    putLe32(image, 462 + 12, 2);
    image[510] = static_cast<char>(0x55);
    image[511] = static_cast<char>(0xAA);
    return image;
}

struct GptBuild {
    QByteArray image;
    QByteArray entries;
};

void writeGptHeader(QByteArray &image, qsizetype offset, quint64 currentLba, quint64 alternateLba, quint64 entriesLba,
                    quint32 numEntries, quint32 entrySize, quint32 entriesCrc)
{
    QByteArray h(92, '\0');
    std::memcpy(h.data(), "EFI PART", 8);
    putLe32(h, 8, 0x00010000u);
    putLe32(h, 12, 92);
    putLe32(h, 16, 0);
    putLe64(h, 24, currentLba);
    putLe64(h, 32, alternateLba);
    putLe64(h, 40, 34);
    putLe64(h, 48, 62);
    // Disk GUID bytes (mixed endian arbitrary stable value).
    for (int i = 0; i < 16; ++i)
        h[56 + i] = static_cast<char>(0x10 + i);
    putLe64(h, 72, entriesLba);
    putLe32(h, 80, numEntries);
    putLe32(h, 84, entrySize);
    putLe32(h, 88, entriesCrc);
    putLe32(h, 16, crc32Of(h));
    std::memcpy(image.data() + offset, h.constData(), 92);
}

QByteArray makeGptFixture(bool corruptEntryCrc = false)
{
    QByteArray image(64 * 512, '\0');
    // Protective MBR.
    image[446 + 4] = static_cast<char>(0xEE);
    putLe32(image, 446 + 8, 1);
    putLe32(image, 446 + 12, 63);
    image[510] = static_cast<char>(0x55);
    image[511] = static_cast<char>(0xAA);
    QByteArray entries(4 * 128, '\0');
    // Entry 0.
    for (int i = 0; i < 16; ++i)
        entries[i] = static_cast<char>(0x20 + i);
    for (int i = 0; i < 16; ++i)
        entries[16 + i] = static_cast<char>(0x40 + i);
    putLe64(entries, 32, 34);
    putLe64(entries, 40, 40);
    putLe32(entries, 48, 0x8000000000000001ULL & 0xFFFFFFFFu);
    const QString name = QStringLiteral("EFI System");
    for (int i = 0; i < name.size(); ++i)
        putLe16(entries, 56 + i * 2, name.at(i).unicode());
    // Entry 1.
    for (int i = 0; i < 16; ++i)
        entries[128 + i] = static_cast<char>(0x60 + i);
    for (int i = 0; i < 16; ++i)
        entries[128 + 16 + i] = static_cast<char>(0x80 + i);
    putLe64(entries, 128 + 32, 41);
    putLe64(entries, 128 + 40, 50);
    const QString name2 = QStringLiteral("Data");
    for (int i = 0; i < name2.size(); ++i)
        putLe16(entries, 128 + 56 + i * 2, name2.at(i).unicode());
    quint32 entryCrc = crc32Of(entries);
    if (corruptEntryCrc)
        entryCrc ^= 0x55AA55AAu;
    std::memcpy(image.data() + 2 * 512, entries.constData(), static_cast<size_t>(entries.size()));
    writeGptHeader(image, 512, 1, 63, 2, 4, 128, entryCrc);
    writeGptHeader(image, 63 * 512, 63, 1, 2, 4, 128, entryCrc);
    return image;
}

void putEndian16(QByteArray &out, qsizetype offset, quint16 v, bool big)
{
    if (big) {
        out[offset] = static_cast<char>((v >> 8) & 0xFF);
        out[offset + 1] = static_cast<char>(v & 0xFF);
    } else {
        out[offset] = static_cast<char>(v & 0xFF);
        out[offset + 1] = static_cast<char>((v >> 8) & 0xFF);
    }
}

void putEndian32(QByteArray &out, qsizetype offset, quint32 v, bool big)
{
    if (big)
        putBe32(out, offset, v);
    else
        putLe32(out, offset, v);
}

void putEndian64(QByteArray &out, qsizetype offset, quint64 v, bool big)
{
    if (big)
        putBe64(out, offset, v);
    else
        putLe64(out, offset, v);
}

QByteArray makeElfArch(quint16 machine, bool is64, bool bigEndian, quint64 entry = 0x1000, quint8 osAbi = 3,
                       quint32 flags = 0)
{
    QByteArray out(is64 ? 64 : 52, '\0');
    out[0] = 0x7F;
    out[1] = 'E';
    out[2] = 'L';
    out[3] = 'F';
    out[4] = is64 ? 2 : 1;
    out[5] = bigEndian ? 2 : 1;
    out[6] = 1;
    out[7] = static_cast<char>(osAbi);
    putEndian16(out, 16, 2, bigEndian); // ET_EXEC
    putEndian16(out, 18, machine, bigEndian);
    putEndian32(out, 20, 1, bigEndian);
    if (is64)
        putEndian64(out, 24, entry, bigEndian);
    else
        putEndian32(out, 24, static_cast<quint32>(entry), bigEndian);
    putEndian32(out, is64 ? 48 : 36, flags, bigEndian);
    putEndian16(out, is64 ? 52 : 40, is64 ? 64 : 52, bigEndian);
    putEndian16(out, is64 ? 54 : 42, is64 ? 56 : 32, bigEndian);
    putEndian16(out, is64 ? 56 : 44, 0, bigEndian); // phnum
    putEndian16(out, is64 ? 58 : 46, is64 ? 64 : 40, bigEndian);
    putEndian16(out, is64 ? 60 : 48, 0, bigEndian); // shnum
    putEndian16(out, is64 ? 62 : 50, 0, bigEndian);
    return out;
}

QByteArray makePeArch(quint16 machine, bool is64)
{
    QByteArray image(0x220, '\0');
    image[0] = 'M';
    image[1] = 'Z';
    putLe32(image, 0x3C, 0x40);
    std::memcpy(image.data() + 0x40, "PE\0\0", 4);
    putLe16(image, 0x44, machine);
    putLe16(image, 0x46, 1); // one section
    putLe16(image, 0x54, 0xE0); // optional header size
    putLe16(image, 0x56, 0x0022);
    const qsizetype opt = 0x58;
    putLe16(image, opt, is64 ? 0x20B : 0x10B);
    putLe32(image, opt + 16, 0x1000); // entry RVA
    putLe32(image, opt + 20, 0x1000); // base of code
    if (is64)
        putLe64(image, opt + 24, 0x140000000ULL);
    else
        putLe32(image, opt + 28, 0x00400000u);
    putLe32(image, opt + 32, 0x1000);
    putLe32(image, opt + 36, 0x200);
    putLe32(image, opt + 56, 0x2000);
    putLe32(image, opt + 60, 0x200);
    putLe16(image, opt + 68, 2);
    putLe32(image, opt + (is64 ? 108 : 92), 0); // NumberOfRvaAndSizes
    const qsizetype sec = opt + 0xE0;
    std::memcpy(image.data() + sec, ".text\0\0\0", 8);
    putLe32(image, sec + 8, 0x20);
    putLe32(image, sec + 12, 0x1000);
    putLe32(image, sec + 16, 0x20);
    putLe32(image, sec + 20, 0x200);
    putLe32(image, sec + 36, 0x60000020u);
    for (int i = 0; i < 32; ++i)
        image[0x200 + i] = static_cast<char>(0x90);
    return image;
}

QByteArray makeTeArch(quint16 machine)
{
    QByteArray image(0x80, '\0');
    image[0] = 'V';
    image[1] = 'Z';
    putLe16(image, 2, machine);
    image[4] = 1; // one section
    image[5] = 10; // EFI application subsystem
    putLe16(image, 6, 40); // StrippedSize
    putLe32(image, 8, 0x1000);
    putLe32(image, 12, 0x1000);
    putLe64(image, 16, 0x140000000ULL);
    const qsizetype sec = 40;
    std::memcpy(image.data() + sec, ".text\0\0\0", 8);
    putLe32(image, sec + 8, 0x20);
    putLe32(image, sec + 12, 0x1000);
    putLe32(image, sec + 16, 0x20);
    putLe32(image, sec + 20, 0x60);
    putLe32(image, sec + 36, 0x60000020u);
    for (int i = 0; i < 32; ++i)
        image[0x60 + i] = static_cast<char>(0xCC);
    return image;
}

QByteArray readFixture(const QString &relativePath)
{
    QFile f(QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QLatin1Char('/') + relativePath);
    REQUIRE(f.open(QIODevice::ReadOnly));
    return f.readAll();
}

QByteArray makePeFixture()
{
    QByteArray image(0x200, '\0');
    image[0] = 'M';
    image[1] = 'Z';
    putLe32(image, 0x3C, 0x40);
    std::memcpy(image.data() + 0x40, "PE\0\0", 4);
    putLe16(image, 0x44, 0x8664); // x86-64
    putLe16(image, 0x46, 0);
    putLe16(image, 0x54, 0xF0); // optional header size
    putLe16(image, 0x56, 0x0022);
    putLe16(image, 0x58, 0x20B); // PE32+
    putLe32(image, 0x58 + 16, 0x1000); // entry RVA
    putLe64(image, 0x58 + 24, 0x140000000ULL); // image base
    putLe32(image, 0x58 + 56, 0x1000); // sizeOfImage
    putLe32(image, 0x58 + 60, 0x200); // sizeOfHeaders
    putLe16(image, 0x58 + 68, 2); // subsystem
    return image;
}

} // namespace

TEST_CASE("FDT parser validates header/blocks and decodes semantics conservatively", "[embedded][research][dt]")
{
    const QByteArray blob = makeTestFdt(makeRichFdt());
    const DeviceTreeDocument doc = parseDeviceTree(VectorByteSource(blob), 0, static_cast<uint64_t>(blob.size()));
    INFO(doc.error.toStdString());
    INFO(doc.warnings.join(QStringLiteral(" | ")).toStdString());
    REQUIRE(doc.ok);
    REQUIRE(doc.version == 17);
    REQUIRE(doc.lastCompVersion == 16);
    REQUIRE(doc.nodes.size() >= 10);
    REQUIRE(doc.totalsize == static_cast<uint32_t>(blob.size()));
    REQUIRE(doc.findPath(QStringLiteral("/memory@40000000")) >= 0);
    REQUIRE(doc.findPath(QStringLiteral("/soc/serial@1000")) >= 0);
    REQUIRE(doc.resolvePhandle(1) == doc.findPath(QStringLiteral("/intc@60000000")));
    REQUIRE(doc.resolvePhandle(2) == doc.findPath(QStringLiteral("/clock@61000000")));

    REQUIRE(doc.memoryRanges.size() == 1);
    REQUIRE(doc.memoryRanges.front().kind == QStringLiteral("system-memory"));
    REQUIRE(doc.memoryRanges.front().address == 0x40000000ULL);
    REQUIRE(doc.memoryRanges.front().size == 0x100000ULL);
    REQUIRE(doc.memoryRanges.front().path == QStringLiteral("/memory@40000000"));

    REQUIRE(doc.reservedRanges.size() == 2);
    bool sawNoMap = false, sawReusable = false;
    for (const DtMemoryRange &r : doc.reservedRanges) {
        if (r.path == QStringLiteral("/reserved-memory/secure@50000000")) {
            sawNoMap = r.noMap && !r.reusable && r.address == 0x50000000ULL;
        }
        if (r.path == QStringLiteral("/reserved-memory/fw@51000000")) {
            sawReusable = r.reusable && !r.noMap && r.size == 0x2000ULL;
        }
    }
    REQUIRE(sawNoMap);
    REQUIRE(sawReusable);

    REQUIRE(doc.busRanges.size() == 1);
    REQUIRE(doc.busRanges.front().path == QStringLiteral("/soc"));
    REQUIRE(doc.busRanges.front().childBase == 0x1000ULL);
    REQUIRE(doc.busRanges.front().parentBase == 0x20000000ULL);
    REQUIRE(doc.busRanges.front().size == 0x10000ULL);

    REQUIRE(doc.interrupts.size() == 1);
    REQUIRE(doc.interrupts.front().path == QStringLiteral("/soc/serial@1000"));
    REQUIRE(doc.interrupts.front().controllerPath == QStringLiteral("/intc@60000000"));
    REQUIRE(doc.interrupts.front().specifiers == QVector<uint32_t>({0, 33, 4}));
    REQUIRE(doc.interrupts.front().evidence == DtEvidence::Inferred);

    REQUIRE(doc.clockLinks.size() == 1);
    REQUIRE(doc.clockLinks.front().consumerPath == QStringLiteral("/soc/serial@1000"));
    REQUIRE(doc.clockLinks.front().providerPath == QStringLiteral("/clock@61000000"));
    REQUIRE(doc.clockLinks.front().name == QStringLiteral("baud"));
    REQUIRE(doc.clockLinks.front().specifiers == QVector<uint32_t>({5}));

    REQUIRE(doc.aliases.size() == 1);
    REQUIRE(doc.aliases.front().alias == QStringLiteral("serial0"));
    REQUIRE(doc.aliases.front().resolved);
    REQUIRE(doc.chosen.stdoutPath == QStringLiteral("serial0"));
    REQUIRE(doc.chosen.stdoutNodePath == QStringLiteral("/soc/serial@1000"));
    REQUIRE(doc.chosen.bootargs == QStringLiteral("console=ttyS0"));
    REQUIRE(doc.chosen.hasInitrdStart);
    REQUIRE(doc.chosen.hasInitrdEnd);
    REQUIRE(doc.chosen.initrdEnd > doc.chosen.initrdStart);

    bool sawInterruptEdge = false, sawClockRef = false;
    for (const DtTopologyEdge &e : doc.topologyEdges) {
        if (e.kind == QStringLiteral("interrupt") && e.toPath == QStringLiteral("/intc@60000000"))
            sawInterruptEdge = true;
        if (e.kind == QStringLiteral("phandle") && e.property == QStringLiteral("clocks"))
            sawClockRef = true;
    }
    REQUIRE(sawInterruptEdge);
    REQUIRE(sawClockRef);

    const QJsonObject json = deviceTreeToJson(doc, true, true);
    REQUIRE(json.value(QStringLiteral("ok")).toBool());
    REQUIRE(json.value(QStringLiteral("nodes")).toArray().size() == doc.nodes.size());
    REQUIRE(json.value(QStringLiteral("memoryRanges")).toArray().size() == 1);
    REQUIRE(json.value(QStringLiteral("limitations")).toString().contains(QStringLiteral("static")));

    // Bounds: node limit marks the result truncated instead of exceeding the budget.
    DeviceTreeLimits tiny;
    tiny.maxNodes = 2;
    const DeviceTreeDocument limited = parseDeviceTree(VectorByteSource(blob), 0, static_cast<uint64_t>(blob.size()), tiny);
    REQUIRE(limited.truncated);
    REQUIRE(limited.nodes.size() <= 2);
    REQUIRE_FALSE(limited.warnings.isEmpty());
}

TEST_CASE("FDT parser rejects malformed headers, tokens and block overlaps", "[embedded][research][dt][malformed]")
{
    const QByteArray valid = makeTestFdt(makeRichFdt());
    {
        QByteArray b = valid;
        putBe32(b, 0, 0x12345678u);
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
        REQUIRE(d.error.contains(QStringLiteral("magic")));
    }
    {
        QByteArray b = valid.left(40);
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
    }
    {
        QByteArray b = valid;
        putBe32(b, 4, static_cast<quint32>(b.size() + 4)); // totalsize beyond view
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
    }
    {
        QByteArray b = valid;
        putBe32(b, 20, 99); // unsupported version
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
        REQUIRE(d.error.contains(QStringLiteral("version"), Qt::CaseInsensitive));
    }
    {
        QByteArray b = valid;
        // Strings block offset overlaps structure block.
        putBe32(b, 12, fdtU32(b, 8));
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
    }
    {
        QByteArray b = valid;
        // Unaligned memory reservation block.
        putBe32(b, 16, 44);
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
    }
    {
        QByteArray b = valid;
        const quint32 offStruct = fdtU32(b, 8);
        // Find first END token in structure and replace with unknown token 0x77.
        const quint32 sizeStruct = fdtU32(b, 36);
        const qsizetype endPos = static_cast<qsizetype>(offStruct + sizeStruct) - 4;
        REQUIRE(fdtU32(b, endPos) == 9);
        putBe32(b, endPos, 0x77u);
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
        REQUIRE(d.error.contains(QStringLiteral("token"), Qt::CaseInsensitive));
    }
    {
        QByteArray b = valid;
        // Remove END token: change it to NOP so the structure ends without END.
        const quint32 offStruct = fdtU32(b, 8);
        const quint32 sizeStruct = fdtU32(b, 36);
        const qsizetype endPos = static_cast<qsizetype>(offStruct + sizeStruct) - 4;
        REQUIRE(fdtU32(b, endPos) == 9);
        putBe32(b, endPos, 4);
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
        REQUIRE(d.error.contains(QStringLiteral("END"), Qt::CaseInsensitive));
    }
    {
        QByteArray b = valid;
        // Property length larger than remaining structure block via corrupted node property header.
        const quint32 offStruct = fdtU32(b, 8);
        const quint32 sizeStruct = fdtU32(b, 36);
        for (qsizetype p = static_cast<qsizetype>(offStruct); p + 12 <= static_cast<qsizetype>(offStruct + sizeStruct); p += 4) {
            if (fdtU32(b, p) == 3) {
                putBe32(b, p + 4, 0x7FFFFFFFu);
                break;
            }
        }
        DeviceTreeDocument d = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
        REQUIRE_FALSE(d.ok);
    }
}

TEST_CASE("Device tree comparison reports semantic additions/removals/changes with bounded output", "[embedded][research][dt]")
{
    TestNode base = makeRichFdt();
    TestNode modified = base;
    // Change model and add a node.
    for (TestProp &p : modified.props) {
        if (p.name == QStringLiteral("model"))
            p.value = cstr(QStringLiteral("FirmwareScope Updated Board"));
    }
    TestNode extra;
    extra.name = QStringLiteral("extra");
    extra.props = {{QStringLiteral("compatible"), cstr(QStringLiteral("firmwarescope,extra"))}};
    modified.children.append(extra);
    for (TestNode &child : modified.children) {
        if (child.name == QStringLiteral("memory@40000000")) {
            child.props.erase(std::remove_if(child.props.begin(), child.props.end(),
                                             [](const TestProp &p) { return p.name == QStringLiteral("device_type"); }),
                              child.props.end());
        }
    }
    const QByteArray a = makeTestFdt(base);
    const QByteArray b = makeTestFdt(modified);
    const DeviceTreeDocument da = parseDeviceTree(VectorByteSource(a), 0, static_cast<uint64_t>(a.size()));
    const DeviceTreeDocument db = parseDeviceTree(VectorByteSource(b), 0, static_cast<uint64_t>(b.size()));
    REQUIRE(da.ok);
    REQUIRE(db.ok);
    const DeviceTreeComparison cmp = compareDeviceTrees(da, db);
    REQUIRE(cmp.ok);
    REQUIRE(cmp.addedNodes >= 1);
    REQUIRE(cmp.removedProperties >= 1);
    REQUIRE(cmp.changedProperties >= 1);
    REQUIRE_FALSE(cmp.differences.isEmpty());
    const QJsonObject json = deviceTreeComparisonToJson(cmp);
    REQUIRE(json.value(QStringLiteral("differences")).toArray().size() == cmp.differences.size());

    const DeviceTreeComparison same = compareDeviceTrees(da, da);
    REQUIRE(same.ok);
    REQUIRE(same.addedNodes == 0);
    REQUIRE(same.removedNodes == 0);
    REQUIRE(same.changedProperties == 0);
    REQUIRE(same.removedProperties == 0);
    REQUIRE(same.addedProperties == 0);
    REQUIRE(same.differences.isEmpty());
}

TEST_CASE("U-Boot legacy uImage parser validates CRCs and decodes authoritative enum names", "[embedded][research][uimage]")
{
    const QByteArray payload = QByteArrayLiteral("KERNEL-PAYLOAD-1234567890");
    const QByteArray img = makeUImagePayload(payload, 2, 1);
    const UImageInfo info = parseUImageLegacy(VectorByteSource(img), 0, static_cast<uint64_t>(img.size()));
    REQUIRE(info.ok);
    REQUIRE(info.headerCrcValid);
    REQUIRE(info.dataCrcPresent);
    REQUIRE(info.dataCrcChecked);
    REQUIRE(info.dataCrcValid);
    REQUIRE(info.osName == QStringLiteral("linux"));
    REQUIRE(info.archName == QStringLiteral("arm"));
    REQUIRE(info.typeName == QStringLiteral("kernel"));
    REQUIRE(info.compressionName == QStringLiteral("gzip"));
    REQUIRE(info.name == QStringLiteral("test-kernel"));
    REQUIRE(info.payloadOffset == 64);
    REQUIRE(info.payloadSize == static_cast<uint64_t>(payload.size()));
    REQUIRE(info.totalSize == static_cast<uint64_t>(img.size()));
    REQUIRE(uImageInfoToJson(info).value(QStringLiteral("arch")).toString() == QStringLiteral("arm"));

    const QByteArray badData = makeUImagePayload(payload, 2, 1, true);
    const UImageInfo bad = parseUImageLegacy(VectorByteSource(badData), 0, static_cast<uint64_t>(badData.size()));
    REQUIRE(bad.ok);
    REQUIRE_FALSE(bad.dataCrcValid);
    REQUIRE(bad.warnings.join(QStringLiteral(" ")).contains(QStringLiteral("CRC"), Qt::CaseInsensitive));

    QByteArray badHeader = img;
    badHeader[5] = static_cast<char>(badHeader[5] ^ 0x11);
    const UImageInfo bh = parseUImageLegacy(VectorByteSource(badHeader), 0, static_cast<uint64_t>(badHeader.size()));
    REQUIRE(bh.ok);
    REQUIRE_FALSE(bh.headerCrcValid);

    QByteArray truncated = img;
    putBe32(truncated, 12, 0xFFFFFFu);
    const UImageInfo tr = parseUImageLegacy(VectorByteSource(truncated), 0, static_cast<uint64_t>(truncated.size()));
    REQUIRE_FALSE(tr.ok);
    REQUIRE(tr.error.contains(QStringLiteral("exceeds"), Qt::CaseInsensitive));

    // Classified enum values beyond the known list are explicit unknown names, not fabricated meanings.
    QByteArray unknownEnum = makeUImagePayload(payload, 250, 200);
    // Fix header CRC after changing bytes 30/31 for this check.
    QByteArray zeroed = unknownEnum.left(64);
    putBe32(zeroed, 4, 0);
    putBe32(unknownEnum, 4, crc32Of(zeroed));
    const UImageInfo ue = parseUImageLegacy(VectorByteSource(unknownEnum), 0, static_cast<uint64_t>(unknownEnum.size()));
    REQUIRE(ue.ok);
    REQUIRE(ue.typeName == QStringLiteral("type-250"));
    REQUIRE(ue.compressionName == QStringLiteral("compression-200"));
}

TEST_CASE("FIT parser resolves inline data, configurations, hashes and signature metadata without claiming verification", "[embedded][research][fit]")
{
    const QByteArray kernel = QByteArrayLiteral("FIT-KERNEL-PAYLOAD-0123456789");
    const QByteArray fdtPayload = makeTestFdt(makeRichFdt());
    const QByteArray blob = makeFitBlob(kernel, fdtPayload, false, false);
    const DeviceTreeDocument tree = parseDeviceTree(VectorByteSource(blob), 0, static_cast<uint64_t>(blob.size()));
    REQUIRE(tree.ok);
    REQUIRE(tree.fitDetected);
    VectorByteSource source(blob);
    const FitInfo fit = parseFitImage(tree, static_cast<uint64_t>(blob.size()), &source);
    INFO(fit.error.toStdString());
    REQUIRE(fit.ok);
    REQUIRE(fit.images.size() == 2);
    REQUIRE(fit.configurations.size() == 1);
    REQUIRE(fit.defaultConfiguration == QStringLiteral("config-1"));
    const FitImageEntry &k = fit.images.front();
    REQUIRE(k.name == QStringLiteral("kernel@1"));
    REQUIRE(k.type == QStringLiteral("kernel"));
    REQUIRE(k.arch == QStringLiteral("arm"));
    REQUIRE(k.os == QStringLiteral("linux"));
    REQUIRE(k.compression == QStringLiteral("none"));
    REQUIRE(k.dataResolved);
    REQUIRE(k.dataSize == static_cast<uint64_t>(kernel.size()));
    REQUIRE(k.dataOffset + k.dataSize <= static_cast<uint64_t>(blob.size()));
    const QByteArray extracted(reinterpret_cast<const char *>(blob.constData() + k.dataOffset), static_cast<qsizetype>(k.dataSize));
    REQUIRE(extracted == kernel);
    REQUIRE(k.hashes.size() == 2);
    bool sawSha256 = false, sawCrc32 = false;
    for (const FitHashInfo &h : k.hashes) {
        REQUIRE(h.checked);
        REQUIRE(h.verified);
        if (h.algorithm == QStringLiteral("sha256")) {
            sawSha256 = true;
            REQUIRE(h.actualHex.size() == 64);
        }
        if (h.algorithm == QStringLiteral("crc32")) {
            sawCrc32 = true;
            REQUIRE(h.actualHex.size() == 8);
        }
    }
    REQUIRE(sawSha256);
    REQUIRE(sawCrc32);
    REQUIRE(fit.signaturePresent);
    REQUIRE_FALSE(fit.signaturesVerified);
    REQUIRE_FALSE(k.signatures.isEmpty());
    REQUIRE_FALSE(k.signatures.front().verified);
    REQUIRE(k.signatures.front().keyNameHint == QStringLiteral("fixture-key"));
    REQUIRE(fit.images[1].name == QStringLiteral("fdt@1"));
    REQUIRE(fit.images[1].type == QStringLiteral("flat_dt"));
    const FitConfigEntry &cfg = fit.configurations.front();
    REQUIRE(cfg.kernelImage == 0);
    REQUIRE(cfg.fdtImage == 1);
    REQUIRE(cfg.loadableImage == -1);
    const QJsonObject json = fitInfoToJson(fit);
    REQUIRE(json.value(QStringLiteral("signaturesVerified")).toBool() == false);

    const QByteArray badHashBlob = makeFitBlob(kernel, fdtPayload, true, false);
    const DeviceTreeDocument badTree = parseDeviceTree(VectorByteSource(badHashBlob), 0, static_cast<uint64_t>(badHashBlob.size()));
    REQUIRE(badTree.ok);
    const FitInfo badFit = parseFitImage(badTree, static_cast<uint64_t>(badHashBlob.size()), nullptr);
    REQUIRE(badFit.ok);
    REQUIRE(badFit.images.front().hashes.front().checked == false);

    const QByteArray missingBlob = makeFitBlob(kernel, fdtPayload, false, true);
    const DeviceTreeDocument missingTree = parseDeviceTree(VectorByteSource(missingBlob), 0, static_cast<uint64_t>(missingBlob.size()));
    REQUIRE(missingTree.ok);
    const FitInfo missingFit = parseFitImage(missingTree, static_cast<uint64_t>(missingBlob.size()), nullptr);
    REQUIRE(missingFit.ok);
    REQUIRE(missingFit.configurations.front().fdtImage == -1);
    REQUIRE_FALSE(missingFit.configurations.front().warnings.isEmpty());

    // FIT without /images is rejected explicitly rather than treated as generic tree.
    TestNode noImages;
    noImages.name = QString();
    noImages.props = {{QStringLiteral("description"), cstr(QStringLiteral("not-fit"))}};
    const QByteArray noFit = makeTestFdt(noImages);
    const DeviceTreeDocument noTree = parseDeviceTree(VectorByteSource(noFit), 0, static_cast<uint64_t>(noFit.size()));
    REQUIRE(noTree.ok);
    REQUIRE_FALSE(noTree.fitDetected);
    const FitInfo noFitInfo = parseFitImage(noTree, static_cast<uint64_t>(noFit.size()), nullptr);
    REQUIRE_FALSE(noFitInfo.ok);
}

TEST_CASE("Intel flash regions that contain the descriptor are not parsed recursively", "[embedded][research][ifd]")
{
    QByteArray image = makeIfdFixture();
    for (const qsizetype flreg : {0x54, 0x58, 0x5C, 0x60, 0x64})
        putLe32(image, flreg, 0x00020000u); // base 0, so every region covers the descriptor itself
    const EmbeddedImageResult result = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(image));
    REQUIRE(result.ok);
    REQUIRE(result.formatKey == QStringLiteral("flash.intel-ifd"));
    REQUIRE(std::count_if(result.nodes.begin(), result.nodes.end(), [](const EmbeddedNode &n) {
                return n.parent >= 0 && n.formatId == QStringLiteral("flash.intel-ifd");
            }) == 1);
}

TEST_CASE("partitions starting at sector zero are not parsed recursively", "[embedded][research][partition]")
{
    QByteArray image = makeMbrFixture();
    putLe32(image, 462 + 8, 0); // entry 1 covers the partition table itself
    putLe32(image, 462 + 12, 8);
    const EmbeddedImageResult result = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(image));
    REQUIRE(result.ok);
    REQUIRE(std::count_if(result.nodes.begin(), result.nodes.end(), [](const EmbeddedNode &n) {
                return n.parent >= 0 && n.formatId == QStringLiteral("partition.mbr");
            }) == 1);
}

TEST_CASE("Intel flash descriptor parser validates FLMAP bases, FLREG regions and bounds", "[embedded][research][ifd]")
{
    const QByteArray image = makeIfdFixture();
    const IntelDescriptorInfo info = parseIntelDescriptor(VectorByteSource(image), 0, static_cast<uint64_t>(image.size()));
    INFO(info.error.toStdString());
    REQUIRE(info.ok);
    REQUIRE(info.signatureOffset == 0x10);
    REQUIRE(info.componentBase == 0x20);
    REQUIRE(info.regionBase == 0x50);
    REQUIRE(info.flcomp == 0x12345678u);
    REQUIRE(info.regions.size() == 16);
    const auto region = [&](int idx) -> const IntelFlashRegion & { return info.regions.at(idx); };
    REQUIRE(region(0).used);
    REQUIRE(region(0).key == QStringLiteral("fd"));
    REQUIRE(region(0).base == 0);
    REQUIRE(region(0).rawSize == 0x1000);
    REQUIRE(region(1).used);
    REQUIRE(region(1).key == QStringLiteral("bios"));
    REQUIRE(region(1).base == 0x1000);
    REQUIRE(region(1).accessibleSize == 0x1000);
    REQUIRE(region(1).presentInImage);
    REQUIRE(region(2).used);
    REQUIRE(region(2).key == QStringLiteral("me"));
    REQUIRE(region(2).base == 0x2000);
    REQUIRE(region(2).rawSize == 0x1000);
    REQUIRE(region(2).truncated);
    REQUIRE(region(2).presentInImage);
    REQUIRE(region(2).accessibleSize == 0x800);
    REQUIRE_FALSE(region(3).used); // 0xFFFFFFFF
    REQUIRE(region(4).used);
    REQUIRE(region(4).key == QStringLiteral("pd"));
    REQUIRE_FALSE(region(4).presentInImage);
    REQUIRE_FALSE(region(4).supported);
    REQUIRE_FALSE(region(5).used); // reversed base > limit is unused, not a fabricated range
    REQUIRE(region(5).reversed);
    REQUIRE(region(8).used);
    REQUIRE(region(8).key == QStringLiteral("ec"));
    const QJsonObject json = intelDescriptorToJson(info);
    REQUIRE(json.value(QStringLiteral("regions")).toArray().size() == 16);

    // With FMBA directly after an eight-slot FLREG table, FLMSTR values are not decoded as regions.
    QByteArray older = image;
    putLe32(older, 0x14, 0x02040003u); // FCBA 0x30, FRBA 0x40
    putLe32(older, 0x18, 0x12100206u); // FMBA 0x60
    const IntelDescriptorInfo bounded = parseIntelDescriptor(VectorByteSource(older), 0, static_cast<uint64_t>(older.size()));
    REQUIRE(bounded.ok);
    REQUIRE(bounded.regions.size() == 8);

    QByteArray wrong = image;
    putLe32(wrong, 0x10, 0x11223344u);
    const IntelDescriptorInfo bad = parseIntelDescriptor(VectorByteSource(wrong), 0, static_cast<uint64_t>(wrong.size()));
    REQUIRE_FALSE(bad.ok);

    QByteArray badBase = image;
    putLe32(badBase, 0x14, 0x00FF0002u); // region base at 0xFF0
    const IntelDescriptorInfo bb = parseIntelDescriptor(VectorByteSource(badBase), 0, 0x400);
    REQUIRE_FALSE(bb.ok);
    REQUIRE(bb.error.contains(QStringLiteral("region"), Qt::CaseInsensitive));
}

TEST_CASE("coreboot CBFS parser walks aligned LARCHIVE entries and known attributes", "[embedded][research][cbfs]")
{
    const QByteArray image = makeCbfsFixture();
    EmbeddedLimits limits;
    const CbfsInfo info = parseCbfs(VectorByteSource(image), 0, static_cast<uint64_t>(image.size()), limits);
    INFO(info.error.toStdString());
    INFO(info.warnings.join(QStringLiteral(" | ")).toStdString());
    REQUIRE(info.ok);
    REQUIRE(info.masterHeaderOffset == 0);
    REQUIRE(info.versionNumber == 2);
    REQUIRE(info.alignment == 64);
    REQUIRE(info.architectureName == QStringLiteral("aarch64"));
    REQUIRE(info.files.size() == 3);
    const CbfsFileEntry &boot = info.files.front();
    REQUIRE(boot.name == QStringLiteral("bootblock"));
    REQUIRE(boot.typeName == QStringLiteral("bootblock"));
    REQUIRE(boot.dataLength == QByteArrayLiteral("BOOTBLOCK-DATA").size());
    REQUIRE(boot.dataOffset == 0x40 + 36);
    const QByteArray bootData(reinterpret_cast<const char *>(image.constData() + boot.dataOffset), static_cast<qsizetype>(boot.dataLength));
    REQUIRE(bootData == QByteArrayLiteral("BOOTBLOCK-DATA"));
    const CbfsFileEntry &stage = info.files.at(1);
    REQUIRE(stage.name == QStringLiteral("stage1"));
    REQUIRE(stage.typeName == QStringLiteral("stage"));
    REQUIRE(stage.hasStageHeader);
    REQUIRE(stage.loadAddress == 0x82000000ULL);
    REQUIRE(stage.entryOffset == 0x20);
    REQUIRE(stage.memoryLength == static_cast<uint32_t>(stage.dataLength + 0x1000));
    REQUIRE(stage.attributes.size() == 2);
    REQUIRE(stage.attributes.front().tagKey == QStringLiteral("compression"));
    REQUIRE(stage.attributes.front().compressionName == QStringLiteral("none"));
    REQUIRE(stage.attributes.front().decompressedSize == stage.dataLength);
    REQUIRE(stage.attributes.at(1).tagKey == QStringLiteral("stageheader"));
    const CbfsFileEntry &raw = info.files.at(2);
    REQUIRE(raw.name == QStringLiteral("raw"));
    REQUIRE(raw.typeName == QStringLiteral("raw"));

    const QJsonObject json = cbfsInfoToJson(info);
    REQUIRE(json.value(QStringLiteral("files")).toArray().size() == 3);

    // Corrupt slot is skipped with a warning, not parsed as a file.
    const QByteArray corrupt = makeCbfsFixture(true);
    const CbfsInfo ci = parseCbfs(VectorByteSource(corrupt), 0, static_cast<uint64_t>(corrupt.size()), limits);
    REQUIRE(ci.ok);
    REQUIRE(ci.files.size() == 2);
    REQUIRE(ci.warnings.join(QStringLiteral(" ")).contains(QStringLiteral("non-LARCHIVE")));

    // Truncated declared romsize is explicitly reported when parsing clipped.
    QByteArray clipped = image;
    putBe32(clipped, 8, 0x800);
    const CbfsInfo tr = parseCbfs(VectorByteSource(clipped), 0, static_cast<uint64_t>(clipped.size()), limits);
    REQUIRE(tr.ok);
    REQUIRE(tr.truncated);
    REQUIRE_FALSE(tr.warnings.isEmpty());

    QByteArray badMagic = image;
    putBe32(badMagic, 4, 0x11111111u);
    const CbfsInfo bad = parseCbfs(VectorByteSource(badMagic), 0, static_cast<uint64_t>(badMagic.size()), limits);
    REQUIRE_FALSE(bad.ok);

    // Cancellation propagates and bounded metadata limits do not crash.
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(parseCbfs(VectorByteSource(image), 0, static_cast<uint64_t>(image.size()), limits, cancelled), Cancelled);
    EmbeddedLimits tight = limits;
    tight.maxFiles = 1;
    const CbfsInfo limited = parseCbfs(VectorByteSource(image), 0, static_cast<uint64_t>(image.size()), tight);
    REQUIRE(limited.ok);
    REQUIRE(limited.files.size() == 1);
    REQUIRE(limited.truncated);
}

TEST_CASE("MBR parser decodes primary partitions and flags extended/truncated entries", "[embedded][research][partitions]")
{
    const QByteArray image = makeMbrFixture();
    const PartitionTableInfo mbr = parsePartitionTable(VectorByteSource(image), 0, static_cast<uint64_t>(image.size()));
    INFO(mbr.error.toStdString());
    REQUIRE(mbr.ok);
    REQUIRE(mbr.scheme == QStringLiteral("mbr"));
    REQUIRE(mbr.sectorSize == 512);
    REQUIRE(mbr.partitions.size() == 2);
    REQUIRE(mbr.partitions[0].bootable);
    REQUIRE(mbr.partitions[0].mbrType == 0x83);
    REQUIRE(mbr.partitions[0].startLba == 1);
    REQUIRE(mbr.partitions[0].sectorCount == 2);
    REQUIRE(mbr.partitions[0].byteOffset == 512);
    REQUIRE(mbr.partitions[0].byteLength == 1024);
    REQUIRE(mbr.partitions[0].inBounds);
    REQUIRE(mbr.partitions[1].mbrType == 0x07);
    REQUIRE(mbr.partitions[1].byteOffset == 1536);
    REQUIRE(partitionTableToJson(mbr).value(QStringLiteral("partitions")).toArray().size() == 2);

    // Extended partition warning without following EBR.
    QByteArray ext = image;
    ext[462 + 4] = static_cast<char>(0x05);
    const PartitionTableInfo em = parsePartitionTable(VectorByteSource(ext), 0, static_cast<uint64_t>(ext.size()));
    REQUIRE(em.ok);
    REQUIRE(em.partitions[1].warnings.join(QStringLiteral(" ")).contains(QStringLiteral("EBR")));

    // Truncation: partition extends beyond image.
    const QByteArray tiny = image.left(1024);
    const PartitionTableInfo tr = parsePartitionTable(VectorByteSource(tiny), 0, static_cast<uint64_t>(tiny.size()));
    REQUIRE(tr.ok);
    REQUIRE(tr.partitions[1].truncated);
    REQUIRE_FALSE(tr.partitions[1].inBounds);

    // Boot signature but no plausible entries is rejected.
    QByteArray junk(512, '\0');
    junk[510] = static_cast<char>(0x55);
    junk[511] = static_cast<char>(0xAA);
    const PartitionTableInfo bad = parsePartitionTable(VectorByteSource(junk), 0, static_cast<uint64_t>(junk.size()));
    REQUIRE_FALSE(bad.ok);
}

TEST_CASE("GPT parser verifies header/entry CRC and resolves partitions and backup header", "[embedded][research][partitions][gpt]")
{
    const QByteArray image = makeGptFixture();
    const PartitionTableInfo gpt = parsePartitionTable(VectorByteSource(image), 0, static_cast<uint64_t>(image.size()));
    INFO(gpt.error.toStdString());
    INFO(gpt.warnings.join(QStringLiteral(" | ")).toStdString());
    REQUIRE(gpt.ok);
    REQUIRE(gpt.scheme == QStringLiteral("gpt"));
    REQUIRE(gpt.protectiveMbr);
    REQUIRE(gpt.gptRevision == 0x00010000u);
    REQUIRE(gpt.gptHeaderSize == 92);
    REQUIRE(gpt.gptEntryCount == 4);
    REQUIRE(gpt.gptEntrySize == 128);
    REQUIRE(gpt.gptEntriesLba == 2);
    REQUIRE(gpt.headerCrcChecked);
    REQUIRE(gpt.headerCrcValid);
    REQUIRE(gpt.entryArrayCrcChecked);
    REQUIRE(gpt.entryArrayCrcValid);
    REQUIRE(gpt.backupHeaderChecked);
    REQUIRE(gpt.backupHeaderValid);
    REQUIRE(gpt.partitions.size() == 2);
    REQUIRE(gpt.partitions[0].name == QStringLiteral("EFI System"));
    REQUIRE(gpt.partitions[0].startLba == 34);
    REQUIRE(gpt.partitions[0].sectorCount == 7);
    REQUIRE(gpt.partitions[0].byteOffset == 34 * 512);
    REQUIRE(gpt.partitions[0].byteLength == 7 * 512);
    REQUIRE(gpt.partitions[0].inBounds);
    REQUIRE(gpt.partitions[0].typeGuid.size() == 36);
    REQUIRE(gpt.partitions[1].name == QStringLiteral("Data"));
    REQUIRE(gpt.partitions[1].byteOffset == 41 * 512);
    const QJsonObject json = partitionTableToJson(gpt);
    REQUIRE(json.value(QStringLiteral("headerCrcValid")).toBool());
    REQUIRE(json.value(QStringLiteral("partitions")).toArray().size() == 2);

    const QByteArray badEntryCrc = makeGptFixture(true);
    const PartitionTableInfo bc = parsePartitionTable(VectorByteSource(badEntryCrc), 0, static_cast<uint64_t>(badEntryCrc.size()));
    REQUIRE(bc.ok);
    REQUIRE(bc.headerCrcValid);
    REQUIRE_FALSE(bc.entryArrayCrcValid);
    REQUIRE(bc.warnings.join(QStringLiteral(" ")).contains(QStringLiteral("CRC"), Qt::CaseInsensitive));

    // Corrupt header CRC: structural parse succeeds with explicit CRC flag false, never confirmed silently.
    QByteArray corruptHeader = image;
    corruptHeader[512 + 16] = static_cast<char>(corruptHeader[512 + 16] ^ 0x33);
    const PartitionTableInfo ch = parsePartitionTable(VectorByteSource(corruptHeader), 0, static_cast<uint64_t>(corruptHeader.size()));
    REQUIRE(ch.ok);
    REQUIRE(ch.headerCrcChecked);
    REQUIRE_FALSE(ch.headerCrcValid);
}

TEST_CASE("Embedded analysis integrates Intel IFD, CBFS and MBR/GPT regions into the tree and research model", "[embedded][research][integration]")
{
    SECTION("Intel IFD")
    {
        const QByteArray image = makeIfdFixture();
        const EmbeddedImageResult treeResult = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(image));
        REQUIRE(treeResult.ok);
        REQUIRE(treeResult.formatKey == QStringLiteral("flash.intel-ifd"));
        bool sawBios = false, sawRejected = false;
        for (const EmbeddedNode &n : treeResult.nodes) {
            if (n.formatId == QStringLiteral("flash.intel-region") && n.attributes.value(QStringLiteral("regionKey")).toString() == QStringLiteral("bios")) {
                sawBios = n.attributes.value(QStringLiteral("presentInImage")).toBool();
            }
            if (n.formatId == QStringLiteral("flash.intel-region") && n.attributes.value(QStringLiteral("regionKey")).toString() == QStringLiteral("pd")) {
                sawRejected = !n.attributes.value(QStringLiteral("supported")).toBool() && n.attributes.value(QStringLiteral("presentInImage")).toBool() == false;
            }
        }
        REQUIRE(sawBios);
        REQUIRE(sawRejected);
        const EmbeddedResearchResult r = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(image));
        REQUIRE(r.ok);
        REQUIRE(r.formatKey == QStringLiteral("flash.intel-ifd"));
        REQUIRE(r.intelDescriptors.size() == 1);
        REQUIRE(r.intelDescriptors.front().regions.size() == 16);
        bool sawRange = false, sawRegionComponent = false;
        for (const AddressRangeRecord &range : r.addressRanges) {
            if (range.kind == QStringLiteral("ifd-region") && range.start == 0x1000 && range.length == 0x1000)
                sawRange = true;
        }
        for (const BootComponent &c : r.bootComponents)
            if (c.kind == QStringLiteral("ifd-region") && c.id.endsWith(QStringLiteral(":region:1")))
                sawRegionComponent = true;
        REQUIRE(sawRange);
        REQUIRE(sawRegionComponent);
    }
    SECTION("coreboot CBFS")
    {
        const QByteArray image = makeCbfsFixture();
        const EmbeddedImageResult treeResult = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(image));
        INFO(treeResult.error.toStdString());
        INFO(treeResult.warnings.join(QStringLiteral(" | ")).toStdString());
        REQUIRE(treeResult.ok);
        REQUIRE(treeResult.formatKey == QStringLiteral("flash.cbfs"));
        bool sawBootblock = false, sawStage = false;
        for (const EmbeddedNode &n : treeResult.nodes) {
            if (n.formatId == QStringLiteral("flash.cbfs-file") && n.name == QStringLiteral("bootblock"))
                sawBootblock = true;
            if (n.formatId == QStringLiteral("flash.cbfs-file") && n.name == QStringLiteral("stage1")) {
                sawStage = true;
                REQUIRE(n.attributes.value(QStringLiteral("loadAddress")).toString() == QStringLiteral("0x0000000082000000"));
            }
        }
        REQUIRE(sawBootblock);
        REQUIRE(sawStage);
        const EmbeddedResearchResult r = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(image));
        REQUIRE(r.ok);
        REQUIRE(r.cbfsImages.size() == 1);
        bool sawCbfsRange = false, sawCbfsComponent = false;
        for (const AddressRangeRecord &range : r.addressRanges)
            if (range.kind == QStringLiteral("cbfs-file") && range.label.contains(QStringLiteral("stage1")))
                sawCbfsRange = true;
        for (const BootComponent &c : r.bootComponents)
            if (c.kind == QStringLiteral("cbfs-file") && c.name == QStringLiteral("stage1"))
                sawCbfsComponent = true;
        REQUIRE(sawCbfsRange);
        REQUIRE(sawCbfsComponent);
    }
    SECTION("GPT protected disk")
    {
        const QByteArray image = makeGptFixture();
        const EmbeddedImageResult treeResult = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(image));
        REQUIRE(treeResult.ok);
        REQUIRE(treeResult.formatKey == QStringLiteral("partition.gpt"));
        int partitions = 0;
        for (const EmbeddedNode &n : treeResult.nodes)
            if (n.formatId == QStringLiteral("partition.gpt-entry"))
                ++partitions;
        REQUIRE(partitions == 2);
        const EmbeddedResearchResult r = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(image));
        REQUIRE(r.ok);
        REQUIRE(r.partitionTables.size() == 1);
        REQUIRE(r.partitionTables.front().scheme == QStringLiteral("gpt"));
        bool sawPartitionRange = false;
        for (const AddressRangeRecord &range : r.addressRanges)
            if (range.kind == QStringLiteral("partition") && range.start == 34 * 512)
                sawPartitionRange = true;
        REQUIRE(sawPartitionRange);
    }
    SECTION("MBR disk")
    {
        const QByteArray image = makeMbrFixture();
        const EmbeddedImageResult treeResult = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(image));
        REQUIRE(treeResult.ok);
        REQUIRE(treeResult.formatKey == QStringLiteral("partition.mbr"));
        const EmbeddedResearchResult r = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(image));
        REQUIRE(r.ok);
        REQUIRE(r.partitionTables.size() == 1);
        REQUIRE(r.partitionTables.front().scheme == QStringLiteral("mbr"));
    }
}

TEST_CASE("Architecture-aware executable metadata covers x86/x86-64/ARM/AArch64/MIPS/RISC-V across ELF, PE and TE", "[embedded][research][multiarch]")
{
    struct ElfCase {
        const char *label;
        quint16 machine;
        bool is64;
        bool big;
        const char *formatKey;
        const char *format;
        const char *archKey;
        const char *arch;
        const char *ghidra;
    };
    const ElfCase elfCases[] = {
        {"elf-x86", 3, false, false, "elf32", "ELF32", "x86", "x86", "x86:LE:32:default"},
        {"elf-x86-64", 62, true, false, "elf64", "ELF64", "x64", "x86-64", "x86:LE:64:default"},
        {"elf-arm-le", 40, false, false, "elf32", "ELF32", "arm", "ARM", "ARM:LE:32:default"},
        {"elf-arm-be", 40, false, true, "elf32", "ELF32", "arm", "ARM", "ARM:BE:32:default"},
        {"elf-aarch64", 183, true, false, "elf64", "ELF64", "arm64", "AArch64", "AARCH64:LE:64:v8A"},
        {"elf-mips32", 8, false, false, "elf32", "ELF32", "mips", "MIPS", "MIPS:LE:32:default"},
        {"elf-mips64-be", 8, true, true, "elf64", "ELF64", "mips", "MIPS", "MIPS:BE:64:default"},
        {"elf-riscv32", 243, false, false, "elf32", "ELF32", "riscv32", "RISC-V 32", "RISCV:LE:32:RV32G"},
        {"elf-riscv64", 243, true, false, "elf64", "ELF64", "riscv64", "RISC-V 64", "RISCV:LE:64:RV64G"},
    };
    for (const ElfCase &c : elfCases) {
        INFO(c.label);
        const QByteArray bytes = makeElfArch(c.machine, c.is64, c.big, 0x4000 + (c.is64 ? 0x100 : 0), 3);
        const ExecutableInfo info = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
        REQUIRE(info.valid);
        REQUIRE(info.formatKey == QString::fromLatin1(c.formatKey));
        REQUIRE(info.format == QString::fromLatin1(c.format));
        REQUIRE(info.archKey == QString::fromLatin1(c.archKey));
        REQUIRE(info.arch == QString::fromLatin1(c.arch));
        REQUIRE(info.bits == (c.is64 ? 64 : 32));
        REQUIRE(info.endianness == (c.big ? QStringLiteral("big") : QStringLiteral("little")));
        REQUIRE(info.entryPoint == 0x4000 + (c.is64 ? 0x100 : 0));
        REQUIRE(info.elfOsAbi == 3);
        const ElfMetadata meta = parseElfMetadata(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
        REQUIRE(meta.ok);
        REQUIRE(meta.bits == (c.is64 ? 64 : 32));
        REQUIRE(meta.endian == (c.big ? Endian::Big : Endian::Little));
        const EmbeddedResearchResult research = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(bytes));
        REQUIRE(research.ok);
        REQUIRE(research.executables.size() == 1);
        const ExecutableResearchRecord &rec = research.executables.front();
        REQUIRE(rec.architectureConfirmed);
        REQUIRE(rec.archKey == QString::fromLatin1(c.archKey));
        REQUIRE(rec.ghidraLanguageHint == QString::fromLatin1(c.ghidra));
        REQUIRE(rec.abiDeclared);
        REQUIRE(rec.abiLabel == QStringLiteral("Linux"));
    }

    struct PeCase {
        const char *label;
        quint16 machine;
        bool is64;
        const char *formatKey;
        const char *archKey;
        const char *arch;
        const char *ghidra;
    };
    const PeCase peCases[] = {
        {"pe-x86", 0x014C, false, "pe32", "x86", "x86", "x86:LE:32:default"},
        {"pe-x86-64", 0x8664, true, "pe32plus", "x64", "x86-64", "x86:LE:64:default"},
        {"pe-arm", 0x01C0, false, "pe32", "arm", "ARM", "ARM:LE:32:default"},
        {"pe-aarch64", 0xAA64, true, "pe32plus", "arm64", "AArch64", "AARCH64:LE:64:v8A"},
        {"pe-mips", 0x0166, false, "pe32", "mips", "MIPS", "MIPS:LE:32:default"},
        {"pe-riscv32", 0x5032, false, "pe32", "riscv32", "RISC-V 32", "RISCV:LE:32:RV32G"},
        {"pe-riscv64", 0x5064, true, "pe32plus", "riscv64", "RISC-V 64", "RISCV:LE:64:RV64G"},
    };
    for (const PeCase &c : peCases) {
        INFO(c.label);
        const QByteArray bytes = makePeArch(c.machine, c.is64);
        const ExecutableInfo info = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
        REQUIRE(info.valid);
        REQUIRE(info.formatKey == QString::fromLatin1(c.formatKey));
        REQUIRE(info.archKey == QString::fromLatin1(c.archKey));
        REQUIRE(info.arch == QString::fromLatin1(c.arch));
        REQUIRE(info.bits == (c.is64 ? 64 : 32));
        REQUIRE(info.endianness == QStringLiteral("little"));
        REQUIRE(info.entryPoint == 0x1000);
        REQUIRE(info.sections.size() == 1);
        REQUIRE(info.sections.front().rawSize == 0x20);
        REQUIRE(info.rvaToOffset(0x1000) == std::optional<uint64_t>(0x200));
        const EmbeddedResearchResult research = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(bytes));
        REQUIRE(research.ok);
        REQUIRE(research.executables.size() == 1);
        REQUIRE(research.executables.front().architectureConfirmed);
        REQUIRE(research.executables.front().ghidraLanguageHint == QString::fromLatin1(c.ghidra));
    }

    struct TeCase {
        const char *label;
        quint16 machine;
        bool is64;
        const char *archKey;
        const char *arch;
        const char *ghidra;
    };
    const TeCase teCases[] = {
        {"te-x86-64", 0x8664, true, "x64", "x86-64", "x86:LE:64:default"},
        {"te-arm", 0x01C0, false, "arm", "ARM", "ARM:LE:32:default"},
        {"te-aarch64", 0xAA64, true, "arm64", "AArch64", "AARCH64:LE:64:v8A"},
        {"te-riscv64", 0x5064, true, "riscv64", "RISC-V 64", "RISCV:LE:64:RV64G"},
    };
    for (const TeCase &c : teCases) {
        INFO(c.label);
        const QByteArray bytes = makeTeArch(c.machine);
        const ExecutableInfo info = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
        REQUIRE(info.valid);
        REQUIRE(info.formatKey == QStringLiteral("te"));
        REQUIRE(info.archKey == QString::fromLatin1(c.archKey));
        REQUIRE(info.arch == QString::fromLatin1(c.arch));
        REQUIRE(info.bits == (c.is64 ? 64 : 32));
        REQUIRE(info.endianness == QStringLiteral("little"));
        REQUIRE(info.sections.size() == 1);
        const EmbeddedResearchResult research = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(bytes));
        REQUIRE(research.ok);
        REQUIRE(research.executables.size() == 1);
        REQUIRE(research.executables.front().architectureConfirmed);
        REQUIRE(research.executables.front().ghidraLanguageHint == QString::fromLatin1(c.ghidra));
    }

    // Unknown machine IDs keep explicit unknown state and do not fabricate an architecture hint.
    const QByteArray unknownElf = makeElfArch(0x1234, false, false, 0x1000, 3);
    const ExecutableInfo unknownInfo = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(unknownElf.constData()), static_cast<size_t>(unknownElf.size())));
    REQUIRE(unknownInfo.valid);
    REQUIRE(unknownInfo.archKey == QStringLiteral("unknown"));
    REQUIRE(unknownInfo.arch.contains(QStringLiteral("4660")));
    const EmbeddedResearchResult unknownResearch = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(unknownElf));
    REQUIRE(unknownResearch.ok);
    REQUIRE(unknownResearch.executables.size() == 1);
    REQUIRE_FALSE(unknownResearch.executables.front().architectureConfirmed);
    REQUIRE(unknownResearch.executables.front().ghidraLanguageHint.isEmpty());
    REQUIRE(unknownResearch.executables.front().warnings.join(QStringLiteral(" ")).contains(QStringLiteral("not mapped")));
}

TEST_CASE("Research formats integrate structural component inventory, provenance and SBOM exports", "[embedded][research][components]")
{
    auto buildInventory = [](const QByteArray &bytes, EmbeddedResearchResult &research, EmbeddedAnalysisResult &analysis,
                             const EmbeddedComponentOptions &options = {}) {
        const auto source = std::make_shared<VectorByteSource>(bytes);
        EmbeddedResearchOptions ropts;
        ropts.maxSemanticPayloadBytes = 4 * 1024 * 1024;
        research = analyzeEmbeddedResearch(source, ropts);
        REQUIRE(research.ok);
        analysis = analyzeEmbeddedLinux(research.embedded);
        REQUIRE(analysis.ok);
        return analyzeEmbeddedComponents(analysis, options, CancellationToken{}, {}, &research);
    };
    auto findComponent = [](const ComponentInventoryResult &inv, const QString &id) -> const ComponentFinding * {
        for (const ComponentFinding &c : inv.components)
            if (c.id == id)
                return &c;
        return nullptr;
    };

    SECTION("Intel IFD regions carry structural provenance and declared/confirmed status")
    {
        EmbeddedResearchResult research;
        EmbeddedAnalysisResult analysis;
        const ComponentInventoryResult inv = buildInventory(makeIfdFixture(), research, analysis);
        REQUIRE(inv.ok);
        INFO(inv.summary.toStdString());
        const ComponentFinding *bios = findComponent(inv, QStringLiteral("intel-ifd-region-0-bios"));
        REQUIRE(bios != nullptr);
        REQUIRE(bios->source == QStringLiteral("structural-research"));
        REQUIRE(bios->componentType == QStringLiteral("vendor_bios"));
        REQUIRE(bios->identificationState == QStringLiteral("confirmed_present"));
        REQUIRE(bios->confidence == QStringLiteral("confirmed"));
        REQUIRE(bios->versionConfidence == QStringLiteral("unknown"));
        REQUIRE_FALSE(bios->evidenceDetails.isEmpty());
        REQUIRE(bios->evidenceDetails.front().kind == QStringLiteral("ifd_region"));
        REQUIRE(bios->evidenceDetails.front().offset == 0x1000);
        REQUIRE(bios->sourcePaths.contains(QStringLiteral("ifd/bios")));
        REQUIRE(bios->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("present in bounded image=yes")));
        const ComponentFinding *pd = findComponent(inv, QStringLiteral("intel-ifd-region-0-pd"));
        REQUIRE(pd != nullptr);
        REQUIRE(pd->identificationState == QStringLiteral("probable_identification"));
        REQUIRE(pd->confidence == QStringLiteral("probable"));
        REQUIRE(pd->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("present in bounded image=no")));
        REQUIRE(inv.summary.contains(QStringLiteral("new-format structural component")));
        // Out-of-image metadata remains explicit rather than becoming confirmed bytes.
        REQUIRE(pd->conflicts.isEmpty());
    }
    SECTION("CBFS entries integrate into inventory, user-reference matching, SPDX and CycloneDX")
    {
        QTemporaryDir temp;
        REQUIRE(temp.isValid());
        const QString dbPath = temp.filePath(QStringLiteral("research-user-db.json"));
        QFile db(dbPath);
        REQUIRE(db.open(QIODevice::WriteOnly));
        db.write(QJsonDocument(QJsonObject{
                                   {QStringLiteral("schema"), QStringLiteral("firmwarescope.component-reference.v1")},
                                   {QStringLiteral("version"), QStringLiteral("test-research-1")},
                                   {QStringLiteral("entries"),
                                    QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("research-stage-marker")},
                                                           {QStringLiteral("name"), QStringLiteral("CBFS stage reference marker")},
                                                           {QStringLiteral("vendor"), QStringLiteral("Synthetic")},
                                                           {QStringLiteral("componentType"), QStringLiteral("bootloader")},
                                                           {QStringLiteral("patterns"), QJsonArray{QStringLiteral("stage1")}}}}}})
                     .toJson(QJsonDocument::Compact));
        db.close();
        EmbeddedComponentOptions opts;
        opts.userReferenceDbPath = dbPath;
        EmbeddedResearchResult research;
        EmbeddedAnalysisResult analysis;
        const ComponentInventoryResult inv = buildInventory(makeCbfsFixture(), research, analysis, opts);
        REQUIRE(inv.ok);
        const ComponentFinding *stage = findComponent(inv, QStringLiteral("cbfs-file-0-1"));
        REQUIRE(stage != nullptr);
        REQUIRE(stage->componentType == QStringLiteral("bootloader"));
        REQUIRE(stage->identificationState == QStringLiteral("confirmed_present"));
        REQUIRE(stage->evidenceDetails.front().kind == QStringLiteral("cbfs_file"));
        REQUIRE(stage->sourcePaths.contains(QStringLiteral("cbfs/stage1")));
        REQUIRE(stage->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("LARCHIVE")));
        REQUIRE(stage->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("load 0x82000000")));
        const ComponentFinding *matched = findComponent(inv, QStringLiteral("research-stage-marker"));
        REQUIRE(matched != nullptr);
        REQUIRE(matched->identificationState == QStringLiteral("probable_identification"));
        REQUIRE(matched->confidence == QStringLiteral("probable"));
        REQUIRE_FALSE(matched->evidenceDetails.isEmpty());
        REQUIRE(matched->evidenceDetails.front().kind == QStringLiteral("embedded_config_text"));
        REQUIRE(matched->evidenceDetails.front().provenance.contains(QStringLiteral("CBFS"), Qt::CaseInsensitive));

        SbomOptions sbomOpts;
        sbomOpts.timestamp = QStringLiteral("2026-12-20T00:00:00Z");
        const QByteArray spdx = exportSpdxSbom(inv, QStringLiteral("cbfs.img"), QString(64, QLatin1Char('a')), sbomOpts);
        const QByteArray cdx = exportCycloneDxSbom(inv, QStringLiteral("cbfs.img"), QString(64, QLatin1Char('a')), sbomOpts);
        QString err;
        REQUIRE(validateSpdxSbom(spdx, &err));
        REQUIRE(validateCycloneDxSbom(cdx, &err));
        const QJsonObject spdxObj = QJsonDocument::fromJson(spdx).object();
        const QJsonObject cdxObj = QJsonDocument::fromJson(cdx).object();
        REQUIRE(spdxObj.value(QStringLiteral("packages")).toArray().size() >= 3);
        REQUIRE(cdxObj.value(QStringLiteral("components")).toArray().size() >= 3);
        bool sawCbfsPackage = false;
        for (const QJsonValue &v : spdxObj.value(QStringLiteral("packages")).toArray()) {
            const QJsonObject p = v.toObject();
            if (p.value(QStringLiteral("name")).toString().contains(QStringLiteral("CBFS file: stage1"))) {
                sawCbfsPackage = true;
                REQUIRE(p.value(QStringLiteral("comment")).toString().contains(QStringLiteral("sourcePaths=cbfs/stage1")));
                REQUIRE(p.value(QStringLiteral("comment")).toString().contains(QStringLiteral("provenance=")));
            }
        }
        REQUIRE(sawCbfsPackage);
        bool sawCbfsCdx = false;
        for (const QJsonValue &v : cdxObj.value(QStringLiteral("components")).toArray()) {
            const QJsonObject c = v.toObject();
            if (c.value(QStringLiteral("name")).toString().contains(QStringLiteral("CBFS file: stage1"))) {
                sawCbfsCdx = true;
                REQUIRE(c.value(QStringLiteral("type")).toString() == QStringLiteral("application"));
                bool sawPathProp = false;
                for (const QJsonValue &pv : c.value(QStringLiteral("properties")).toArray()) {
                    if (pv.toObject().value(QStringLiteral("name")).toString() == QStringLiteral("firmwarescope:sourcePaths"))
                        sawPathProp = pv.toObject().value(QStringLiteral("value")).toString().contains(QStringLiteral("cbfs/stage1"));
                }
                REQUIRE(sawPathProp);
            }
        }
        REQUIRE(sawCbfsCdx);
    }
    SECTION("GPT, FDT, FIT, uImage and executable groups preserve state and never overclaim verification")
    {
        {
            EmbeddedResearchResult research;
            EmbeddedAnalysisResult analysis;
            const ComponentInventoryResult inv = buildInventory(makeGptFixture(), research, analysis);
            const ComponentFinding *p0 = findComponent(inv, QStringLiteral("partition-gpt-0-0"));
            REQUIRE(p0 != nullptr);
            REQUIRE(p0->identificationState == QStringLiteral("confirmed_present"));
            REQUIRE(p0->evidenceDetails.front().kind == QStringLiteral("partition_entry"));
            REQUIRE(p0->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("EFI System")));
        }
        {
            const QByteArray blob = makeTestFdt(makeRichFdt());
            EmbeddedResearchResult research;
            EmbeddedAnalysisResult analysis;
            const ComponentInventoryResult inv = buildInventory(blob, research, analysis);
            const ComponentFinding *dt = findComponent(inv, QStringLiteral("device-tree-0"));
            REQUIRE(dt != nullptr);
            REQUIRE(dt->evidenceDetails.front().kind == QStringLiteral("device_tree"));
            REQUIRE(dt->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Declared memory range")));
            REQUIRE(dt->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Declared reserved-memory")));
        }
        {
            const QByteArray kernel = QByteArrayLiteral("FIT-KERNEL-COMPONENT-TEST");
            const QByteArray fdtPayload = makeTestFdt(makeRichFdt());
            const QByteArray blob = makeFitBlob(kernel, fdtPayload, false, false);
            EmbeddedResearchResult research;
            EmbeddedAnalysisResult analysis;
            const ComponentInventoryResult inv = buildInventory(blob, research, analysis);
            const ComponentFinding *img = findComponent(inv, QStringLiteral("fit-image-0-0"));
            REQUIRE(img != nullptr);
            REQUIRE(img->evidenceDetails.front().kind == QStringLiteral("fit_image"));
            REQUIRE(img->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("not verified")));
            const ComponentFinding *cfg = findComponent(inv, QStringLiteral("fit-config-0-0"));
            REQUIRE(cfg != nullptr);
            REQUIRE(cfg->evidenceDetails.front().kind == QStringLiteral("fit_config"));
            REQUIRE(cfg->identificationState == QStringLiteral("probable_identification"));
        }
        {
            const QByteArray payload = QByteArrayLiteral("UBOOT-COMPONENT-PAYLOAD");
            const QByteArray img = makeUImagePayload(payload, 2, 1);
            EmbeddedResearchResult research;
            EmbeddedAnalysisResult analysis;
            const ComponentInventoryResult inv = buildInventory(img, research, analysis);
            const ComponentFinding *u = findComponent(inv, QStringLiteral("uboot-uimage-0"));
            REQUIRE(u != nullptr);
            REQUIRE(u->identificationState == QStringLiteral("confirmed_present"));
            REQUIRE(u->evidenceDetails.front().kind == QStringLiteral("uboot_uimage"));
            REQUIRE(u->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("type=kernel")));
            REQUIRE(u->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("load=0x80008000")));
        }
        {
            const QByteArray elf = readFixture(QStringLiteral("embedded/elf-sample.bin"));
            EmbeddedResearchResult research;
            EmbeddedAnalysisResult analysis;
            const ComponentInventoryResult inv = buildInventory(elf, research, analysis);
            bool sawExecutableGroup = false;
            for (const ComponentFinding &c : inv.components) {
                if (c.id.startsWith(QStringLiteral("executable-group-"))) {
                    sawExecutableGroup = true;
                    REQUIRE(c.evidenceDetails.front().kind == QStringLiteral("executable_architecture"));
                    REQUIRE(c.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("arch=x86-64")));
                    REQUIRE(c.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Ghidra hint=x86:LE:64:default/gcc")));
                    const bool pathOk = c.sourcePaths.contains(QStringLiteral("bin/sample")) ||
                                        c.sourcePaths.contains(QStringLiteral("executable"));
                    REQUIRE(pathOk);
                }
            }
            REQUIRE(sawExecutableGroup);
        }
    }
}

TEST_CASE("Unified embedded research combines artifacts, address spaces, topology and boot chain with provenance", "[embedded][research][unified]")
{
    const QByteArray blob = makeTestFdt(makeRichFdt());
    EmbeddedResearchOptions options;
    options.probe.limits.maxNodes = 2000;
    const EmbeddedResearchResult result = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(blob), options);
    INFO(result.error.toStdString());
    INFO(result.warnings.join(QStringLiteral(" | ")).toStdString());
    REQUIRE(result.ok);
    REQUIRE(result.formatKey == QStringLiteral("firmware.fdt"));
    REQUIRE_FALSE(result.artifacts.isEmpty());
    REQUIRE(result.artifacts.front().sha256.size() == 64);
    REQUIRE(result.artifacts.front().hashComplete);
    REQUIRE(result.artifacts.front().physicalOffset == 0);
    REQUIRE_FALSE(result.deviceTrees.isEmpty());
    REQUIRE(result.deviceTrees.front().ok);
    REQUIRE_FALSE(result.deviceTreeArtifacts.isEmpty());
    bool foundDtArtifact = false;
    for (const ArtifactRecord &a : result.artifacts) {
        if (a.id == result.deviceTreeArtifacts.front()) {
            foundDtArtifact = a.formatKey == QStringLiteral("firmware.fdt");
            REQUIRE(a.physicalOffset == 0);
            REQUIRE(a.sha256.size() == 64);
        }
    }
    REQUIRE(foundDtArtifact);
    REQUIRE_FALSE(result.topologyNodes.isEmpty());
    REQUIRE_FALSE(result.topologyEdges.isEmpty());
    REQUIRE_FALSE(result.bootComponents.isEmpty());
    REQUIRE_FALSE(result.supportMatrix.isEmpty());

    bool sawMemoryRange = false, sawReserved = false, sawPhysicalArtifact = false;
    for (const AddressRangeRecord &r : result.addressRanges) {
        if (r.space == QStringLiteral("cpu-address") && r.kind == QStringLiteral("system-memory") && r.start == 0x40000000ULL && r.length == 0x100000ULL)
            sawMemoryRange = true;
        if (r.space == QStringLiteral("cpu-address") && r.kind == QStringLiteral("reserved-memory") && r.start == 0x50000000ULL)
            sawReserved = true;
        if (r.space == QStringLiteral("image-bytes") && r.kind == QStringLiteral("artifact") && r.artifactId == result.artifacts.front().id)
            sawPhysicalArtifact = true;
    }
    REQUIRE(sawMemoryRange);
    REQUIRE(sawReserved);
    REQUIRE(sawPhysicalArtifact);

    bool sawDeclaredLimitation = false;
    for (const QString &lim : result.limitations) {
        if (lim.contains(QStringLiteral("runtime"), Qt::CaseInsensitive))
            sawDeclaredLimitation = true;
    }
    REQUIRE(sawDeclaredLimitation);

    const QJsonObject json = embeddedResearchToJson(result);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.embedded-research.v1"));
    REQUIRE(json.value(QStringLiteral("artifacts")).toArray().size() == result.artifacts.size());
    REQUIRE(json.value(QStringLiteral("addressRanges")).toArray().size() == result.addressRanges.size());
    REQUIRE(json.value(QStringLiteral("deviceTrees")).toArray().size() == 1);
    REQUIRE(json.value(QStringLiteral("supportMatrix")).toObject().value(QStringLiteral("formats")).toArray().size() >= 15);
    const QJsonDocument roundTrip = QJsonDocument::fromJson(QJsonDocument(json).toJson(QJsonDocument::Compact));
    REQUIRE(roundTrip.isObject());
    REQUIRE(roundTrip.object().value(QStringLiteral("ok")).toBool());

    // Comparison of a modified FDT surfaces semantic/artifact changes.
    TestNode modified = makeRichFdt();
    for (TestProp &p : modified.props) {
        if (p.name == QStringLiteral("model"))
            p.value = cstr(QStringLiteral("FirmwareScope Changed Board"));
    }
    const QByteArray blob2 = makeTestFdt(modified);
    const EmbeddedResearchResult result2 = analyzeEmbeddedResearch(std::make_shared<VectorByteSource>(blob2), options);
    REQUIRE(result2.ok);
    const EmbeddedResearchComparison cmp = compareEmbeddedResearch(result, result2);
    REQUIRE(cmp.ok);
    REQUIRE(cmp.changed > 0);
    REQUIRE(cmp.deviceTreeComparison.value(QStringLiteral("changedProperties")).toInt() >= 1);
    REQUIRE(cmp.deviceTreeComparison.value(QStringLiteral("ok")).toBool());
    const QJsonObject cmpJson = embeddedResearchComparisonToJson(cmp);
    REQUIRE(cmpJson.value(QStringLiteral("differences")).toArray().size() == cmp.differences.size());
}
