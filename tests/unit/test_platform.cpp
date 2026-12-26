#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"
#include "firmware/StructureScanner.h"

#include "Fixtures.h"

#include <QByteArray>
#include <QString>

using namespace fs;
using namespace fs::test;

namespace {

void putLe32(QByteArray &bytes, qsizetype offset, quint32 value)
{
    putU32(bytes, offset, value);
}

quint32 le32(const QByteArray &bytes, qsizetype offset)
{
    return quint32(quint8(bytes[offset])) | (quint32(quint8(bytes[offset + 1])) << 8) |
           (quint32(quint8(bytes[offset + 2])) << 16) | (quint32(quint8(bytes[offset + 3])) << 24);
}

QByteArray makeIntelDescriptor()
{
    QByteArray image(0x20000, static_cast<char>(0xFF));
    putLe32(image, 0x10, 0x0FF0A55Au);
    putLe32(image, 0x14, 0x02040103u); // FCBA 0x30, two flash components, FRBA 0x40
    putLe32(image, 0x18, 0x12100206u); // FMBA 0x60
    putLe32(image, 0x1C, 0x00000020u);
    putLe32(image, 0x40, 0x00000000u); // descriptor 0x0..0xFFF
    putLe32(image, 0x44, 0x001F0010u); // BIOS 0x10000..0x1FFFF
    putLe32(image, 0x48, 0xFFFFFFFFu); // ME erased/absent
    putLe32(image, 0x4C, 0x00020001u); // GbE 0x1000..0x2FFF
    putLe32(image, 0x50, 0x00007FFFu); // platform data unused
    putLe32(image, 0x60, 0x0A0B0000u); // FLMSTR1..3, not flash regions
    putLe32(image, 0x64, 0x0C0D0000u);
    putLe32(image, 0x68, 0x08080118u);
    return image;
}

QByteArray makeIntelMicrocode(int totalSize)
{
    QByteArray u(totalSize, '\0');
    putLe32(u, 0, 1); // header version
    putLe32(u, 4, 0x0000002Au); // revision
    putLe32(u, 8, 0x20240115u); // date
    putLe32(u, 12, 0x000906E9u); // processor signature
    putLe32(u, 16, 0); // checksum filled below
    putLe32(u, 20, 0x00000010u); // loader revision
    putLe32(u, 24, 0x00000001u); // platform mask
    putLe32(u, 28, static_cast<quint32>(totalSize - 48)); // data size
    putLe32(u, 32, static_cast<quint32>(totalSize)); // total size
    for (int i = 48; i < totalSize; ++i)
        u[i] = static_cast<char>((i * 17 + 3) & 0xFF);
    quint32 sum = 0;
    for (int i = 0; i + 4 <= totalSize; i += 4)
        sum += le32(u, i);
    putLe32(u, 16, static_cast<quint32>(0u - sum));
    return u;
}

quint32 fletcher32(const QByteArray &data)
{
    quint32 sum1 = 0xFFFFu;
    quint32 sum2 = 0xFFFFu;
    qsizetype i = 0;
    while (i + 1 < data.size()) {
        const quint32 word = quint32(quint8(data[i])) | (quint32(quint8(data[i + 1])) << 8);
        i += 2;
        sum1 = (sum1 + word) % 65535u;
        sum2 = (sum2 + sum1) % 65535u;
    }
    if (i < data.size()) {
        sum1 = (sum1 + quint8(data[i])) % 65535u;
        sum2 = (sum2 + sum1) % 65535u;
    }
    return ((sum2 << 16) | sum1) & 0xFFFFFFFFu;
}

QByteArray makeAmdPspDirectory(bool validChecksum, bool badHeaderBounds = false)
{
    const quint32 entries = 2;
    const quint32 headerSize = 0x10;
    QByteArray table(static_cast<qsizetype>(headerSize + entries * 16), '\0');
    putLe32(table, 0, 0x50535024u); // "$PSP"
    putLe32(table, 4, 0);
    putLe32(table, 8, entries);
    // Additional-info v1 with DirHeaderSize=15 poisons the header size; otherwise version 0.
    putLe32(table, 12, badHeaderBounds ? 0x80F00000u : 0x00000000u);
    // Entry 0 (16 bytes): type=1, subProgram=0, flags=0, size=0x40, address raw=0x80.
    table[16] = 1;
    putU16(table, 18, 0);
    putLe32(table, 20, 0x40);
    putU32(table, 24, 0x80);
    // Entry 1: type=0x48, flags with writable bit, size=0x20, address raw=0xA0.
    table[32] = 0x48;
    putU16(table, 34, 0x0004);
    putLe32(table, 36, 0x20);
    putU32(table, 40, 0xA0);
    if (validChecksum) {
        const QByteArray covered = table.mid(8);
        putLe32(table, 4, fletcher32(covered));
    }
    return table;
}

const FirmwareStructure *findStructure(const StructureScanResult &result, const QString &kind, int index = 0)
{
    int seen = 0;
    for (const auto &s : result.structures) {
        if (s.kind == kind) {
            if (seen == index)
                return &s;
            ++seen;
        }
    }
    return nullptr;
}

} // namespace

TEST_CASE("Intel flash descriptor and region metadata are bounded and conservative", "[structures][intel]")
{
    QByteArray image = makeIntelDescriptor();
    image = image.left(0x20000);
    auto source = std::make_shared<VectorByteSource>(image, "ifd");
    const StructureScanResult result = scanFirmwareStructures(*source);
    REQUIRE(result.ok);
    const FirmwareStructure *fd = findStructure(result, QStringLiteral("intel-flash-descriptor"));
    REQUIRE(fd != nullptr);
    REQUIRE(fd->confidence == QStringLiteral("confirmed"));
    REQUIRE(fd->supported);
    REQUIRE(fd->physicalOffset == 0);
    REQUIRE(fd->size == 0x68);

    const FirmwareStructure *own = findStructure(result, QStringLiteral("intel-flash-region"), 0);
    REQUIRE(own != nullptr);
    REQUIRE(own->name.contains(QStringLiteral("(fd)")));
    REQUIRE(own->physicalOffset == 0);
    REQUIRE(own->size == 0x1000);

    const FirmwareStructure *bios = findStructure(result, QStringLiteral("intel-flash-region"), 1);
    REQUIRE(bios != nullptr);
    REQUIRE(bios->parentKey == fd->key);
    REQUIRE(bios->supported);
    REQUIRE(bios->name.contains(QStringLiteral("(bios)")));
    REQUIRE(bios->physicalOffset == 0x10000);
    REQUIRE(bios->size == 0x10000);
    REQUIRE(bios->confidence == QStringLiteral("confirmed"));

    // Erased and unused slots are intentionally skipped, and FLMSTR registers are never decoded.
    REQUIRE(findStructure(result, QStringLiteral("intel-flash-region"), 3) == nullptr);
    const FirmwareStructure *gbe = findStructure(result, QStringLiteral("intel-flash-region"), 2);
    REQUIRE(gbe != nullptr);
    REQUIRE(gbe->name.contains(QStringLiteral("(gbe)")));
    REQUIRE(gbe->physicalOffset == 0x1000);
    REQUIRE(gbe->size == 0x2000);

    // A region extending beyond the image is marked unsupported, not silently claimed.
    QByteArray beyond = image;
    putLe32(beyond, 0x44, 0x00FF0010u); // limit field 0xFF => 0xFFFFF > 0x20000 file size
    auto beyondSource = std::make_shared<VectorByteSource>(beyond);
    const StructureScanResult clipped = scanFirmwareStructures(*beyondSource);
    const FirmwareStructure *clippedBios = findStructure(clipped, QStringLiteral("intel-flash-region"), 1);
    REQUIRE(clippedBios != nullptr);
    REQUIRE(clippedBios->supported);
    REQUIRE(clippedBios->truncated);
    REQUIRE(clippedBios->size == static_cast<uint64_t>(beyond.size()) - 0x10000);
    REQUIRE_FALSE(clippedBios->warnings.isEmpty());

    // A reversed limit is explicitly unsupported.
    QByteArray reversed = image;
    putLe32(reversed, 0x44, 0x00000010u); // limit field 0 < base field 0x10
    auto reversedSource = std::make_shared<VectorByteSource>(reversed);
    const StructureScanResult bad = scanFirmwareStructures(*reversedSource);
    const FirmwareStructure *badRegion = findStructure(bad, QStringLiteral("intel-flash-region"), 1);
    REQUIRE(badRegion != nullptr);
    REQUIRE_FALSE(badRegion->supported);
    REQUIRE(badRegion->confidence == QStringLiteral("unsupported"));

    // A file with the signature outside descriptor bounds remains untouched.
    QByteArray tiny(0x20, '\0');
    putLe32(tiny, 0x10, 0x0FF0A55Au);
    auto tinySource = std::make_shared<VectorByteSource>(tiny);
    const StructureScanResult tinyResult = scanFirmwareStructures(*tinySource);
    REQUIRE(findStructure(tinyResult, QStringLiteral("intel-flash-descriptor")) == nullptr);
}

TEST_CASE("microcode headers crossing a scan chunk are found", "[structures][microcode]")
{
    const QByteArray microcode = makeIntelMicrocode(1024);
    for (const qsizetype offset : {256 * 1024 - 32, 256 * 1024 - 16, 256 * 1024}) {
        QByteArray image(512 * 1024, '\xff');
        image.replace(offset, microcode.size(), microcode);
        const StructureScanResult result = scanFirmwareStructures(VectorByteSource(image));
        const auto matches = std::count_if(result.structures.cbegin(), result.structures.cend(), [offset](const FirmwareStructure &s) {
            return s.kind == QStringLiteral("intel-microcode") && s.supported && s.physicalOffset == static_cast<uint64_t>(offset);
        });
        REQUIRE(matches == 1);
        REQUIRE(result.structures.size() == 1);
    }
}

TEST_CASE("validated Intel microcode metadata detects valid and corrupt updates", "[structures][microcode]")
{
    QByteArray image(0x1000, static_cast<char>(0xCC));
    const QByteArray microcode = makeIntelMicrocode(1024);
    REQUIRE(microcode.size() == 1024);
    image.replace(0x200, microcode.size(), microcode);
    auto source = std::make_shared<VectorByteSource>(image, "microcode");
    const StructureScanResult result = scanFirmwareStructures(*source);
    REQUIRE(result.ok);
    const FirmwareStructure *u = findStructure(result, QStringLiteral("intel-microcode"));
    REQUIRE(u != nullptr);
    REQUIRE(u->supported);
    REQUIRE(u->physicalOffset == 0x200);
    REQUIRE(u->size == 1024);
    REQUIRE(u->headerSize == 48);
    REQUIRE(u->confidence == QStringLiteral("confirmed"));
    REQUIRE(u->evidence.contains(QStringLiteral("1024")));

    bool foundField = false;
    for (const auto &f : u->fields) {
        if (f.name.contains(QStringLiteral("Checksum"))) {
            foundField = true;
            REQUIRE(f.value.contains(QStringLiteral("valid")));
        }
    }
    REQUIRE(foundField);

    // Corrupt one payload byte; checksum validation must reject it as an unsupported candidate.
    QByteArray corrupt = image;
    corrupt[0x200 + 600] = static_cast<char>(corrupt[0x200 + 600] ^ 0x55);
    auto corruptSource = std::make_shared<VectorByteSource>(corrupt);
    const StructureScanResult corruptResult = scanFirmwareStructures(*corruptSource);
    const FirmwareStructure *bad = findStructure(corruptResult, QStringLiteral("intel-microcode"));
    REQUIRE(bad != nullptr);
    REQUIRE_FALSE(bad->supported);
    REQUIRE(bad->confidence == QStringLiteral("unsupported"));
    REQUIRE_FALSE(bad->warnings.isEmpty());

    // Scan limit is reported and respected.
    QByteArray far(4096, '\0');
    far.replace(0xC00, microcode.size(), microcode);
    auto farSource = std::make_shared<VectorByteSource>(far);
    StructureScanOptions opts;
    opts.maxMicrocodeScanBytes = 0x800;
    const StructureScanResult limited = scanFirmwareStructures(*farSource, opts);
    REQUIRE(limited.truncatedScan);
    REQUIRE(findStructure(limited, QStringLiteral("intel-microcode")) == nullptr);
    REQUIRE_FALSE(limited.warnings.isEmpty());
}

TEST_CASE("AMD PSP directory signature handling stays explicit and bounded", "[structures][amd]")
{
    QByteArray image(0x400, static_cast<char>(0xFF));
    const QByteArray table = makeAmdPspDirectory(true);
    image.replace(0x40, table.size(), table);
    auto source = std::make_shared<VectorByteSource>(image);
    const StructureScanResult result = scanFirmwareStructures(*source);
    REQUIRE(result.ok);
    const FirmwareStructure *d = findStructure(result, QStringLiteral("amd-psp-directory"));
    REQUIRE(d != nullptr);
    REQUIRE(d->supported);
    REQUIRE(d->physicalOffset == 0x40);
    REQUIRE(d->size == static_cast<uint64_t>(table.size()));
    REQUIRE(d->confidence == QStringLiteral("probable"));
    REQUIRE(d->evidence.contains(QStringLiteral("raw")));
    bool hasEntryField = false;
    bool hasFletcher = false;
    for (const auto &f : d->fields) {
        if (f.name.startsWith(QStringLiteral("Entry ")))
            hasEntryField = true;
        if (f.name == QStringLiteral("Table checksum") && f.value.contains(QStringLiteral("Fletcher32 passed")))
            hasFletcher = true;
    }
    REQUIRE(hasEntryField);
    REQUIRE(hasFletcher);

    // Directory with a valid bounds layout but wrong Fletcher32 checksum stays visible as raw
    // observations with an explicit warning.
    QByteArray badChecksum = image;
    badChecksum.replace(0x40, table.size(), makeAmdPspDirectory(false));
    auto checksumSource = std::make_shared<VectorByteSource>(badChecksum);
    const StructureScanResult checksumResult = scanFirmwareStructures(*checksumSource);
    const FirmwareStructure *checksumDir = findStructure(checksumResult, QStringLiteral("amd-psp-directory"));
    REQUIRE(checksumDir != nullptr);
    REQUIRE(checksumDir->supported);
    REQUIRE(checksumDir->confidence == QStringLiteral("probable"));
    REQUIRE(checksumDir->warnings.join(QStringLiteral(" | ")).contains(QStringLiteral("Fletcher32")));

    QByteArray badHeader = image;
    badHeader.replace(0x40, table.size(), makeAmdPspDirectory(true, true));
    auto badSource = std::make_shared<VectorByteSource>(badHeader);
    const StructureScanResult bad = scanFirmwareStructures(*badSource);
    const FirmwareStructure *badDir = findStructure(bad, QStringLiteral("amd-psp-directory"));
    REQUIRE(badDir != nullptr);
    REQUIRE_FALSE(badDir->supported);
    REQUIRE(badDir->confidence == QStringLiteral("unsupported"));
    REQUIRE_FALSE(badDir->warnings.isEmpty());
}

TEST_CASE("module roles come only from FFS file type evidence", "[structures][firmware]")
{
    const QByteArray filePeim = makeFfsFile("A1000000-1111-2222-3333-444444444444", 0x06, 0x00, QByteArray("PEIM PAYLOAD"));
    const QByteArray fileDriver = makeFfsFile("B2000000-1111-2222-3333-444444444444", 0x07, 0x00, QByteArray("DXE PAYLOAD"));
    const QByteArray fileSmm = makeFfsFile("C3000000-1111-2222-3333-444444444444", 0x0A, 0x00, QByteArray("SMM PAYLOAD"));
    const QByteArray fv = makeFirmwareVolume({filePeim, fileDriver, fileSmm});
    auto image = parseFirmware(std::make_shared<VectorByteSource>(fv));
    const FirmwareNode *fvNode = image->root->children.front().get();
    REQUIRE(fvNode->children.size() >= 3);
    REQUIRE(fvNode->children[0]->moduleRole == QStringLiteral("pei"));
    REQUIRE(fvNode->children[0]->moduleRoleEvidence.contains(QStringLiteral("0x06")));
    REQUIRE(fvNode->children[1]->moduleRole == QStringLiteral("dxe"));
    REQUIRE(fvNode->children[1]->moduleRoleEvidence.contains(QStringLiteral("0x07")));
    REQUIRE(fvNode->children[2]->moduleRole == QStringLiteral("smm"));
    REQUIRE(fvNode->children[2]->moduleRoleEvidence.contains(QStringLiteral("0x0A")));
    REQUIRE(fvNode->children[0]->attributesText.contains(QStringLiteral("Module role")));

    REQUIRE(firmwareFileModuleRole(0x01).isEmpty());
    REQUIRE(firmwareFileModuleRole(0x08) == QStringLiteral("pei+dxe"));
    REQUIRE(firmwareFileModuleRole(0x0C) == QStringLiteral("smm+dxe"));
    REQUIRE(firmwareFileModuleRoleEvidence(0x05).contains(QStringLiteral("DXE_CORE")));
}

TEST_CASE("structure scan honors pre-cancelled tokens", "[structures][cancel]")
{
    auto source = std::make_shared<VectorByteSource>(makeIntelDescriptor());
    CancellationToken token;
    token.cancel();
    REQUIRE_THROWS_AS(scanFirmwareStructures(*source, {}, token), Cancelled);
}
