#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "comparison/Compare.h"
#include "firmware/Depex.h"
#include "firmware/Decompress.h"
#include "firmware/FirmwareParser.h"
#include "firmware/UefiDecompress.h"
#include "reporting/Reporting.h"

#include "Fixtures.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <algorithm>
#include <cstring>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

void collectNodes(const FirmwareNode *node, std::vector<const FirmwareNode *> &out)
{
    if (!node)
        return;
    out.push_back(node);
    for (const auto &c : node->children)
        collectNodes(c.get(), out);
}

std::vector<const FirmwareNode *> allNodes(const FirmwareImage &img)
{
    std::vector<const FirmwareNode *> out;
    collectNodes(img.root.get(), out);
    return out;
}

const FirmwareNode *findFile(const FirmwareImage &img, const char *guid)
{
    const QByteArray g = guidBytes(guid);
    for (const FirmwareNode *n : allNodes(img)) {
        if (n->type == NodeType::File && n->guid) {
            const auto &b = n->guid->bytes();
            if (std::memcmp(b.data(), g.constData(), 16) == 0)
                return n;
        }
    }
    return nullptr;
}

const FirmwareNode *findSection(const FirmwareNode *file, NodeType type, int index = 0)
{
    if (!file)
        return nullptr;
    std::vector<const FirmwareNode *> out;
    collectNodes(file, out);
    int seen = 0;
    for (const FirmwareNode *n : out) {
        if (n->type == type) {
            if (seen == index)
                return n;
            ++seen;
        }
    }
    return nullptr;
}

QByteArray buildSampleFirmwareVolume()
{
    const QByteArray ui1 = makeUiSection("Driver One");
    const QByteArray rawHello = makeSection(0x19, QByteArray("HELLO WORLD"));
    QByteArray depex;
    depex.append('\x02');
    depex.append(guidBytes("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"));
    depex.append('\x02');
    depex.append(guidBytes("11111111-2222-3333-4444-555555555555"));
    depex.append('\x03');
    depex.append('\x08');
    const QByteArray depexSection = makeSection(0x13, depex);
    const QByteArray file1 = makeFfsFile("0F0F0F0F-1111-2222-3333-444444444444", 0x07, 0x40, ui1 + rawHello + depexSection);
    const QByteArray file2 = makeFfsFile("1F1F1F1F-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("RAW FILE PAYLOAD"));
    const QByteArray nested = makeUiSection("Compressed Module") + makeSection(0x19, QByteArray("NESTED DATA"));
    const QByteArray lzmaSection = makeLzmaGuidSection(nested);
    const QByteArray file3 = makeFfsFile("2F2F2F2F-1111-2222-3333-444444444444", 0x02, 0x40, lzmaSection);
    const QByteArray file4 = makeFfsFile("3F3F3F3F-1111-2222-3333-444444444444", 0x02, 0x00,
                                         makeStandardCompressionSection(knownUefiCompressedStream(), 568));
    const QByteArray file5 = makeFfsFile("4F4F4F4F-1111-2222-3333-444444444444", 0x02, 0x00,
                                         makeUnsupportedGuidSection(QByteArray("VENDOR DATA")));
    const QByteArray file6 = makeFfsFile("5F5F5F5F-1111-2222-3333-444444444444", 0x01, 0x40, QByteArray("LARGE HEADER RAW PAYLOAD"), true);
    const QByteArray file7 = makeFfsFile("6F6F6F6F-1111-2222-3333-444444444444", 0x02, 0x00,
                                         makeTianoGuidSection(knownTianoCompressedStream()));
    return makeFirmwareVolume({file1, file2, file3, file4, file5, file6, file7}, "8C8CE578-8A3D-4F1C-9935-896185C32DD3", true, 0x1000, nullptr, 0x200);
}

} // namespace

TEST_CASE("firmware volume, FFS files, sections and nested decompression", "[firmware][uefi]")
{
    const QByteArray imageBytes = buildSampleFirmwareVolume();
    auto source = std::make_shared<VectorByteSource>(imageBytes, "sample-fv");
    ParseOptions opts;
    const auto img = parseFirmware(source, opts);
    REQUIRE(img != nullptr);
    REQUIRE(img->detection.kind == FormatKind::FirmwareVolume);
    REQUIRE(img->root != nullptr);
    REQUIRE(img->stats.firmwareVolumeCount == 1);
    REQUIRE(img->stats.fileCount == 7);
    REQUIRE(img->stats.nodeLimitReached == false);
    REQUIRE_FALSE(img->stats.nodeLimitReached);
    REQUIRE(img->stats.sectionCount >= 10);
    REQUIRE(img->stats.compressedSectionCount == 1);
    REQUIRE(img->stats.decodedSectionCount == 3);
    REQUIRE(img->stats.unsupportedSectionCount == 1);
    REQUIRE(img->stats.decompressedBytes >= 2 * 568);
    REQUIRE(img->stats.freeSpaceBytes > 0);

    const FirmwareNode *fv = img->root->children.empty() ? nullptr : img->root->children.front().get();
    REQUIRE(fv != nullptr);
    REQUIRE(fv->type == NodeType::FirmwareVolume);
    REQUIRE(fv->integrity == "valid");
    REQUIRE(fv->guid.has_value());
    REQUIRE(fv->guid->toString() == "8C8CE578-8A3D-4F1C-9935-896185C32DD3");
    REQUIRE(fv->headerSize == 0x48);
    REQUIRE(fv->warnings.isEmpty());

    const FirmwareNode *file1 = findFile(*img, "0F0F0F0F-1111-2222-3333-444444444444");
    REQUIRE(file1 != nullptr);
    REQUIRE(file1->integrity == "valid");
    REQUIRE(file1->warnings.isEmpty());
    REQUIRE(file1->name == "Driver One");
    REQUIRE(file1->fileType == 0x07);
    REQUIRE(file1->attributes == 0x40);
    const FirmwareNode *rawHello = findSection(file1, NodeType::Section, 1);
    REQUIRE(rawHello != nullptr);
    REQUIRE(rawHello->sectionType == 0x19);
    REQUIRE(QByteArray(reinterpret_cast<const char *>(rawHello->source->read(rawHello->payloadOffset(), rawHello->payloadSize()).data()),
                       static_cast<qsizetype>(rawHello->payloadSize())) == "HELLO WORLD");

    const FirmwareNode *file2 = findFile(*img, "1F1F1F1F-1111-2222-3333-444444444444");
    REQUIRE(file2 != nullptr);
    REQUIRE(file2->children.empty());
    REQUIRE(file2->fileType == 0x01);
    REQUIRE(file2->integrity == "valid");

    const FirmwareNode *file3 = findFile(*img, "2F2F2F2F-1111-2222-3333-444444444444");
    REQUIRE(file3 != nullptr);
    const FirmwareNode *lzma = findSection(file3, NodeType::GuidDefinedSection, 0);
    REQUIRE(lzma != nullptr);
    REQUIRE(lzma->supported);
    REQUIRE(lzma->guid.has_value());
    REQUIRE(lzma->guid->toString() == "EE4E5898-3914-4259-9D6E-DC7BD79403CF");
    REQUIRE(lzma->decodedSource != nullptr);
    REQUIRE(lzma->decodedSize > 0);
    REQUIRE(lzma->children.size() == 2);
    for (const auto &child : lzma->children) {
        REQUIRE(child->derived);
        REQUIRE(child->physicalOffset == lzma->physicalOffset);
        REQUIRE(child->provenance.contains("LZMA-decoded"));
        REQUIRE(child->source == lzma->decodedSource);
        REQUIRE(child->sourceOffset < lzma->decodedSize);
    }
    REQUIRE(lzma->children[0]->type == NodeType::Section);
    REQUIRE(lzma->children[0]->sectionType == 0x15);
    REQUIRE(lzma->children[0]->name == "Compressed Module");
    REQUIRE(lzma->children[1]->sectionType == 0x19);
    REQUIRE((lzma->children[1]->logicalOffset > lzma->children[0]->logicalOffset || lzma->children[0]->logicalOffset == 0));

    const FirmwareNode *file4 = findFile(*img, "3F3F3F3F-1111-2222-3333-444444444444");
    REQUIRE(file4 != nullptr);
    const FirmwareNode *stdComp = findSection(file4, NodeType::CompressedSection, 0);
    REQUIRE(stdComp != nullptr);
    REQUIRE(stdComp->supported);
    REQUIRE(stdComp->decodedSource != nullptr);
    REQUIRE(stdComp->decodedSize == 568);
    REQUIRE(stdComp->children.size() == 2);
    REQUIRE(stdComp->children[0]->sectionType == 0x15);
    REQUIRE(stdComp->children[0]->name == "UEFI Standard Module");
    REQUIRE(stdComp->children[1]->sectionType == 0x19);
    for (const auto &child : stdComp->children) {
        REQUIRE(child->derived);
        REQUIRE(child->physicalOffset == stdComp->physicalOffset);
        REQUIRE(child->provenance.contains("UEFI standard-decoded"));
        REQUIRE(child->source == stdComp->decodedSource);
    }

    const FirmwareNode *file7 = findFile(*img, "6F6F6F6F-1111-2222-3333-444444444444");
    REQUIRE(file7 != nullptr);
    const FirmwareNode *tiano = findSection(file7, NodeType::GuidDefinedSection, 0);
    REQUIRE(tiano != nullptr);
    REQUIRE(tiano->supported);
    REQUIRE(tiano->guid.has_value());
    REQUIRE(tiano->guid->toString() == "A31280AD-481E-41B6-95E8-127F4C984779");
    REQUIRE(tiano->decodedSource != nullptr);
    REQUIRE(tiano->decodedSize == 568);
    REQUIRE(tiano->children.size() == 2);
    for (const auto &child : tiano->children) {
        REQUIRE(child->derived);
        REQUIRE(child->physicalOffset == tiano->physicalOffset);
        REQUIRE(child->provenance.contains("Tiano-decoded"));
        REQUIRE(child->source == tiano->decodedSource);
    }

    const FirmwareNode *file5 = findFile(*img, "4F4F4F4F-1111-2222-3333-444444444444");
    REQUIRE(file5 != nullptr);
    const FirmwareNode *unsupportedGuid = findSection(file5, NodeType::GuidDefinedSection, 0);
    REQUIRE(unsupportedGuid != nullptr);
    REQUIRE_FALSE(unsupportedGuid->supported);
    REQUIRE(unsupportedGuid->integrity == "unsupported");
    REQUIRE(unsupportedGuid->children.empty());
    REQUIRE_FALSE(unsupportedGuid->payloadSize() == 0);

    const FirmwareNode *file6 = findFile(*img, "5F5F5F5F-1111-2222-3333-444444444444");
    REQUIRE(file6 != nullptr);
    REQUIRE(file6->headerSize == 32);
    REQUIRE(file6->fileType == 0x01);
    REQUIRE(file6->integrity == "valid");
    REQUIRE(file6->warnings.isEmpty());

    // There must be a free-space node at the end of the volume.
    bool foundFree = false;
    for (const auto &c : fv->children) {
        if (c->type == NodeType::FreeSpace && c->size > 0) {
            foundFree = true;
            REQUIRE(c->integrity == "not-applicable");
        }
    }
    REQUIRE(foundFree);
}

TEST_CASE("firmware parser reports confirmed corruption and keeps independent regions", "[firmware][malformed]")
{
    const QByteArray file = makeFfsFile("66000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("PAYLOAD"));
    // Corrupt header checksum only.
    QByteArray fv = makeFirmwareVolume({file}, "8C8CE578-8A3D-4F1C-9935-896185C32DD3", false);
    auto img = parseFirmware(std::make_shared<VectorByteSource>(fv));
    FirmwareNode *fvNode = img->root->children.front().get();
    REQUIRE(fvNode->integrity == "invalid");
    REQUIRE_FALSE(fvNode->warnings.isEmpty());
    REQUIRE(fvNode->children.size() >= 1);
    REQUIRE(fvNode->children.front()->type == NodeType::File);
    REQUIRE(fvNode->children.front()->integrity == "valid");

    // Corrupt file data checksum by flipping a payload byte.
    QByteArray checksumFv = makeFirmwareVolume({makeFfsFile("67000000-1111-2222-3333-444444444444", 0x01, 0x40, QByteArray("PAYLOAD"))});
    const qsizetype fileStart = 0x48;
    checksumFv[fileStart + 24 + 3] = static_cast<char>(checksumFv[fileStart + 24 + 3] ^ 0x01);
    auto img2 = parseFirmware(std::make_shared<VectorByteSource>(checksumFv));
    const FirmwareNode *badFile = findFile(*img2, "67000000-1111-2222-3333-444444444444");
    REQUIRE(badFile != nullptr);
    REQUIRE(badFile->integrity == "invalid");
    bool checksumWarning = false;
    for (const QString &w : badFile->warnings) {
        if (w.contains("checksum", Qt::CaseInsensitive))
            checksumWarning = true;
    }
    REQUIRE(checksumWarning);

    // File size larger than the volume remainder: parse is clamped and marked invalid.
    QByteArray truncFv = makeFirmwareVolume({makeFfsFile("68000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("PAYLOAD"))});
    truncFv[fileStart + 20] = static_cast<char>(0xF0);
    truncFv[fileStart + 21] = static_cast<char>(0xFF);
    truncFv[fileStart + 22] = static_cast<char>(0x0F);
    auto img3 = parseFirmware(std::make_shared<VectorByteSource>(truncFv));
    const FirmwareNode *clamped = findFile(*img3, "68000000-1111-2222-3333-444444444444");
    REQUIRE(clamped != nullptr);
    REQUIRE(clamped->integrity == "invalid");
    REQUIRE_FALSE(clamped->warnings.isEmpty());
    REQUIRE(clamped->size <= truncFv.size());

    // Malformed first section must not crash or prevent parsing a second independent file.
    const QByteArray badSection("\x00\x00\x00\x19", 4);
    const QByteArray badFileBytes = makeFfsFile("69000000-1111-2222-3333-444444444444", 0x07, 0x00, badSection + makeSection(0x19, QByteArray("OK")));
    const QByteArray goodFileBytes = makeFfsFile("6A000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("STILL PARSED"));
    auto img4 = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({badFileBytes, goodFileBytes})));
    const FirmwareNode *bad = findFile(*img4, "69000000-1111-2222-3333-444444444444");
    REQUIRE(bad != nullptr);
    REQUIRE(bad->children.size() == 1);
    REQUIRE(bad->children.front()->type == NodeType::Unknown);
    REQUIRE(bad->children.front()->integrity == "invalid");
    const FirmwareNode *good = findFile(*img4, "6A000000-1111-2222-3333-444444444444");
    REQUIRE(good != nullptr);
    REQUIRE(good->integrity == "valid");
}

TEST_CASE("parser recursion, node and decompression budgets", "[firmware][limits]")
{
    // Deeply nested uncompressed compression sections.
    QByteArray nested = makeSection(0x19, QByteArray("DEEP"));
    for (int i = 0; i < 12; ++i)
        nested = makeUncompressedCompressionSection(nested);
    const QByteArray fileBytes = makeFfsFile("71000000-1111-2222-3333-444444444444", 0x02, 0x00, nested);
    const QByteArray fvBytes = makeFirmwareVolume({fileBytes});
    ParseOptions shallow;
    shallow.maxDepth = 4;
    auto shallowImg = parseFirmware(std::make_shared<VectorByteSource>(fvBytes), shallow);
    REQUIRE(shallowImg->stats.maxDepthReached <= 4);
    REQUIRE(shallowImg->stats.nodeCount > 0);
    bool depthWarning = false;
    for (const FirmwareNode *n : allNodes(*shallowImg)) {
        for (const QString &w : n->warnings) {
            if (w.contains("depth", Qt::CaseInsensitive))
                depthWarning = true;
        }
    }
    REQUIRE(depthWarning);
    auto deepImg = parseFirmware(std::make_shared<VectorByteSource>(fvBytes));
    REQUIRE(deepImg->stats.nodeCount > shallowImg->stats.nodeCount);
    REQUIRE(deepImg->stats.nodeLimitReached == false);
    REQUIRE(deepImg->stats.maxDepthReached >= 10);

    // Node limit.
    ParseOptions nodeCap;
    nodeCap.maxNodes = 6;
    auto capped = parseFirmware(std::make_shared<VectorByteSource>(fvBytes), nodeCap);
    REQUIRE(capped->stats.nodeLimitReached);
    REQUIRE(capped->stats.nodeCount <= 6);
    REQUIRE_FALSE(capped->warnings.isEmpty());

    // Decompression size/ratio limit on a valid LZMA stream.
    const QByteArray nestedLzma = makeLzmaGuidSection(makeSection(0x19, QByteArray(20000, 'A')));
    const QByteArray lzmaFile = makeFfsFile("72000000-1111-2222-3333-444444444444", 0x02, 0x00, nestedLzma);
    const QByteArray lzmaFv = makeFirmwareVolume({lzmaFile});
    ParseOptions tinyDecompress;
    tinyDecompress.maxDecompressedPerStream = 64;
    tinyDecompress.maxTotalDecompressed = 64;
    auto limitedImg = parseFirmware(std::make_shared<VectorByteSource>(lzmaFv), tinyDecompress);
    const FirmwareNode *limitedFile = findFile(*limitedImg, "72000000-1111-2222-3333-444444444444");
    REQUIRE(limitedFile != nullptr);
    const FirmwareNode *limitedSec = findSection(limitedFile, NodeType::GuidDefinedSection, 0);
    REQUIRE(limitedSec != nullptr);
    REQUIRE_FALSE(limitedSec->supported);
    REQUIRE(limitedSec->children.empty());
    REQUIRE(limitedSec->decodedSource == nullptr);
    REQUIRE_FALSE(limitedSec->warnings.isEmpty());

    ParseOptions ratioCap;
    ratioCap.maxDecompressionRatio = 2;
    auto ratioImg = parseFirmware(std::make_shared<VectorByteSource>(lzmaFv), ratioCap);
    const FirmwareNode *ratioFile = findFile(*ratioImg, "72000000-1111-2222-3333-444444444444");
    const FirmwareNode *ratioSec = findSection(ratioFile, NodeType::GuidDefinedSection, 0);
    REQUIRE(ratioSec != nullptr);
    REQUIRE_FALSE(ratioSec->supported);
    REQUIRE(ratioSec->children.empty());

    // Corrupt LZMA data is reported as a failure, never silently treated as decoded.
    const QByteArray corruptFile = makeFfsFile("73000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                               makeLzmaGuidSection(makeSection(0x19, QByteArray("X").repeated(500)), true));
    auto corruptImg = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({corruptFile})));
    const FirmwareNode *corruptSec = findSection(findFile(*corruptImg, "73000000-1111-2222-3333-444444444444"), NodeType::GuidDefinedSection, 0);
    REQUIRE(corruptSec != nullptr);
    REQUIRE_FALSE(corruptSec->supported);
    REQUIRE(corruptSec->children.empty());
    REQUIRE_FALSE(corruptSec->warnings.isEmpty());
}

TEST_CASE("UEFI standard and Tiano decompression known-answer and strict limits", "[firmware][decompress]")
{
    auto asBytes = [](const QByteArray &b) {
        return Bytes(reinterpret_cast<const uint8_t *>(b.constData()), static_cast<size_t>(b.size()));
    };
    const QByteArray expectedBytes = knownNestedSections();
    const auto expected = asBytes(expectedBytes);

    for (const auto &[stream, version] : {std::pair{knownUefiCompressedStream(), UefiCompressionVersion::UefiStandard},
                                          std::pair{knownTianoCompressedStream(), UefiCompressionVersion::Tiano}}) {
        const UefiDecompressResult decoded = decompressUefi(asBytes(stream), version);
        INFO(decoded.error.toStdString());
        REQUIRE(decoded.ok);
        REQUIRE_FALSE(decoded.limitExceeded);
        REQUIRE_FALSE(decoded.invalidData);
        REQUIRE_FALSE(decoded.trailingData);
        REQUIRE(decoded.declaredCompressedSize == 120);
        REQUIRE(decoded.declaredOutputSize == 568);
        REQUIRE(decoded.data.size() == expected.size());
        REQUIRE(std::memcmp(decoded.data.data(), expected.data(), expected.size()) == 0);

        // Zero padding after the declared compressed payload is tolerated; non-zero trailing bytes are rejected.
        QByteArray padded = stream;
        padded.append(QByteArray(8, '\0'));
        const UefiDecompressResult paddedResult = decompressUefi(asBytes(padded), version);
        REQUIRE(paddedResult.ok);
        REQUIRE(paddedResult.data.size() == expected.size());
        QByteArray nonZeroTrailing = stream;
        nonZeroTrailing.append('\x01');
        const UefiDecompressResult trailingResult = decompressUefi(asBytes(nonZeroTrailing), version);
        REQUIRE_FALSE(trailingResult.ok);
        REQUIRE(trailingResult.trailingData);
        REQUIRE(trailingResult.invalidData);

        // Truncation, empty input and corrupted payloads fail safely.
        REQUIRE_FALSE(decompressUefi(Bytes(), version).ok);
        REQUIRE_FALSE(decompressUefi(asBytes(stream.left(7)), version).ok);
        REQUIRE_FALSE(decompressUefi(asBytes(stream.left(100)), version).ok);
        QByteArray corrupt = stream;
        corrupt[32] = static_cast<char>(corrupt[32] ^ 0xFF);
        const UefiDecompressResult corruptResult = decompressUefi(asBytes(corrupt), version);
        REQUIRE_FALSE(corruptResult.ok);
        REQUIRE(corruptResult.invalidData);
        REQUIRE(corruptResult.data.empty());

        // Input, output, ratio and cancellation limits are enforced before trusting the stream.
        UefiDecompressLimits limits;
        limits.maxInput = 64;
        REQUIRE(decompressUefi(asBytes(stream), version, limits).limitExceeded);
        limits = {};
        limits.maxOutput = 100;
        REQUIRE(decompressUefi(asBytes(stream), version, limits).limitExceeded);
        limits = {};
        limits.maxRatio = 1;
        REQUIRE(decompressUefi(asBytes(stream), version, limits).limitExceeded);
        CancellationToken cancelled;
        cancelled.cancel();
        REQUIRE_THROWS_AS(decompressUefi(asBytes(stream), version, {}, cancelled), Cancelled);
    }

    // Parser-level malformed and budget cases must keep raw bytes available but not claim decoded data.
    QByteArray mismatchFv = makeFirmwareVolume({makeFfsFile("7A000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                                            makeStandardCompressionSection(knownUefiCompressedStream(), 999))});
    auto mismatchImg = parseFirmware(std::make_shared<VectorByteSource>(mismatchFv));
    const FirmwareNode *mismatchSec = findSection(findFile(*mismatchImg, "7A000000-1111-2222-3333-444444444444"), NodeType::CompressedSection, 0);
    REQUIRE(mismatchSec != nullptr);
    REQUIRE_FALSE(mismatchSec->supported);
    REQUIRE(mismatchSec->children.empty());
    REQUIRE(mismatchSec->decodedSource == nullptr);
    bool mismatchWarned = false;
    for (const QString &w : mismatchSec->warnings)
        mismatchWarned = mismatchWarned || w.contains("does not match");
    REQUIRE(mismatchWarned);

    const QByteArray shortTianoFv = makeFirmwareVolume({makeFfsFile("7B000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                                                    makeTianoGuidSection(QByteArray("short")))});
    auto shortTianoImg = parseFirmware(std::make_shared<VectorByteSource>(shortTianoFv));
    const FirmwareNode *shortTiano = findSection(findFile(*shortTianoImg, "7B000000-1111-2222-3333-444444444444"), NodeType::GuidDefinedSection, 0);
    REQUIRE(shortTiano != nullptr);
    REQUIRE_FALSE(shortTiano->supported);
    REQUIRE(shortTiano->children.empty());
    REQUIRE(shortTiano->integrity == "invalid");
    REQUIRE_FALSE(shortTiano->warnings.isEmpty());

    ParseOptions limited;
    limited.maxDecompressedPerStream = 100;
    auto limitedImg = parseFirmware(std::make_shared<VectorByteSource>(
                                        makeFirmwareVolume({makeFfsFile("7C000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                                                        makeStandardCompressionSection(knownUefiCompressedStream(), 568))})),
                                    limited);
    const FirmwareNode *limitedSec = findSection(findFile(*limitedImg, "7C000000-1111-2222-3333-444444444444"), NodeType::CompressedSection, 0);
    REQUIRE(limitedSec != nullptr);
    REQUIRE_FALSE(limitedSec->supported);
    REQUIRE(limitedSec->decodedSource == nullptr);
    REQUIRE(limitedSec->children.empty());
}

TEST_CASE("empty, unknown and malformed inputs fail safely", "[firmware][malformed]")
{
    auto empty = parseFirmware(std::make_shared<VectorByteSource>(QByteArray()));
    REQUIRE(empty->detection.kind == FormatKind::Unknown);
    REQUIRE(empty->root != nullptr);
    REQUIRE(empty->root->size == 0);
    REQUIRE(empty->root->children.empty());

    auto unknown = parseFirmware(std::make_shared<VectorByteSource>(QByteArray("just some bytes")));
    REQUIRE(unknown->root->children.empty());

    auto pe = parseFirmware(std::make_shared<VectorByteSource>(makePe64()));
    REQUIRE(pe->detection.kind == FormatKind::Pe);
    REQUIRE(pe->root->children.empty());

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(parseFirmware(std::make_shared<VectorByteSource>(buildSampleFirmwareVolume()), {}, cancelled), Cancelled);

    // Deterministic mutation smoke test over a valid firmware volume.
    const QByteArray base = buildSampleFirmwareVolume();
    ParseOptions opts;
    opts.maxDepth = 8;
    opts.maxNodes = 4000;
    uint32_t state = 0x12345678u;
    for (int iter = 0; iter < 250; ++iter) {
        state = state * 1664525u + 1013904223u;
        QByteArray mutated = base;
        const int flips = 1 + int(state % 6);
        for (int k = 0; k < flips; ++k) {
            state = state * 1664525u + 1013904223u;
            const qsizetype pos = static_cast<qsizetype>(state % static_cast<uint32_t>(mutated.size()));
            mutated[pos] = static_cast<char>(mutated[pos] ^ static_cast<char>((iter * 37 + k * 13 + 1) & 0xFF));
        }
        if (iter % 7 == 0) {
            state = state * 1664525u + 1013904223u;
            mutated.truncate(1 + static_cast<qsizetype>(state % static_cast<uint32_t>(mutated.size())));
        }
        REQUIRE_NOTHROW([&]() {
            auto img = parseFirmware(std::make_shared<VectorByteSource>(mutated), opts);
            REQUIRE(img != nullptr);
            REQUIRE(img->root != nullptr);
            REQUIRE(img->stats.nodeCount <= opts.maxNodes);
        }());
    }
}

namespace {

// EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER version 3 followed by the update image.
QByteArray makeFmpItem(const QByteArray &payload)
{
    QByteArray item(48, '\0');
    putU32(item, 0, 3);
    item.replace(4, 16, guidBytes("11111111-2222-3333-4444-555555555555"));
    item[20] = 1; // image index
    putU32(item, 24, static_cast<quint32>(payload.size()));
    return item + payload;
}

QByteArray makeFmpCapsule(const QList<QByteArray> &drivers, const QList<QByteArray> &items)
{
    const qsizetype count = drivers.size() + items.size();
    QByteArray fmp(8 + count * 8, '\0');
    putU32(fmp, 0, 1);
    putU16(fmp, 4, static_cast<quint16>(drivers.size()));
    putU16(fmp, 6, static_cast<quint16>(items.size()));
    qsizetype slot = 8;
    for (const QByteArray &part : drivers + items) {
        putU64(fmp, slot, static_cast<quint64>(fmp.size())); // UINT64 ItemOffsetList[]
        slot += 8;
        fmp.append(part);
    }
    QByteArray capsule = guidBytes("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A");
    capsule.resize(28);
    putU32(capsule, 16, 28);
    putU32(capsule, 20, 0x00010000);
    capsule.append(fmp);
    putU32(capsule, 24, static_cast<quint32>(capsule.size())); // CapsuleImageSize includes the header
    return capsule;
}

// EFI_FIRMWARE_IMAGE_AUTHENTICATION with an odd-sized certificate, then an FMP payload header.
QByteArray makeAuthenticatedPayload(const QByteArray &image)
{
    const QByteArray certificate(33, 'c');
    QByteArray out(32, '\0');
    putU64(out, 0, 1);
    putU32(out, 8, static_cast<quint32>(24 + certificate.size()));
    putU16(out, 12, 0x0200);
    putU16(out, 14, 0x0EF1);
    out.replace(16, 16, guidBytes("4AAFD29D-68DF-49EE-8AA9-347D375665A7"));
    out.append(certificate);
    QByteArray header(16, '\0');
    header.replace(0, 4, "MSS1");
    putU32(header, 4, 16);
    putU32(header, 8, 0x00010203);
    putU32(header, 12, 0x00010000);
    return out + header + image;
}

void putBe32(QByteArray &out, qsizetype offset, quint32 value)
{
    for (int i = 0; i < 4; ++i)
        out[offset + i] = static_cast<char>((value >> (24 - 8 * i)) & 0xFF);
}

struct PayloadSegment {
    QByteArray type;
    quint32 compression;
    QByteArray stored;
    quint32 memorySize;
};

// A CBFS file of type 0x20: LARCHIVE header, name, big-endian segment table and segment data.
QByteArray makeCorebootPayload(const QList<PayloadSegment> &segments)
{
    const QByteArray name = QByteArray("fallback/payload").leftJustified(24, '\0');
    QByteArray table;
    QByteArray body;
    const qsizetype tableSize = (segments.size() + 1) * 28;
    for (const PayloadSegment &s : segments) {
        QByteArray h(28, '\0');
        h.replace(0, 4, s.type);
        putBe32(h, 4, s.compression);
        putBe32(h, 8, static_cast<quint32>(tableSize + body.size()));
        putBe32(h, 20, static_cast<quint32>(s.stored.size()));
        putBe32(h, 24, s.memorySize);
        table.append(h);
        body.append(s.stored);
    }
    QByteArray entry(28, '\0');
    entry.replace(0, 4, "ENTR");
    const QByteArray data = table + entry + body;
    QByteArray file(24, '\0');
    file.replace(0, 8, "LARCHIVE");
    putBe32(file, 8, static_cast<quint32>(data.size()));
    putBe32(file, 12, 0x20);
    putBe32(file, 20, static_cast<quint32>(24 + name.size()));
    return file + name + data;
}

const FirmwareNode *findNode(const FirmwareNode *node, NodeType type)
{
    if (node->type == type)
        return node;
    for (const auto &child : node->children) {
        if (const FirmwareNode *hit = findNode(child.get(), type))
            return hit;
    }
    return nullptr;
}

} // namespace

TEST_CASE("FMP capsule structure and nested firmware volume", "[firmware][capsule]")
{
    const QByteArray innerFv = makeFirmwareVolume({makeFfsFile("81000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("CAPSULE FILE"))});
    const QByteArray capsule = makeFmpCapsule({}, {makeFmpItem(innerFv)});

    auto img = parseFirmware(std::make_shared<VectorByteSource>(capsule));
    REQUIRE(img->detection.kind == FormatKind::FmpCapsule);
    const FirmwareNode *cap = img->root->children.front().get();
    REQUIRE(cap->type == NodeType::Capsule);
    REQUIRE(cap->guid.has_value());
    REQUIRE(cap->warnings.isEmpty());
    REQUIRE(cap->children.size() == 1);
    const FirmwareNode *fmpImage = cap->children.front().get();
    REQUIRE(fmpImage->type == NodeType::FmpImage);
    REQUIRE(fmpImage->guid.has_value());
    REQUIRE(fmpImage->guid->toString() == "11111111-2222-3333-4444-555555555555");
    REQUIRE(fmpImage->children.size() == 1);
    REQUIRE(fmpImage->children.front()->type == NodeType::FirmwareVolume);
    REQUIRE(img->stats.fileCount == 1);

    // A truncated FMP item must produce an invalid image or warning without crashing.
    QByteArray bad = capsule;
    putU32(bad, 28 + 16 + 24, 0xFFFFFFF0u);
    REQUIRE_NOTHROW(parseFirmware(std::make_shared<VectorByteSource>(bad)));
}

TEST_CASE("FMP capsules keep every driver and payload item apart", "[firmware][capsule]")
{
    const QByteArray fvA = makeFirmwareVolume({makeFfsFile("81000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("FIRST"))});
    const QByteArray fvB = makeFirmwareVolume({makeFfsFile("82000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("SECOND"))});
    const QByteArray driver = makePe64();
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFmpCapsule({driver}, {makeFmpItem(fvA), makeFmpItem(makeAuthenticatedPayload(fvB))})));
    const FirmwareNode *cap = img->root->children.front().get();
    REQUIRE(cap->warnings.isEmpty());
    REQUIRE(cap->children.size() == 3);

    const FirmwareNode *embedded = cap->children[0].get();
    REQUIRE(embedded->detail.contains(QStringLiteral("embeddedDriver=yes")));
    REQUIRE(embedded->size == static_cast<uint64_t>(driver.size()));
    REQUIRE(embedded->source->read(embedded->sourceOffset, 2)[0] == 'M');

    REQUIRE(cap->children[1]->children.size() == 1);
    // The signature leaves the second volume at an offset that is not eight-byte aligned.
    const FirmwareNode *signedImage = cap->children[2].get();
    REQUIRE(signedImage->detail.contains(QStringLiteral("certificateType=4AAFD29D-68DF-49EE-8AA9-347D375665A7")));
    REQUIRE(signedImage->detail.contains(QStringLiteral("fwVersion=0x10203")));
    REQUIRE(signedImage->children.size() == 1);
    REQUIRE(signedImage->children.front()->type == NodeType::FirmwareVolume);
    REQUIRE(signedImage->children.front()->sourceOffset % 8 != 0);
    REQUIRE(img->stats.fileCount == 2);
}

TEST_CASE("volumes after the first one and inside raw files are parsed", "[firmware][volume]")
{
    const QByteArray inner = makeFirmwareVolume({makeFfsFile("85000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("INNER"))});
    const QByteArray outer = makeFirmwareVolume({makeFfsFile("86000000-1111-2222-3333-444444444444", 0x01, 0x00, inner)});
    const QByteArray second = makeFirmwareVolume({makeFfsFile("87000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("SECOND"))});
    const QByteArray gap(0x100, static_cast<char>(0xFF));

    auto img = parseFirmware(std::make_shared<VectorByteSource>(outer + gap + second));
    REQUIRE(img->detection.kind == FormatKind::FirmwareVolume);
    REQUIRE(img->root->children.size() == 2);
    REQUIRE(img->root->children[1]->physicalOffset == static_cast<uint64_t>(outer.size() + gap.size()));
    REQUIRE(img->stats.firmwareVolumeCount == 3);
    REQUIRE(img->root->children[0]->children.front()->children.front()->type == NodeType::FirmwareVolume);

    // A nested candidate is only accepted with a valid header checksum.
    QByteArray corrupt = inner;
    corrupt[0x32] = static_cast<char>(corrupt[0x32] ^ 0x5A);
    const QByteArray outerCorrupt = makeFirmwareVolume({makeFfsFile("86000000-1111-2222-3333-444444444444", 0x01, 0x00, corrupt)});
    REQUIRE(parseFirmware(std::make_shared<VectorByteSource>(outerCorrupt))->stats.firmwareVolumeCount == 1);
}

TEST_CASE("NVRAM volumes are not walked as a firmware file system", "[firmware][volume]")
{
    const QByteArray files = makeFfsFile("88000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("VARIABLES"));
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({files}, "FFF12B8D-7696-4C8B-A985-2747075B4F50")));
    REQUIRE(img->stats.firmwareVolumeCount == 1);
    REQUIRE(img->stats.fileCount == 0);
    REQUIRE(img->root->children.front()->detail.contains(QStringLiteral("contents=variable-store")));
}

TEST_CASE("a raw file holding sections may end without alignment padding", "[firmware][sections]")
{
    const QByteArray sections = makeSection(0x19, QByteArray("ABCD")) + makeSection(0x19, QByteArray("ABCDE")).left(9);
    REQUIRE(sections.size() % 4 != 0);
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({makeFfsFile("89000000-1111-2222-3333-444444444444", 0x01, 0x00, sections)})));
    REQUIRE(img->stats.sectionCount == 2);
}

TEST_CASE("files are named after a UI section inside their compressed payload", "[firmware][sections]")
{
    const QByteArray sections = makeUiSection("Packed Driver") + makeSection(0x19, QByteArray("BODY"));
    const QByteArray packed = makeFfsFile("8F000000-1111-2222-3333-444444444444", 0x07, 0x00, makeLzmaGuidSection(sections));
    // The UI section of a file inside a nested volume must not name the file that contains the volume.
    const QByteArray inner = makeFirmwareVolume({makeFfsFile("90000000-1111-2222-3333-444444444444", 0x07, 0x00, makeUiSection("Inner Driver"))});
    const QByteArray container = makeFfsFile("91000000-1111-2222-3333-444444444444", 0x0B, 0x00, makeSection(0x17, inner));
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({packed, container})));
    const auto &files = img->root->children.front()->children;
    REQUIRE(files[0]->name == QStringLiteral("Packed Driver"));
    REQUIRE(files[1]->name.isEmpty());
}

TEST_CASE("AMD compressed BIOS images decode to firmware volumes", "[firmware][amd-zlib]")
{
    const QByteArray inner = makeFirmwareVolume({makeFfsFile("8C000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("PEI"))});
    const QByteArray section = makeAmdZlibGuidSection(inner, false, false, "991EFAC0-E260-416B-A4B8-3B153072B804");
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({makeFfsFile("8D000000-1111-2222-3333-444444444444", 0x01, 0x00, section)})));
    const FirmwareNode *guidSection = findNode(img->root.get(), NodeType::GuidDefinedSection);
    REQUIRE(guidSection != nullptr);
    REQUIRE(guidSection->supported);
    REQUIRE(guidSection->children.size() == 1);
    REQUIRE(guidSection->children.front()->type == NodeType::FirmwareVolume);
    REQUIRE(guidSection->children.front()->derived);
}

TEST_CASE("LZ4 frames decode within their limits", "[firmware][decompress][lz4]")
{
    const auto decode = [](const QByteArray &frame, const DecompressLimits &limits = {}) {
        return decompressLz4Frame(Bytes(reinterpret_cast<const uint8_t *>(frame.constData()), static_cast<size_t>(frame.size())), limits);
    };
    const auto text = [](const DecompressResult &r) { return QByteArray(reinterpret_cast<const char *>(r.data.data()), static_cast<qsizetype>(r.data.size())); };
    const QByteArray header = QByteArray::fromHex("04224d18604000"); // version 1, independent 64 KiB blocks
    const QByteArray end(4, '\0');
    const auto block = [](const QByteArray &data, bool stored = false) {
        QByteArray out(4, '\0');
        putU32(out, 0, static_cast<quint32>(data.size()) | (stored ? 0x80000000u : 0u));
        return out + data;
    };

    // "abc" followed by an overlapping match of nine bytes and the literal tail "XYZXY".
    const QByteArray sequence = QByteArray::fromHex("35") + "abc" + QByteArray::fromHex("0300") + QByteArray::fromHex("50") + "XYZXY";
    const DecompressResult ok = decode(header + block(sequence) + block("stored", true) + end);
    REQUIRE(ok.ok);
    REQUIRE(text(ok) == "abcabcabcabcXYZXYstored");
    REQUIRE_FALSE(ok.trailingData);
    REQUIRE(decode(header + block(sequence) + end + "tail").trailingData);

    REQUIRE_FALSE(decode(header + block(sequence)).ok); // no end mark
    REQUIRE_FALSE(decode(header.left(5)).ok);
    REQUIRE_FALSE(decode(header + block(QByteArray::fromHex("35") + "abc" + QByteArray::fromHex("0400") + QByteArray::fromHex("50") + "XYZXY") + end).ok); // distance before the window
    REQUIRE_FALSE(decode(header + block(QByteArray::fromHex("35") + "abc" + QByteArray::fromHex("0000") + QByteArray::fromHex("50") + "XYZXY") + end).ok); // zero distance
    REQUIRE_FALSE(decode(header + block(QByteArray::fromHex("f0ff")) + end).ok); // unterminated length

    // 1 literal and a match length of 15 + 4 + 200 * 255 bytes.
    const QByteArray bomb = QByteArray::fromHex("1f61") + QByteArray::fromHex("0100") + QByteArray(200, '\xff') + QByteArray(1, '\0') + QByteArray::fromHex("50") + "XYZXY";
    REQUIRE(decode(header + block(bomb) + end).data.size() == 1 + 19 + 200 * 255 + 5);
    DecompressLimits small;
    small.maxOutput = 1000;
    const DecompressResult limited = decode(header + block(bomb) + end, small);
    REQUIRE_FALSE(limited.ok);
    REQUIRE(limited.limitExceeded);
    REQUIRE(limited.data.empty());
    DecompressLimits ratio;
    ratio.maxRatio = 2;
    REQUIRE(decode(header + block(bomb) + end, ratio).limitExceeded);
}

TEST_CASE("compressed CBFS files holding firmware volumes are decoded", "[firmware][cbfs]")
{
    const QByteArray boot = makeFirmwareVolume({makeFfsFile("8A000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("BOOT"))});
    const QByteArray volume = makeFirmwareVolume({makeFfsFile("8E000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("SILICON"))});
    const auto cbfsFile = [](quint32 type, const QByteArray &fileName, const QByteArray &content) {
        const QByteArray stored = lzmaAloneCompress(content);
        const QByteArray name = fileName.leftJustified(16, '\0');
        QByteArray attribute(16, '\0');
        attribute.replace(0, 4, "BCZL");
        putBe32(attribute, 4, 16);
        putBe32(attribute, 8, 1);
        putBe32(attribute, 12, static_cast<quint32>(content.size()));
        QByteArray header(24, '\0');
        header.replace(0, 8, "LARCHIVE");
        putBe32(header, 8, static_cast<quint32>(stored.size()));
        putBe32(header, 12, type);
        putBe32(header, 16, static_cast<quint32>(24 + name.size()));
        putBe32(header, 20, static_cast<quint32>(24 + name.size() + attribute.size()));
        return header + name + attribute + stored;
    };

    auto img = parseFirmware(std::make_shared<VectorByteSource>(boot + cbfsFile(0x60, "fsps.bin", volume) + cbfsFile(0x50, "logo.bmp", QByteArray(4096, 'L')) + cbfsFile(0x50, "variables", volume)));
    // The logo holds no volume, so it is not part of the UEFI tree.
    REQUIRE(img->root->children.size() == 3);
    REQUIRE(img->root->children[1]->name == QStringLiteral("fsps.bin"));
    REQUIRE(img->root->children[2]->name == QStringLiteral("variables"));
    for (size_t i = 1; i < 3; ++i) {
        const FirmwareNode *cbfs = img->root->children[i].get();
        REQUIRE(cbfs->type == NodeType::CbfsFile);
        REQUIRE(cbfs->children.size() == 1);
        REQUIRE(cbfs->children.front()->warnings.isEmpty());
        REQUIRE(cbfs->children.front()->children.size() == 1);
    }
    REQUIRE(img->stats.firmwareVolumeCount == 3);
}

TEST_CASE("coreboot payload segments expose their firmware volumes", "[firmware][cbfs]")
{
    const QByteArray boot = makeFirmwareVolume({makeFfsFile("8A000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("BOOT"))});
    const QByteArray inner = makeFirmwareVolume({makeFfsFile("8B000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("PAYLOAD"))});
    const quint32 innerSize = static_cast<quint32>(inner.size());
    const QByteArray payload = makeCorebootPayload({{"CODE", 1, lzmaAloneCompress(inner), innerSize}, {"DATA", 0, inner, innerSize}, {"CODE", 9, QByteArray(16, 'z'), 64}});

    auto img = parseFirmware(std::make_shared<VectorByteSource>(boot + payload));
    const FirmwareNode *cbfs = findNode(img->root.get(), NodeType::CbfsFile);
    REQUIRE(cbfs != nullptr);
    REQUIRE(cbfs->name == QStringLiteral("fallback/payload"));
    REQUIRE(cbfs->physicalOffset == static_cast<uint64_t>(boot.size()));
    REQUIRE(cbfs->children.size() == 3);
    const FirmwareNode *compressed = cbfs->children[0].get();
    REQUIRE(compressed->decodedSize == innerSize);
    REQUIRE(compressed->warnings.isEmpty());
    REQUIRE(compressed->children.size() == 1);
    REQUIRE(compressed->children.front()->derived);
    REQUIRE(cbfs->children[1]->children.size() == 1);
    REQUIRE_FALSE(cbfs->children[1]->children.front()->derived);
    REQUIRE_FALSE(cbfs->children[2]->supported);
    REQUIRE(img->stats.firmwareVolumeCount == 3);

    // Segments pointing at the same bytes must not multiply nested parsing.
    QByteArray overlapping = payload;
    const qsizetype table = 24 + 24;
    overlapping.replace(table + 28 + 8, 4, overlapping.mid(table + 8, 4));
    auto rejected = parseFirmware(std::make_shared<VectorByteSource>(boot + overlapping));
    REQUIRE(findNode(rejected->root.get(), NodeType::CbfsFile) == nullptr);
}

TEST_CASE("vendor capsule payload scans validated embedded firmware volumes", "[firmware][capsule]")
{
    const QByteArray innerFv = makeFirmwareVolume({makeFfsFile("82000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("EMBEDDED CAPSULE FILE"))});
    const uint32_t headerSize = 0x200;
    const uint32_t payloadOffset = 0x200;
    const uint32_t payloadSize = payloadOffset + static_cast<uint32_t>(innerFv.size()) + 0x100;
    const uint32_t imageSize = headerSize + payloadSize;
    QByteArray capsule(imageSize, static_cast<char>(0xFF));
    const Guid vg = *Guid::parse("4A3CA68B-7723-48FB-803D-578CC1FEC44D");
    std::memcpy(capsule.data(), vg.bytes().data(), 16);
    putU32(capsule, 16, headerSize);
    putU32(capsule, 20, 0x00010000);
    putU32(capsule, 24, imageSize);
    capsule.replace(static_cast<qsizetype>(headerSize + payloadOffset), innerFv.size(), innerFv);
    auto img = parseFirmware(std::make_shared<VectorByteSource>(capsule));
    REQUIRE(img->detection.kind == FormatKind::Capsule);
    REQUIRE(img->detection.id == QStringLiteral("uefi.capsule"));
    REQUIRE(img->detection.confidence == Confidence::Probable);
    const FirmwareNode *cap = img->root->children.front().get();
    REQUIRE(cap->type == NodeType::Capsule);
    REQUIRE(cap->guid.has_value());
    REQUIRE(cap->guid->toString() == "4A3CA68B-7723-48FB-803D-578CC1FEC44D");
    REQUIRE(cap->headerSize == headerSize);
    REQUIRE(cap->size == imageSize);
    REQUIRE(cap->detail.contains(QStringLiteral("imageSizeIncludesHeader=yes")));
    REQUIRE_FALSE(cap->children.empty());
    REQUIRE(cap->children.front()->type == NodeType::FirmwareVolume);
    REQUIRE(cap->children.front()->physicalOffset == headerSize + payloadOffset);
    REQUIRE(img->stats.fileCount == 1);

    // imageSize smaller than headerSize is not a valid capsule.
    QByteArray invalid = capsule;
    putU32(invalid, 24, 8);
    REQUIRE(detectFormat(*std::make_shared<VectorByteSource>(invalid)).kind != FormatKind::Capsule);
    REQUIRE(parseFirmware(std::make_shared<VectorByteSource>(invalid))->root->type == NodeType::Image);
}

TEST_CASE("FREEFORM files with raw non-section payloads remain valid", "[firmware][freeform]")
{
    QByteArray wav(512, '\0');
    std::memcpy(wav.data(), "RIFF", 4);
    wav[8] = 'W';
    wav[9] = 'A';
    wav[10] = 'V';
    wav[11] = 'E';
    const QByteArray rawFreeform = makeFfsFile("83000000-1111-2222-3333-444444444444", 0x02, 0x00, wav);
    const QByteArray sectionFreeform = makeFfsFile("84000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                                   makeUiSection("Section Freeform") + makeSection(0x19, QByteArray("SECTION BODY")));
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({rawFreeform, sectionFreeform})));
    REQUIRE(img->stats.fileCount == 2);
    const FirmwareNode *fvNode = img->root->children.front().get();
    REQUIRE(fvNode->children.size() >= 2);
    const FirmwareNode *raw = fvNode->children[0].get();
    REQUIRE(raw->type == NodeType::File);
    REQUIRE(raw->integrity == QStringLiteral("valid"));
    REQUIRE(raw->warnings.isEmpty());
    REQUIRE(raw->children.empty());
    REQUIRE(raw->detail.contains(QStringLiteral("rawFreeformPayload=512")));
    REQUIRE(raw->attributesText.contains(QStringLiteral("raw freeform payload")));
    REQUIRE(raw->payloadSize() == 512);
    const FirmwareNode *sections = fvNode->children[1].get();
    REQUIRE(sections->type == NodeType::File);
    REQUIRE(sections->integrity == QStringLiteral("valid"));
    REQUIRE(sections->children.size() == 2);
    REQUIRE_FALSE(sections->detail.contains(QStringLiteral("rawFreeformPayload")));
}

TEST_CASE("RAW FFS files parse only exact section streams", "[firmware][raw-file]")
{
    const QByteArray sectionStream = makeSection(0x19, QByteArray("MZ-EMBEDDED-PAYLOAD")) + makeUiSection("Raw Section Stream");
    const QByteArray sectionRawFile = makeFfsFile("88000000-1111-2222-3333-444444444444", 0x01, 0x00, sectionStream);
    const QByteArray opaqueRawFile = makeFfsFile("89000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("OPAQUE RAW PAYLOAD"));
    QByteArray shortStream = makeSection(0x19, QByteArray("ABCD"));
    shortStream.chop(2);
    const QByteArray truncatedRawFile = makeFfsFile("8A000000-1111-2222-3333-444444444444", 0x01, 0x00, shortStream);
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({sectionRawFile, opaqueRawFile, truncatedRawFile})));
    REQUIRE(img->stats.fileCount == 3);
    REQUIRE(img->stats.sectionCount == 2);

    const FirmwareNode *parsedSections = findFile(*img, "88000000-1111-2222-3333-444444444444");
    REQUIRE(parsedSections != nullptr);
    REQUIRE(parsedSections->children.size() == 2);
    REQUIRE(parsedSections->detail.contains(QStringLiteral("rawSectionStream=yes")));
    REQUIRE_FALSE(parsedSections->detail.contains(QStringLiteral("rawPayload")));
    REQUIRE(parsedSections->children[0]->sectionType == 0x19);
    REQUIRE(parsedSections->children[0]->payloadSize() == 19);
    REQUIRE(parsedSections->children[1]->name == QStringLiteral("Raw Section Stream"));

    const FirmwareNode *opaque = findFile(*img, "89000000-1111-2222-3333-444444444444");
    REQUIRE(opaque != nullptr);
    REQUIRE(opaque->children.empty());
    REQUIRE(opaque->detail.contains(QStringLiteral("rawPayload=18")));
    REQUIRE(opaque->warnings.isEmpty());

    const FirmwareNode *truncated = findFile(*img, "8A000000-1111-2222-3333-444444444444");
    REQUIRE(truncated != nullptr);
    REQUIRE(truncated->children.empty());
    REQUIRE(truncated->detail.contains(QStringLiteral("rawPayload")));
    REQUIRE(truncated->warnings.isEmpty());
}

TEST_CASE("AMD ZLIB GUID-defined sections decode after header validation", "[firmware][amd-zlib]")
{
    const QByteArray nested = makeUiSection("AMD ZLIB Module") + makeSection(0x19, QByteArray("DECOMPRESSED AMD ZLIB BODY"));
    const QByteArray file = makeFfsFile("85000000-1111-2222-3333-444444444444", 0x02, 0x00, makeAmdZlibGuidSection(nested));
    auto img = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({file})));
    REQUIRE(img->stats.fileCount == 1);
    REQUIRE(img->stats.decodedSectionCount == 1);
    REQUIRE(img->stats.unsupportedSectionCount == 0);
    REQUIRE(img->stats.decompressedBytes == static_cast<uint64_t>(nested.size()));
    const FirmwareNode *parsedFile = findFile(*img, "85000000-1111-2222-3333-444444444444");
    REQUIRE(parsedFile != nullptr);
    const FirmwareNode *guidSection = findSection(parsedFile, NodeType::GuidDefinedSection, 0);
    REQUIRE(guidSection != nullptr);
    REQUIRE(guidSection->name == QStringLiteral("AMD ZLIB GUID-defined section"));
    REQUIRE(guidSection->supported);
    REQUIRE(guidSection->guid.has_value());
    REQUIRE(guidSection->guid->toString() == "CE3233F5-2CD6-4D87-9152-4A238BB6D1C4");
    REQUIRE(guidSection->integrity == QStringLiteral("valid"));
    REQUIRE(guidSection->detail.contains(QStringLiteral("algorithm=amd-zlib")));
    REQUIRE(guidSection->decodedSource != nullptr);
    REQUIRE(guidSection->decodedSize == static_cast<uint64_t>(nested.size()));
    REQUIRE(guidSection->children.size() >= 2);
    REQUIRE(guidSection->children.front()->name == QStringLiteral("AMD ZLIB Module"));
    REQUIRE(guidSection->children.front()->provenance.contains(QStringLiteral("ZLIB-decoded stream from section at")));

    const QByteArray badSizeFile = makeFfsFile("86000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                               makeAmdZlibGuidSection(nested, false, true));
    auto badSizeImg = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({badSizeFile})));
    REQUIRE(badSizeImg->stats.unsupportedSectionCount == 1);
    const FirmwareNode *badSizeFileNode = findFile(*badSizeImg, "86000000-1111-2222-3333-444444444444");
    REQUIRE(badSizeFileNode != nullptr);
    const FirmwareNode *badSize = findSection(badSizeFileNode, NodeType::GuidDefinedSection, 0);
    REQUIRE(badSize != nullptr);
    REQUIRE_FALSE(badSize->supported);
    REQUIRE(badSize->integrity == QStringLiteral("invalid"));
    REQUIRE(badSize->children.empty());
    REQUIRE(badSize->warnings.join(QStringLiteral(" | ")).contains(QStringLiteral("compressed size")));

    const QByteArray corruptFile = makeFfsFile("87000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                               makeAmdZlibGuidSection(nested, true, false));
    auto corruptImg = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({corruptFile})));
    REQUIRE(corruptImg->stats.unsupportedSectionCount == 1);
    const FirmwareNode *corruptFileNode = findFile(*corruptImg, "87000000-1111-2222-3333-444444444444");
    REQUIRE(corruptFileNode != nullptr);
    const FirmwareNode *corruptSection = findSection(corruptFileNode, NodeType::GuidDefinedSection, 0);
    REQUIRE(corruptSection != nullptr);
    REQUIRE_FALSE(corruptSection->supported);
    REQUIRE(corruptSection->integrity == QStringLiteral("invalid"));
    REQUIRE(corruptSection->children.empty());
    REQUIRE(corruptSection->warnings.join(QStringLiteral(" | ")).contains(QStringLiteral("AMD ZLIB decompression failed")));
}

TEST_CASE("dependency expression parser builds bounded static trees", "[firmware][depex]")
{
    const QByteArray g1 = guidBytes("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
    const QByteArray g2 = guidBytes("11111111-2222-3333-4444-555555555555");
    const QByteArray g3 = guidBytes("99999999-8888-7777-6666-555555555555");
    const QByteArray g4 = guidBytes("12345678-1234-5678-1234-567812345678");
    QByteArray payload;
    payload.append('\x00');
    payload.append(g1); // BEFORE
    payload.append('\x01');
    payload.append(g2); // AFTER
    payload.append('\x02');
    payload.append(g3); // PUSH
    payload.append('\x02');
    payload.append(g4); // PUSH
    payload.append('\x03'); // AND
    payload.append('\x05'); // NOT
    payload.append('\x08'); // END
    payload.append(QByteArray(8, '\0')); // tolerated padding

    const DepexParseResult r = parseDepex(payload);
    REQUIRE(r.ok);
    REQUIRE(r.complete);
    REQUIRE(r.expressions.size() == 1);
    REQUIRE(r.referencedGuids.size() == 4);
    const auto &expr = r.expressions.front();
    REQUIRE(expr.root >= 0);
    REQUIRE(expr.nodes[static_cast<size_t>(expr.root)].kind == DepexNodeKind::Not);
    const int andIdx = expr.nodes[static_cast<size_t>(expr.root)].left;
    REQUIRE(andIdx >= 0);
    REQUIRE(expr.nodes[static_cast<size_t>(andIdx)].kind == DepexNodeKind::And);
    REQUIRE(expr.beforeGuid.has_value());
    REQUIRE(expr.beforeGuid->toString() == "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
    REQUIRE(expr.afterGuid.has_value());

    // True expression.
    const DepexParseResult t = parseDepex(QByteArray("\x06\x08", 2));
    REQUIRE(t.ok);
    REQUIRE(t.referencedGuids.empty());

    // Stack underflow, unknown opcode and truncation are reported.
    const DepexParseResult underflow = parseDepex(QByteArray("\x03\x08", 2));
    REQUIRE_FALSE(underflow.ok);
    REQUIRE_FALSE(underflow.warnings.isEmpty());
    const DepexParseResult unknown = parseDepex(QByteArray("\x7F\x08", 2));
    REQUIRE_FALSE(unknown.ok);
    REQUIRE_FALSE(unknown.warnings.isEmpty());
    QByteArray truncated;
    truncated.append('\x02');
    truncated.append(g1.left(5));
    const DepexParseResult tr = parseDepex(truncated);
    REQUIRE_FALSE(tr.ok);
    REQUIRE(tr.truncated);
    REQUIRE_FALSE(parseDepex(Bytes{}).ok);
}

TEST_CASE("raw binary comparison detects changes, insertions and deletions", "[comparison][raw]")
{
    QByteArray a(1024, '\0');
    uint32_t seed = 0x12345678u;
    for (int i = 0; i < a.size(); ++i) {
        seed = seed * 1664525u + 1013904223u;
        a[i] = static_cast<char>(seed >> 24);
    }
    auto same = compareRaw(*std::make_shared<VectorByteSource>(a), *std::make_shared<VectorByteSource>(a));
    REQUIRE(same.ok);
    REQUIRE(same.equalBytes == static_cast<uint64_t>(a.size()));
    REQUIRE(same.changedBytesA == 0);
    REQUIRE(same.removedBytes == 0);
    REQUIRE(same.insertedBytes == 0);
    REQUIRE(same.changedBytesB == 0);
    bool hasNonEqual = false;
    for (const auto &seg : same.segments) {
        if (seg.kind != RawChangeKind::Equal)
            hasNonEqual = true;
    }
    REQUIRE_FALSE(hasNonEqual);

    QByteArray b = a;
    b[333] = static_cast<char>(b[333] ^ 0x5A);
    auto changed = compareRaw(*std::make_shared<VectorByteSource>(a), *std::make_shared<VectorByteSource>(b));
    REQUIRE(changed.ok);
    REQUIRE(changed.equalBytes == static_cast<uint64_t>(a.size() - 1));
    REQUIRE(changed.changedBytesA == 1);
    REQUIRE(changed.changedBytesB == 1);
    REQUIRE(changed.removedBytes == 0);
    REQUIRE(changed.insertedBytes == 0);
    REQUIRE(changed.segmentCount == 3);

    // Insertion in the middle.
    QByteArray inserted = a.left(500) + QByteArray("INSERTED-BYTES-HERE") + a.mid(500);
    auto ins = compareRaw(*std::make_shared<VectorByteSource>(a), *std::make_shared<VectorByteSource>(inserted));
    REQUIRE(ins.ok);
    REQUIRE(ins.equalBytes == static_cast<uint64_t>(a.size()));
    REQUIRE(ins.insertedBytes == static_cast<uint64_t>(inserted.size() - a.size()));
    REQUIRE(ins.removedBytes == 0);
    REQUIRE(ins.changedBytesA == 0);
    REQUIRE(ins.changedBytesB == 0);
    bool hasInsert = false, hasRemove = false;
    for (const auto &seg : ins.segments) {
        if (seg.kind == RawChangeKind::Inserted) {
            hasInsert = true;
            REQUIRE(seg.offsetB == 500);
            REQUIRE(seg.lengthA == 0);
            REQUIRE(seg.lengthB == static_cast<uint64_t>(inserted.size() - a.size()));
        }
        if (seg.kind == RawChangeKind::Removed)
            hasRemove = true;
    }
    REQUIRE(hasInsert);
    REQUIRE_FALSE(hasRemove);

    // Deletion from A.
    QByteArray deleted = a.left(700) + a.mid(729);
    auto del = compareRaw(*std::make_shared<VectorByteSource>(a), *std::make_shared<VectorByteSource>(deleted));
    REQUIRE(del.ok);
    REQUIRE(del.removedBytes == 29);
    REQUIRE(del.insertedBytes == 0);
    REQUIRE(del.equalBytes == static_cast<uint64_t>(deleted.size()));

    // Completely different data still terminates with consistent totals.
    QByteArray other(8192, '\0');
    uint32_t state = 0xDEADBEEFu;
    for (int i = 0; i < other.size(); ++i) {
        state = state * 1664525u + 1013904223u;
        other[i] = static_cast<char>(state >> 24);
    }
    auto diff = compareRaw(*std::make_shared<VectorByteSource>(a), *std::make_shared<VectorByteSource>(other));
    REQUIRE(diff.ok);
    REQUIRE(diff.equalBytes + diff.changedBytesA + diff.removedBytes == static_cast<uint64_t>(a.size()));
    REQUIRE(diff.equalBytes + diff.changedBytesB + diff.insertedBytes == static_cast<uint64_t>(other.size()));

    // Segment cap keeps summary totals exact while flagging truncation.
    RawCompareOptions capOptions;
    capOptions.maxSegments = 64;
    auto capped = compareRaw(*std::make_shared<VectorByteSource>(a), *std::make_shared<VectorByteSource>(other), capOptions);
    REQUIRE(capped.ok);
    REQUIRE(capped.equalBytes + capped.changedBytesA + capped.removedBytes == static_cast<uint64_t>(a.size()));

    auto emptyA = compareRaw(*std::make_shared<VectorByteSource>(QByteArray()), *std::make_shared<VectorByteSource>(QByteArray("abc")));
    REQUIRE(emptyA.ok);
    REQUIRE(emptyA.insertedBytes == 3);
    REQUIRE(emptyA.removedBytes == 0);
    auto emptyB = compareRaw(*std::make_shared<VectorByteSource>(QByteArray("abc")), *std::make_shared<VectorByteSource>(QByteArray()));
    REQUIRE(emptyB.ok);
    REQUIRE(emptyB.removedBytes == 3);

    CancellationToken token;
    token.cancel();
    REQUIRE_THROWS_AS(compareRaw(*std::make_shared<VectorByteSource>(a), *std::make_shared<VectorByteSource>(b), {}, token), Cancelled);
}

TEST_CASE("structural firmware comparison classifies differences", "[comparison][structural]")
{
    const char *guidA = "A0000000-1111-2222-3333-444444444444";
    const char *guidB = "B0000000-1111-2222-3333-444444444444";
    const char *guidC = "C0000000-1111-2222-3333-444444444444";
    const char *guidD = "D0000000-1111-2222-3333-444444444444";
    const char *guidE = "E0000000-1111-2222-3333-444444444444";
    const char *guidX = "F0000000-1111-2222-3333-444444444444";
    const char *guidDup = "AB000000-1111-2222-3333-444444444444";
    const char *fv1Guid = "8C8CE578-8A3D-4F1C-9935-896185C32DD3";
    const char *fv2Guid = "5473C07A-3DCB-4DCA-BD6F-1E9689E7349A";

    auto rawFile = [](const char *guid, const QByteArray &payload) {
        return makeFfsFile(guid, 0x01, 0x00, payload);
    };
    auto driverFile = [](const char *guid, const QByteArray &payload) {
        return makeFfsFile(guid, 0x07, 0x00, makeSection(0x19, payload));
    };
    const QByteArray oldFv1 = makeFirmwareVolume({
                                                     driverFile(guidA, "AAAA"),
                                                     rawFile(guidB, "MOVE ME"),
                                                     rawFile(guidC, "REMOVED"),
                                                     rawFile(guidD, "GONE"),
                                                     rawFile(guidDup, "DUP-ONE"),
                                                     rawFile(guidDup, "DUP-TWO"),
                                                 },
                                                 fv1Guid, true, 0x1000, nullptr, 0x100);
    const QByteArray oldFv2 = makeFirmwareVolume({rawFile(guidX, "CONSTANT")}, fv2Guid, true, 0x1000, nullptr, 0x100);
    QByteArray oldRaw(0x100, '\0');
    oldRaw.append(oldFv1);
    oldRaw.append(oldFv2);

    const QByteArray newFv1 = makeFirmwareVolume({
                                                     driverFile(guidA, "AAAA-CHANGED"),
                                                     rawFile(guidE, "NEW FILE"),
                                                     rawFile(guidDup, "DUP-ONE"),
                                                     rawFile(guidDup, "DUP-TWO-CHANGED"),
                                                 },
                                                 fv1Guid, true, 0x1000, nullptr, 0x100);
    const QByteArray newFv2 = makeFirmwareVolume({
                                                     rawFile(guidB, "MOVE ME"),
                                                     rawFile(guidX, "CONSTANT"),
                                                 },
                                                 fv2Guid, true, 0x1000, nullptr, 0x100);
    QByteArray newRaw(0x200, '\0');
    newRaw.append(newFv2);
    newRaw.append(newFv1);

    auto oldImg = parseFirmware(std::make_shared<VectorByteSource>(oldRaw));
    auto newImg = parseFirmware(std::make_shared<VectorByteSource>(newRaw));
    REQUIRE(oldImg->stats.firmwareVolumeCount == 2);
    REQUIRE(newImg->stats.firmwareVolumeCount == 2);

    const StructuralCompareResult cmp = compareStructures(*oldImg, *newImg);
    REQUIRE(cmp.ok);
    REQUIRE(cmp.firmwareVolumesCompared == 2);
    REQUIRE(cmp.filesCompared >= 3);
    REQUIRE(cmp.unchangedCount >= 2);
    REQUIRE(cmp.added >= 1);
    REQUIRE(cmp.removed >= 2);
    REQUIRE(cmp.contentChanged >= 2);
    REQUIRE(cmp.moved >= 2); // both FVs relocated, plus moved file B across volumes
    REQUIRE_FALSE(cmp.entries.empty());

    bool foundMovedFile = false;
    bool foundChangedA = false;
    bool foundDupChanged = false;
    bool foundAddedE = false;
    bool foundRemovedC = false;
    bool foundFvMoved = false;
    for (const auto &e : cmp.entries) {
        if (e.kind == StructuralChangeKind::Moved && e.guid == guidB) {
            foundMovedFile = true;
            REQUIRE(e.confidence == "probable");
            REQUIRE_THAT(e.details.toStdString(), ContainsSubstring("byte-identical"));
        }
        if (e.kind == StructuralChangeKind::ContentChanged && e.guid == guidA) {
            foundChangedA = true;
            REQUIRE(e.confidence == "confirmed");
            REQUIRE_THAT(e.details.toStdString(), ContainsSubstring("Changed sections"));
        }
        if (e.kind == StructuralChangeKind::ContentChanged && e.guid == guidDup)
            foundDupChanged = true;
        if (e.kind == StructuralChangeKind::Added && e.guid == guidE)
            foundAddedE = true;
        if (e.kind == StructuralChangeKind::Removed && e.guid == guidC)
            foundRemovedC = true;
        if (e.kind == StructuralChangeKind::Moved && e.nodeTypeKey == "firmware-volume")
            foundFvMoved = true;
    }
    REQUIRE(foundMovedFile);
    REQUIRE(foundChangedA);
    REQUIRE(foundDupChanged);
    REQUIRE(foundAddedE);
    REQUIRE(foundRemovedC);
    REQUIRE(foundFvMoved);

    // Comparing an image with itself reports no differences.
    const StructuralCompareResult self = compareStructures(*oldImg, *oldImg);
    REQUIRE(self.ok);
    REQUIRE(self.entries.empty());
    REQUIRE(self.unchangedCount > 0);
    REQUIRE(self.added == 0);
    REQUIRE(self.removed == 0);
    REQUIRE(self.contentChanged == 0);
    REQUIRE(self.moved == 0);

    // Non-firmware images produce a warning and no fabricated matches.
    auto unknownOld = parseFirmware(std::make_shared<VectorByteSource>(QByteArray("random A")));
    auto unknownNew = parseFirmware(std::make_shared<VectorByteSource>(QByteArray("random B")));
    const StructuralCompareResult none = compareStructures(*unknownOld, *unknownNew);
    REQUIRE(none.ok);
    REQUIRE_FALSE(none.warnings.isEmpty());
    REQUIRE(none.entries.empty());
}

TEST_CASE("semantic comparison distinguishes padding, compression, nested content and relocation metadata", "[comparison][semantic]")
{
    auto parseBytes = [](const QByteArray &bytes) {
        return parseFirmware(std::make_shared<VectorByteSource>(bytes));
    };
    auto single = [](const QByteArray &file) {
        return makeFirmwareVolume({file});
    };

    // Padding-only change inside a section-bearing file (one alignment gap byte changes; section bytes identical).
    const char *padGuid = "C1000000-1111-2222-3333-444444444444";
    QByteArray payloadA = makeSection(0x19, QByteArray("ABC")) + makeSection(0x19, QByteArray("DEF"));
    REQUIRE(payloadA.size() == 16);
    QByteArray payloadB = payloadA;
    payloadB[7] = 0x5A; // padding byte after the first 7-byte section
    auto padOld = parseBytes(single(makeFfsFile(padGuid, 0x07, 0x00, payloadA)));
    auto padNew = parseBytes(single(makeFfsFile(padGuid, 0x07, 0x00, payloadB)));
    const StructuralCompareResult padCmp = compareStructures(*padOld, *padNew);
    REQUIRE(padCmp.ok);
    bool foundPadding = false;
    for (const auto &e : padCmp.entries) {
        if (e.kind == StructuralChangeKind::ContentChanged && e.nodeTypeKey == "file") {
            REQUIRE(e.category == "padding");
            REQUIRE(e.paddingOnly);
            REQUIRE_FALSE(e.oldStableKey.isEmpty());
            REQUIRE_FALSE(e.newStableKey.isEmpty());
            REQUIRE_THAT(e.details.toStdString(), ContainsSubstring("Padding-only"));
            foundPadding = true;
        }
        REQUIRE(e.nodeTypeKey != "section"); // padding-only must not fabricate section changes
    }
    REQUIRE(foundPadding);

    // Compression-only change: two valid LZMA streams with different presets decode to identical nested content.
    const QByteArray nestedSame = knownNestedSections();
    QByteArray lzmaOldSection = makeLzmaGuidSection(nestedSame, false, 0);
    QByteArray lzmaNewSection = makeLzmaGuidSection(nestedSame, false, 6);
    REQUIRE(lzmaOldSection != lzmaNewSection);
    const char *lzmaGuid = "C2000000-1111-2222-3333-444444444444";
    auto lzmaOld = parseBytes(single(makeFfsFile(lzmaGuid, 0x02, 0x00, lzmaOldSection)));
    auto lzmaNew = parseBytes(single(makeFfsFile(lzmaGuid, 0x02, 0x00, lzmaNewSection)));
    const StructuralCompareResult lzmaCmp = compareStructures(*lzmaOld, *lzmaNew);
    REQUIRE(lzmaCmp.ok);
    bool foundCompressionOnly = false;
    bool foundUnexpectedNested = false;
    for (const auto &e : lzmaCmp.entries) {
        if (e.kind == StructuralChangeKind::ContentChanged && e.nodeTypeKey == "guid-defined-section") {
            REQUIRE(e.category == "compression");
            REQUIRE(e.compressionOnly);
            REQUIRE(e.confidence == "confirmed");
            REQUIRE_THAT(e.details.toStdString(), ContainsSubstring("decoded content is byte-identical"));
            foundCompressionOnly = true;
        }
        if (e.depth > 1)
            foundUnexpectedNested = true;
    }
    REQUIRE(foundCompressionOnly);
    REQUIRE_FALSE(foundUnexpectedNested);

    // Nested decoded content change: decoded stream differs and nested child section change is reported.
    const QByteArray nestedChanged = makeUiSection("Semantic Module") + makeSection(0x19, QByteArray("CHANGED NESTED DATA"));
    const QByteArray nestedBase = makeUiSection("Semantic Module") + makeSection(0x19, QByteArray("BASE NESTED DATA"));
    QByteArray nestedOldSection = makeLzmaGuidSection(nestedBase, false, 1);
    QByteArray nestedNewSection = makeLzmaGuidSection(nestedChanged, false, 1);
    const char *nestedGuid = "C3000000-1111-2222-3333-444444444444";
    auto nestedOld = parseBytes(single(makeFfsFile(nestedGuid, 0x02, 0x00, nestedOldSection)));
    auto nestedNew = parseBytes(single(makeFfsFile(nestedGuid, 0x02, 0x00, nestedNewSection)));
    const StructuralCompareResult nestedCmp = compareStructures(*nestedOld, *nestedNew);
    REQUIRE(nestedCmp.ok);
    bool foundNestedChild = false;
    bool foundDecodedCompressionChange = false;
    for (const auto &e : nestedCmp.entries) {
        if (e.nodeTypeKey == "guid-defined-section" && e.kind == StructuralChangeKind::ContentChanged) {
            REQUIRE_FALSE(e.compressionOnly);
            REQUIRE_THAT(e.details.toStdString(), ContainsSubstring("Decoded content also differs"));
            foundDecodedCompressionChange = true;
        }
        if (e.depth == 2 && e.kind == StructuralChangeKind::ContentChanged && e.nodeTypeKey == "section") {
            foundNestedChild = true;
            REQUIRE_FALSE(e.oldStableKey.isEmpty());
            REQUIRE_FALSE(e.newStableKey.isEmpty());
        }
    }
    REQUIRE(foundDecodedCompressionChange);
    REQUIRE(foundNestedChild);

    // Executable relocation metadata changed while bytes changed: classified honestly, never claimed relocation-only.
    QByteArray peOldBytes = makePe64();
    QByteArray peNewBytes = peOldBytes;
    putU16(peNewBytes, 0x588, 0x3003); // change one base-relocation entry type
    const char *peGuid = "C4000000-1111-2222-3333-444444444444";
    auto peCmpOld = parseBytes(single(makeFfsFile(peGuid, 0x07, 0x00, makeSection(0x10, peOldBytes))));
    auto peCmpNew = parseBytes(single(makeFfsFile(peGuid, 0x07, 0x00, makeSection(0x10, peNewBytes))));
    const StructuralCompareResult peCmp = compareStructures(*peCmpOld, *peCmpNew);
    REQUIRE(peCmp.ok);
    bool foundRelocation = false;
    for (const auto &e : peCmp.entries) {
        if (e.nodeTypeKey == "section" && e.kind == StructuralChangeKind::ContentChanged && e.relocationMetadataChanged) {
            REQUIRE(e.category == "relocation");
            REQUIRE_THAT(e.details.toStdString(), ContainsSubstring("relocation-only equivalence is not claimed"));
            foundRelocation = true;
        }
    }
    REQUIRE(foundRelocation);

    // Duplicate firmware-volume GUIDs pair exact content first, so reordering two volumes yields moves, not content churn.
    const char *fvGuid = "8C8CE578-8A3D-4F1C-9935-896185C32DD3";
    const QByteArray fvA = makeFirmwareVolume({makeFfsFile("D1000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("VOLUME A"))}, fvGuid);
    const QByteArray fvB = makeFirmwareVolume({makeFfsFile("D2000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("VOLUME B"))}, fvGuid);
    QByteArray dupOldRaw(0x100, '\0');
    dupOldRaw.append(fvA);
    dupOldRaw.append(fvB);
    QByteArray dupNewRaw(0x200, '\0');
    dupNewRaw.append(fvB);
    dupNewRaw.append(fvA);
    auto dupOld = parseBytes(dupOldRaw);
    auto dupNew = parseBytes(dupNewRaw);
    REQUIRE(dupOld->stats.firmwareVolumeCount == 2);
    REQUIRE(dupNew->stats.firmwareVolumeCount == 2);
    const StructuralCompareResult dupCmp = compareStructures(*dupOld, *dupNew);
    REQUIRE(dupCmp.ok);
    REQUIRE(dupCmp.moved >= 2);
    REQUIRE(dupCmp.contentChanged == 0);
    REQUIRE(dupCmp.added == 0);
    REQUIRE(dupCmp.removed == 0);

    // Comparison JSON/CSV/HTML exports are deterministic for identical inputs and carry evidence metadata.
    QString exportErr;
    const QByteArray json1 = renderComparisonExport(nestedCmp, ReportFormat::Json, "old.bin", "new.bin", "shaA", "shaB", &exportErr);
    REQUIRE(exportErr.isEmpty());
    const QByteArray json2 = renderComparisonExport(nestedCmp, ReportFormat::Json, "old.bin", "new.bin", "shaA", "shaB", &exportErr);
    REQUIRE(json1 == json2);
    REQUIRE_FALSE(json1.contains("generatedAt"));
    const QJsonObject root = QJsonDocument::fromJson(json1).object();
    REQUIRE(root.value(QStringLiteral("schema")).toString() == "firmwarescope.structural-comparison.v1");
    REQUIRE(root.value(QStringLiteral("methodologyVersion")).toString() == "firmwarescope.comparison.methodology.v2");
    const QJsonArray entries = root.value(QStringLiteral("entries")).toArray();
    bool sawNestedEvidence = false;
    for (const QJsonValue &v : entries) {
        const QJsonObject o = v.toObject();
        REQUIRE(o.contains(QStringLiteral("category")));
        REQUIRE(o.contains(QStringLiteral("oldStableKey")));
        REQUIRE(o.contains(QStringLiteral("newStableKey")));
        REQUIRE(o.contains(QStringLiteral("compressionOnly")));
        REQUIRE(o.contains(QStringLiteral("paddingOnly")));
        if (o.value(QStringLiteral("depth")).toInt() == 2 && !o.value(QStringLiteral("newStableKey")).toString().isEmpty())
            sawNestedEvidence = true;
    }
    REQUIRE(sawNestedEvidence);
    const QByteArray html1 = renderComparisonExport(nestedCmp, ReportFormat::Html, "old.bin", "new.bin", "shaA", "shaB", &exportErr);
    const QByteArray html2 = renderComparisonExport(nestedCmp, ReportFormat::Html, "old.bin", "new.bin", "shaA", "shaB", &exportErr);
    REQUIRE(exportErr.isEmpty());
    REQUIRE(html1 == html2);
    REQUIRE(html1.contains("firmwarescope.comparison.methodology.v2"));
    const QByteArray csv1 = renderComparisonExport(nestedCmp, ReportFormat::Csv, "old.bin", "new.bin", "shaA", "shaB", &exportErr);
    const QByteArray csv2 = renderComparisonExport(nestedCmp, ReportFormat::Csv, "old.bin", "new.bin", "shaA", "shaB", &exportErr);
    REQUIRE(exportErr.isEmpty());
    REQUIRE(csv1 == csv2);
    REQUIRE(csv1.contains("compressionOnly"));
}
