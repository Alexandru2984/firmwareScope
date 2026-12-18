#include <catch2/catch_test_macros.hpp>

#include "acpi/Acpi.h"
#include "analysis/Analysis.h"
#include "comparison/Compare.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/Depex.h"
#include "firmware/FirmwareParser.h"
#include "firmware/StructureScanner.h"
#include "search/Search.h"

#include "Fixtures.h"

#include <QByteArray>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>

#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>

using namespace fs;
using namespace fs::test;

namespace {

struct Lcg {
    uint32_t state;
    uint32_t next()
    {
        state = state * 1664525u + 1013904223u;
        return state;
    }
    uint8_t byte() { return static_cast<uint8_t>(next() >> 24); }
};

QByteArray randomBytes(Lcg &rng, size_t size)
{
    QByteArray out(static_cast<qsizetype>(size), '\0');
    for (size_t i = 0; i < size; ++i)
        out[static_cast<qsizetype>(i)] = static_cast<char>(rng.byte());
    return out;
}

QString shaOfFile(const QString &path)
{
    auto source = FileByteSource::open(path);
    return sha256Hex(*source);
}

} // namespace

TEST_CASE("property-based hostile byte inputs respect parser bounds", "[properties][malformed]")
{
    Lcg rng{0x5EED1234u};
    for (int iter = 0; iter < 120; ++iter) {
        const size_t size = static_cast<size_t>(rng.next() % 1536u);
        QByteArray bytes = randomBytes(rng, size);
        // Seed recognizable magic prefixes in some iterations to exercise deeper paths.
        if (iter % 5 == 0 && bytes.size() >= 0x48) {
            bytes.replace(0x28, 4, "_FVH");
            bytes.replace(0x10, 4, QByteArray::fromHex("7856788c"));
        } else if (iter % 5 == 1 && bytes.size() >= 0x10) {
            bytes.replace(0, 4, QByteArray("MZ\0\0", 4));
        } else if (iter % 5 == 2 && bytes.size() >= 20) {
            bytes.replace(0, 4, QByteArray("$PSP", 4));
        } else if (iter % 5 == 3 && bytes.size() >= 0x20) {
            bytes.replace(0, 4, QByteArray("APIC", 4));
        }
        auto source = std::make_shared<VectorByteSource>(bytes, "property-input");
        ParseOptions opts;
        opts.maxDepth = 10;
        opts.maxNodes = 512;
        opts.maxFilesPerVolume = 64;
        opts.maxFirmwareVolumes = 4;
        opts.maxDecompressedPerStream = 64 * 1024;
        opts.maxTotalDecompressed = 128 * 1024;
        opts.maxDecompressionRatio = 32;
        opts.maxDecompressionTimeMs = 50;
        REQUIRE_NOTHROW([&]() {
            auto image = parseFirmware(source, opts);
            REQUIRE(image != nullptr);
            REQUIRE(image->root != nullptr);
            REQUIRE(image->stats.nodeCount <= opts.maxNodes);
            REQUIRE(image->stats.maxDepthReached <= opts.maxDepth + 2);
            (void)scanAcpi(*source);
            StructureScanOptions sopts;
            sopts.maxMicrocodeScanBytes = 4096;
            sopts.maxMicrocodes = 8;
            sopts.maxAmdDirectories = 8;
            const StructureScanResult structures = scanFirmwareStructures(*source, sopts);
            REQUIRE(structures.ok);
            REQUIRE(structures.structures.size() <= 64);
            const Bytes span(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size()));
            const ExecutableInfo exe = inspectExecutable(span);
            if (exe.valid)
                REQUIRE_FALSE(exe.parseStatus.isEmpty());
            (void)parseDepex(span);
            if (!bytes.isEmpty()) {
                const BytePattern pattern = parseBytePattern("4D 5A ?? ?? 50 45");
                const SearchResult hit = searchBytes(*source, pattern, 0, 32);
                REQUIRE(hit.ok);
                REQUIRE(hit.hits.size() <= 32);
            }
        }());
    }
}

TEST_CASE("comparison identities and symmetry hold on synthetic revisions", "[properties][comparison]")
{
    Lcg rng{0xA11CEu};
    const QByteArray bytes = makeFirmwareVolume({makeFfsFile("A1000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                                             makeUiSection("Property Driver") + makeSection(0x19, QByteArray("PROPERTY-DATA-0123456789")))});
    auto sourceA = std::make_shared<VectorByteSource>(bytes);
    auto sourceB = std::make_shared<VectorByteSource>(bytes);
    auto imageA = parseFirmware(sourceA);
    auto imageB = parseFirmware(sourceB);

    const RawCompareResult rawSelf = compareRaw(*sourceA, *sourceA);
    REQUIRE(rawSelf.ok);
    REQUIRE(rawSelf.equalBytes == static_cast<uint64_t>(bytes.size()));
    REQUIRE(rawSelf.changedBytesA == 0);
    REQUIRE(rawSelf.changedBytesB == 0);
    REQUIRE(rawSelf.removedBytes == 0);
    REQUIRE(rawSelf.insertedBytes == 0);

    const StructuralCompareResult self = compareStructures(*imageA, *imageB);
    REQUIRE(self.ok);
    REQUIRE(self.added == 0);
    REQUIRE(self.removed == 0);
    REQUIRE(self.contentChanged == 0);
    REQUIRE(self.metadataChanged == 0);
    REQUIRE(self.moved == 0);
    REQUIRE(self.entries.empty());
    REQUIRE(self.unchangedCount >= 1);

    const StringScanResult stringsA = extractStrings(*sourceA);
    const StringScanResult stringsB = extractStrings(*sourceB);
    const StringDiff stringSelf = compareExtractedStrings(stringsA, stringsB);
    REQUIRE(stringSelf.onlyA == 0);
    REQUIRE(stringSelf.onlyB == 0);
    REQUIRE(stringSelf.commonUnique == stringSelf.uniqueA);

    RevisionComparisonInput input;
    input.oldImage = imageA.get();
    input.newImage = imageB.get();
    input.oldStrings = &stringsA;
    input.newStrings = &stringsB;
    const RevisionComparisonResult revisionSelf = compareRevisions(input);
    REQUIRE(revisionSelf.ok);
    REQUIRE(revisionSelf.structural.entries.empty());
    REQUIRE(revisionSelf.strings.onlyA == 0);
    REQUIRE(revisionSelf.strings.onlyB == 0);
    REQUIRE_FALSE(revisionSelf.functionsCompared);

    // Random single-byte mutations must never violate summary/entry accounting.
    for (int iter = 0; iter < 20; ++iter) {
        QByteArray mutated = bytes;
        const qsizetype pos = static_cast<qsizetype>(rng.next() % static_cast<uint32_t>(mutated.size()));
        mutated[pos] = static_cast<char>(mutated[pos] ^ static_cast<char>(1 + rng.byte() % 0xFF));
        auto src = std::make_shared<VectorByteSource>(mutated);
        auto img = parseFirmware(src);
        const StructuralCompareResult diff = compareStructures(*imageA, *img);
        REQUIRE(diff.ok);
        REQUIRE(diff.entries.size() <= 20000);
        if (!diff.truncated)
            REQUIRE(diff.entriesTotal == static_cast<uint64_t>(diff.entries.size()));
        REQUIRE(diff.added + diff.removed + diff.contentChanged + diff.metadataChanged + diff.moved == diff.entriesTotal);
        const StringDiff sd = compareExtractedStrings(stringsA, extractStrings(*src));
        REQUIRE(sd.commonUnique <= std::min(sd.uniqueA, sd.uniqueB));
        REQUIRE(sd.onlyA + sd.commonUnique == sd.uniqueA);
        REQUIRE(sd.onlyB + sd.commonUnique == sd.uniqueB);
    }
}

TEST_CASE("read-only analysis never changes source file bytes", "[properties][safety]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString path = temp.filePath(QStringLiteral("immutable.bin"));
    QByteArray bytes = makeFirmwareVolume({makeFfsFile("D1000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                                       makeUiSection("Immutable") + makeSection(0x10, makePe64()))});
    REQUIRE(writeFile(path, bytes));
    const QString before = shaOfFile(path);
    const qint64 sizeBefore = QFileInfo(path).size();
    {
        auto source = FileByteSource::open(path);
        auto image = parseFirmware(source);
        REQUIRE(image != nullptr);
        (void)scanFirmwareStructures(*source);
        (void)scanAcpi(*source);
        (void)extractStrings(*source);
        (void)computeEntropy(*source, EntropyOptions{256});
        (void)compareRaw(*source, *source);
    }
    REQUIRE(QFileInfo(path).size() == sizeBefore);
    REQUIRE(shaOfFile(path) == before);
    QFile f(path);
    REQUIRE(f.open(QIODevice::ReadOnly));
    REQUIRE(f.readAll() == bytes);
}

TEST_CASE("concurrent analyses and cancellation remain independent", "[properties][concurrency]")
{
    QByteArray bytes = makeFirmwareVolume({makeFfsFile("E1000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                                       makeUiSection("Concurrent") + makeSection(0x19, QByteArray(4096, 'A')) + makeSection(0x10, makePe64()))});
    constexpr int kThreads = 4;
    std::atomic<int> completed{0};
    std::atomic<int> cancelled{0};
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&, i]() {
            try {
                auto source = std::make_shared<VectorByteSource>(bytes, "thread-input");
                CancellationToken token;
                if (i % 2 == 0) {
                    // Pre-cancel one path; token checks must abort cleanly without partial results.
                    token.cancel();
                    try {
                        (void)parseFirmware(source, ParseOptions{}, token);
                        failures.fetch_add(1);
                        return;
                    } catch (const Cancelled &) {
                        cancelled.fetch_add(1);
                        return;
                    }
                }
                for (int k = 0; k < 6; ++k) {
                    auto image = parseFirmware(source, ParseOptions{}, token);
                    if (!image || image->stats.fileCount != 1) {
                        failures.fetch_add(1);
                        return;
                    }
                    const auto structures = scanFirmwareStructures(*source, {}, token);
                    if (!structures.ok) {
                        failures.fetch_add(1);
                        return;
                    }
                    const auto entropy = computeEntropy(*source, EntropyOptions{256}, token);
                    if (!entropy.ok) {
                        failures.fetch_add(1);
                        return;
                    }
                    const auto strings = extractStrings(*source, StringOptions{4, 512, 1000, true, true, true, true}, token);
                    if (strings.totalFound == 0) {
                        failures.fetch_add(1);
                        return;
                    }
                    (void)compareRaw(*source, *source, {}, token);
                }
                completed.fetch_add(1);
            } catch (...) {
                failures.fetch_add(1);
            }
        });
    }
    for (std::thread &t : threads)
        t.join();
    REQUIRE(failures.load() == 0);
    REQUIRE(completed.load() == 2);
    REQUIRE(cancelled.load() == 2);
}
