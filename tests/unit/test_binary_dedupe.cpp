#include <catch2/catch_test_macros.hpp>

#include "core/Hash.h"
#include "intelligence/BinaryIntelligence.h"
#include "Fixtures.h"

#include <QByteArray>
#include <QSharedPointer>

#include <atomic>
#include <memory>

using namespace fs;

namespace {

EmbeddedNode makePayloadNode(int index, const QString &path, const QByteArray &payload,
                             std::shared_ptr<std::atomic_int> readCount, const QString &cachedSha = {})
{
    EmbeddedNode node;
    node.index = index;
    node.kind = EmbeddedNodeKind::File;
    node.path = path;
    node.name = path.mid(path.lastIndexOf(QLatin1Char('/')) + 1);
    node.formatId = QStringLiteral("executable.elf");
    node.fileType = QStringLiteral("elf");
    node.executable = true;
    node.size = static_cast<uint64_t>(payload.size());
    node.sha256 = cachedSha;
    node.provenance = QStringLiteral("fixture node %1").arg(index);
    auto reader = std::make_shared<EmbeddedContentReader>();
    reader->size = node.size;
    const QByteArray data = payload;
    reader->read = [data, readCount](uint64_t offset, uint64_t length, QString *error, const CancellationToken &) -> QByteArray {
        if (offset > static_cast<uint64_t>(data.size()) || length > static_cast<uint64_t>(data.size()) - offset) {
            if (error)
                *error = QStringLiteral("out of range");
            return {};
        }
        if (readCount)
            ++(*readCount);
        return data.mid(static_cast<qsizetype>(offset), static_cast<qsizetype>(length));
    };
    node.content = reader;
    return node;
}

} // namespace

TEST_CASE("Binary inspection reuses parse results for duplicate executable payloads", "[intelligence][performance]")
{
    const QByteArray elf = test::makeElf64();
    const QString sha = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(elf.constData()), static_cast<size_t>(elf.size())));
    REQUIRE(sha.size() == 64);

    // Case 1: node content hashes are already known (normal ingestion path) => duplicates avoid
    // even re-reading payload bytes.
    {
        auto reads = std::make_shared<std::atomic_int>(0);
        EmbeddedImageResult image;
        image.nodes.append(makePayloadNode(0, QStringLiteral("/usr/bin/a"), elf, reads, sha));
        image.nodes.append(makePayloadNode(1, QStringLiteral("/usr/bin/b"), elf, reads, sha));
        image.nodes.append(makePayloadNode(2, QStringLiteral("/usr/bin/c"), elf, reads, sha));
        image.nodes.append(makePayloadNode(3, QStringLiteral("/usr/bin/unique"), elf + QByteArrayLiteral("X"), reads, QString()));

        BinaryInspectionOptions options;
        options.maxRecords = 8;
        options.maxTotalInspectBytes = 64 * 1024;
        const BinaryInspectionResult result = buildFirmwareBinaryIntelligence(image, EmbeddedAnalysisResult{}, options, CancellationToken{});
        REQUIRE(result.records.size() == 4);
        REQUIRE(result.reusedByContentHash == 2);
        // One read for the first duplicate template and one for the unique payload; cached-sha
        // duplicates are cloned before reading.
        REQUIRE(reads->load() == 2);
        REQUIRE(result.records[0].path == QStringLiteral("/usr/bin/a"));
        REQUIRE(result.records[1].path == QStringLiteral("/usr/bin/b"));
        REQUIRE(result.records[2].path == QStringLiteral("/usr/bin/c"));
        REQUIRE(result.records[0].sha256 == sha);
        REQUIRE(result.records[1].sha256 == sha);
        REQUIRE(result.records[1].provenance == QStringLiteral("fixture node 1"));
        REQUIRE(result.records[1].formatKey == QStringLiteral("elf64"));
        REQUIRE(result.records[1].sections.size() == result.records[0].sections.size());
        REQUIRE(result.records[3].sha256 != sha);
    }

    // Case 2: node hashes are absent => first duplicate is read/parsed, subsequent duplicates are
    // read/hash-identified but do not repeat executable metadata parsing or section hashing.
    {
        auto reads = std::make_shared<std::atomic_int>(0);
        EmbeddedImageResult image;
        image.nodes.append(makePayloadNode(0, QStringLiteral("/bin/dup1"), elf, reads));
        image.nodes.append(makePayloadNode(1, QStringLiteral("/bin/dup2"), elf, reads));
        image.nodes.append(makePayloadNode(2, QStringLiteral("/bin/dup3"), elf, reads));

        BinaryInspectionOptions options;
        options.maxRecords = 8;
        options.maxTotalInspectBytes = 64 * 1024;
        const BinaryInspectionResult result = buildFirmwareBinaryIntelligence(image, EmbeddedAnalysisResult{}, options, CancellationToken{});
        REQUIRE(result.records.size() == 3);
        REQUIRE(result.reusedByContentHash == 2);
        REQUIRE(reads->load() == 3); // each payload read once; metadata parsed once
        REQUIRE(result.records[0].sha256 == sha);
        REQUIRE(result.records[1].sha256 == sha);
        REQUIRE(result.records[2].sha256 == sha);
        REQUIRE(result.records[1].path == QStringLiteral("/bin/dup2"));
        REQUIRE(result.records[2].provenance == QStringLiteral("fixture node 2"));
        REQUIRE(result.limitations.join(QLatin1Char(' ')).contains(QStringLiteral("content-hash")));
    }

    // Case 3: total byte budget is not consumed again by cached duplicates; a unique payload after
    // duplicates still fits when the duplicate bytes would otherwise have exhausted the budget.
    {
        auto reads = std::make_shared<std::atomic_int>(0);
        const QByteArray elf2 = elf + QByteArrayLiteral("UNIQUE");
        EmbeddedImageResult image;
        image.nodes.append(makePayloadNode(0, QStringLiteral("/bin/dup1"), elf, reads, sha));
        image.nodes.append(makePayloadNode(1, QStringLiteral("/bin/dup2"), elf, reads, sha));
        image.nodes.append(makePayloadNode(2, QStringLiteral("/bin/unique"), elf2, reads));

        BinaryInspectionOptions options;
        options.maxRecords = 8;
        options.maxTotalInspectBytes = static_cast<uint64_t>(elf.size() * 2 + 6);
        const BinaryInspectionResult result = buildFirmwareBinaryIntelligence(image, EmbeddedAnalysisResult{}, options, CancellationToken{});
        REQUIRE(result.records.size() == 3);
        REQUIRE(result.reusedByContentHash == 1);
        REQUIRE(result.skippedByBudget == 0);
    }
}

TEST_CASE("Binary and section entropy metadata is bounded, deterministic and JSON round-trips", "[intelligence][binary]")
{
    const QByteArray elf = test::makeElf64();
    const FirmwareBinaryRecord rec = inspectFirmwareBinaryPayload(0, QStringLiteral("/bin/fixture"), elf, sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(elf.constData()), static_cast<size_t>(elf.size()))),
                                                                  QStringLiteral("fixture"), 1024 * 1024, CancellationToken{});
    REQUIRE(rec.formatKey == QStringLiteral("elf64"));
    REQUIRE(rec.fileEntropyComputed);
    REQUIRE(rec.fileEntropySampledBytes > 0);
    REQUIRE(rec.fileEntropySampledBytes <= 65536);
    REQUIRE(rec.fileEntropy >= 0.0);
    REQUIRE(rec.fileEntropy <= 8.0);
    REQUIRE_FALSE(rec.sections.isEmpty());
    bool sawSectionEntropy = false;
    for (const FirmwareSectionRecord &s : rec.sections) {
        if (!s.entropyComputed)
            continue;
        sawSectionEntropy = true;
        REQUIRE(s.entropySampledBytes > 0);
        REQUIRE(s.entropySampledBytes <= 32768);
        REQUIRE(s.entropy >= 0.0);
        REQUIRE(s.entropy <= 8.0);
    }
    REQUIRE(sawSectionEntropy);
    const QJsonObject json = rec.toJson();
    REQUIRE(json.value(QStringLiteral("fileEntropyComputed")).toBool());
    REQUIRE(json.value(QStringLiteral("fileEntropy")).toDouble() == rec.fileEntropy);
    const FirmwareBinaryRecord round = FirmwareBinaryRecord::fromJson(json);
    REQUIRE(round.fileEntropyComputed);
    REQUIRE(round.fileEntropy == rec.fileEntropy);
    REQUIRE(round.fileEntropySampledBytes == rec.fileEntropySampledBytes);
    REQUIRE(round.sections.size() == rec.sections.size());
    REQUIRE(round.sections.front().entropyComputed == rec.sections.front().entropyComputed);
    REQUIRE(round.sections.front().entropy == rec.sections.front().entropy);

    // Language-independent determinism on PE fixture.
    const FirmwareBinaryRecord pe = inspectFirmwareBinaryPayload(1, QStringLiteral("/bin/fixture.pe"), test::makePe64(), QString(64, QLatin1Char('b')),
                                                                 QStringLiteral("fixture"), 1024 * 1024, CancellationToken{});
    REQUIRE(pe.formatKey == QStringLiteral("pe32plus"));
    REQUIRE(pe.fileEntropyComputed);
    REQUIRE((pe.fileEntropy > 0.0 && pe.fileEntropy <= 8.0));
    bool sawPeSectionEntropy = false;
    for (const FirmwareSectionRecord &s : pe.sections)
        if (s.entropyComputed)
            sawPeSectionEntropy = true;
    REQUIRE(sawPeSectionEntropy);
}

TEST_CASE("Embedded Linux executable analysis reuses parsed ELF metadata for identical content", "[embedded][performance]")
{
    const QByteArray elf = test::makeElf64();
    const QString sha = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(elf.constData()), static_cast<size_t>(elf.size())));
    auto fullReads = std::make_shared<std::atomic_int>(0);
    auto makeNode = [&](int index, const QString &path) {
        EmbeddedNode node;
        node.index = index;
        node.kind = EmbeddedNodeKind::File;
        node.path = path;
        node.name = path.mid(path.lastIndexOf(QLatin1Char('/')) + 1);
        node.formatId = QStringLiteral("executable.elf");
        node.fileType = QStringLiteral("elf");
        node.executable = true;
        node.size = static_cast<uint64_t>(elf.size());
        node.sha256 = sha;
        node.provenance = QStringLiteral("fixture embedded node %1").arg(index);
        auto reader = std::make_shared<EmbeddedContentReader>();
        reader->size = node.size;
        reader->read = [elf, fullReads](uint64_t offset, uint64_t length, QString *error, const CancellationToken &) -> QByteArray {
            if (offset > static_cast<uint64_t>(elf.size()) || length > static_cast<uint64_t>(elf.size()) - offset) {
                if (error)
                    *error = QStringLiteral("out of range");
                return {};
            }
            if (length > 16)
                ++(*fullReads);
            return elf.mid(static_cast<qsizetype>(offset), static_cast<qsizetype>(length));
        };
        node.content = reader;
        return node;
    };
    EmbeddedImageResult image;
    image.ok = true;
    image.formatKey = QStringLiteral("archive.cpio-newc");
    image.nodes.append(makeNode(0, QStringLiteral("/bin/dup_a")));
    image.nodes.append(makeNode(1, QStringLiteral("/bin/dup_b")));
    image.nodes.append(makeNode(2, QStringLiteral("/bin/dup_c")));
    const EmbeddedAnalysisResult analysis = analyzeEmbeddedLinux(image, EmbeddedLimits{});
    REQUIRE(analysis.ok);
    REQUIRE(analysis.executables.size() == 3);
    // One full ELF read/parse for the first occurrence; the other two only read the 16-byte magic
    // prefix and reuse cached ELF metadata (cloned with per-node path/index/sha/provenance context).
    REQUIRE(fullReads->load() == 1);
    for (int i = 0; i < 3; ++i) {
        const QString expectedPath = i == 0 ? QStringLiteral("/bin/dup_a") : (i == 1 ? QStringLiteral("/bin/dup_b") : QStringLiteral("/bin/dup_c"));
        bool found = false;
        for (const EmbeddedExecutable &e : analysis.executables) {
            if (e.nodeIndex == i && e.path == expectedPath) {
                found = true;
                REQUIRE(e.sha256 == sha);
                REQUIRE(e.arch == QStringLiteral("x86-64"));
            }
        }
        REQUIRE(found);
    }
}
