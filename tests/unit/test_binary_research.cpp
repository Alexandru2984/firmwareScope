#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "core/Hash.h"
#include "research/AdvisoryResearch.h"
#include "research/BinaryEvaluation.h"
#include "research/BinaryResearch.h"
#include "research/CorpusIndex.h"
#include "research/DependencyResearch.h"
#include "research/FunctionCompare.h"
#include "research/SbomEvolution.h"
#include "research/SupplyChainEvaluation.h"
#include "forensics/ResearchCaseIntegration.h"

#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QUuid>

#include <algorithm>

using namespace fs;
using Catch::Matchers::ContainsSubstring;

namespace {

QByteArray readFixture(const QString &path)
{
    QFile f(path);
    REQUIRE(f.open(QIODevice::ReadOnly));
    return f.readAll();
}

QString shaOf(const QByteArray &bytes)
{
    const Bytes b(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size()));
    return sha256Hex(b);
}

QByteArray cpioHex(quint64 v)
{
    return QByteArray::number(v, 16).rightJustified(8, '0');
}

struct CpioEntry {
    QString name;
    QByteArray data;
    quint32 mode = 0100644;
};

QByteArray makeCpio(const QVector<CpioEntry> &entries)
{
    QByteArray out;
    quint32 ino = 1;
    auto append = [&](const CpioEntry &e) {
        const QByteArray name = e.name.toUtf8() + QByteArray(1, '\0');
        QByteArray h;
        h += "070701";
        h += cpioHex(ino++);
        h += cpioHex(e.mode);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(1);
        h += cpioHex(1700000000);
        h += cpioHex(static_cast<quint32>(e.data.size()));
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(static_cast<quint32>(name.size()));
        h += cpioHex(0);
        out += h;
        out += name;
        while (out.size() % 4 != 0)
            out.append('\0');
        out += e.data;
        while (out.size() % 4 != 0)
            out.append('\0');
    };
    for (const CpioEntry &e : entries)
        append(e);
    CpioEntry trailer;
    trailer.name = QStringLiteral("TRAILER!!!");
    append(trailer);
    return out;
}

QString fixturePath(const QString &name)
{
    const QFileInfo fi(QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QLatin1Char('/') + name);
    REQUIRE(fi.isFile());
    return fi.absoluteFilePath();
}

bool writeTempFile(const QString &path, const QByteArray &bytes)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly))
        return false;
    return f.write(bytes) == bytes.size();
}

CorpusAddOptions deterministicOptions(const QString &label, const QString &version = QString())
{
    CorpusAddOptions o;
    o.label = label;
    o.manufacturer = QStringLiteral("SyntheticFixture");
    o.deviceFamily = QStringLiteral("BinaryResearchFixture");
    o.deviceModel = QStringLiteral("EvalModel");
    o.versionLabel = version;
    o.releaseDate = QStringLiteral("2026-12-20");
    o.provenance = QStringLiteral("owner-authored deterministic synthetic test fixture; never executed");
    o.deterministicTimestamp = true;
    o.maxArtifacts = 5000;
    o.maxStrings = 500;
    return o;
}

bool addFixtureFirmware(CorpusIndex &idx, const QString &path, const QString &label, const QString &version, QString *err)
{
    return idx.addFirmware(path, deterministicOptions(label, version), nullptr, nullptr, err, CancellationToken{});
}

} // namespace

TEST_CASE("versioned binary features produce explainable exact and bounded approximate similarity", "[research][binary][features]")
{
    const QByteArray o0 = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0));
    const QByteArray o2 = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_O2));
    const QByteArray renamed = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_RENAMED));
    const QByteArray lib = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB));
    const QByteArray libStripped = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB_STRIPPED));
    const QByteArray unrelated = readFixture(QStringLiteral(FIRMWARESCOPE_EVAL_UNRELATED));

    const BinaryFeatureRecord fo0 = extractBinaryFeaturesFromPayload(o0);
    REQUIRE(fo0.ok);
    REQUIRE(fo0.schemaVersion == QStringLiteral("firmwarescope.binary-features.v1"));
    REQUIRE(fo0.schemaVersionNumber == 1);
    REQUIRE(fo0.extractionAlgorithm == QStringLiteral("firmwarescope.binary-feature-extraction.v1"));
    REQUIRE(fo0.extractionConfig == QStringLiteral("format+arch+sections+imports+exports+libraries+build-metadata/v1"));
    REQUIRE(fo0.architecture == QStringLiteral("x86-64"));
    REQUIRE(fo0.formatKey == QStringLiteral("elf64"));
    REQUIRE(fo0.bits == 64);
    REQUIRE(fo0.endianness == QStringLiteral("little"));
    REQUIRE(fo0.sections.size() >= 4);
    REQUIRE_FALSE(fo0.normalizedContentSha256.isEmpty());
    REQUIRE(fo0.normalizedContentSha256.size() == 64);
    REQUIRE(fo0.rawSha256 == shaOf(o0));
    const QJsonObject fj = binaryFeaturesToJson(fo0);
    QString ferr;
    REQUIRE(validateBinaryFeaturesJson(fj, &ferr));
    REQUIRE(ferr.isEmpty());
    const BinaryFeatureRecord roundTrip = binaryFeaturesFromJson(fj);
    REQUIRE(roundTrip.ok);
    REQUIRE(roundTrip.artifactSha == fo0.artifactSha);
    REQUIRE(roundTrip.normalizedContentSha256 == fo0.normalizedContentSha256);
    REQUIRE(roundTrip.sections.size() == fo0.sections.size());
    REQUIRE(binaryFeatureDimensionTokens(roundTrip) == binaryFeatureDimensionTokens(fo0));
    REQUIRE(binaryFeatureDimensionTokens(fo0).value(QStringLiteral("section_content")).size() >= 1);
    REQUIRE(binaryFeatureDimensionTokens(fo0).value(QStringLiteral("section_layout")).size() >= 1);

    const BinarySimilarityResult same = compareBinaryPayloads(o0, o0);
    REQUIRE(same.ok);
    REQUIRE(same.relation == QStringLiteral("exact_full_content"));
    REQUIRE(same.identityClass == QStringLiteral("exact_full_bytes"));
    REQUIRE(same.byteIdentical);
    REQUIRE(same.score == 1.0);
    REQUIRE(same.algorithm == QStringLiteral("firmwarescope.structural-weighted-jaccard.v1"));
    REQUIRE(same.policyVersion == QStringLiteral("firmwarescope.similarity-policy.v1"));
    const QJsonObject sameJson = binarySimilarityResultToJson(same);
    REQUIRE(sameJson.value(QStringLiteral("scoreKind")).toString() == QStringLiteral("weighted_jaccard_not_probability"));
    REQUIRE(sameJson.value(QStringLiteral("dimensions")).toArray().size() == 6);
    REQUIRE(sameJson.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("not probabilities")));

    const BinarySimilarityResult renamedCmp = compareBinaryPayloads(o0, renamed);
    REQUIRE(renamedCmp.ok);
    REQUIRE((renamedCmp.relation == QStringLiteral("exact_normalized_content") ||
             renamedCmp.relation == QStringLiteral("exact_section_content")));
    REQUIRE(renamedCmp.sameArchitecture);
    REQUIRE(renamedCmp.sameFormat);
    REQUIRE_FALSE(renamedCmp.byteIdentical);
    REQUIRE(renamedCmp.instructionComparisonPerformed);

    const BinarySimilarityResult stripCmp = compareBinaryPayloads(lib, libStripped);
    REQUIRE(stripCmp.ok);
    REQUIRE(stripCmp.sameArchitecture);
    REQUIRE(stripCmp.sameFormat);
    REQUIRE_FALSE(stripCmp.byteIdentical);
    REQUIRE((stripCmp.relation == QStringLiteral("exact_normalized_content") ||
             stripCmp.relation == QStringLiteral("exact_section_content") ||
             stripCmp.relation == QStringLiteral("high_similarity_candidate") ||
             stripCmp.relation == QStringLiteral("partial_similarity_candidate")));
    REQUIRE(stripCmp.score >= 0.5);

    const BinarySimilarityResult optCmp = compareBinaryPayloads(o0, o2);
    REQUIRE(optCmp.ok);
    REQUIRE(optCmp.sameArchitecture);
    REQUIRE(optCmp.sameFormat);
    REQUIRE_FALSE(optCmp.byteIdentical);
    REQUIRE(optCmp.relation != QStringLiteral("exact_full_content"));
    REQUIRE(optCmp.relation != QStringLiteral("exact_normalized_content"));
    REQUIRE_FALSE(optCmp.comparedDimensions.isEmpty());
    REQUIRE(optCmp.featureCoverage > 0.0);
    REQUIRE_FALSE(optCmp.matchingFeatures.isEmpty());
    REQUIRE(optCmp.explanation.contains(QStringLiteral("Weighted Jaccard")));
    REQUIRE(optCmp.relationLabel.size() > 3);

    const BinarySimilarityResult unrelatedCmp = compareBinaryPayloads(o0, unrelated);
    REQUIRE(unrelatedCmp.ok);
    REQUIRE(unrelatedCmp.relation != QStringLiteral("exact_full_content"));
    REQUIRE_FALSE(unrelatedCmp.conflictingFeatures.isEmpty());

    // Cross-architecture boundary: identical high-level interface metadata is a metadata/interface
    // candidate only and structural code dimensions must be skipped explicitly.
    BinaryFeatureRecord archA;
    archA.ok = true;
    archA.artifactSha = QString(64, QLatin1Char('a'));
    archA.rawSha256 = archA.artifactSha;
    archA.normalizedContentSha256 = QString(64, QLatin1Char('1'));
    archA.formatKey = QStringLiteral("elf64");
    archA.architecture = QStringLiteral("x86-64");
    archA.bits = 64;
    archA.endianness = QStringLiteral("little");
    archA.exportedSymbols = {QStringLiteral("shared_api_init"), QStringLiteral("shared_api_close")};
    archA.importedSymbols = {QStringLiteral("memcpy"), QStringLiteral("malloc")};
    archA.dependencyLibraries = {QStringLiteral("libc.so.6")};
    archA.compilerComment = QStringLiteral("GCC fixture compiler");
    archA.sections = {BinarySectionFeature{QStringLiteral(".text"), 100, QString(64, QLatin1Char('c')), true, false, false}};
    BinaryFeatureRecord archB = archA;
    archB.artifactSha = QString(64, QLatin1Char('b'));
    archB.rawSha256 = archB.artifactSha;
    archB.normalizedContentSha256 = QString(64, QLatin1Char('2'));
    archB.architecture = QStringLiteral("aarch64");
    archB.sections = {BinarySectionFeature{QStringLiteral(".text"), 104, QString(64, QLatin1Char('d')), true, false, false}};
    const BinarySimilarityResult cross = compareBinaryFeatures(archA, archB);
    REQUIRE(cross.ok);
    REQUIRE_FALSE(cross.sameArchitecture);
    REQUIRE_FALSE(cross.instructionComparisonPerformed);
    REQUIRE(cross.relation == QStringLiteral("cross_architecture_metadata_candidate"));
    REQUIRE(cross.score > 0.9);
    bool sawSkipped = false;
    for (const BinarySimilarityDimension &d : cross.dimensions) {
        if (d.key == QStringLiteral("section_content")) {
            REQUIRE(d.skippedForArchitectureBoundary);
            REQUIRE_FALSE(d.compared);
            sawSkipped = true;
        }
    }
    REQUIRE(sawSkipped);
    REQUIRE(cross.limitation.contains(QStringLiteral("Cross-architecture")));

    // Sectionless ELF binaries (for example sstrip-stripped embedded files) must not share a
    // constant "normalized content" identity merely because section headers are absent; they fall
    // back to hashed supported PT_LOAD segment bytes and remain distinguishable.
    auto stripSectionHeaders = [](QByteArray bytes) {
        if (bytes.size() >= 64) {
            for (int i = 40; i < 48; ++i)
                bytes[i] = '\0'; // e_shoff = 0
            for (int i = 60; i < 64; ++i)
                bytes[i] = '\0'; // e_shnum/e_shstrndx = 0
        }
        return bytes;
    };
    const QByteArray sectionlessO0 = stripSectionHeaders(o0);
    const QByteArray sectionlessO2 = stripSectionHeaders(o2);
    const BinaryFeatureRecord sectionlessA = extractBinaryFeaturesFromPayload(sectionlessO0);
    const BinaryFeatureRecord sectionlessB = extractBinaryFeaturesFromPayload(sectionlessO2);
    REQUIRE(sectionlessA.ok);
    REQUIRE(sectionlessB.ok);
    REQUIRE(sectionlessA.sections.isEmpty());
    REQUIRE(sectionlessB.sections.isEmpty());
    REQUIRE(sectionlessA.contentIdentityBasis == QStringLiteral("pt_load_segments"));
    REQUIRE(sectionlessB.contentIdentityBasis == QStringLiteral("pt_load_segments"));
    REQUIRE_FALSE(sectionlessA.segments.isEmpty());
    REQUIRE_FALSE(sectionlessA.normalizedContentSha256.isEmpty());
    REQUIRE_FALSE(sectionlessB.normalizedContentSha256.isEmpty());
    REQUIRE(sectionlessA.normalizedContentSha256 != sectionlessB.normalizedContentSha256);
    const BinarySimilarityResult sectionlessPair = compareBinaryFeatures(sectionlessA, sectionlessB);
    REQUIRE(sectionlessPair.ok);
    REQUIRE(sectionlessPair.relation != QStringLiteral("exact_normalized_content"));
    REQUIRE(sectionlessPair.relation != QStringLiteral("exact_section_content"));
    REQUIRE(sectionlessPair.relation != QStringLiteral("exact_segment_content"));
    REQUIRE(sectionlessPair.relation != QStringLiteral("exact_full_content"));
    REQUIRE_FALSE(sectionlessPair.normalizedContentIdentical);
    REQUIRE(validateBinaryFeaturesJson(binaryFeaturesToJson(sectionlessA)));
    REQUIRE(binaryFeaturesFromJson(binaryFeaturesToJson(sectionlessA)).normalizedContentSha256 == sectionlessA.normalizedContentSha256);

    // Bounded inverted-index candidate search with explicit truncation.
    BinaryFeatureRecord i0 = fo0;
    i0.path = QStringLiteral("eval:o0");
    BinaryFeatureRecord iRenamed = extractBinaryFeaturesFromPayload(renamed);
    iRenamed.path = QStringLiteral("eval:renamed");
    BinaryFeatureRecord iO2 = extractBinaryFeaturesFromPayload(o2);
    iO2.path = QStringLiteral("eval:o2");
    BinaryFeatureRecord iUnrelated = extractBinaryFeaturesFromPayload(unrelated);
    iUnrelated.path = QStringLiteral("eval:unrelated");
    BinaryFeatureIndex index(QVector<BinaryFeatureRecord>{i0, iRenamed, iO2, iUnrelated});
    REQUIRE(index.size() == 4);
    BinaryCandidateOptions copts;
    copts.maxCandidates = 8;
    copts.maxComparisons = 8;
    copts.maxResults = 8;
    const BinaryCandidateSearchResult search = index.search(i0.artifactSha, copts, QString(), i0.path);
    REQUIRE(search.ok);
    REQUIRE(search.resultCount >= 1);
    REQUIRE(search.candidatesCompared >= 1);
    REQUIRE_FALSE(search.explanation.isEmpty());
    const QJsonObject searchJson = binaryCandidateSearchToJson(search);
    REQUIRE(searchJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.binary-candidates.v1"));
    REQUIRE(searchJson.value(QStringLiteral("resultCount")).toInt() == search.resultCount);

    BinaryCandidateOptions constrained;
    constrained.maxCandidates = 1;
    constrained.maxComparisons = 1;
    constrained.maxResults = 1;
    const BinaryCandidateSearchResult limited = index.search(i0.artifactSha, constrained, QString(), i0.path);
    REQUIRE(limited.ok);
    REQUIRE(limited.resultCount <= 1);
    REQUIRE(limited.truncated);
    REQUIRE_FALSE(limited.truncationReasons.isEmpty());

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(extractBinaryFeaturesFromPayload(o0, cancelled), Cancelled);
    REQUIRE_THROWS_AS(compareBinaryFeatures(fo0, fo0, {}, cancelled), Cancelled);
}

TEST_CASE("corpus binary features support exact occurrence provenance and populate v3 to v4 migration", "[research][binary][corpus][migration]")
{
    const QByteArray o0 = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0));
    const QByteArray renamed = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_RENAMED));
    const QByteArray lib = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB));
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString cpioA = temp.filePath(QStringLiteral("rev-a.cpio"));
    const QString cpioB = temp.filePath(QStringLiteral("rev-b.cpio"));
    REQUIRE(writeTempFile(cpioA, makeCpio({{QStringLiteral("./bin/tool"), o0}, {QStringLiteral("./lib/libresearch_fixture_lib.so"), lib}, {QStringLiteral("./etc/revision"), QByteArrayLiteral("revision-alpha\n")}})));
    REQUIRE(writeTempFile(cpioB, makeCpio({{QStringLiteral("./usr/bin/tool"), o0}, {QStringLiteral("./usr/sbin/tool-copy"), o0}, {QStringLiteral("./opt/renamed-tool"), renamed}, {QStringLiteral("./lib/libresearch_fixture_lib.so"), lib}, {QStringLiteral("./etc/revision"), QByteArrayLiteral("revision-beta\n")}})));
    const QString corpusDir = temp.filePath(QStringLiteral("binary-corpus"));
    QString shaA, shaB, err;
    {
        CorpusIndex corpus;
        REQUIRE(corpus.createNew(corpusDir, &err));
        REQUIRE(corpus.schemaVersion() == CorpusIndex::kSchemaVersion);
        REQUIRE(corpus.schemaVersion() == 4);
        REQUIRE(addFixtureFirmware(corpus, cpioA, QStringLiteral("Binary corpus A"), QStringLiteral("1.0"), &err));
        REQUIRE(addFixtureFirmware(corpus, cpioB, QStringLiteral("Binary corpus B"), QStringLiteral("2.0"), &err));
        const QVector<CorpusFirmwareRecord> firmwares = corpus.firmwares();
        REQUIRE(firmwares.size() == 2);
        for (const CorpusFirmwareRecord &f : firmwares) {
            if (f.label.contains(QStringLiteral(" A")))
                shaA = f.sha256;
            else
                shaB = f.sha256;
        }
        REQUIRE(shaA.size() == 64);
        REQUIRE(shaB.size() == 64);
        REQUIRE(shaA != shaB);
        const CorpusSummary summary = corpus.summary(&err);
        REQUIRE(summary.ok);
        REQUIRE(summary.binaryFeatureCount >= 4);
        const QVector<CorpusBinaryFeatureRecord> featuresA = corpus.binaryFeaturesForFirmware(shaA, &err);
        REQUIRE_FALSE(featuresA.isEmpty());
        for (const CorpusBinaryFeatureRecord &fr : featuresA) {
            REQUIRE(fr.schemaVersion == QStringLiteral("firmwarescope.binary-features.v1"));
            REQUIRE(fr.algorithm == QStringLiteral("firmwarescope.binary-feature-extraction.v1"));
            const QJsonObject fj = QJsonDocument::fromJson(fr.featureJson.toUtf8()).object();
            QString verr;
            REQUIRE(validateBinaryFeaturesJson(fj, &verr));
            REQUIRE(fj.value(QStringLiteral("formatKey")).toString() == QStringLiteral("elf64"));
        }
        const BinaryExactMatchResult exact = findExactBinaryMatches(corpus, shaOf(o0));
        REQUIRE(exact.ok);
        REQUIRE(exact.targetFound);
        REQUIRE(exact.groups.size() >= 1);
        const BinaryExactMatchGroup *full = nullptr;
        for (const BinaryExactMatchGroup &g : exact.groups) {
            if (g.identityClass == QStringLiteral("exact_full_bytes"))
                full = &g;
        }
        REQUIRE(full != nullptr);
        REQUIRE(full->occurrences.size() >= 3);
        bool sawA = false, sawB1 = false, sawB2 = false;
        for (const BinaryExactMatchOccurrence &o : full->occurrences) {
            if (o.firmwareSha == shaA && o.path.contains(QStringLiteral("bin/tool")))
                sawA = true;
            if (o.firmwareSha == shaB && o.path.contains(QStringLiteral("usr/bin/tool")))
                sawB1 = true;
            if (o.firmwareSha == shaB && o.path.contains(QStringLiteral("usr/sbin/tool-copy")))
                sawB2 = true;
            REQUIRE_FALSE(o.path.isEmpty());
            REQUIRE_FALSE(o.provenance.isEmpty());
        }
        REQUIRE(sawA);
        REQUIRE(sawB1);
        REQUIRE(sawB2);
        bool sawRenamedNormalizedOrSection = false;
        for (const BinaryExactMatchGroup &g : exact.groups) {
            if (g.identityClass == QStringLiteral("exact_normalized_content") || g.identityClass == QStringLiteral("exact_section_content")) {
                for (const BinaryExactMatchOccurrence &o : g.occurrences) {
                    if (o.artifactSha256 == shaOf(renamed) && o.firmwareSha == shaB && o.path.contains(QStringLiteral("opt/renamed-tool")))
                        sawRenamedNormalizedOrSection = true;
                }
            }
        }
        REQUIRE(sawRenamedNormalizedOrSection);
        const QJsonObject exactJson = binaryExactMatchToJson(exact);
        REQUIRE(exactJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.binary-exact-matches.v1"));
        REQUIRE(exactJson.value(QStringLiteral("groups")).toArray().size() == static_cast<int>(exact.groups.size()));

        QVector<BinaryFeatureRecord> corpusFeatures;
        for (const CorpusBinaryFeatureRecord &stored : corpus.allBinaryFeatures()) {
            const QJsonObject fj = QJsonDocument::fromJson(stored.featureJson.toUtf8()).object();
            BinaryFeatureRecord f = binaryFeaturesFromJson(fj);
            if (f.ok) {
                f.firmwareSha = stored.firmwareSha;
                f.artifactSha = stored.artifactSha;
                corpusFeatures.append(f);
            }
        }
        const BinaryCandidateSearchResult cand = BinaryFeatureIndex(corpusFeatures).search(shaOf(o0), BinaryCandidateOptions{}, shaA, QString());
        REQUIRE(cand.ok);
        REQUIRE(cand.resultCount >= 1);
        bool sawNormalized = false;
        for (const BinarySimilarityResult &res : cand.results) {
            if ((res.relation == QStringLiteral("exact_normalized_content") || res.relation == QStringLiteral("exact_section_content")) &&
                res.newArtifactSha256 == shaOf(renamed))
                sawNormalized = true;
            REQUIRE_FALSE(res.retrievalReasons.isEmpty());
        }
        REQUIRE(sawNormalized);
    }
    // Simulate a populated historical 1.1 corpus schema v3 and verify additive migration.
    const QString dbPath = corpusDir + QStringLiteral("/corpus.sqlite");
    const QString connName = QStringLiteral("binary-migration-") + QUuid::createUuid().toString(QUuid::Id128);
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connName);
        db.setDatabaseName(dbPath);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("DROP TABLE binary_features")));
        REQUIRE(q.exec(QStringLiteral("UPDATE corpus_meta SET value='3' WHERE key='schema_version'")));
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = 3")));
        db.close();
    }
    QSqlDatabase::removeDatabase(connName);
    {
        CorpusIndex ro;
        REQUIRE_FALSE(ro.openReadOnly(corpusDir, &err));
        REQUIRE(err.contains(QStringLiteral("writable open/migration")));
    }
    {
        CorpusIndex migrated;
        REQUIRE(migrated.open(corpusDir, &err));
        REQUIRE(migrated.schemaVersion() == 4);
        REQUIRE(migrated.firmwares().size() == 2);
        REQUIRE(migrated.artifactsForFirmware(shaA).size() >= 3);
        REQUIRE(migrated.binaryFeaturesForFirmware(shaA).isEmpty());
        REQUIRE(migrated.rebuildFirmware(shaB, deterministicOptions(QStringLiteral("Binary corpus B"), QStringLiteral("2.0")), &err));
        REQUIRE_FALSE(migrated.binaryFeaturesForFirmware(shaB).isEmpty());
    }
}

TEST_CASE("declared dependency research resolves libraries and packages with bounded reverse impact", "[research][dependency]")
{
    const QByteArray app = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_APP));
    const QByteArray lib = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB));
    const QByteArray libStripped = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB_STRIPPED));
    const QByteArray libDiff = readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB_DIFFDEPS));
    const QString opkgStatus = QStringLiteral(
        "Package: alpha\nVersion: 1.0\nStatus: install user installed\nDepends: beta (>= 1.0), gamma, missing-pkg\n\n"
        "Package: beta\nVersion: 2.0\nStatus: install user installed\n\n"
        "Package: gamma\nVersion: 3.0\nStatus: install user installed\n\n"
        "Package: epsilon\nVersion: 1.0\nStatus: install user installed\nDepends: beta | gamma\n\n");
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString cpio = temp.filePath(QStringLiteral("dependency.cpio"));
    REQUIRE(writeTempFile(cpio, makeCpio({{QStringLiteral("./usr/bin/fixture-app"), app},
                                          {QStringLiteral("./usr/lib/libresearch_fixture_lib.so"), lib},
                                          {QStringLiteral("./usr/lib/libresearch_fixture_lib_diffdeps.so"), libDiff},
                                          {QStringLiteral("./var/lib/opkg/status"), opkgStatus.toUtf8()}})));
    const QString corpusDir = temp.filePath(QStringLiteral("dep-corpus"));
    QString sha, err;
    {
        CorpusIndex corpus;
        REQUIRE(corpus.createNew(corpusDir, &err));
        REQUIRE(addFixtureFirmware(corpus, cpio, QStringLiteral("Dependency fixture image"), QStringLiteral("1.0"), &err));
        const auto fw = corpus.firmware(corpus.firmwares().first().sha256, &err);
        REQUIRE(fw.has_value());
        sha = fw->sha256;
        const QVector<CorpusPackageRecord> packages = corpus.packagesForFirmware(sha, &err);
        bool sawAlpha = false;
        for (const CorpusPackageRecord &p : packages) {
            if (p.manager == QStringLiteral("opkg") && p.name == QStringLiteral("alpha") && p.depends.contains(QStringLiteral("beta")))
                sawAlpha = true;
        }
        REQUIRE(sawAlpha);
        DependencyResearchOptions options;
        const DependencyResearchResult result = analyzeCorpusDependencies(corpus, sha, options, CancellationToken{});
        REQUIRE(result.ok);
        REQUIRE(result.firmwareSha == sha);
        REQUIRE(result.executableNodeCount >= 3);
        REQUIRE(result.packageNodeCount >= 3);
        const QString appSha = shaOf(app);
        const QString libSha = shaOf(lib);
        const QString diffSha = shaOf(libDiff);
        bool sawAppLibEdge = false;
        bool sawMissingLibm = false;
        for (const DependencyDeclarationEdge &e : result.edges) {
            REQUIRE_FALSE(e.stateKey.isEmpty());
            REQUIRE_FALSE(e.limitation.isEmpty());
            if (e.fromNodeId == QStringLiteral("artifact:") + appSha && e.declarationKind == QStringLiteral("elf_needed") &&
                e.targetName == QStringLiteral("libresearch_fixture_lib.so")) {
                sawAppLibEdge = true;
                REQUIRE(e.state == DependencyEdgeState::DeclaredResolvedUnique);
                REQUIRE(e.toNodeId == QStringLiteral("artifact:") + libSha);
                REQUIRE(e.candidateArtifactShas.contains(libSha));
                REQUIRE(e.provenance.contains(QStringLiteral("DT_NEEDED")) == false);
                REQUIRE(e.resolutionBasis.contains(QStringLiteral("DT_NEEDED")));
            }
            if (e.fromNodeId == QStringLiteral("artifact:") + diffSha && e.targetName == QStringLiteral("libm.so.6")) {
                sawMissingLibm = true;
                REQUIRE(e.state == DependencyEdgeState::DeclaredMissingFromScope);
                REQUIRE(e.toNodeId.isEmpty());
            }
            if (e.declarationKind == QStringLiteral("opkg_depends")) {
                if (e.fromNodeId.contains(QStringLiteral("package:opkg:alpha")) && e.targetName.contains(QStringLiteral("beta"))) {
                    REQUIRE(e.state == DependencyEdgeState::DeclaredResolvedUnique);
                    REQUIRE(e.toNodeId.contains(QStringLiteral("package:opkg:beta")));
                    REQUIRE(e.resolutionBasis.contains(QStringLiteral("Version constraint")));
                }
                if (e.targetName.contains(QStringLiteral("missing-pkg")))
                    REQUIRE(e.state == DependencyEdgeState::DeclaredMissingFromScope);
                if (e.fromNodeId.contains(QStringLiteral("package:opkg:epsilon"))) {
                    REQUIRE(e.state == DependencyEdgeState::DeclaredUnsupportedSyntax);
                    REQUIRE(e.targetName.contains(QStringLiteral("|")));
                }
            }
        }
        REQUIRE(sawAppLibEdge);
        REQUIRE(sawMissingLibm);
        REQUIRE(result.missingCount >= 2);
        // Non-empty rpath/runpath metadata is preserved on nodes when present, but never converted to a runtime claim.
        const QJsonObject depJson = dependencyResearchToJson(result);
        REQUIRE(depJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dependency-research.v1"));
        REQUIRE(depJson.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("runtime")));

        const DependencyImpactProjection impact = projectDependencyImpact(result, QStringLiteral("artifact:") + libSha, 3, 100);
        REQUIRE(impact.ok);
        REQUIRE(impact.affectedNodeIds.contains(QStringLiteral("artifact:") + appSha));
        REQUIRE(impact.affectedNodeCount >= 1);
        REQUIRE_FALSE(impact.supportingEdges.isEmpty());
        REQUIRE(impact.limitation.contains(QStringLiteral("runtime")));
        const QJsonObject impactJson = dependencyImpactToJson(impact);
        REQUIRE(impactJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dependency-impact.v1"));
        const QJsonObject graphLayout = dependencyGraphLayoutToJson(result, 160, 240);
        REQUIRE(graphLayout.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dependency-graph-view.v1"));
        REQUIRE(graphLayout.value(QStringLiteral("ok")).toBool());
        REQUIRE_FALSE(graphLayout.value(QStringLiteral("truncated")).toBool());
        REQUIRE(graphLayout.value(QStringLiteral("edgeCount")).toInt() == result.declarationCount);
        REQUIRE(graphLayout.value(QStringLiteral("nodeCount")).toInt() >= result.nodeCount);
        bool sawUnresolvedPlaceholder = false;
        for (const QJsonValue &nv : graphLayout.value(QStringLiteral("nodes")).toArray()) {
            const QJsonObject n = nv.toObject();
            if (n.value(QStringLiteral("unresolved")).toBool()) {
                sawUnresolvedPlaceholder = true;
                REQUIRE(n.value(QStringLiteral("id")).toString().startsWith(QStringLiteral("declared:")));
                REQUIRE(n.value(QStringLiteral("footnote")).toString().contains(QStringLiteral("runtime")));
            }
        }
        REQUIRE(sawUnresolvedPlaceholder);
        bool sawAmbiguousEdgeKind = false;
        for (const QJsonValue &ev : graphLayout.value(QStringLiteral("edges")).toArray()) {
            const QJsonObject e = ev.toObject();
            const QString kind = e.value(QStringLiteral("kind")).toString();
            if (kind == QStringLiteral("unresolved") || kind == QStringLiteral("ambiguous") || kind == QStringLiteral("confirmed"))
                sawAmbiguousEdgeKind = true;
        }
        REQUIRE(sawAmbiguousEdgeKind);
        // Small caps truncate deterministically and report truncation.
        const QJsonObject smallLayout = dependencyGraphLayoutToJson(result, 4, 4);
        REQUIRE(smallLayout.value(QStringLiteral("truncated")).toBool());
        REQUIRE(smallLayout.value(QStringLiteral("nodeCount")).toInt() <= 4);
        REQUIRE(smallLayout.value(QStringLiteral("edgeCount")).toInt() <= 4);
        REQUIRE(QJsonDocument(smallLayout).toJson(QJsonDocument::Compact) ==
                QJsonDocument(dependencyGraphLayoutToJson(result, 4, 4)).toJson(QJsonDocument::Compact));
        const DependencyImpactProjection unknown = projectDependencyImpact(result, QStringLiteral("artifact:missing"), 2, 10);
        REQUIRE_FALSE(unknown.ok);
        REQUIRE(unknown.error.contains(QStringLiteral("not present")));
    }
    {
        // Two distinct artifacts sharing the declared library basename produce an explicit
        // ambiguous resolution rather than silently choosing one.
        const QString cpioAmb = temp.filePath(QStringLiteral("dependency-ambiguous.cpio"));
        REQUIRE(writeTempFile(cpioAmb, makeCpio({{QStringLiteral("./usr/bin/fixture-app"), app},
                                                 {QStringLiteral("./usr/lib/libresearch_fixture_lib.so"), lib},
                                                 {QStringLiteral("./opt/alt/libresearch_fixture_lib.so"), libStripped}})));
        const QString ambDir = temp.filePath(QStringLiteral("dep-ambiguous-corpus"));
        CorpusIndex corpus;
        REQUIRE(corpus.createNew(ambDir, &err));
        REQUIRE(addFixtureFirmware(corpus, cpioAmb, QStringLiteral("Ambiguous dependency fixture"), QStringLiteral("1.0"), &err));
        const QString fwSha = corpus.firmwares().first().sha256;
        const DependencyResearchResult amb = analyzeCorpusDependencies(corpus, fwSha, DependencyResearchOptions{}, CancellationToken{});
        REQUIRE(amb.ok);
        bool sawAmbiguous = false;
        for (const DependencyDeclarationEdge &e : amb.edges) {
            if (e.fromNodeId == QStringLiteral("artifact:") + shaOf(app) && e.targetName == QStringLiteral("libresearch_fixture_lib.so")) {
                REQUIRE(e.state == DependencyEdgeState::DeclaredAmbiguousCandidates);
                REQUIRE(e.toNodeId.isEmpty());
                REQUIRE(e.candidateArtifactShas.size() == 2);
                REQUIRE(e.candidateArtifactShas.contains(shaOf(lib)));
                REQUIRE(e.candidateArtifactShas.contains(shaOf(libStripped)));
                sawAmbiguous = true;
            }
        }
        REQUIRE(sawAmbiguous);
        REQUIRE(amb.ambiguousCount >= 1);
        const DependencyImpactProjection libImpact = projectDependencyImpact(amb, QStringLiteral("artifact:") + shaOf(lib), 2, 50);
        REQUIRE(libImpact.ok);
        REQUIRE_FALSE(libImpact.affectedNodeIds.contains(QStringLiteral("artifact:") + shaOf(app)));
    }
    // Advisory research against the same offline corpus using a synthetic owner-authored dataset.
    {
        CorpusIndex corpus;
        REQUIRE(corpus.open(corpusDir, &err));
        const QString advPath = temp.filePath(QStringLiteral("advisories.json"));
        const QByteArray advJson = QByteArrayLiteral(R"({
          "schema": "firmwarescope.advisory-db.v1",
          "dataset": {"id": "synthetic-offline-advisories", "version": "2026.12-fixture", "source": "owner-authored local test fixture", "updatedAt": "2026-12-20T00:00:00Z"},
          "advisories": [
            {"id": "SYN-2026-0001", "component": "alpha", "componentName": "Alpha Package", "affectedVersions": ["1.0"], "versionPrefixes": ["1."], "summary": "Synthetic advisory metadata only", "source": "fixture source", "references": ["https://example.invalid/advisory/SYN-2026-0001"]},
            {"id": "SYN-2026-0002", "component": "gamma", "version": "9.9", "summary": "Non-matching synthetic version", "source": "fixture source"}
          ]
        })");
        REQUIRE(writeTempFile(advPath, advJson));
        const AdvisoryDataset dataset = loadOfflineAdvisoryDataset(advPath);
        REQUIRE(dataset.ok);
        REQUIRE(dataset.datasetId == QStringLiteral("synthetic-offline-advisories"));
        REQUIRE(dataset.datasetVersion == QStringLiteral("2026.12-fixture"));
        REQUIRE(dataset.datasetSource == QStringLiteral("owner-authored local test fixture"));
        REQUIRE(dataset.datasetUpdatedAt == QStringLiteral("2026-12-20T00:00:00Z"));
        REQUIRE(dataset.sha256.size() == 64);
        REQUIRE(dataset.advisories.size() == 2);
        const AdvisoryResearchResult adv = matchAdvisoriesAgainstCorpus(corpus, dataset);
        REQUIRE(adv.ok);
        REQUIRE(adv.firmwaresInspected == 1);
        REQUIRE(adv.observations >= 1);
        REQUIRE(adv.potentialVersionMatches >= 1);
        bool sawAlpha = false;
        bool sawGamma = false;
        for (const AdvisoryObservation &m : adv.matches) {
            if (m.advisoryId == QStringLiteral("SYN-2026-0001") && m.componentName == QStringLiteral("alpha")) {
                sawAlpha = true;
                REQUIRE(m.observedKind == QStringLiteral("package"));
                REQUIRE(m.observedVersion == QStringLiteral("1.0"));
                REQUIRE(m.matchState == QStringLiteral("potential_version_match_unconfirmed"));
                REQUIRE(m.matchBasis == QStringLiteral("package_name_exact"));
                REQUIRE(m.limitation.contains(QStringLiteral("unconfirmed")));
            }
            if (m.advisoryId == QStringLiteral("SYN-2026-0002"))
                sawGamma = true;
        }
        REQUIRE(sawAlpha);
        REQUIRE_FALSE(sawGamma);
        const QJsonObject advJsonOut = advisoryResearchToJson(adv);
        REQUIRE(advJsonOut.value(QStringLiteral("datasetVersion")).toString() == QStringLiteral("2026.12-fixture"));
        REQUIRE(advJsonOut.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("not confirmed")));
        AdvisoryDataset missing = loadOfflineAdvisoryDataset(temp.filePath(QStringLiteral("does-not-exist.json")));
        REQUIRE_FALSE(missing.ok);
    }
}

TEST_CASE("SBOM document comparison reports metadata deltas and distinguishes generated inventories", "[research][sbom]")
{
    auto makeSpdx = [](const QString &name, const QJsonArray &packages, const QJsonArray &relationships, const QString &creator) {
        QJsonObject root;
        root.insert(QStringLiteral("spdxVersion"), QStringLiteral("SPDX-2.3"));
        root.insert(QStringLiteral("dataLicense"), QStringLiteral("CC0-1.0"));
        root.insert(QStringLiteral("SPDXID"), QStringLiteral("SPDXRef-DOCUMENT"));
        root.insert(QStringLiteral("name"), name);
        root.insert(QStringLiteral("documentNamespace"), QStringLiteral("https://firmwarescope.invalid/spdx/") + name);
        root.insert(QStringLiteral("creationInfo"), QJsonObject{{QStringLiteral("created"), QStringLiteral("2026-12-20T00:00:00Z")},
                                                                {QStringLiteral("creators"), QJsonArray{creator}}});
        root.insert(QStringLiteral("packages"), packages);
        root.insert(QStringLiteral("relationships"), relationships);
        return QJsonDocument(root).toJson(QJsonDocument::Indented);
    };
    auto spdxPkg = [](const QString &id, const QString &name, const QString &version, const QString &declared, const QString &comment) {
        return QJsonObject{{QStringLiteral("SPDXID"), id},
                           {QStringLiteral("name"), name},
                           {QStringLiteral("versionInfo"), version},
                           {QStringLiteral("downloadLocation"), QStringLiteral("NOASSERTION")},
                           {QStringLiteral("filesAnalyzed"), false},
                           {QStringLiteral("licenseConcluded"), QStringLiteral("NOASSERTION")},
                           {QStringLiteral("licenseDeclared"), declared},
                           {QStringLiteral("comment"), comment}};
    };
    const QJsonObject image{{QStringLiteral("SPDXID"), QStringLiteral("SPDXRef-FirmwareImage")}, {QStringLiteral("name"), QStringLiteral("synthetic-fw.bin")}, {QStringLiteral("downloadLocation"), QStringLiteral("NOASSERTION")}, {QStringLiteral("filesAnalyzed"), false}};
    const QByteArray oldBytes = makeSpdx(QStringLiteral("old"),
                                         QJsonArray{image, spdxPkg(QStringLiteral("SPDXRef-beta"), QStringLiteral("alpha"), QStringLiteral("1.0"), QStringLiteral("NOASSERTION"), QStringLiteral("old evidence")),
                                                    spdxPkg(QStringLiteral("SPDXRef-gamma"), QStringLiteral("gamma"), QStringLiteral("2.0"), QStringLiteral("MIT"), QStringLiteral("stable evidence"))},
                                         QJsonArray{QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-DOCUMENT")}, {QStringLiteral("relationshipType"), QStringLiteral("DESCRIBES")}, {QStringLiteral("relatedSpdxElement"), QStringLiteral("SPDXRef-FirmwareImage")}},
                                                    QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-FirmwareImage")}, {QStringLiteral("relationshipType"), QStringLiteral("CONTAINS")}, {QStringLiteral("relatedSpdxElement"), QStringLiteral("SPDXRef-beta")}},
                                                    QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-FirmwareImage")}, {QStringLiteral("relationshipType"), QStringLiteral("CONTAINS")}, {QStringLiteral("relatedSpdxElement"), QStringLiteral("SPDXRef-gamma")}}},
                                         QStringLiteral("Tool: FirmwareScope 1.2.0-dev"));
    const QByteArray newBytes = makeSpdx(QStringLiteral("new"),
                                         QJsonArray{image, spdxPkg(QStringLiteral("SPDXRef-gamma"), QStringLiteral("gamma"), QStringLiteral("2.1"), QStringLiteral("MIT"), QStringLiteral("stable evidence")),
                                                    spdxPkg(QStringLiteral("SPDXRef-delta"), QStringLiteral("delta"), QStringLiteral("0.9"), QStringLiteral("Apache-2.0"), QStringLiteral("new evidence"))},
                                         QJsonArray{QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-DOCUMENT")}, {QStringLiteral("relationshipType"), QStringLiteral("DESCRIBES")}, {QStringLiteral("relatedSpdxElement"), QStringLiteral("SPDXRef-FirmwareImage")}},
                                                    QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-FirmwareImage")}, {QStringLiteral("relationshipType"), QStringLiteral("CONTAINS")}, {QStringLiteral("relatedSpdxElement"), QStringLiteral("SPDXRef-gamma")}},
                                                    QJsonObject{{QStringLiteral("spdxElementId"), QStringLiteral("SPDXRef-FirmwareImage")}, {QStringLiteral("relationshipType"), QStringLiteral("CONTAINS")}, {QStringLiteral("relatedSpdxElement"), QStringLiteral("SPDXRef-delta")}}},
                                         QStringLiteral("Organization: External SBOM Producer"));
    const SbomDocumentCompareResult cmp = compareSbomDocuments(oldBytes, newBytes);
    REQUIRE(cmp.ok);
    REQUIRE(cmp.oldDocument.ok);
    REQUIRE(cmp.newDocument.ok);
    REQUIRE(cmp.oldDocument.kind == QStringLiteral("SPDX-2.3"));
    REQUIRE(cmp.oldDocument.generatedByFirmwareScope);
    REQUIRE(cmp.oldDocument.inventoryBasis == QStringLiteral("tool_generated_observation"));
    REQUIRE_FALSE(cmp.newDocument.generatedByFirmwareScope);
    REQUIRE(cmp.newDocument.inventoryBasis == QStringLiteral("externally_supplied_or_unknown"));
    REQUIRE(cmp.added == 1);
    REQUIRE(cmp.removed == 1);
    REQUIRE(cmp.versionChanged == 1);
    REQUIRE(cmp.licenseMetadataChanged == 0);
    REQUIRE(cmp.relationshipsAdded == 1);
    REQUIRE(cmp.relationshipsRemoved == 1);
    bool sawAdded = false, sawRemoved = false, sawVersion = false;
    for (const SbomDocumentDelta &d : cmp.entries) {
        if (d.name == QStringLiteral("delta") && d.change == QStringLiteral("added"))
            sawAdded = true;
        if (d.name == QStringLiteral("alpha") && d.change == QStringLiteral("removed"))
            sawRemoved = true;
        if (d.name == QStringLiteral("gamma") && d.change == QStringLiteral("version_changed")) {
            sawVersion = true;
            REQUIRE(d.oldVersion == QStringLiteral("2.0"));
            REQUIRE(d.newVersion == QStringLiteral("2.1"));
        }
    }
    REQUIRE(sawAdded);
    REQUIRE(sawRemoved);
    REQUIRE(sawVersion);
    const QJsonObject cmpJson = sbomDocumentCompareToJson(cmp);
    REQUIRE(cmpJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.sbom-document-compare.v1"));
    REQUIRE(sbomDocumentCompareToJson(cmp).value(QStringLiteral("oldDocument")).toObject().value(QStringLiteral("generatedByFirmwareScope")).toBool());
    const QByteArray markdown = renderSbomDocumentCompareMarkdown(cmp);
    REQUIRE(markdown.contains("FirmwareScope SBOM document comparison"));
    REQUIRE(markdown.contains("Limitations"));
    REQUIRE(cmp.limitation.contains(QStringLiteral("not legal conclusions")));
    const SbomDocumentCompareResult invalid = compareSbomDocuments(QByteArrayLiteral("{}"), newBytes);
    REQUIRE_FALSE(invalid.ok);
    REQUIRE_FALSE(invalid.error.isEmpty());
}

TEST_CASE("deterministic binary evaluation dataset measures accuracy, threshold tradeoffs and retrieval recall", "[research][evaluation]")
{
    const QString manifest = QStringLiteral(FIRMWARESCOPE_EVAL_DATASET);
    const QString fixtureDir = QFileInfo(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0)).absolutePath();
    const BinaryEvaluationResult result = evaluateBinaryDataset(manifest, fixtureDir, 128, 256, CancellationToken{});
    REQUIRE(result.ok);
    REQUIRE(result.datasetName.contains(QStringLiteral("evaluation dataset")));
    REQUIRE(result.datasetSha256.size() == 64);
    REQUIRE(result.entryCount == 17);
    REQUIRE(result.pairCount == 18);
    REQUIRE(result.exactDuplicatePairCount == 1);
    REQUIRE(result.relatedPairCount == 11);
    REQUIRE(result.unrelatedPairCount == 7);
    REQUIRE(result.crossArchitecturePairs >= 3);
    REQUIRE(result.crossFormatPairs >= 2);
    REQUIRE(result.boundaryViolations == 0);
    REQUIRE(result.truePositive + result.falsePositive + result.trueNegative + result.falseNegative == result.pairCount);
    REQUIRE(result.exactRecall == 1.0);
    REQUIRE(result.exactPrecision == 1.0);
    REQUIRE(result.candidateQueries >= 8);
    REQUIRE(result.candidateHits >= 1);
    REQUIRE(result.thresholds.size() == 8);
    int compatiblePairs = 0;
    for (const BinaryEvalPairResult &p : result.pairs)
        if (p.architectureCompatible)
            ++compatiblePairs;
    for (const BinaryEvalThresholdMetrics &m : result.thresholds) {
        REQUIRE(m.truePositive + m.falsePositive + m.trueNegative + m.falseNegative == compatiblePairs);
        REQUIRE(m.precision >= 0.0);
        REQUIRE(m.precision <= 1.0);
        REQUIRE(m.recall >= 0.0);
        REQUIRE(m.recall <= 1.0);
    }
    REQUIRE(result.functionMetrics.pairsEvaluated == 4);
    REQUIRE(result.functionMetrics.expectedMappings == 12);
    REQUIRE(result.functionMetrics.truePositive >= 10);
    REQUIRE(result.functionMetrics.precision >= 0.8);
    REQUIRE(result.functionMetrics.recall >= 0.8);
    const QJsonObject json = binaryEvaluationToJson(result);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.binary-eval-result.v1"));
    REQUIRE(json.value(QStringLiteral("pairs")).toArray().size() == result.pairCount);
    REQUIRE(json.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("not a general accuracy guarantee")));
    const BinaryFeatureRecord featA = extractBinaryFeaturesFromPayload(readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0)));
    const BinaryFeatureRecord featB = extractBinaryFeaturesFromPayload(readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_RENAMED)));
    const BinarySimilarityResult simAB = compareBinaryFeatures(featA, featB);
    const QByteArray simMd = renderBinarySimilarityMarkdown(simAB);
    REQUIRE(simMd.contains("FirmwareScope binary similarity report"));
    REQUIRE(simMd.contains("| Dimension |"));
    REQUIRE(simMd.contains("Limitation"));
    const QByteArray fnMd = renderFunctionCompareMarkdown(compareFunctions(readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0)), readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_RENAMED))));
    REQUIRE(fnMd.contains("FirmwareScope function correspondence report"));
    REQUIRE(fnMd.contains("Correspondence entries"));
    REQUIRE(json.value(QStringLiteral("matchingMetrics")).toObject().contains(QStringLiteral("precision")));
}

TEST_CASE("malformed and bounded binary research inputs fail explicitly", "[research][binary][malformed]")
{
    BinaryFeatureRecord empty = extractBinaryFeaturesFromPayload(QByteArray{});
    REQUIRE_FALSE(empty.ok);
    REQUIRE_FALSE(empty.error.isEmpty());
    const BinaryFeatureRecord good = extractBinaryFeaturesFromPayload(readFixture(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0)));
    REQUIRE(good.ok);
    QString err;
    QJsonObject badSchema = binaryFeaturesToJson(good);
    badSchema.insert(QStringLiteral("schema"), QStringLiteral("wrong.schema"));
    REQUIRE_FALSE(validateBinaryFeaturesJson(badSchema, &err));
    REQUIRE(err.contains(QStringLiteral("schema")));
    QJsonObject badVersion = binaryFeaturesToJson(good);
    badVersion.insert(QStringLiteral("schemaVersion"), 99);
    REQUIRE_FALSE(validateBinaryFeaturesJson(badVersion, &err));
    REQUIRE(err.contains(QStringLiteral("version")));
    QJsonObject badAlg = binaryFeaturesToJson(good);
    badAlg.insert(QStringLiteral("extractionAlgorithm"), QStringLiteral("other-algorithm"));
    REQUIRE_FALSE(validateBinaryFeaturesJson(badAlg, &err));
    QJsonObject badBits = binaryFeaturesToJson(good);
    badBits.insert(QStringLiteral("bits"), 500);
    REQUIRE_FALSE(validateBinaryFeaturesJson(badBits, &err));
    QJsonObject tooManySections = binaryFeaturesToJson(good);
    QJsonArray many;
    for (int i = 0; i < 600; ++i)
        many.append(QJsonObject{{QStringLiteral("name"), QStringLiteral(".s%1").arg(i)}, {QStringLiteral("size"), 1}, {QStringLiteral("sha256"), QString(64, QLatin1Char('0'))}});
    tooManySections.insert(QStringLiteral("sections"), many);
    REQUIRE_FALSE(validateBinaryFeaturesJson(tooManySections, &err));

    BinaryFeatureIndex index(QVector<BinaryFeatureRecord>{good});
    BinaryCandidateOptions opts;
    opts.maxCandidates = 4;
    opts.maxComparisons = 4;
    opts.maxResults = 4;
    const BinaryCandidateSearchResult missing = index.search(QString(64, QLatin1Char('f')), opts);
    REQUIRE_FALSE(missing.ok);
    REQUIRE(missing.error.contains(QStringLiteral("not present")));
    const BinaryCandidateSearchResult invalidTarget = index.search(QStringLiteral("not-a-sha"), opts);
    REQUIRE_FALSE(invalidTarget.ok);

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    CorpusIndex corpus;
    QString corpusErr;
    REQUIRE(corpus.createNew(temp.filePath(QStringLiteral("malformed-corpus")), &corpusErr));
    const DependencyResearchResult missingFw = analyzeCorpusDependencies(corpus, QString(64, QLatin1Char('a')));
    REQUIRE_FALSE(missingFw.ok);
    REQUIRE(missingFw.error.contains(QStringLiteral("not registered")));
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(analyzeCorpusDependencies(corpus, QString(64, QLatin1Char('a')), {}, cancelled), Cancelled);

    // Advisory loader rejects unsupported schema and malformed JSON without partial results.
    const QString badSchemaPath = temp.filePath(QStringLiteral("bad-advisory-schema.json"));
    REQUIRE(QFileInfo::exists(QFileInfo(badSchemaPath).absolutePath()));
    REQUIRE(writeTempFile(badSchemaPath, QByteArrayLiteral("{\"schema\":\"wrong.advisory.schema\",\"advisories\":[]}")));
    const AdvisoryDataset badAdv = loadOfflineAdvisoryDataset(badSchemaPath);
    REQUIRE_FALSE(badAdv.ok);
    REQUIRE(badAdv.error.contains(QStringLiteral("schema")));
    const QString badJsonPath = temp.filePath(QStringLiteral("bad-advisory.json"));
    REQUIRE(writeTempFile(badJsonPath, QByteArrayLiteral("{not json")));
    const AdvisoryDataset badJson = loadOfflineAdvisoryDataset(badJsonPath);
    REQUIRE_FALSE(badJson.ok);
    REQUIRE(badJson.error.contains(QStringLiteral("JSON")));
    REQUIRE_THROWS_AS(loadOfflineAdvisoryDataset(badJsonPath, {}, cancelled), Cancelled);

    // Evaluation manifest schema mismatch fails explicitly.
    const QString badEval = temp.filePath(QStringLiteral("bad-eval.json"));
    REQUIRE(writeTempFile(badEval, QByteArrayLiteral("{\"schema\":\"wrong.eval\",\"entries\":[],\"pairs\":[]}")));
    const BinaryEvaluationResult eval = evaluateBinaryDataset(badEval, QString());
    REQUIRE_FALSE(eval.ok);
    REQUIRE(eval.error.contains(QStringLiteral("schema")));
}

TEST_CASE("deterministic labelled supply-chain evaluation measures components, dependencies and ambiguity", "[research][supply-chain-eval]")
{
    const QString manifest = QStringLiteral(FIRMWARESCOPE_SUPPLY_CHAIN_EVAL_DATASET);
    const QString fixtureDir = QFileInfo(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0)).absolutePath();
    const SupplyChainEvaluationResult result = evaluateSupplyChainDataset(manifest, fixtureDir, SupplyChainEvalOptions{}, CancellationToken{});
    REQUIRE(result.ok);
    REQUIRE(result.datasetSha256.size() == 64);
    REQUIRE(result.componentCaseCount == 7);
    REQUIRE(result.componentExpectedTotal == 8);
    REQUIRE(result.componentTruePositive == 8);
    REQUIRE(result.componentFalsePositive == 0);
    REQUIRE(result.componentFalseNegative == 0);
    REQUIRE(result.componentTrueNegativeCases == 1);
    REQUIRE(result.componentExactCaseMatches == 7);
    REQUIRE(result.componentPrecision == 1.0);
    REQUIRE(result.componentRecall == 1.0);
    REQUIRE(result.componentF1 == 1.0);
    REQUIRE(result.dependencyCaseCount == 2);
    REQUIRE(result.dependencyExpectedTotal == 9);
    REQUIRE(result.dependencyTruePositive == 9);
    REQUIRE(result.dependencyFalsePositive == 0);
    REQUIRE(result.dependencyFalseNegative == 0);
    REQUIRE(result.dependencyPrecision == 1.0);
    REQUIRE(result.dependencyRecall == 1.0);
    REQUIRE(result.dependencyF1 == 1.0);
    REQUIRE(result.ambiguityCaseCount == 5);
    REQUIRE(result.ambiguityDetected == 5);
    REQUIRE(result.ambiguityRecall == 1.0);
    bool sawAmbiguousDependency = false;
    for (const DependencyEvalCaseResult &d : result.dependencyResults) {
        if (d.id == QStringLiteral("deps-ambiguous-candidates")) {
            sawAmbiguousDependency = true;
            REQUIRE(d.ambiguousEdgeCount >= 1);
            REQUIRE(d.unresolvedEdgeCount >= 1);
        }
    }
    REQUIRE(sawAmbiguousDependency);
    bool sawConflictDetected = false;
    for (const ComponentEvalCaseResult &c : result.componentResults) {
        if (c.id == QStringLiteral("comp-conflict-openssl-versions"))
            sawConflictDetected = c.conflictDetectedCount >= 1 && c.expectedPositives == 1 && c.truePositive == 1;
    }
    REQUIRE(sawConflictDetected);
    const QJsonObject json = supplyChainEvaluationToJson(result);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.supply-chain-eval-result.v1"));
    REQUIRE(json.value(QStringLiteral("ok")).toBool());
    REQUIRE(json.value(QStringLiteral("componentMetrics")).toObject().value(QStringLiteral("precision")).toDouble() == 1.0);
    REQUIRE(json.value(QStringLiteral("dependencyMetrics")).toObject().value(QStringLiteral("recall")).toDouble() == 1.0);
    REQUIRE(json.value(QStringLiteral("ambiguityMetrics")).toObject().value(QStringLiteral("detected")).toInt() == 5);
    REQUIRE(json.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("not production accuracy")));

    // Bounded case limit reports explicit truncation warnings.
    SupplyChainEvalOptions limited;
    limited.maxCases = 1;
    const SupplyChainEvaluationResult truncated = evaluateSupplyChainDataset(manifest, fixtureDir, limited, CancellationToken{});
    REQUIRE(truncated.ok);
    REQUIRE(truncated.componentCaseCount == 1);
    REQUIRE_FALSE(truncated.warnings.isEmpty());
    // Malformed manifest schema fails explicitly.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString bad = temp.filePath(QStringLiteral("bad-supply-chain-eval.json"));
    REQUIRE(writeTempFile(bad, QByteArrayLiteral("{\"schema\":\"wrong.supply.chain\"}")));
    const SupplyChainEvaluationResult badResult = evaluateSupplyChainDataset(bad, fixtureDir);
    REQUIRE_FALSE(badResult.ok);
    REQUIRE(badResult.error.contains(QStringLiteral("schema")));
}

TEST_CASE("research reports attach to persistent cases as metadata-only evidence without auto findings", "[research][case][supply-chain]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString corpusDir = temp.filePath(QStringLiteral("case-research-corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(corpusDir, &err));
    InvestigationCaseRecord ic;
    ic.id = QStringLiteral("case-research-1");
    ic.title = QStringLiteral("Binary research evidence case");
    ic.description = QStringLiteral("Synthetic test case for metadata-only research evidence attachment.");
    ic.status = QStringLiteral("open");
    REQUIRE(corpus.addInvestigationCase(ic, &err));

    const QString fixtureDir = QFileInfo(QStringLiteral(FIRMWARESCOPE_RESEARCH_O0)).absolutePath();
    const SupplyChainEvaluationResult eval = evaluateSupplyChainDataset(
        QStringLiteral(FIRMWARESCOPE_SUPPLY_CHAIN_EVAL_DATASET), fixtureDir);
    REQUIRE(eval.ok);
    const QJsonObject report = supplyChainEvaluationToJson(eval);
    REQUIRE(report.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.supply-chain-eval-result.v1"));
    const QByteArray reportBytes = QJsonDocument(report).toJson(QJsonDocument::Indented);

    // Kind/schema mismatch and failed reports are rejected without writing evidence.
    const ResearchCaseEvidenceResult mismatch = convertResearchReportToCaseEvidence(
        report, reportBytes, ic.id, QStringLiteral("dependency_research"), QStringLiteral("Mismatch"));
    REQUIRE_FALSE(mismatch.ok);
    REQUIRE(mismatch.error.contains(QStringLiteral("schema")));
    QJsonObject failed = report;
    failed.insert(QStringLiteral("ok"), false);
    const ResearchCaseEvidenceResult failedResult = convertResearchReportToCaseEvidence(
        failed, QByteArrayLiteral("{}"), ic.id, QStringLiteral("supply_chain_eval"), QStringLiteral("Failed"));
    REQUIRE_FALSE(failedResult.ok);
    REQUIRE(failedResult.error.contains(QStringLiteral("ok")));
    REQUIRE_FALSE(convertResearchReportToCaseEvidence(report, {}, ic.id, QStringLiteral("unknown_kind")).ok);

    const ResearchCaseEvidenceResult attached = recordResearchReportInCase(
        corpus, ic.id, QStringLiteral("supply_chain_eval"), report, reportBytes, QStringLiteral("Supply-chain evaluation evidence"));
    REQUIRE(attached.ok);
    REQUIRE(attached.evidence.id.startsWith(QStringLiteral("res-")));
    REQUIRE(attached.evidence.caseId == ic.id);
    REQUIRE(attached.evidence.kind == QStringLiteral("supply_chain_eval"));
    REQUIRE(attached.evidence.domain == QStringLiteral("static_artifact"));
    REQUIRE(attached.evidence.availability == QStringLiteral("available"));
    REQUIRE(attached.evidence.sourceRef.startsWith(QStringLiteral("research:supply_chain_eval:sha256:")));
    REQUIRE(attached.reportSchema == QStringLiteral("firmwarescope.supply-chain-eval-result.v1"));
    REQUIRE(attached.reportSha256.size() == 64);
    REQUIRE(attached.metadata.value(QStringLiteral("autoGeneratedFinding")).toBool(true) == false);
    REQUIRE(attached.metadata.value(QStringLiteral("requiresAnalystInterpretation")).toBool());
    REQUIRE(attached.metadata.value(QStringLiteral("reportDigestBasis")).toString() == QStringLiteral("file_bytes"));
    REQUIRE(attached.metadata.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.case-research-evidence.v1"));

    // Evidence is retrievable and no hypothesis/finding was fabricated automatically.
    const QVector<CaseEvidenceRecord> evidence = corpus.caseEvidence(ic.id, &err);
    REQUIRE(evidence.size() == 1);
    REQUIRE(evidence.first().id == attached.evidence.id);
    REQUIRE(evidence.first().metadata.value(QStringLiteral("researchKind")).toString() == QStringLiteral("supply_chain_eval"));
    REQUIRE(corpus.caseHypotheses(ic.id, &err).isEmpty());
    REQUIRE(corpus.caseFindings(ic.id, &err).isEmpty());

    // Duplicate attachment is refused rather than silently overwriting evidence.
    const ResearchCaseEvidenceResult duplicate = recordResearchReportInCase(
        corpus, ic.id, QStringLiteral("supply_chain_eval"), report, reportBytes);
    REQUIRE_FALSE(duplicate.ok);
    REQUIRE(duplicate.error.contains(QStringLiteral("already exists")));

    // File-based attachment works on a regular JSON file and rejects symlinks.
    const QString reportPath = temp.filePath(QStringLiteral("report.json"));
    REQUIRE(writeTempFile(reportPath, reportBytes));
    QJsonObject binaryReport{{QStringLiteral("schema"), QStringLiteral("firmwarescope.binary-exact-matches.v1")},
                             {QStringLiteral("ok"), true},
                             {QStringLiteral("targetArtifactSha256"), QStringLiteral("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")},
                             {QStringLiteral("targetFirmwareSha256"), QStringLiteral("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")},
                             {QStringLiteral("groupCount"), 1},
                             {QStringLiteral("limitation"), QStringLiteral("Exact matches duplicate supporting files, not behavior.")}};
    const QString binReportPath = temp.filePath(QStringLiteral("binary-exact.json"));
    REQUIRE(writeTempFile(binReportPath, QJsonDocument(binaryReport).toJson(QJsonDocument::Indented)));
    const ResearchCaseEvidenceResult fileAttached = recordResearchReportFileInCase(
        corpus, ic.id, QStringLiteral("binary_exact"), binReportPath, QStringLiteral("Exact binary evidence"));
    REQUIRE(fileAttached.ok);
    REQUIRE(fileAttached.evidence.sha256 == QStringLiteral("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    REQUIRE(fileAttached.metadata.value(QStringLiteral("linkedArtifactSha256")).toArray().size() == 1);
    REQUIRE(fileAttached.metadata.value(QStringLiteral("linkedFirmwareSha256")).toArray().size() == 1);
    REQUIRE(fileAttached.metadata.value(QStringLiteral("reportDigestBasis")).toString() == QStringLiteral("file_bytes"));

    const QString linkPath = temp.filePath(QStringLiteral("report-link.json"));
    REQUIRE(QFile::link(binReportPath, linkPath));
    const ResearchCaseEvidenceResult symlinkResult = recordResearchReportFileInCase(
        corpus, ic.id, QStringLiteral("binary_exact"), linkPath, QStringLiteral("Symlink"));
    REQUIRE_FALSE(symlinkResult.ok);
    REQUIRE(symlinkResult.error.contains(QStringLiteral("symlink"), Qt::CaseInsensitive));
    REQUIRE(corpus.caseEvidence(ic.id, &err).size() == 2);
}
