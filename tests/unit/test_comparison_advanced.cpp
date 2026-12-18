#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "comparison/Compare.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "reporting/Reporting.h"

#include "Fixtures.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QByteArray revisionImage(const char *guid, const QString &name, const QByteArray &extra)
{
    const QByteArray file = makeFfsFile(guid, 0x07, 0x00,
                                        makeUiSection(name) + makeSection(0x19, QByteArray("COMMON-BASE-TOKEN") + extra) + makeSection(0x10, makePe64()));
    return makeFirmwareVolume({file});
}

GhidraAnalysisResult fakeAnalysis(const QString &oldName, const QString &newDecompiled)
{
    GhidraAnalysisResult r;
    r.ok = true;
    r.payloadSha256 = QString(64, QLatin1Char('a'));
    r.ghidraVersion = QStringLiteral("10.4.2-FAKE");
    GhidraFunction fn;
    fn.name = oldName;
    fn.entry = 0x180001000;
    fn.fileOffset = 0x200;
    fn.signature = QStringLiteral("int %1(void)").arg(oldName);
    fn.decompiled = newDecompiled;
    fn.decompilationAvailable = true;
    fn.bodySize = 32;
    GhidraInstruction a;
    a.address = 0x180001000;
    a.mnemonic = QStringLiteral("SUB");
    a.operands = QStringLiteral("rsp,0x28");
    GhidraInstruction b;
    b.address = 0x180001004;
    b.mnemonic = QStringLiteral("RET");
    b.operands = QString();
    fn.instructions.push_back(a);
    fn.instructions.push_back(b);
    r.functions.push_back(fn);
    return r;
}

} // namespace

TEST_CASE("string comparison reports exact bounded set deltas", "[comparison][strings]")
{
    StringScanResult a;
    StringScanResult b;
    for (const char *s : {"ALPHA", "BETA", "SHARED", "SHARED"})
        a.strings.push_back({0x100, 5, QStringLiteral("ASCII"), QString::fromLatin1(s)});
    for (const char *s : {"SHARED", "GAMMA", "DELTA"})
        b.strings.push_back({0x200, 5, QStringLiteral("ASCII"), QString::fromLatin1(s)});
    const StringDiff d = compareExtractedStrings(a, b);
    REQUIRE(d.uniqueA == 3);
    REQUIRE(d.uniqueB == 3);
    REQUIRE(d.commonUnique == 1);
    REQUIRE(d.onlyA == 2);
    REQUIRE(d.onlyB == 2);
    REQUIRE(d.onlyASamples.size() == 2);
    REQUIRE(d.onlyASamples[0] == QStringLiteral("ALPHA"));
    REQUIRE(d.onlyASamples[1] == QStringLiteral("BETA"));
    REQUIRE(d.onlyBSamples[0] == QStringLiteral("GAMMA"));
    REQUIRE_FALSE(d.truncated);
}

TEST_CASE("revision comparison integrates structure, strings and imported functions deterministically", "[comparison][revision]")
{
    const QByteArray oldBytes = revisionImage("A1000000-1111-2222-3333-444444444444", "Revision Driver", QByteArray("-OLD-TOKEN-ONLY"));
    const QByteArray newBytes = revisionImage("A1000000-1111-2222-3333-444444444444", "Revision Driver", QByteArray("-NEW-TOKEN-ONLY!!"));
    auto srcA = std::make_shared<VectorByteSource>(oldBytes, "rev-a");
    auto srcB = std::make_shared<VectorByteSource>(newBytes, "rev-b");
    auto imgA = parseFirmware(srcA);
    auto imgB = parseFirmware(srcB);
    const StringScanResult strA = extractStrings(*srcA);
    const StringScanResult strB = extractStrings(*srcB);
    const GhidraAnalysisResult fnA = fakeAnalysis(QStringLiteral("DriverInit"), QStringLiteral("int DriverInit(void) { return 1; }"));
    GhidraAnalysisResult fnB = fakeAnalysis(QStringLiteral("DriverInit"), QStringLiteral("int DriverInit(void) { return 2; }"));
    GhidraFunction onlyNew;
    onlyNew.name = QStringLiteral("NewHelper");
    onlyNew.entry = 0x180001040;
    onlyNew.fileOffset = 0x240;
    onlyNew.signature = QStringLiteral("void NewHelper(void)");
    onlyNew.bodySize = 16;
    fnB.functions.push_back(onlyNew);

    RevisionComparisonInput input;
    input.oldImage = imgA.get();
    input.newImage = imgB.get();
    input.oldStrings = &strA;
    input.newStrings = &strB;
    input.oldGhidra = &fnA;
    input.newGhidra = &fnB;
    input.oldLabel = QStringLiteral("v1");
    input.newLabel = QStringLiteral("v2");
    const RevisionComparisonResult r = compareRevisions(input);
    REQUIRE(r.ok);
    REQUIRE(r.structural.ok);
    REQUIRE(r.structural.contentChanged >= 1);
    REQUIRE(r.stringsCompared);
    REQUIRE(r.strings.onlyA >= 1);
    REQUIRE(r.strings.onlyB >= 1);
    REQUIRE(r.functionsCompared);
    REQUIRE(r.functions.symbolMatches == 1);
    REQUIRE(r.functions.onlyNew == 1);
    REQUIRE(r.functions.onlyOld == 0);
    REQUIRE(r.functions.entries.size() == 2);
    REQUIRE(r.evidenceSummary.contains(QStringLiteral("Observed")));
    REQUIRE(r.evidenceSummary.contains(QStringLiteral("heuristic"), Qt::CaseInsensitive));
    REQUIRE(r.evidenceSummary.contains(QStringLiteral("semantic equivalence")));
    REQUIRE(r.methodology == QStringLiteral("firmwarescope.comparison.methodology.v3"));

    // Without one analysis side, function comparison is skipped with a warning, not guessed.
    RevisionComparisonInput partial = input;
    partial.newGhidra = nullptr;
    const RevisionComparisonResult partialResult = compareRevisions(partial);
    REQUIRE(partialResult.ok);
    REQUIRE_FALSE(partialResult.functionsCompared);
    REQUIRE_FALSE(partialResult.warnings.isEmpty());

    // Deterministic JSON report.
    QString err;
    const QByteArray json1 = renderRevisionComparisonExport(r, ReportFormat::Json, "v1.bin", "v2.bin",
                                                            QString(64, QLatin1Char('1')), QString(64, QLatin1Char('2')), &err);
    INFO(err.toStdString());
    REQUIRE(err.isEmpty());
    REQUIRE_FALSE(json1.isEmpty());
    const QByteArray json2 = renderRevisionComparisonExport(r, ReportFormat::Json, "v1.bin", "v2.bin",
                                                            QString(64, QLatin1Char('1')), QString(64, QLatin1Char('2')), &err);
    REQUIRE(json1 == json2);
    REQUIRE_FALSE(json1.contains("timestamp"));
    const QJsonObject root = QJsonDocument::fromJson(json1).object();
    REQUIRE(root.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.comparison-report.v2"));
    REQUIRE(root.value(QStringLiteral("methodologyVersion")).toString() == r.methodology);
    REQUIRE(root.value(QStringLiteral("evidenceSummary")).toString() == r.evidenceSummary);
    REQUIRE(root.value(QStringLiteral("strings")).toObject().value(QStringLiteral("onlyA")).toDouble() >= 1.0);
    REQUIRE(root.value(QStringLiteral("functions")).toObject().value(QStringLiteral("symbolMatches")).toInt() == 1);
    REQUIRE(root.value(QStringLiteral("structural")).toObject().value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.structural-comparison.v1"));
    REQUIRE(root.value(QStringLiteral("limitations")).toArray().size() >= 3);

    // Deterministic self-contained HTML report escapes evidence text.
    const QByteArray html = renderRevisionComparisonExport(r, ReportFormat::Html, "v1.bin", "v2.bin",
                                                           QString(64, QLatin1Char('1')), QString(64, QLatin1Char('2')), &err);
    REQUIRE(err.isEmpty());
    REQUIRE(html.contains("<!DOCTYPE html>"));
    REQUIRE(html.contains("DriverInit"));
    REQUIRE(html.contains("heuristic"));
    REQUIRE(html.contains("firmwarescope.comparison.methodology.v3"));
    REQUIRE_FALSE(renderRevisionComparisonExport(r, ReportFormat::Csv, "v1", "v2", QString(), QString(), &err).size() > 0);
    REQUIRE(err.contains(QStringLiteral("JSON and HTML")));

    // Compile-time consistency: structural export remains available for legacy callers.
    REQUIRE(renderComparisonExport(r.structural, ReportFormat::Json, "v1", "v2", QString(64, '1'), QString(64, '2'), &err).contains("structural-comparison.v1"));
}
