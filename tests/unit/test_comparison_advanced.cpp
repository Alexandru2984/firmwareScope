#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "comparison/Compare.h"
#include "comparison/UpdateSummary.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "reporting/Reporting.h"

#include "Fixtures.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <memory>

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

namespace {

void putLe32(QByteArray &out, qsizetype offset, quint32 value)
{
    for (int i = 0; i < 4; ++i)
        out[offset + i] = static_cast<char>((value >> (8 * i)) & 0xFF);
}

quint32 getLe32(const QByteArray &in, qsizetype offset)
{
    return loadU32(reinterpret_cast<const uint8_t *>(in.constData()) + offset, Endian::Little);
}

QByteArray intelMicrocode(quint32 revision, quint32 date)
{
    QByteArray update(1024, '\0');
    putLe32(update, 0, 1);
    putLe32(update, 4, revision);
    putLe32(update, 8, date);
    putLe32(update, 12, 0x000906EA);
    putLe32(update, 20, 1);
    putLe32(update, 24, 0x22);
    putLe32(update, 28, 1024 - 48);
    putLe32(update, 32, 1024);
    quint32 sum = 0;
    for (qsizetype i = 0; i < update.size(); i += 4)
        sum += getLe32(update, i);
    putLe32(update, 16, 0u - sum);
    return update;
}

// Descriptor with sixteen region slots; `hostAccess` is the FLMSTR1 register.
QByteArray flashDescriptor(quint32 hostAccess)
{
    QByteArray d(4096, '\xff');
    putLe32(d, 0x10, 0x0FF0A55A);
    putLe32(d, 0x14, 0x00040003);
    putLe32(d, 0x18, 0x02100208);
    putLe32(d, 0x1C, 0x00000000);
    putLe32(d, 0x40, 0x00000000);
    putLe32(d, 0x80, hostAccess);
    return d;
}

QByteArray peWithNx(bool nx)
{
    QByteArray pe = makePe64();
    const qsizetype offset = getLe32(pe, 0x3C) + 24 + 70; // DllCharacteristics
    pe[offset] = '\0';
    pe[offset + 1] = static_cast<char>(nx ? 0x01 : 0x00);
    return pe;
}

QByteArray versionSection(const QString &version)
{
    QByteArray payload("\x01\x00", 2);
    for (const QChar c : version)
        payload.append(static_cast<char>(c.unicode())).append('\0');
    return makeSection(0x14, payload.append(2, '\0'));
}

// FMP capsule with a single payload item; the payload starts at offset 92.
QByteArray fmpCapsule(const QByteArray &payload)
{
    const auto guid = [](const char *text) {
        const Guid g = *Guid::parse(text);
        return QByteArray(reinterpret_cast<const char *>(g.bytes().data()), 16);
    };
    QByteArray c = guid("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A") + QByteArray(28, '\0');
    putLe32(c, 16, 28);
    putLe32(c, 20, 0x00010000);
    putLe32(c, 24, static_cast<quint32>(92 + payload.size()));
    putLe32(c, 28, 1); // FMP header version
    c[34] = 1; // payload item count
    putLe32(c, 36, 16); // offset of the item from the FMP header
    QByteArray item(48, '\0');
    putLe32(item, 0, 3);
    item.replace(4, 16, guid("11111111-2222-3333-4444-555555555555"));
    item[20] = 1;
    putLe32(item, 24, static_cast<quint32>(payload.size()));
    return c + item + payload;
}

std::unique_ptr<FirmwareImage> parsed(const QByteArray &bytes)
{
    return parseFirmware(std::make_shared<VectorByteSource>(bytes));
}

const UpdateModuleChange *moduleChange(const UpdateSummary &s, const QString &name)
{
    const auto it = std::find_if(s.modules.cbegin(), s.modules.cend(), [&](const UpdateModuleChange &m) { return m.name == name; });
    return it == s.modules.cend() ? nullptr : &*it;
}

} // namespace

TEST_CASE("update summary reports modules, versions, microcode and lost protections", "[compare][update]")
{
    const auto driver = [](const QString &version, bool nx) {
        return makeSection(0x10, peWithNx(nx)) + makeUiSection("Setup") + versionSection(version);
    };
    const QByteArray same = makeUiSection("Untouched") + makeSection(0x19, QByteArray("SAME"));
    const auto kept = makeFfsFile("A2000000-1111-2222-3333-444444444444", 0x07, 0x00, same);
    // The new image stores the same sections compressed and in another place.
    const auto recompressed = makeFfsFile("A2000000-1111-2222-3333-444444444444", 0x07, 0x00, makeLzmaGuidSection(same));
    const auto removed = makeFfsFile("A3000000-1111-2222-3333-444444444444", 0x07, 0x00, makeUiSection("Old Driver"));
    const auto added = makeFfsFile("A4000000-1111-2222-3333-444444444444", 0x07, 0x00, makeUiSection("New <b>Driver\u001b"));
    const auto ucode = [](quint32 revision, quint32 date) {
        return makeFfsFile("A5000000-1111-2222-3333-444444444444", 0x01, 0x00, intelMicrocode(revision, date));
    };
    const char *setup = "A1000000-1111-2222-3333-444444444444";
    const QByteArray oldBytes = flashDescriptor(0x00A00F00) +
                                makeFirmwareVolume({makeFfsFile(setup, 0x07, 0x00, driver("1.0", true)), kept, removed});
    const QByteArray newBytes = flashDescriptor(0x00B00F00) +
                                makeFirmwareVolume({recompressed, makeFfsFile(setup, 0x07, 0x00, driver("1.1", false)), added});

    // Compressed volumes are scanned for microcode as well, and copies of a module are reported once.
    const auto withMicrocode = [&](const QByteArray &image, quint32 revision, quint32 date) {
        const QByteArray inner = makeFirmwareVolume({ucode(revision, date)});
        return image + makeFirmwareVolume({makeFfsFile("A6000000-1111-2222-3333-444444444444", 0x0B, 0x00, makeLzmaGuidSection(makeSection(0x17, inner)))});
    };
    const auto oldImage = parsed(withMicrocode(oldBytes, 0xF0, 0x11122021));
    const auto newImage = parsed(withMicrocode(newBytes, 0xDE, 0x05252020));
    const UpdateSummary s = summarizeUpdate(*oldImage, *newImage);
    REQUIRE(s.ok);
    REQUIRE_FALSE(s.truncated);
    REQUIRE(s.unchangedModules == 1);
    REQUIRE(s.moduleCount("added") == 1);
    REQUIRE(s.moduleCount("removed") == 1);
    REQUIRE(s.moduleCount("changed") == 2);

    const UpdateModuleChange *changed = moduleChange(s, "Setup");
    REQUIRE(changed != nullptr);
    REQUIRE(changed->oldVersion == "1.0");
    REQUIRE(changed->newVersion == "1.1");
    REQUIRE(changed->copies == 1);
    const UpdateSummary doubled = summarizeUpdate(*parsed(oldBytes + oldBytes.mid(4096)), *parsed(newBytes + newBytes.mid(4096)));
    REQUIRE(moduleChange(doubled, "Setup")->copies == 2);
    REQUIRE(doubled.moduleCount("changed") == 1);
    REQUIRE(doubled.unchangedModules == 1);
    REQUIRE(doubled.protectionCount("lost") == 2);
    REQUIRE(moduleChange(s, "Old Driver")->change == "removed");

    REQUIRE(s.microcode.size() == 1);
    REQUIRE(s.microcode.front().change == "older");
    REQUIRE(s.microcode.front().processorSignature == 0x000906EA);
    REQUIRE(s.microcode.front().oldRevision == 0xF0);
    REQUIRE(s.microcode.front().newRevision == 0xDE);
    REQUIRE(s.microcode.front().oldDate == "2021-11-12");

    REQUIRE(s.protectionCount("lost") == 3);
    REQUIRE(s.protectionCount("gained") == 0);
    QStringList kinds;
    for (const UpdateProtectionChange &p : s.protections)
        kinds << p.kind;
    kinds.sort();
    REQUIRE(kinds == QStringList{"descriptor-write", "microcode", "nx-compatible"});

    // The other direction gains what this one loses.
    const UpdateSummary back = summarizeUpdate(*newImage, *oldImage);
    REQUIRE(back.protectionCount("lost") == 0);
    REQUIRE(back.protectionCount("gained") == 2);
    REQUIRE(back.microcode.front().change == "newer");

    // A flash image stored at an odd capsule offset keeps its microcode at that alignment.
    const auto shifted = [&](const QByteArray &image, quint32 revision) {
        return parsed(fmpCapsule(QByteArray(3, '\xff') + image.mid(4096) + intelMicrocode(revision, 0x11122021)));
    };
    const UpdateSummary odd = summarizeUpdate(*shifted(oldBytes, 1), *shifted(newBytes, 2));
    REQUIRE(odd.ok);
    REQUIRE(odd.microcode.size() == 1);
    REQUIRE(odd.microcode.front().change == "newer");

    // Dropped microcode alone is not a lost protection.
    const UpdateSummary dropped = summarizeUpdate(*shifted(oldBytes, 1), *parsed(oldBytes));
    REQUIRE(dropped.microcode.front().change == "removed");
    REQUIRE(dropped.protections.isEmpty());

    const UpdateSummary none = summarizeUpdate(*oldImage, *oldImage);
    REQUIRE(none.ok);
    REQUIRE(none.modules.isEmpty());
    REQUIRE(none.protections.isEmpty());
    REQUIRE(none.microcode.isEmpty());

    QString error;
    const QString text = QString::fromUtf8(renderUpdateSummary(s, ReportFormat::Text, "old.rom", "new.rom", "aa", "bb", &error));
    REQUIRE(error.isEmpty());
    REQUIRE(text.contains("Setup"));
    REQUIRE(text.contains("1.0 -> 1.1"));
    REQUIRE_FALSE(text.contains(QChar(0x1b)));
    const QString html = QString::fromUtf8(renderUpdateSummary(s, ReportFormat::Html, "old.rom", "new.rom", "aa", "bb", &error));
    REQUIRE(html.contains("New &lt;b&gt;Driver"));
    REQUIRE_FALSE(html.contains("New <b>Driver"));
    const QJsonObject json = QJsonDocument::fromJson(renderUpdateSummary(s, ReportFormat::Json, "old.rom", "new.rom", "aa", "bb", &error)).object();
    REQUIRE(json.value("modules").toArray().size() == 4);
    REQUIRE(json.value("new").toObject().value("sha256").toString() == "bb");
    REQUIRE(renderUpdateSummary(s, ReportFormat::Csv, "old.rom", "new.rom", "aa", "bb", &error).isEmpty());
    REQUIRE_FALSE(error.isEmpty());
}

TEST_CASE("update summary needs modules on both sides and sees bytes after the last section", "[compare][update]")
{
    const auto image = [](const QByteArray &payload) {
        return parsed(makeFirmwareVolume({makeFfsFile("A7000000-1111-2222-3333-444444444444", 0x07, 0x00, payload)}));
    };
    const QByteArray sections = makeUiSection("Tail") + makeSection(0x19, QByteArray("BODY"));
    REQUIRE(summarizeUpdate(*image(sections + QByteArray(16, '\x01')), *image(sections + QByteArray(16, '\x02'))).moduleCount("changed") == 1);

    const UpdateSummary s = summarizeUpdate(*image(sections), *parsed(QByteArray(4096, 'x')));
    REQUIRE_FALSE(s.ok);
    REQUIRE_FALSE(s.error.isEmpty());
}
