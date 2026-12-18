#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "comparison/Compare.h"
#include "comparison/SemanticCompare.h"
#include "core/Guid.h"
#include "firmware/FirmwareParser.h"
#include "firmware/StructureScanner.h"

#include "Fixtures.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <cstring>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QByteArray depexPush(const char *guid)
{
    const auto parsed = Guid::parse(guid);
    REQUIRE(parsed.has_value());
    const auto bytes = parsed->bytes();
    QByteArray out;
    out.append('\x02');
    out.append(reinterpret_cast<const char *>(bytes.data()), 16);
    out.append('\x08');
    return out;
}

QByteArray patchedPe(bool changeLibrary, bool changeTimestamp)
{
    QByteArray pe = makePe64();
    if (changeLibrary) {
        const qsizetype pos = pe.indexOf("KERNEL32.dll");
        REQUIRE(pos > 0);
        pe[pos + 7] = '3';
    }
    if (changeTimestamp) {
        // COFF TimeDateStamp at PE header (0x40 signature + 4 timestamp at offset 4).
        pe[0x44 + 4] = static_cast<char>(0x11);
        pe[0x44 + 5] = static_cast<char>(0x22);
    }
    return pe;
}

AcpiScanResult scanSingleTable(const QByteArray &table)
{
    auto source = std::make_shared<VectorByteSource>(table);
    return scanAcpiOwned(source);
}

AmlAnalysisResult syntheticAml(bool withExtraMethod)
{
    AmlAnalysisResult r;
    r.ok = true;
    r.backend = QStringLiteral("synthetic-test");
    r.usedExternal = true;
    auto add = [&](const QString &kind, const QString &name, bool power = false) {
        AmlObject o;
        o.kind = kind;
        o.name = name;
        o.simpleName = name.section(QLatin1Char('.'), -1);
        o.tableIndex = 0;
        o.tableSignature = QStringLiteral("DSDT");
        o.fromExternalTool = true;
        o.confidence = QStringLiteral("tool_interpretation");
        o.powerRelated = power;
        r.objects.push_back(std::move(o));
    };
    add(QStringLiteral("Device"), QStringLiteral("\\_SB.DEV0"));
    add(QStringLiteral("Method"), QStringLiteral("\\_SB.DEV0.M1"));
    if (withExtraMethod)
        add(QStringLiteral("Method"), QStringLiteral("\\_SB.DEV0.M2"));
    add(QStringLiteral("PowerResource"), QStringLiteral("\\_SB.PR00"), true);
    return r;
}

} // namespace

TEST_CASE("semantic comparison classifies structural, executable, depex, AMD and ACPI evidence", "[comparison][semantic]")
{
    const QByteArray depexOld = makeSection(0x13, depexPush("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"));
    const QByteArray depexNew = makeSection(0x13, depexPush("11111111-2222-3333-4444-555555555555"));
    const QByteArray peOld = patchedPe(false, false);
    const QByteArray peNew = patchedPe(true, true);
    const QByteArray fileAOld = makeFfsFile("AA000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                            makeUiSection("Semantic Driver") + makeSection(0x10, peOld) + depexOld);
    const QByteArray fileANew = makeFfsFile("AA000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                            makeUiSection("Semantic Driver") + makeSection(0x10, peNew) + depexNew);
    const QByteArray fileB = makeFfsFile("BB000000-1111-2222-3333-444444444444", 0x02, 0x00,
                                         makeUiSection("Unchanged Module") + makeSection(0x19, QByteArray("SAME PAYLOAD")));
    auto oldSource = std::make_shared<VectorByteSource>(makeFirmwareVolume({fileAOld, fileB}));
    auto newSource = std::make_shared<VectorByteSource>(makeFirmwareVolume({fileANew, fileB}));
    auto oldImage = parseFirmware(oldSource);
    auto newImage = parseFirmware(newSource);
    REQUIRE(oldImage != nullptr);
    REQUIRE(newImage != nullptr);
    const StructuralCompareResult structural = compareStructures(*oldImage, *newImage);
    REQUIRE(structural.ok);
    REQUIRE_FALSE(structural.entries.empty());

    // ACPI DSDT table payload changed and a method was added.
    const QByteArray amlOld = QByteArray::fromHex("10 05 5F 53 42 5F 00");
    const QByteArray amlNew = QByteArray::fromHex("10 06 5F 53 42 5F 01 00");
    const AcpiScanResult oldAcpi = scanSingleTable(makeAcpiTable("DSDT", 2, amlOld, true, "FSTEST", "DSDT0001"));
    const AcpiScanResult newAcpi = scanSingleTable(makeAcpiTable("DSDT", 2, amlNew, true, "FSTEST", "DSDT0001"));
    REQUIRE(oldAcpi.tables.size() == 1);
    REQUIRE(newAcpi.tables.size() == 1);
    const AmlAnalysisResult oldAml = syntheticAml(false);
    const AmlAnalysisResult newAml = syntheticAml(true);

    StructureScanResult oldStructs, newStructs;
    FirmwareStructure amdOld, amdNew;
    amdOld.key = QStringLiteral("amd@0x100");
    amdOld.kind = QStringLiteral("amd-psp-directory");
    amdOld.name = QStringLiteral("AMD PSP directory");
    amdOld.confidence = QStringLiteral("probable");
    amdOld.fields.push_back({QStringLiteral("Fletcher32"), QStringLiteral("passed")});
    amdOld.fields.push_back({QStringLiteral("DirHeader version"), QStringLiteral("1")});
    amdNew = amdOld;
    amdNew.fields.back().value = QStringLiteral("2");
    oldStructs.structures.push_back(amdOld);
    newStructs.structures.push_back(amdNew);

    SemanticComparisonInputs inputs;
    inputs.oldImage = oldImage.get();
    inputs.newImage = newImage.get();
    inputs.structural = &structural;
    inputs.oldAcpi = &oldAcpi;
    inputs.newAcpi = &newAcpi;
    inputs.oldAml = &oldAml;
    inputs.newAml = &newAml;
    inputs.oldStructures = &oldStructs;
    inputs.newStructures = &newStructs;

    const SemanticComparisonResult result = compareSemantic(inputs);
    INFO(result.summary.toStdString());
    REQUIRE(result.ok);
    REQUIRE(result.structuralEntriesClassified == static_cast<int>(structural.entries.size()));
    REQUIRE(result.unchangedKnown == static_cast<int>(structural.unchangedCount));
    REQUIRE(result.potentialFunctionalChanges >= 1);
    REQUIRE(result.executableImportExportChanges >= 1);
    REQUIRE(result.executableMetadataChanges >= 1);
    REQUIRE(result.depexChanges >= 1);
    REQUIRE(result.amdDirectoryChanges >= 1);
    REQUIRE(result.acpiTablesModified >= 1);
    REQUIRE(result.acpiMethodsAdded >= 1);
    REQUIRE_THAT(result.summary.toStdString(), ContainsSubstring("do not prove behavioral equivalence"));

    auto hasEntry = [&](const QString &layer, const QString &cls, const QString &nameNeedle = {}) {
        for (const SemanticComponentEntry &e : result.entries) {
            if (e.layer == layer && e.changeClass == cls && (nameNeedle.isEmpty() || e.name.contains(nameNeedle) || e.details.contains(nameNeedle)))
                return true;
        }
        return false;
    };
    REQUIRE(hasEntry(QStringLiteral("executable"), QStringLiteral("potential_functional_change"), QStringLiteral("KERNEL32.dll")));
    bool sawExeMeta = false;
    for (const SemanticComponentEntry &e : result.entries) {
        if (e.layer == QStringLiteral("executable") && e.details.contains(QStringLiteral("timestamp")))
            sawExeMeta = true;
    }
    REQUIRE(sawExeMeta);
    REQUIRE(hasEntry(QStringLiteral("dependency_expression"), QStringLiteral("potential_functional_change"), QStringLiteral("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")));
    REQUIRE(hasEntry(QStringLiteral("amd_directory"), QStringLiteral("structural_change"), QStringLiteral("DirHeader version")));
    REQUIRE(hasEntry(QStringLiteral("acpi_table"), QStringLiteral("potential_functional_change"), QStringLiteral("DSDT")));
    REQUIRE(hasEntry(QStringLiteral("acpi_object"), QStringLiteral("added"), QStringLiteral("M2")));

    bool sawTable = false;
    for (const AcpiTableComparison &t : result.acpiTables) {
        if (t.signature == QStringLiteral("DSDT")) {
            sawTable = true;
            REQUIRE(t.change == QStringLiteral("modified_header_and_payload"));
            REQUIRE(t.oldPayloadHash != t.newPayloadHash);
            REQUIRE(t.methodsAdded.contains(QStringLiteral("\\_SB.DEV0.M2")));
            REQUIRE(t.oldMethods.contains(QStringLiteral("\\_SB.DEV0.M1")));
            REQUIRE(t.oldDevices.contains(QStringLiteral("\\_SB.DEV0")));
        }
    }
    REQUIRE(sawTable);

    const QJsonObject json = semanticComparisonToJson(result);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.semantic-comparison.v1"));
    REQUIRE(json.value(QStringLiteral("ok")).toBool());
    REQUIRE(json.value(QStringLiteral("entries")).toArray().size() == result.entries.size());
    REQUIRE(json.value(QStringLiteral("counts")).toObject().value(QStringLiteral("potentialFunctionalChanges")).toInt() == result.potentialFunctionalChanges);
    REQUIRE_THAT(json.value(QStringLiteral("limits")).toString().toStdString(), ContainsSubstring("not vulnerability"));

    const QByteArray html = renderSemanticComparisonHtml(result, QStringLiteral("<old>"), QStringLiteral("new & label"));
    REQUIRE(html.contains("semantic firmware comparison"));
    REQUIRE(html.contains("&lt;old&gt;"));
    REQUIRE(html.contains("new &amp; label"));
    REQUIRE_FALSE(html.contains("<old>"));
    REQUIRE(html.contains("do not establish behavioral equivalence"));

    SemanticComparisonInputs tight = inputs;
    tight.maxEntries = 1;
    const SemanticComparisonResult bounded = compareSemantic(tight);
    REQUIRE(bounded.ok);
    REQUIRE(bounded.truncated);
    REQUIRE(bounded.entries.size() == 1);
    REQUIRE_FALSE(bounded.warnings.isEmpty());

    SemanticComparisonInputs missing;
    const SemanticComparisonResult bad = compareSemantic(missing);
    REQUIRE_FALSE(bad.ok);
    REQUIRE_FALSE(bad.error.isEmpty());
}
