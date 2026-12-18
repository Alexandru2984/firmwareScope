#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "comparison/ExecutableCompare.h"
#include "component/ComponentInventory.h"
#include "core/Guid.h"
#include "core/Hash.h"
#include "firmware/DependencyAnalysis.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedFirmware.h"
#include "graph/RelationshipGraph.h"
#include "reporting/InvestigationBundle.h"
#include "security/CryptoVerification.h"

#include "Fixtures.h"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QString forensicFixture(const QString &name)
{
    return QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/") + name;
}

QByteArray readForFixture(const QString &name)
{
    QFile f(forensicFixture(name));
    REQUIRE(f.open(QIODevice::ReadOnly));
    return f.readAll();
}

QByteArray guidBytesFor(const char *guid)
{
    const auto g = Guid::parse(guid);
    REQUIRE(g.has_value());
    const auto bytes = g->bytes();
    return QByteArray(reinterpret_cast<const char *>(bytes.data()), 16);
}

QByteArray depexPush(const char *guid)
{
    QByteArray out;
    out.append('\x02');
    out += guidBytesFor(guid);
    out.append('\x08');
    return out;
}

QByteArray depexPushGuid(const QString &guid)
{
    return depexPush(guid.toLatin1().constData());
}

Bytes bytesOf(const QByteArray &b)
{
    return Bytes(reinterpret_cast<const uint8_t *>(b.constData()), static_cast<size_t>(b.size()));
}

void writeJsonFile(const QString &path, const QJsonObject &o)
{
    REQUIRE(writeFile(path, QJsonDocument(o).toJson(QJsonDocument::Indented)));
}

} // namespace

TEST_CASE("executable comparison classifies PE/ELF metadata, relocation, imports and code changes", "[forensics][executable]")
{
    SECTION("identical and metadata-only differences")
    {
        const QByteArray pe = makePe64();
        ExecutableComparisonResult r = compareExecutablePayloads(
            Bytes(reinterpret_cast<const uint8_t *>(pe.constData()), static_cast<size_t>(pe.size())),
            Bytes(reinterpret_cast<const uint8_t *>(pe.constData()), static_cast<size_t>(pe.size())));
        REQUIRE(r.ok);
        REQUIRE(r.classification == ExecutableChangeClass::Identical);
        REQUIRE(r.identical);
        REQUIRE(r.oldExecutable.formatKey == QStringLiteral("pe32plus"));
        REQUIRE(r.oldExecutable.architecture == QStringLiteral("x86-64"));
        REQUIRE_FALSE(r.oldExecutable.sections.isEmpty());
        REQUIRE_FALSE(r.oldExecutable.importedSymbols.isEmpty());

        QByteArray changed = pe;
        changed[0x48] = static_cast<char>(changed[0x48] ^ 0x55); // COFF TimeDateStamp only
        r = compareExecutablePayloads(Bytes(reinterpret_cast<const uint8_t *>(pe.constData()), static_cast<size_t>(pe.size())),
                                      Bytes(reinterpret_cast<const uint8_t *>(changed.constData()), static_cast<size_t>(changed.size())));
        REQUIRE(r.ok);
        REQUIRE_FALSE(r.identical);
        REQUIRE(r.classification == ExecutableChangeClass::MetadataOnly);
        REQUIRE(r.metadataOnly);
        REQUIRE_FALSE(r.codeChanged);
    }
    SECTION("modified executable section")
    {
        const QByteArray oldPe = makePe64();
        QByteArray changed = oldPe;
        changed[0x200] = static_cast<char>(changed[0x200] ^ 0x10);
        ExecutableComparisonResult r = compareExecutablePayloads(bytesOf(oldPe), bytesOf(changed));
        REQUIRE(r.ok);
        REQUIRE(r.codeChanged);
        REQUIRE(r.classification == ExecutableChangeClass::SectionsModified);
        REQUIRE(r.modifiedSections == 1);
        REQUIRE(r.confidence == QStringLiteral("probable"));
        bool sawCode = false;
        for (const auto &d : r.details) {
            if (d.category == QStringLiteral("code_section") && d.name == QStringLiteral(".text")) {
                sawCode = true;
                REQUIRE(d.change == QStringLiteral("modified"));
            }
        }
        REQUIRE(sawCode);
        REQUIRE_THAT(r.summary.toStdString(), ContainsSubstring("not proof of malicious modification"));
    }
    SECTION("imports/exports linkage changed while code section stays identical")
    {
        const QByteArray oldPe = makePe64();
        QByteArray changed = oldPe;
        const qsizetype pos = changed.indexOf("KERNEL32.dll");
        REQUIRE(pos > 0);
        changed[pos + 6] = '4';
        ExecutableComparisonResult r = compareExecutablePayloads(bytesOf(oldPe), bytesOf(changed));
        REQUIRE(r.ok);
        REQUIRE_FALSE(r.codeChanged);
        REQUIRE(r.importsChanged);
        REQUIRE(r.classification == ExecutableChangeClass::ImportsExportsChanged);
    }
    SECTION("ELF relocation with unchanged sections")
    {
        QByteArray elf = makeElf64();
        QByteArray moved = elf;
        putU64(moved, 0x240 + 16, 0x402000); // .text section virtual address only
        ExecutableComparisonResult r = compareExecutablePayloads(bytesOf(elf), bytesOf(moved));
        REQUIRE(r.ok);
        REQUIRE(r.oldExecutable.formatKey == QStringLiteral("elf64"));
        REQUIRE(r.oldExecutable.architecture == QStringLiteral("x86-64"));
        REQUIRE_FALSE(r.codeChanged);
        REQUIRE(r.layoutChanged);
        REQUIRE(r.classification == ExecutableChangeClass::RelocatedUnchanged);
        REQUIRE(r.relocatedUnchanged);

        QByteArray code = elf;
        code[0x100] = static_cast<char>(code[0x100] ^ 0x77);
        r = compareExecutablePayloads(bytesOf(elf), bytesOf(code));
        REQUIRE(r.ok);
        REQUIRE(r.codeChanged);
        REQUIRE(r.classification == ExecutableChangeClass::SectionsModified);
    }
    SECTION("different formats and HTML escaping")
    {
        const QByteArray pe = makePe64();
        const QByteArray elf = makeElf64();
        ExecutableComparisonResult r = compareExecutablePayloads(bytesOf(pe), bytesOf(elf));
        REQUIRE(r.ok);
        REQUIRE(r.classification == ExecutableChangeClass::DifferentFormatOrArchitecture);

        const QByteArray html = renderExecutableComparisonHtml(r, QStringLiteral("<img src=x>"), QStringLiteral("new&name"));
        REQUIRE_FALSE(html.isEmpty());
        REQUIRE_FALSE(html.contains("<img src=x>"));
        REQUIRE(html.contains("&lt;img src=x&gt;"));
        REQUIRE(html.contains("different_format_or_architecture"));
        const QJsonObject json = executableComparisonToJson(r);
        REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.executable-comparison.v1"));
        REQUIRE(json.value(QStringLiteral("classification")).toString() == QStringLiteral("different_format_or_architecture"));
        REQUIRE_FALSE(json.value(QStringLiteral("limitation")).toString().isEmpty());
    }
}

TEST_CASE("embedded component provenance links, conflicts, SBOM properties and cross-version diffs", "[forensics][components]")
{
    EmbeddedAnalysisResult a;
    a.ok = true;
    a.summary = QStringLiteral("synthetic embedded analysis A");
    EmbeddedExecutable lib;
    lib.nodeIndex = 5;
    lib.path = QStringLiteral("lib/libcrypto.so.3");
    lib.format = QStringLiteral("ELF64");
    lib.arch = QStringLiteral("x86-64");
    lib.soname = QStringLiteral("libcrypto.so.3");
    lib.importedSymbols = {QStringLiteral("SSL_CTX_new"), QStringLiteral("OPENSSL_init_ssl")};
    lib.exportedSymbols = {QStringLiteral("OPENSSL_sk_new_null")};
    lib.sha256 = QString(64, QLatin1Char('c'));
    a.sharedLibraries.append(lib);
    a.packages.append({7, QStringLiteral("usr/lib/opkg/status"), QStringLiteral("opkg"), QStringLiteral("libopenssl"), QStringLiteral("3.0.1"), QStringLiteral("mips"), QStringLiteral("install user installed"), QStringLiteral("libc"), {QStringLiteral("Package: libopenssl")}});
    a.packages.append({7, QStringLiteral("usr/lib/opkg/status"), QStringLiteral("opkg"), QStringLiteral("openssl-util"), QStringLiteral("3.0.1"), QStringLiteral("mips"), QStringLiteral("install user installed"), {}, {}});
    // Consumer package containing "openssl" in its name must not pollute OpenSSL's version.
    a.packages.append({7, QStringLiteral("usr/lib/opkg/status"), QStringLiteral("opkg"), QStringLiteral("lighttpd-mod-openssl"), QStringLiteral("1.4.47-3"), QStringLiteral("mips"), QStringLiteral("install user installed"), {}, {}});
    a.packages.append({8, QStringLiteral("usr/lib/opkg/status"), QStringLiteral("opkg"), QStringLiteral("zlib"), QStringLiteral("1.2.11-2"), QStringLiteral("mips"), QStringLiteral("install user installed"), {}, {}});
    EmbeddedTextFinding cfg;
    cfg.nodeIndex = 9;
    cfg.path = QStringLiteral("etc/config");
    cfg.classification = QStringLiteral("config");
    cfg.evidenceLines = {QStringLiteral("Copyright 2026 Example Vendor"), QStringLiteral("plugin keyword OpenSSL")};
    a.configs.append(cfg);

    EmbeddedComponentOptions opts;
    ComponentInventoryResult inv = analyzeEmbeddedComponents(a, opts);
    REQUIRE(inv.ok);
    REQUIRE(inv.summary.contains(QStringLiteral("no vulnerability or license determination")));
    const ComponentFinding *openssl = nullptr;
    for (const ComponentFinding &c : inv.components) {
        if (c.id == QStringLiteral("openssl"))
            openssl = &c;
    }
    REQUIRE(openssl != nullptr);
    REQUIRE(openssl->identificationState == QStringLiteral("confirmed_present"));
    REQUIRE(openssl->confidence == QStringLiteral("confirmed"));
    REQUIRE(openssl->version == QStringLiteral("3.0.1"));
    REQUIRE(openssl->versionConfidence == QStringLiteral("confirmed"));
    REQUIRE_FALSE(openssl->conflictDetected);
    REQUIRE(openssl->conflicts.isEmpty());
    REQUIRE(openssl->source == QStringLiteral("builtin-reference"));
    bool sawElfImport = false, sawPackage = false, sawText = false;
    for (const ComponentEvidence &e : openssl->evidenceDetails) {
        REQUIRE_FALSE(e.evidenceId.isEmpty());
        REQUIRE(e.confidence != QString());
        if (e.kind == QStringLiteral("embedded_elf_import")) {
            sawElfImport = true;
            REQUIRE(e.nodeIndex == 5);
            REQUIRE(e.path == QStringLiteral("lib/libcrypto.so.3"));
        }
        if (e.kind == QStringLiteral("embedded_package")) {
            sawPackage = true;
            REQUIRE(e.nodeIndex == 7);
        }
        if (e.kind == QStringLiteral("embedded_config_text"))
            sawText = true;
    }
    REQUIRE(sawElfImport);
    REQUIRE(sawPackage);
    REQUIRE(openssl->evidenceIds.size() >= 2);
    REQUIRE(openssl->sourcePaths.contains(QStringLiteral("lib/libcrypto.so.3")));
    REQUIRE_FALSE(openssl->provenanceSummary.isEmpty());
    (void)sawText;

    // Unknown copyright notice is heuristic-only, never mapped to a component/version.
    bool sawUnknownNotice = false;
    for (const ComponentFinding &c : inv.components) {
        if (c.identificationState == QStringLiteral("unknown")) {
            sawUnknownNotice = true;
            REQUIRE(c.version.isEmpty());
            REQUIRE(c.confidence == QStringLiteral("heuristic"));
            REQUIRE_FALSE(c.observedLicenseNotices.isEmpty());
        }
    }
    REQUIRE(sawUnknownNotice);

    // JSON + validated SBOM exports carry evidence links and provenance properties.
    const QJsonObject invJson = componentInventoryToJson(inv, QStringLiteral("embedded.bin"), QString(64, QLatin1Char('d')));
    REQUIRE(invJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.component-inventory.v1"));
    bool sawJsonLink = false;
    for (const QJsonValue &v : invJson.value(QStringLiteral("components")).toArray()) {
        const QJsonObject c = v.toObject();
        if (c.value(QStringLiteral("id")).toString() == QStringLiteral("openssl")) {
            sawJsonLink = !c.value(QStringLiteral("evidenceIds")).toArray().isEmpty() &&
                          c.value(QStringLiteral("provenanceSummary")).toString().contains(QStringLiteral("evidence item"));
        }
    }
    REQUIRE(sawJsonLink);

    SbomOptions sbom;
    sbom.timestamp = QStringLiteral("2026-01-01T00:00:00Z");
    const QByteArray spdx = exportSpdxSbom(inv, QStringLiteral("embedded.bin"), QString(64, QLatin1Char('d')), sbom);
    QString err;
    REQUIRE(validateSpdxSbom(spdx, &err));
    REQUIRE_THAT(spdx.toStdString(), ContainsSubstring("evidenceIds="));
    REQUIRE_THAT(spdx.toStdString(), ContainsSubstring("embedded_package"));
    const QByteArray cdx = exportCycloneDxSbom(inv, QStringLiteral("embedded.bin"), QString(64, QLatin1Char('d')), sbom);
    REQUIRE(validateCycloneDxSbom(cdx, &err));
    bool sawCdxProps = false;
    for (const QJsonValue &v : QJsonDocument::fromJson(cdx).object().value(QStringLiteral("components")).toArray()) {
        const QJsonObject c = v.toObject();
        if (c.value(QStringLiteral("name")).toString() != QStringLiteral("OpenSSL"))
            continue;
        for (const QJsonValue &pv : c.value(QStringLiteral("properties")).toArray()) {
            const QJsonObject po = pv.toObject();
            if (po.value(QStringLiteral("name")).toString() == QStringLiteral("firmwarescope:evidenceIds") &&
                po.value(QStringLiteral("value")).toString().contains(QStringLiteral("embedded:")))
                sawCdxProps = true;
        }
    }
    REQUIRE(sawCdxProps);

    // Cross-version diff reports observed version change only.
    EmbeddedAnalysisResult b = a;
    b.packages[0].version = QStringLiteral("3.0.2");
    b.packages[1].version = QStringLiteral("3.0.2");
    ComponentInventoryResult invB = analyzeEmbeddedComponents(b, opts);
    REQUIRE(invB.ok);
    const ComponentInventoryDiff diff = compareComponentInventories(inv, invB);
    REQUIRE(diff.ok);
    REQUIRE(diff.versionChanged == 1);
    REQUIRE(diff.unchanged >= 1);
    REQUIRE(diff.summary.contains(QStringLiteral("do not assert vulnerability introduction")));
    bool sawDiff = false;
    for (const ComponentVersionDelta &d : diff.entries) {
        if (d.componentId == QStringLiteral("openssl")) {
            sawDiff = d.change == QStringLiteral("version_changed") && d.oldVersion == QStringLiteral("3.0.1") &&
                      d.newVersion == QStringLiteral("3.0.2");
        }
    }
    REQUIRE(sawDiff);
    const QJsonObject diffJson = componentInventoryDiffToJson(diff);
    REQUIRE(diffJson.value(QStringLiteral("versionChanged")).toInt() == 1);
    REQUIRE_FALSE(compareComponentInventories(inv, ComponentInventoryResult{}).ok);

    // Conflicting explicit manifest versions are surfaced, not resolved arbitrarily.
    EmbeddedAnalysisResult c = a;
    c.packages.append({7, QStringLiteral("var/lib/opkg/status"), QStringLiteral("opkg"), QStringLiteral("openssl"), QStringLiteral("1.1.1w"), QStringLiteral("mips"), QStringLiteral("install user installed"), {}, {}});
    ComponentInventoryResult conflictInv = analyzeEmbeddedComponents(c, opts);
    REQUIRE(conflictInv.ok);
    bool sawConflict = false;
    for (const ComponentFinding &f : conflictInv.components) {
        if (f.id == QStringLiteral("openssl")) {
            sawConflict = f.conflictDetected && f.version.isEmpty() && f.versionConfidence == QStringLiteral("conflicting") &&
                          !f.conflicts.isEmpty();
        }
    }
    REQUIRE(sawConflict);
    const ComponentInventoryDiff conflictDiff = compareComponentInventories(inv, conflictInv);
    REQUIRE(conflictDiff.ok);
    REQUIRE(conflictDiff.conflictCount >= 1);

    // User reference DB attribution and max evidence cap.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString userDb = temp.filePath(QStringLiteral("user.json"));
    QJsonObject acmeEntry;
    acmeEntry.insert(QStringLiteral("id"), QStringLiteral("acme"));
    acmeEntry.insert(QStringLiteral("name"), QStringLiteral("ACME Daemon"));
    acmeEntry.insert(QStringLiteral("vendor"), QStringLiteral("ACME Test"));
    acmeEntry.insert(QStringLiteral("patterns"), QJsonArray{QStringLiteral("ACME")});
    acmeEntry.insert(QStringLiteral("versionPatterns"), QJsonArray{QStringLiteral("ACME\\s+([0-9.]+)")});
    QJsonObject userRoot;
    userRoot.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.component-reference.v1"));
    userRoot.insert(QStringLiteral("entries"), QJsonArray{acmeEntry});
    writeJsonFile(userDb, userRoot);
    EmbeddedAnalysisResult u = a;
    u.packages.append({10, QStringLiteral("usr/lib/opkg/status"), QStringLiteral("opkg"), QStringLiteral("acme-daemon"), QStringLiteral("2.5.0"), QStringLiteral("mips"), QStringLiteral("install user installed"), {}, {}});
    EmbeddedComponentOptions uo;
    uo.userReferenceDbPath = userDb;
    uo.maxEvidencePerComponent = 3;
    ComponentInventoryResult uinv = analyzeEmbeddedComponents(u, uo);
    REQUIRE(uinv.ok);
    REQUIRE(uinv.loadedUserEntries == 1);
    const ComponentFinding *acme = nullptr;
    for (const ComponentFinding &f : uinv.components) {
        if (f.id == QStringLiteral("acme"))
            acme = &f;
        REQUIRE(f.evidenceDetails.size() <= 3);
    }
    REQUIRE(acme != nullptr);
    REQUIRE(acme->source == QStringLiteral("user-reference"));
    REQUIRE(acme->version == QStringLiteral("2.5.0"));
    REQUIRE(acme->identificationState == QStringLiteral("confirmed_present"));

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(analyzeEmbeddedComponents(a, opts, cancelled), Cancelled);
}

TEST_CASE("UEFI dependency reconstruction detects cycles and projects stage/graph evidence", "[forensics][dependencies]")
{
    const QString ga = QStringLiteral("AA100000-1111-2222-3333-444444444444");
    const QString gb = QStringLiteral("BB200000-1111-2222-3333-444444444444");
    const QString gc = QStringLiteral("CC300000-1111-2222-3333-444444444444");
    const QByteArray fileA = makeFfsFile("AA100000-1111-2222-3333-444444444444", 0x07, 0x00,
                                         makeUiSection("Alpha Driver") + makeSection(0x13, depexPushGuid(gb)));
    const QByteArray fileB = makeFfsFile("BB200000-1111-2222-3333-444444444444", 0x07, 0x00,
                                         makeUiSection("Beta Driver") + makeSection(0x13, depexPushGuid(ga)));
    const QByteArray fileC = makeFfsFile("CC300000-1111-2222-3333-444444444444", 0x06, 0x00,
                                         makeUiSection("Gamma PEIM") + makeSection(0x1B, depexPushGuid(ga)));
    auto source = std::make_shared<VectorByteSource>(makeFirmwareVolume({fileA, fileB, fileC}));
    auto image = parseFirmware(source);
    REQUIRE(image != nullptr);
    const FirmwareDependencyResult deps = analyzeFirmwareDependencies(*image);
    REQUIRE(deps.ok);
    REQUIRE(deps.moduleCount == 3);
    REQUIRE(deps.depexModuleCount == 3);
    REQUIRE(deps.validDepexCount == 3);
    REQUIRE(deps.completeDepexCount == 3);
    REQUIRE(deps.resolvedDependencyEdges == 3);
    REQUIRE(deps.unresolvedReferenceCount == 0);
    REQUIRE(deps.cycleCount == 1);
    REQUIRE(deps.cycles.front().moduleGuids.size() == 2);
    REQUIRE_FALSE(deps.summary.isEmpty());
    REQUIRE_THAT(deps.limitation.toStdString(), ContainsSubstring("never evaluated"));
    bool sawAlpha = false, sawBeta = false, sawGamma = false;
    for (const DependencyModule &m : deps.modules) {
        if (m.guid == ga) {
            sawAlpha = m.name.contains(QStringLiteral("Alpha Driver")) && m.resolvedDependencyGuids.contains(gb) &&
                       m.moduleRole == QStringLiteral("dxe") && m.hasDepex && m.depexValid && m.depexComplete;
            REQUIRE(m.depexExpressions.front().contains((QStringLiteral("PUSH ") + gb)));
        }
        if (m.guid == gb) {
            sawBeta = m.name.contains(QStringLiteral("Beta Driver")) && m.resolvedDependencyGuids.contains(ga);
        }
        if (m.guid == gc) {
            sawGamma = m.name.contains(QStringLiteral("Gamma PEIM")) && m.moduleRole == QStringLiteral("pei") &&
                       m.resolvedDependencyGuids.contains(ga) && m.fileTypeKey == QStringLiteral("peim");
        }
    }
    REQUIRE(sawAlpha);
    REQUIRE(sawBeta);
    REQUIRE(sawGamma);
    const QJsonObject json = dependencyAnalysisToJson(deps);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dependency-analysis.v1"));
    REQUIRE(json.value(QStringLiteral("cycleCount")).toInt() == 1);
    REQUIRE(json.value(QStringLiteral("stages")).toArray().size() == 6);

    // Malformed depex is reported invalid rather than executed or silently resolved.
    QByteArray malformedDepex;
    malformedDepex.append('\x03'); // AND with empty stack
    const QByteArray badFile = makeFfsFile("DD400000-1111-2222-3333-444444444444", 0x07, 0x00,
                                           makeUiSection("Broken") + makeSection(0x13, malformedDepex));
    auto badImage = parseFirmware(std::make_shared<VectorByteSource>(makeFirmwareVolume({badFile})));
    REQUIRE(badImage != nullptr);
    const FirmwareDependencyResult badDeps = analyzeFirmwareDependencies(*badImage);
    REQUIRE(badDeps.ok);
    REQUIRE(badDeps.depexModuleCount == 1);
    REQUIRE(badDeps.validDepexCount == 0);
    REQUIRE_FALSE(badDeps.modules.front().warnings.isEmpty());

    // Relationship graph projects modules, stage buckets and cycle candidates without evaluating depex.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString path = temp.filePath(QStringLiteral("deps.bin"));
    REQUIRE(writeFile(path, makeFirmwareVolume({fileA, fileB, fileC})));
    auto fileSource = FileByteSource::open(path);
    auto fileImage = parseFirmware(fileSource);
    REQUIRE(fileImage != nullptr);
    const FirmwareDependencyResult deps2 = analyzeFirmwareDependencies(*fileImage);
    RelationshipGraphInputs gi;
    gi.image = fileImage.get();
    gi.dependencies = &deps2;
    gi.imageSha256 = sha256Hex(*fileSource);
    const QVariantMap graph = buildRelationshipGraph(gi, {QStringLiteral("image:root")});
    bool sawGroup = false, sawModule = false, sawCycle = false, sawStage = false, sawDepEdge = false;
    for (const QVariant &v : graph.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap n = v.toMap();
        const QString kind = n.value(QStringLiteral("kind")).toString();
        if (kind == QStringLiteral("dependency-group"))
            sawGroup = true;
        if (kind == QStringLiteral("dependency-module"))
            sawModule = true;
        if (kind == QStringLiteral("dependency-cycle"))
            sawCycle = true;
        if (kind == QStringLiteral("boot-stage"))
            sawStage = true;
        if (n.contains(QStringLiteral("depexValid")))
            REQUIRE_FALSE(n.value(QStringLiteral("expandable")).toBool());
    }
    for (const QVariant &v : graph.value(QStringLiteral("edges")).toList()) {
        if (v.toMap().value(QStringLiteral("kind")).toString() == QStringLiteral("depex-dependency"))
            sawDepEdge = true;
    }
    REQUIRE(sawGroup);
    REQUIRE(sawModule);
    REQUIRE(sawCycle);
    REQUIRE(sawStage);
    REQUIRE(sawDepEdge);
}

TEST_CASE("investigation bundle serializes metadata only, inspects safely and refuses unsafe writes", "[forensics][bundle]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    // Embedded fixture pipeline.
    const QByteArray sfBytes = readForFixture(QStringLiteral("embedded/fixture.sqfs"));
    auto sfSource = std::make_shared<VectorByteSource>(sfBytes);
    const EmbeddedImageResult embedded = analyzeEmbeddedImage(sfSource);
    REQUIRE(embedded.ok);
    const EmbeddedAnalysisResult ea = analyzeEmbeddedLinux(embedded);
    REQUIRE(ea.ok);
    EmbeddedComponentOptions eco;
    const ComponentInventoryResult ec = analyzeEmbeddedComponents(ea, eco);
    REQUIRE(ec.ok);
    ComponentInventoryResult bundleComponents = ec;
    ComponentFinding syntheticComponent;
    syntheticComponent.id = QStringLiteral("synthetic");
    syntheticComponent.name = QStringLiteral("Synthetic Test Component");
    syntheticComponent.identificationState = QStringLiteral("probable_identification");
    syntheticComponent.confidence = QStringLiteral("probable");
    syntheticComponent.versionConfidence = QStringLiteral("unknown");
    syntheticComponent.source = QStringLiteral("user-reference");
    ComponentEvidence syntheticEvidence;
    syntheticEvidence.kind = QStringLiteral("embedded_elf_import");
    syntheticEvidence.detail = QStringLiteral("synthetic evidence link");
    syntheticEvidence.evidenceId = QStringLiteral("embedded:5:test");
    syntheticEvidence.nodeIndex = 5;
    syntheticEvidence.path = QStringLiteral("bin/sample");
    syntheticEvidence.confidence = QStringLiteral("probable");
    syntheticComponent.evidenceDetails.append(syntheticEvidence);
    syntheticComponent.evidenceIds.append(syntheticEvidence.evidenceId);
    syntheticComponent.sourcePaths.append(syntheticEvidence.path);
    syntheticComponent.evidence.append(syntheticEvidence.detail);
    bundleComponents.components.append(syntheticComponent);
    SecurityInventoryResult sec;
    sec.ok = true;
    sec.summary = QStringLiteral("synthetic security summary; 0 cryptographically verified");
    X509CertificateInfo xci;
    xci.parsed = true;
    xci.der = readForFixture(QStringLiteral("crypto/root.der"));
    xci.subject = QStringLiteral("CN=FirmwareScope Test Root");
    sec.certificates.append(xci);
    sec.certificateCount = 1;
    CryptoVerifyOptions vo;
    vo.trustAnchorPaths = {forensicFixture(QStringLiteral("crypto/root.pem"))};
    const CryptoImageVerificationResult crypto = verifyImageCertificates(sec, {}, vo);
    REQUIRE(crypto.ok);
    REQUIRE(crypto.verifiedTrustedCount == 1);

    Finding f;
    f.id = QStringLiteral("finding:0");
    f.category = QStringLiteral("test");
    f.severity = QStringLiteral("info");
    f.confidence = QStringLiteral("confirmed");
    f.title = QStringLiteral("Synthetic finding");
    f.description = QStringLiteral("Static observation only");
    f.evidence = QStringLiteral("no execution");
    f.offset = 0x10;
    f.length = 4;
    const std::vector<Finding> findings{f};

    InvestigationBundleInputs in;
    in.imageLabel = QStringLiteral("fixture.sqfs");
    in.imagePath = QStringLiteral("/nonexistent/private/path/fixture.sqfs");
    in.imageSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(sfBytes.constData()), static_cast<size_t>(sfBytes.size())));
    in.imageSize = static_cast<uint64_t>(sfBytes.size());
    in.formatKey = embedded.formatKey;
    in.formatLabel = embedded.formatLabel;
    in.timestamp = QStringLiteral("2026-01-01T00:00:00Z");
    in.embedded = &embedded;
    in.embeddedAnalysis = &ea;
    in.embeddedComponents = &bundleComponents;
    in.security = &sec;
    in.crypto = &crypto;
    in.findings = &findings;
    in.notes = {QStringLiteral("analyst note")};
    in.bookmarks = {QStringLiteral("bookmark:etc/config")};
    const QJsonObject bundle = buildInvestigationBundle(in);
    REQUIRE(bundle.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.investigation-bundle.v1"));
    REQUIRE(bundle.value(QStringLiteral("bundleFormatVersion")).toInt() == 1);
    REQUIRE(bundle.value(QStringLiteral("exportedAt")).toString() == QStringLiteral("2026-01-01T00:00:00Z"));
    const QJsonObject source = bundle.value(QStringLiteral("source")).toObject();
    REQUIRE(source.value(QStringLiteral("label")).toString() == QStringLiteral("fixture.sqfs"));
    REQUIRE(source.value(QStringLiteral("fileName")).toString() == QStringLiteral("fixture.sqfs"));
    REQUIRE_FALSE(source.contains(QStringLiteral("path")));
    REQUIRE_FALSE(QString::fromUtf8(serializeInvestigationBundle(bundle)).contains(QStringLiteral("/nonexistent/private/path")));
    REQUIRE(bundle.value(QStringLiteral("evidenceIndex")).toArray().size() >= 1);
    REQUIRE(bundle.contains(QStringLiteral("embeddedComponents")));
    REQUIRE(bundle.contains(QStringLiteral("embeddedAnalysis")));
    REQUIRE(bundle.contains(QStringLiteral("cryptographicVerification")));

    const QByteArray bytes = serializeInvestigationBundle(bundle);
    const QString out = temp.filePath(QStringLiteral("bundle.json"));
    QString err;
    REQUIRE(writeInvestigationBundleFile(out, bytes, false, &err));
    REQUIRE(err.isEmpty());
    REQUIRE(QFileInfo(out).size() == bytes.size());
    REQUIRE_FALSE(writeInvestigationBundleFile(out, bytes, false, &err));
    REQUIRE_THAT(err.toStdString(), ContainsSubstring("exists"));
    REQUIRE(writeInvestigationBundleFile(out, bytes, true, &err));

    const InvestigationBundleInspection insp = readInvestigationBundleFile(out);
    REQUIRE(insp.ok);
    REQUIRE(insp.schema == QStringLiteral("firmwarescope.investigation-bundle.v1"));
    REQUIRE(insp.sourceLabel == QStringLiteral("fixture.sqfs"));
    REQUIRE(insp.sourceSha256 == in.imageSha256);
    REQUIRE(insp.hasEmbedded);
    REQUIRE(insp.hasEmbeddedAnalysis);
    REQUIRE(insp.hasCryptoVerification);
    REQUIRE(insp.hasSecurity);
    REQUIRE(insp.componentCount >= 1);
    REQUIRE(insp.findingCount == 1);
    REQUIRE(insp.evidenceCount >= 1);
    REQUIRE_FALSE(insp.truncated);
    const QJsonObject ij = investigationBundleInspectionToJson(insp);
    REQUIRE(ij.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.investigation-bundle-inspection.v1"));
    REQUIRE(ij.value(QStringLiteral("ok")).toBool());

    // A symlink destination/file is rejected, and malformed/wrong-schema payloads fail safely.
    const QString linkPath = temp.filePath(QStringLiteral("link.json"));
    REQUIRE(::symlink(QFile::encodeName(out).constData(), QFile::encodeName(linkPath).constData()) == 0);
    const InvestigationBundleInspection linkInspection = readInvestigationBundleFile(linkPath);
    REQUIRE_FALSE(linkInspection.ok);
    REQUIRE_THAT(linkInspection.error.toStdString(), ContainsSubstring("symbolic link"));
    const QString linkDest = temp.filePath(QStringLiteral("write-link.json"));
    REQUIRE(::symlink(QFile::encodeName(out).constData(), QFile::encodeName(linkDest).constData()) == 0);
    REQUIRE_FALSE(writeInvestigationBundleFile(linkDest, bytes, true, &err));
    REQUIRE_FALSE(inspectInvestigationBundle(QByteArrayLiteral("not json"), &err).ok);
    QJsonObject badSchema = bundle;
    badSchema.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.other.v1"));
    REQUIRE_FALSE(inspectInvestigationBundle(QJsonDocument(badSchema).toJson(), &err).ok);
    QJsonObject badVersion = bundle;
    badVersion.insert(QStringLiteral("bundleFormatVersion"), 2);
    REQUIRE_FALSE(inspectInvestigationBundle(QJsonDocument(badVersion).toJson(), &err).ok);
    QJsonObject badSha = bundle;
    QJsonObject badSource = source;
    badSource.insert(QStringLiteral("sha256"), QStringLiteral("not-a-hash"));
    badSha.insert(QStringLiteral("source"), badSource);
    REQUIRE_FALSE(inspectInvestigationBundle(QJsonDocument(badSha).toJson(), &err).ok);
}

TEST_CASE("UEFI dependency bundle export includes module and cycle summary", "[forensics][bundle][dependencies]")
{
    const QString gb = QStringLiteral("BB200000-1111-2222-3333-444444444444");
    const QByteArray fileA = makeFfsFile("AA100000-1111-2222-3333-444444444444", 0x07, 0x00,
                                         makeUiSection("Alpha Driver") + makeSection(0x13, depexPushGuid(gb)));
    const QByteArray bytes = makeFirmwareVolume({fileA});
    auto source = std::make_shared<VectorByteSource>(bytes);
    auto image = parseFirmware(source);
    REQUIRE(image != nullptr);
    const FirmwareDependencyResult deps = analyzeFirmwareDependencies(*image);
    REQUIRE(deps.ok);
    InvestigationBundleInputs in;
    in.imageLabel = QStringLiteral("deps.bin");
    in.imageSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
    in.imageSize = static_cast<uint64_t>(bytes.size());
    in.firmware = image.get();
    in.dependencies = &deps;
    in.timestamp = QStringLiteral("2026-01-01T00:00:00Z");
    const QJsonObject bundle = buildInvestigationBundle(in);
    REQUIRE(bundle.contains(QStringLiteral("dependencyAnalysis")));
    const QJsonObject dep = bundle.value(QStringLiteral("dependencyAnalysis")).toObject();
    REQUIRE(dep.value(QStringLiteral("moduleCount")).toInt() == 1);
    REQUIRE(dep.value(QStringLiteral("unresolvedReferenceCount")).toInt() == 1);
    const InvestigationBundleInspection insp = inspectInvestigationBundle(serializeInvestigationBundle(bundle));
    REQUIRE(insp.ok);
    REQUIRE(insp.hasDependencies);
    REQUIRE(insp.hasSecurity == false);
}
