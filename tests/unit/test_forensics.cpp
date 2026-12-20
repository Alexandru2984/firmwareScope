#include <catch2/catch_test_macros.hpp>

#include "core/Cancellation.h"
#include "forensics/CaseWorkflow.h"
#include "forensics/ChangeImpact.h"
#include "forensics/EvidenceIntegrity.h"
#include "forensics/InteropExchange.h"
#include "forensics/PlatformForensics.h"
#include "lab/LabCampaign.h"
#include "lab/LabCommon.h"
#include "lab/LabEvidence.h"
#include "lab/LabVirtualMachine.h"
#include "research/CorpusIndex.h"
#include "research/ResearchGraph.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QTemporaryDir>

using namespace fs;

namespace {

QString fixtureDir()
{
    return QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/interop/");
}

QString hex64(const QChar c)
{
    return QString(64, c);
}

QByteArray readFixture(const QString &name)
{
    QByteArray bytes;
    QString err;
    const bool ok = labReadRegularFile(fixtureDir() + name, 16 * 1024 * 1024, bytes, &err);
    REQUIRE(ok);
    return bytes;
}

QString sha(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

LabExperimentProfile fakeProfile()
{
    LabExperimentProfile p;
    p.id = QStringLiteral("profile-test");
    p.name = QStringLiteral("Synthetic campaign profile");
    p.firmwareCodePath = QStringLiteral("/nonexistent/synthetic-code.fd");
    p.firmwareVarsPath = QStringLiteral("/nonexistent/synthetic-vars.fd");
    p.firmwareCodeSha256 = hex64(QLatin1Char('a'));
    p.firmwareVarsSha256 = hex64(QLatin1Char('b'));
    p.firmwareTrustClass = QStringLiteral("trusted_system_ovmf");
    p.applicationPath = QStringLiteral("/nonexistent/synthetic-app.efi");
    p.applicationSha256 = hex64(QLatin1Char('c'));
    p.applicationId = QStringLiteral("lab-observer-reference");
    return p;
}

LabCampaignManifest syntheticManifest(const QString &id = QStringLiteral("camp-1"))
{
    LabCampaignManifest m;
    m.id = id;
    m.name = QStringLiteral("Synthetic campaign");
    m.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    m.baseProfile = fakeProfile();
    LabCampaignVariant v1;
    v1.label = QStringLiteral("reference");
    v1.appVariant = QStringLiteral("reference");
    v1.repeats = 2;
    v1.timeoutMs = 5000;
    LabCampaignVariant v2;
    v2.label = QStringLiteral("instrumented");
    v2.appVariant = QStringLiteral("instrumented");
    v2.timeoutMs = 5000;
    m.variants = {v1, v2};
    m.maxConcurrency = 1;
    m.memoryBudgetMiB = 1024;
    m.timeoutBudgetMs = 60000;
    m.diskBudgetBytes = 128LL * 1024 * 1024;
    return m;
}

InvestigationCaseRecord makeCase(const QString &id, const QString &title, const QJsonObject &meta = {})
{
    InvestigationCaseRecord c;
    c.id = id;
    c.title = title;
    c.description = QStringLiteral("Synthetic forensic case description (untrusted analyst text).");
    c.status = QStringLiteral("active");
    c.createdAt = QStringLiteral("2026-12-19T00:00:01.000Z");
    c.modifiedAt = c.createdAt;
    c.metadata = meta;
    return c;
}

CaseEvidenceRecord makeEvidence(const QString &id, const QString &caseId, const QString &domain, const QString &shaValue,
                                const QString &title = QStringLiteral("Evidence"))
{
    CaseEvidenceRecord e;
    e.id = id;
    e.caseId = caseId;
    e.kind = QStringLiteral("firmware_artifact");
    e.domain = domain;
    e.title = title;
    e.sha256 = shaValue;
    e.sourceRef = shaValue.isEmpty() ? QStringLiteral("external:recorded-only") : QStringLiteral("observation:") + shaValue;
    e.availability = QStringLiteral("available");
    e.createdAt = QStringLiteral("2026-12-19T00:00:02.000Z");
    return e;
}

} // namespace

TEST_CASE("exchange fixtures validate, negotiate capabilities and reject invalid documents", "[forensics][interop]")
{
    const QStringList valid = {QStringLiteral("firmware_identity.json"), QStringLiteral("hardware_observation.json"),
                               QStringLiteral("telemetry_window.json"), QStringLiteral("benchmark_metadata.json"),
                               QStringLiteral("incident_summary.json"), QStringLiteral("firmware_revision_observations.json"),
                               QStringLiteral("virtual_laboratory_observation.json"), QStringLiteral("evidence_references.json")};
    QStringList types;
    for (const QString &name : valid) {
        const ExchangeDocument doc = parseExchangeDocument(readFixture(name));
        INFO(name.toStdString());
        REQUIRE(doc.ok);
        REQUIRE(doc.error.isEmpty());
        REQUIRE(doc.contractMajor == 1);
        REQUIRE(doc.contractMinor == 0);
        REQUIRE(doc.negotiation.compatible);
        REQUIRE(doc.capabilities.value(QStringLiteral("required")).toArray().contains(QStringLiteral("exchange.core")));
        REQUIRE(doc.negotiation.unsupportedOptional.contains(QStringLiteral("future.additive.example")));
        REQUIRE(!doc.canonicalSha256.isEmpty());
        types.append(doc.documentType);
    }
    REQUIRE(types.contains(QStringLiteral("platform_inventory")));
    REQUIRE(types.contains(QStringLiteral("telemetry_window")));
    REQUIRE(types.contains(QStringLiteral("incident_summary")));
    REQUIRE(types.contains(QStringLiteral("virtual_laboratory_observation")));

    // Legacy 0.8.0 export is converted without executing or modifying it.
    const ExchangeDocument legacy = parseExchangeDocument(readFixture(QStringLiteral("legacy_virtual_observation.json")));
    REQUIRE(legacy.ok);
    REQUIRE(legacy.fromLegacySchema);
    REQUIRE(legacy.documentType == QStringLiteral("virtual_laboratory_observation"));
    REQUIRE(legacy.observationDomain == QStringLiteral("virtual_runtime_observation"));
    REQUIRE(legacy.payload.value(QStringLiteral("experimentId")).toString() == QStringLiteral("exp-legacy-synthetic"));

    // Invalid fixtures produce structured diagnostics and no partial success.
    for (const auto &pair : QVector<QPair<QString, QString>>{
             {QStringLiteral("invalid_major_version.json"), QStringLiteral("unsupported_major_version")},
             {QStringLiteral("invalid_bad_timestamp.json"), QStringLiteral("invalid_timestamp")},
             {QStringLiteral("invalid_broken_reference.json"), QStringLiteral("broken_reference")},
             {QStringLiteral("invalid_domain_mismatch.json"), QStringLiteral("domain_mismatch")},
             {QStringLiteral("invalid_unknown_required_feature.json"), QStringLiteral("unsupported_feature")},
             {QStringLiteral("invalid_duplicate_ids.json"), QStringLiteral("duplicate_identifier")}}) {
        const ExchangeDocument doc = parseExchangeDocument(readFixture(pair.first));
        INFO(pair.first.toStdString());
        REQUIRE_FALSE(doc.ok);
        bool found = false;
        for (const ExchangeDiagnostic &d : doc.diagnostics)
            if (d.code == pair.second && d.severity == QStringLiteral("error"))
                found = true;
        REQUIRE(found);
    }

    // Hostile/bounded input checks.
    REQUIRE_FALSE(parseExchangeDocument({}).ok);
    REQUIRE_FALSE(parseExchangeDocument(QByteArrayLiteral("{not json")).ok);
    QByteArray invalidUtf8 = "{\"schema\":\"x\",\"a\":\"";
    invalidUtf8.append(char(0xff));
    invalidUtf8.append("\"}");
    const ExchangeDocument utf8 = parseExchangeDocument(invalidUtf8);
    REQUIRE_FALSE(utf8.ok);
    REQUIRE(utf8.diagnostics.first().code == QStringLiteral("invalid_utf8"));
    QByteArray deep = "{\"a\":1}";
    for (int i = 0; i < 40; ++i)
        deep = "{\"a\":" + deep + "}";
    const ExchangeDocument deepDoc = parseExchangeDocument(deep);
    REQUIRE_FALSE(deepDoc.ok);
    REQUIRE(deepDoc.diagnostics.first().code == QStringLiteral("json_depth_limit"));
    const QByteArray huge(16 * 1024 * 1024 + 1, 'x');
    const ExchangeDocument hugeDoc = parseExchangeDocument(huge);
    REQUIRE_FALSE(hugeDoc.ok);
    REQUIRE(hugeDoc.diagnostics.first().code == QStringLiteral("document_too_large"));
    CancellationToken cancelled;
    cancelled.cancel();
    const ExchangeDocument cancelDoc = parseExchangeDocument(readFixture(QStringLiteral("hardware_observation.json")), cancelled);
    REQUIRE_FALSE(cancelDoc.ok);
    REQUIRE(cancelDoc.diagnostics.first().code == QStringLiteral("cancelled"));

    // Capability negotiation: unknown optional accepted with warning; unknown required rejected.
    const ExchangeNegotiation neg = negotiateExchangeCapabilities(QJsonObject{
        {QStringLiteral("required"), QJsonArray{QStringLiteral("exchange.core"), QStringLiteral("custom.required")}},
        {QStringLiteral("optional"), QJsonArray{QStringLiteral("custom.optional")}}});
    REQUIRE_FALSE(neg.compatible);
    REQUIRE(neg.unsupportedRequired.contains(QStringLiteral("custom.required")));
    REQUIRE(neg.unsupportedOptional.contains(QStringLiteral("custom.optional")));
    REQUIRE(neg.warnings.size() >= 1);

    // Canonical JSON is deterministic across key order and whitespace.
    QJsonObject a{{QStringLiteral("b"), 2}, {QStringLiteral("a"), QStringLiteral("x")}};
    QJsonObject b{{QStringLiteral("a"), QStringLiteral("x")}, {QStringLiteral("b"), 2}};
    REQUIRE(canonicalJson(a) == QByteArrayLiteral("{\"a\":\"x\",\"b\":2}"));
    REQUIRE(canonicalJson(a) == canonicalJson(b));
    const QJsonObject catalog = exchangeCatalogJson();
    REQUIRE(catalog.value(QStringLiteral("contractVersion")).toInt() == 1);
    REQUIRE(catalog.value(QStringLiteral("documentTypes")).toArray().size() == 10);
}

TEST_CASE("hardware observation projection preserves domains, missing values and redaction markers", "[forensics][platform]")
{
    const ExchangeDocument doc = parseExchangeDocument(readFixture(QStringLiteral("hardware_observation.json")));
    REQUIRE(doc.ok);
    QString err;
    const HardwareObservation obs = hardwareObservationFromExchange(doc, &err);
    REQUIRE(err.isEmpty());
    REQUIRE(obs.ok);
    REQUIRE(obs.observationDomain == QStringLiteral("synthetic_fixture"));
    REQUIRE(obs.synthetic);
    REQUIRE(obs.identity.value(QStringLiteral("manufacturer")).toString() == QStringLiteral("SyntheticBoardCo"));
    REQUIRE(obs.missingFields.contains(QStringLiteral("storageDevices")));
    REQUIRE(obs.redactedFields.contains(QStringLiteral("systemSerial")));
    REQUIRE(obs.provenance.synthetic);
    const PlatformSnapshot snap = platformSnapshotFromHardwareObservation(obs);
    REQUIRE(snap.manufacturer == QStringLiteral("SyntheticBoardCo"));
    REQUIRE(snap.productName == QStringLiteral("LabBoard X1"));
    REQUIRE(snap.cpuLogicalCount == 8);
    REQUIRE(snap.hasMemory);
    REQUIRE(snap.memoryTotalMiB == 32768.0);
    REQUIRE(snap.pciDeviceIds.contains(QStringLiteral("pci-00:02.0")));
    REQUIRE(snap.acpiTableSignatures.contains(QStringLiteral("FACP")));
    REQUIRE(snap.smbiosStructureTypes.contains(QStringLiteral("System Information")));

    const ExchangeDocument vdoc = parseExchangeDocument(readFixture(QStringLiteral("virtual_laboratory_observation.json")));
    REQUIRE(vdoc.ok);
    const PlatformSnapshot vsnap = platformSnapshotFromExchange(vdoc, &err);
    REQUIRE(err.isEmpty());
    REQUIRE(vsnap.observationDomain == QStringLiteral("virtual_runtime_observation"));
    REQUIRE(vsnap.cpuModel == QStringLiteral("qemu64"));
    REQUIRE(vsnap.acpiTableSignatures.contains(QStringLiteral("FACP")));
    REQUIRE(vsnap.smbiosStructureTypes.contains(QStringLiteral("System Information")));
    REQUIRE(isVirtualObservationDomain(vsnap.observationDomain));
    REQUIRE_FALSE(isPhysicalObservationDomain(vsnap.observationDomain));

    const QJsonArray telemetryDocs = QJsonArray{};
    REQUIRE(telemetryDocs.isEmpty());
    const ExchangeDocument tdoc = parseExchangeDocument(readFixture(QStringLiteral("telemetry_window.json")));
    REQUIRE(tdoc.ok);
    const QVector<TelemetryWindowRecord> windows = telemetryWindowsFromExchange(tdoc, &err);
    REQUIRE(windows.size() == 1);
    REQUIRE(windows.first().sampleCount == 120);
    REQUIRE(windows.first().metrics.size() == 2);
    REQUIRE(windows.first().coveragePercent == 100.0);
    const ExchangeDocument idoc = parseExchangeDocument(readFixture(QStringLiteral("incident_summary.json")));
    REQUIRE(idoc.ok);
    const QVector<IncidentSummaryRecord> incidents = incidentsFromExchange(idoc, &err);
    REQUIRE(incidents.size() == 1);
    REQUIRE(incidents.first().severity == QStringLiteral("medium"));
    REQUIRE(incidents.first().firmwareSha256 == hex64(QLatin1Char('a')));
    REQUIRE(incidents.first().evidenceRefs.size() == 2);
    const ExchangeDocument bdoc = parseExchangeDocument(readFixture(QStringLiteral("benchmark_metadata.json")));
    const QVector<BenchmarkSummaryRecord> benchmarks = benchmarksFromExchange(bdoc, &err);
    REQUIRE(benchmarks.size() == 1);
    REQUIRE(benchmarks.first().toolName == QStringLiteral("SyntheticBench"));
    const ExchangeDocument rdoc = parseExchangeDocument(readFixture(QStringLiteral("firmware_revision_observations.json")));
    const QVector<FirmwareRevisionObservation> revs = firmwareRevisionsFromExchange(rdoc, &err);
    REQUIRE(revs.size() == 2);
    REQUIRE(revs.first().firmwareRevision == QStringLiteral("R2"));
    const ExchangeDocument edoc = parseExchangeDocument(readFixture(QStringLiteral("evidence_references.json")));
    const QVector<EvidenceReferenceRecord> refs = evidenceReferencesFromExchange(edoc, &err);
    REQUIRE(refs.size() == 2);
    REQUIRE(refs.last().relatedIds == QStringList{QStringLiteral("ev-synthetic-fw")});
}

TEST_CASE("platform identity resolution is explainable and never sufficient from names alone", "[forensics][platform]")
{
    const ExchangeDocument hwDoc = parseExchangeDocument(readFixture(QStringLiteral("hardware_observation.json")));
    PlatformSnapshot a = platformSnapshotFromExchange(hwDoc);
    REQUIRE(a.snapshotId == QStringLiteral("obs-hardware-synthetic-01"));

    PlatformSnapshot copy = a;
    copy.snapshotId = QStringLiteral("copy-a");
    const PlatformIdentityMatch self = resolvePlatformIdentityPair(a, copy);
    REQUIRE(self.status == QStringLiteral("exact"));
    REQUIRE(self.scope == QStringLiteral("firmware_artifact_identity"));
    REQUIRE(self.matchedFields.contains(QStringLiteral("firmwareSha256")));
    REQUIRE(self.explanation.contains(QStringLiteral("does not prove identical physical hardware")));

    PlatformSnapshot diffSha = copy;
    diffSha.snapshotId = QStringLiteral("diff-sha");
    diffSha.firmwareSha256 = hex64(QLatin1Char('f'));
    const PlatformIdentityMatch conflict = resolvePlatformIdentityPair(a, diffSha);
    REQUIRE(conflict.status == QStringLiteral("conflicting"));
    REQUIRE(conflict.mismatchedFields.contains(QStringLiteral("firmwareSha256")));

    PlatformSnapshot conflicting = copy;
    conflicting.snapshotId = QStringLiteral("conflict");
    conflicting.productName = QStringLiteral("DifferentBoard");
    REQUIRE(resolvePlatformIdentityPair(a, conflicting).status == QStringLiteral("conflicting"));

    PlatformSnapshot ambiguous = copy;
    ambiguous.snapshotId = QStringLiteral("ambiguous");
    ambiguous.conflictingFields = {QStringLiteral("productName")};
    REQUIRE(resolvePlatformIdentityPair(a, ambiguous).status == QStringLiteral("ambiguous"));

    PlatformSnapshot redacted = copy;
    redacted.snapshotId = QStringLiteral("redacted");
    redacted.firmwareSha256.clear();
    redacted.manufacturer = QStringLiteral("[REDACTED:manufacturer]");
    redacted.productName = QStringLiteral("[REDACTED:productName]");
    redacted.boardProduct = QStringLiteral("[REDACTED:boardProduct]");
    redacted.boardVersion = QStringLiteral("[REDACTED:boardVersion]");
    redacted.firmwareVendor = QStringLiteral("[REDACTED:firmwareVendor]");
    redacted.firmwareVersion = QStringLiteral("[REDACTED:firmwareVersion]");
    redacted.firmwareRevision = QStringLiteral("[REDACTED:firmwareRevision]");
    redacted.systemSerial = QStringLiteral("[REDACTED:systemSerial]");
    redacted.systemUuid = QStringLiteral("[REDACTED:systemUuid]");
    redacted.hostname = QStringLiteral("[REDACTED:hostname]");
    const PlatformIdentityMatch unavailable = resolvePlatformIdentityPair(a, redacted);
    REQUIRE(unavailable.status == QStringLiteral("unavailable"));
    REQUIRE(unavailable.explanation.contains(QStringLiteral("No shared identity field")));

    PlatformSnapshot nameOnly;
    nameOnly.snapshotId = QStringLiteral("name-only");
    nameOnly.observationDomain = QStringLiteral("synthetic_fixture");
    nameOnly.manufacturer = QStringLiteral("SyntheticBoardCo");
    nameOnly.productName = QStringLiteral("LabBoard X1");
    PlatformSnapshot nameOnly2 = nameOnly;
    nameOnly2.snapshotId = QStringLiteral("name-only-2");
    const PlatformIdentityMatch partial = resolvePlatformIdentityPair(nameOnly, nameOnly2);
    REQUIRE(partial.status == QStringLiteral("partial"));
    REQUIRE(partial.mismatchedFields.isEmpty());
    REQUIRE(partial.scope == QStringLiteral("platform_identity"));

    const QVector<PlatformIdentityMatch> all = resolvePlatformIdentities({a, diffSha, nameOnly}, 16);
    REQUIRE(all.size() == 3);
}

TEST_CASE("platform discrepancy matrix separates domains and never turns differences into defect findings", "[forensics][platform]")
{
    const ExchangeDocument hwDoc = parseExchangeDocument(readFixture(QStringLiteral("hardware_observation.json")));
    const ExchangeDocument vDoc = parseExchangeDocument(readFixture(QStringLiteral("virtual_laboratory_observation.json")));
    PlatformSnapshot physical = platformSnapshotFromExchange(hwDoc);
    physical.snapshotId = QStringLiteral("physical-reference");
    physical.observationDomain = QStringLiteral("physical_hardware_observation");
    PlatformSnapshot virt = platformSnapshotFromExchange(vDoc);
    virt.snapshotId = QStringLiteral("virtual-reference");
    const PlatformDiscrepancyReport report = comparePlatformEvidence(physical, virt);
    REQUIRE(report.ok);
    REQUIRE(report.summary.value(QStringLiteral("domainRelation")).toString() == QStringLiteral("physical_vs_virtual"));
    REQUIRE(report.summary.value(QStringLiteral("domainSeparated")).toBool());
    REQUIRE(report.identity.domainSeparated);
    bool sawIncomparable = false, sawDifferent = false, sawMissing = false, sawUnsupported = false;
    for (const PlatformDiscrepancyRow &row : report.rows) {
        if (row.status == QStringLiteral("incomparable"))
            sawIncomparable = true;
        if (row.status == QStringLiteral("different"))
            sawDifferent = true;
        if (row.status == QStringLiteral("missing_source_a") || row.status == QStringLiteral("missing_source_b"))
            sawMissing = true;
        if (row.status == QStringLiteral("unsupported"))
            sawUnsupported = true;
        REQUIRE(row.field != QStringLiteral("vulnerability"));
        REQUIRE_FALSE(row.explanation.isEmpty());
        REQUIRE_FALSE(row.explanation.contains(QStringLiteral("vulnerability confirmed"), Qt::CaseInsensitive));
    }
    REQUIRE((sawIncomparable || sawDifferent));
    REQUIRE(sawMissing);
    REQUIRE(sawUnsupported);
    const QJsonObject json = platformDiscrepancyReportToJson(report);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.platform.discrepancy-matrix.v1"));
    const QString limitations = json.value(QStringLiteral("limitations")).toVariant().toStringList().join(QLatin1Char(' '));
    REQUIRE(limitations.contains(QStringLiteral("not security findings")));
    REQUIRE_FALSE(json.value(QStringLiteral("rows")).toArray().isEmpty());

    // Requested subset and unknown field behavior.
    const PlatformDiscrepancyReport subset = comparePlatformEvidence(physical, virt, {QStringLiteral("manufacturer"), QStringLiteral("bogus_field")});
    REQUIRE(subset.rows.size() == 2);
    REQUIRE(subset.rows.at(1).status == QStringLiteral("unsupported"));
    REQUIRE(subset.rows.at(1).field == QStringLiteral("bogus_field"));

    // Same-domain comparison marks equal fields consistent and differing ones different.
    PlatformSnapshot sameA = physical, sameB = physical;
    sameB.snapshotId = QStringLiteral("same-b");
    sameB.observationDomain = physical.observationDomain;
    sameB.productName = QStringLiteral("Different Product");
    sameB.acpiTableSignatures = {QStringLiteral("FACP")};
    const PlatformDiscrepancyReport same = comparePlatformEvidence(sameA, sameB, {QStringLiteral("manufacturer"), QStringLiteral("productName"), QStringLiteral("acpiTableSignatures")});
    REQUIRE(same.rows.at(0).status == QStringLiteral("consistent"));
    REQUIRE(same.rows.at(1).status == QStringLiteral("different"));
    REQUIRE(same.rows.at(2).status == QStringLiteral("different"));
    REQUIRE(same.identity.status == QStringLiteral("conflicting"));
}

TEST_CASE("evidence manifests, Ed25519 signatures and trust states remain separate from factual correctness", "[forensics][integrity]")
{
    QVector<EvidenceItemInput> items;
    items.append(EvidenceItemInput{QStringLiteral("section:case"), QStringLiteral("case_metadata"), QStringLiteral("analyst_interpretation"), QStringLiteral("sections/case.json"), QStringLiteral("application/json"), QByteArrayLiteral("{\"case\":\"synthetic\"}"), {}});
    items.append(EvidenceItemInput{QStringLiteral("section:report"), QStringLiteral("report_section"), QStringLiteral("analyst_interpretation"), QStringLiteral("sections/report.json"), QStringLiteral("application/json"), QByteArrayLiteral("{\"report\":\"metadata-only\"}"), {}});
    QString err;
    EvidenceManifest manifest = buildEvidenceManifest(items, QStringLiteral("case-synthetic"), QStringLiteral("manifest-synthetic"),
                                                      QStringLiteral("2026-12-19T00:00:00.000Z"), QJsonObject{{QStringLiteral("mode"), QStringLiteral("test")}}, &err);
    REQUIRE(err.isEmpty());
    REQUIRE(manifest.ok);
    REQUIRE(manifest.entries.size() == 2);
    REQUIRE(manifest.entries.at(0).logicalPath < manifest.entries.at(1).logicalPath);
    REQUIRE(manifest.manifestSha256.size() == 64);

    QHash<QString, QByteArray> contents;
    for (const EvidenceManifestEntry &e : manifest.entries)
        contents.insert(e.id, e.logicalPath.startsWith(QStringLiteral("sections/case")) ? QByteArrayLiteral("{\"case\":\"synthetic\"}") : QByteArrayLiteral("{\"report\":\"metadata-only\"}"));
    EvidenceVerification v = verifyEvidenceManifest(manifest, contents);
    REQUIRE(v.ok);
    REQUIRE(v.integrityVerified);
    REQUIRE(v.integrityStatus == QStringLiteral("verified"));
    REQUIRE(v.verifiedEntries == 2);
    REQUIRE(v.signatureStatus == QStringLiteral("absent"));
    REQUIRE(v.signerStatus == QStringLiteral("absent"));
    REQUIRE_FALSE(v.signaturePresent);

    contents[QStringLiteral("section:case")] = QByteArrayLiteral("{\"case\":\"tampered\"}");
    EvidenceVerification bad = verifyEvidenceManifest(manifest, contents);
    REQUIRE(bad.integrityFailed);
    REQUIRE(bad.integrityStatus == QStringLiteral("failed"));
    REQUIRE(bad.failedEntries == 1);
    REQUIRE(bad.failedEntryIds.contains(QStringLiteral("section:case")));
    contents.insert(QStringLiteral("section:case"), QByteArrayLiteral("{\"case\":\"synthetic\"}"));

    // Manifest round-trip and digest tamper.
    const QByteArray manifestBytes = evidenceManifestToBytes(manifest);
    const EvidenceManifest parsed = evidenceManifestFromJson(manifestBytes, &err);
    REQUIRE(parsed.ok);
    REQUIRE(parsed.manifestSha256 == manifest.manifestSha256);
    QJsonObject tamperedManifest = evidenceManifestToJson(manifest);
    tamperedManifest.insert(QStringLiteral("subject"), QStringLiteral("tampered-subject"));
    REQUIRE_FALSE(evidenceManifestFromObject(tamperedManifest, &err).ok);
    REQUIRE(err.contains(QStringLiteral("digest mismatch")));
    REQUIRE_FALSE(safeLogicalEvidencePath(QStringLiteral("../escape.json")));
    REQUIRE_FALSE(safeLogicalEvidencePath(QStringLiteral("/absolute.json")));
    REQUIRE_FALSE(safeLogicalEvidencePath(QStringLiteral("a\\b.json")));
    REQUIRE(safeLogicalEvidencePath(QStringLiteral("sections/case.json")));

    // Ephemeral test keys only (never persisted or generated automatically by the application).
    const EvidenceSigningKeyPair kp = generateEphemeralTestKeyPair(&err);
    REQUIRE(err.isEmpty());
    REQUIRE(kp.ok);
    REQUIRE(kp.publicKeySha256 == evidencePublicKeySha256(kp.publicKeyPem));
    const QByteArray sigBytes = signEvidenceManifest(manifest, kp.privateKeyPem, QStringLiteral("ephemeral-test"), QStringLiteral("2026-12-19T00:00:01.000Z"), &err);
    REQUIRE(err.isEmpty());
    REQUIRE_FALSE(sigBytes.isEmpty());
    const EvidenceSignature sig = evidenceSignatureFromBytes(sigBytes, &err);
    REQUIRE(sig.schema == QStringLiteral("firmwarescope.evidence.signature.v1"));
    REQUIRE(sig.algorithm == QStringLiteral("ed25519"));
    REQUIRE(sig.publicKeySha256 == kp.publicKeySha256);
    REQUIRE(sig.signedManifestSha256 == manifest.manifestSha256);

    const QJsonObject unknown = verifyEvidenceManifestSignature(manifest, sigBytes, {}, {}, &v, &err);
    REQUIRE(unknown.value(QStringLiteral("signaturePresent")).toBool());
    REQUIRE(unknown.value(QStringLiteral("signatureValid")).toBool());
    REQUIRE(unknown.value(QStringLiteral("signatureInvalid")).toBool() == false);
    REQUIRE(unknown.value(QStringLiteral("signerKnown")).toBool() == false);
    REQUIRE(unknown.value(QStringLiteral("signerTrusted")).toBool() == false);
    REQUIRE(unknown.value(QStringLiteral("signerStatus")).toString() == QStringLiteral("unknown"));
    REQUIRE(unknown.value(QStringLiteral("integrityStatus")).toString() == QStringLiteral("verified"));

    const QJsonObject known = verifyEvidenceManifestSignature(manifest, sigBytes, {}, {kp.publicKeySha256}, &v, &err);
    REQUIRE(known.value(QStringLiteral("signatureStatus")).toString() == QStringLiteral("valid"));
    REQUIRE(known.value(QStringLiteral("signerKnown")).toBool());
    REQUIRE(known.value(QStringLiteral("signerStatus")).toString() == QStringLiteral("known_untrusted"));
    REQUIRE_FALSE(known.value(QStringLiteral("signerTrusted")).toBool());

    const QJsonObject trusted = verifyEvidenceManifestSignature(manifest, sigBytes, {kp.publicKeySha256}, {}, &v, &err);
    REQUIRE(trusted.value(QStringLiteral("signatureStatus")).toString() == QStringLiteral("valid"));
    REQUIRE(trusted.value(QStringLiteral("signerStatus")).toString() == QStringLiteral("trusted"));
    REQUIRE(trusted.value(QStringLiteral("signerTrusted")).toBool());

    // Tampered signature content must fail; tampered manifest must invalidate signature.
    QJsonObject sigObj = QJsonDocument::fromJson(sigBytes).object();
    QByteArray rawSig = QByteArray::fromBase64(sigObj.value(QStringLiteral("signatureBase64")).toString().toLatin1());
    rawSig[0] = static_cast<char>(rawSig.at(0) ^ 0x55);
    sigObj.insert(QStringLiteral("signatureBase64"), QString::fromLatin1(rawSig.toBase64(QByteArray::Base64Encoding | QByteArray::OmitTrailingEquals)));
    const QJsonObject invalid = verifyEvidenceManifestSignature(manifest, QJsonDocument(sigObj).toJson(QJsonDocument::Compact), {kp.publicKeySha256}, {}, &v, &err);
    REQUIRE(invalid.value(QStringLiteral("signatureStatus")).toString() == QStringLiteral("invalid"));
    REQUIRE(invalid.value(QStringLiteral("signatureInvalid")).toBool());
    REQUIRE(invalid.value(QStringLiteral("signerStatus")).toString() == QStringLiteral("trusted"));
    REQUIRE(invalid.value(QStringLiteral("integrityStatus")).toString() == QStringLiteral("verified"));

    QJsonObject wrongManifest = evidenceManifestToJson(manifest);
    wrongManifest.insert(QStringLiteral("manifestSha256"), wrongManifest.value(QStringLiteral("manifestSha256")).toString().left(63) + QStringLiteral("0"));
    const EvidenceManifest wrong = evidenceManifestFromObject(wrongManifest, &err);
    REQUIRE_FALSE(wrong.ok);

    // Unsupported algorithm is reported as unsupported, not silently accepted.
    QJsonObject unsupportedObj = QJsonDocument::fromJson(sigBytes).object();
    unsupportedObj.insert(QStringLiteral("algorithm"), QStringLiteral("rsa-pss-unsupported"));
    const QJsonObject unsupported = verifyEvidenceManifestSignature(manifest, QJsonDocument(unsupportedObj).toJson(QJsonDocument::Compact), {}, {}, &v, &err);
    REQUIRE(unsupported.value(QStringLiteral("verificationUnsupported")).toBool());
    REQUIRE(unsupported.value(QStringLiteral("signatureStatus")).toString() == QStringLiteral("unsupported"));
    REQUIRE(unsupported.value(QStringLiteral("signerStatus")).toString() == QStringLiteral("unsupported"));

    // Signing with an invalid key fails explicitly.
    REQUIRE(signEvidenceManifest(manifest, QStringLiteral("not a key"), QStringLiteral("x"), {}, &err).isEmpty());
    REQUIRE_FALSE(err.isEmpty());
}

TEST_CASE("redaction is deterministic, previews never contain original values and markers cover documented categories", "[forensics][integrity][privacy]")
{
    const QJsonObject doc{
        {QStringLiteral("identity"), QJsonObject{{QStringLiteral("systemSerial"), QStringLiteral("SERIAL-SECRET-123")},
                                                 {QStringLiteral("systemUuid"), QStringLiteral("UUID-SECRET-456")},
                                                 {QStringLiteral("hostname"), QStringLiteral("host-secret")}}},
        {QStringLiteral("userName"), QStringLiteral("alice-secret")},
        {QStringLiteral("macAddress"), QStringLiteral("AA:BB:CC:DD:EE:FF")},
        {QStringLiteral("storageId"), QStringLiteral("DISK-SECRET-789")},
        {QStringLiteral("sourcePath"), QStringLiteral("/home/alice/private/firmware.fd")},
        {QStringLiteral("notes"), QJsonArray{QStringLiteral("SECRET-NOTE-TEXT")}},
        {QStringLiteral("nvram"), QJsonArray{QJsonObject{{QStringLiteral("name"), QStringLiteral("BootOrder")}, {QStringLiteral("data"), QStringLiteral("NVRAM-SECRET-VALUE")}}}},
        {QStringLiteral("telemetry"), QJsonObject{{QStringLiteral("metrics"), QJsonArray{QJsonObject{{QStringLiteral("name"), QStringLiteral("cpu.temp")}, {QStringLiteral("mean"), 42.5}}}}}},
        {QStringLiteral("installedSoftware"), QJsonArray{QStringLiteral("secret-software/pkg-1.0")}},
    };
    RedactionPolicy policy;
    policy.redactNotes = true;
    policy.redactTelemetryValues = true;
    policy.redactSoftware = true;
    const RedactionPreview preview = previewRedaction(doc, policy);
    const QByteArray previewJson = canonicalJson(redactionPreviewToJson(preview));
    REQUIRE(previewJson.contains("[REDACTED:"));
    REQUIRE_FALSE(previewJson.contains("SERIAL-SECRET-123"));
    REQUIRE_FALSE(previewJson.contains("UUID-SECRET-456"));
    REQUIRE_FALSE(previewJson.contains("host-secret"));
    REQUIRE_FALSE(previewJson.contains("alice-secret"));
    REQUIRE_FALSE(previewJson.contains("AA:BB:CC:DD:EE:FF"));
    REQUIRE_FALSE(previewJson.contains("DISK-SECRET-789"));
    REQUIRE_FALSE(previewJson.contains("/home/alice/private"));
    REQUIRE_FALSE(previewJson.contains("SECRET-NOTE-TEXT"));
    REQUIRE_FALSE(previewJson.contains("NVRAM-SECRET-VALUE"));
    REQUIRE_FALSE(previewJson.contains("secret-software"));
    REQUIRE(preview.fields.size() >= 8);

    const RedactionResult rr = applyRedaction(doc, policy);
    REQUIRE(rr.redactedFields > 0);
    REQUIRE(rr.document.value(QStringLiteral("identity")).toObject().value(QStringLiteral("systemSerial")).toString() == QStringLiteral("[REDACTED:serial_number]"));
    REQUIRE(rr.document.value(QStringLiteral("identity")).toObject().value(QStringLiteral("systemUuid")).toString() == QStringLiteral("[REDACTED:smbios_uuid]"));
    REQUIRE(rr.document.value(QStringLiteral("identity")).toObject().value(QStringLiteral("hostname")).toString() == QStringLiteral("[REDACTED:hostname]"));
    REQUIRE(rr.document.value(QStringLiteral("userName")).toString() == QStringLiteral("[REDACTED:username]"));
    REQUIRE(rr.document.value(QStringLiteral("macAddress")).toString() == QStringLiteral("[REDACTED:mac_address]"));
    REQUIRE(rr.document.value(QStringLiteral("storageId")).toString() == QStringLiteral("[REDACTED:storage_identifier]"));
    REQUIRE(rr.document.value(QStringLiteral("sourcePath")).toString() == QStringLiteral("[REDACTED:filesystem_path]"));
    REQUIRE(rr.document.value(QStringLiteral("nvram")).toArray().at(0).toObject().value(QStringLiteral("data")).toString() == QStringLiteral("[REDACTED:nvram_value]"));
    const QByteArray redactedJson = canonicalJson(QJsonValue(rr.document));
    for (const QString &secret : {QStringLiteral("SERIAL-SECRET-123"), QStringLiteral("UUID-SECRET-456"), QStringLiteral("host-secret"),
                                  QStringLiteral("alice-secret"), QStringLiteral("AA:BB:CC:DD:EE:FF"), QStringLiteral("DISK-SECRET-789"),
                                  QStringLiteral("/home/alice/private"), QStringLiteral("SECRET-NOTE-TEXT"), QStringLiteral("NVRAM-SECRET-VALUE"),
                                  QStringLiteral("secret-software")})
        REQUIRE_FALSE(redactedJson.contains(secret.toUtf8()));
    REQUIRE(rr.summary.value(QStringLiteral("applied")).toBool());
    REQUIRE(rr.redactedCategories.contains(QStringLiteral("serial_number")));
    REQUIRE(rr.redactedCategories.contains(QStringLiteral("filesystem_path")));

    // Notes remain when redaction disabled for notes; redaction before digest changes identity.
    RedactionPolicy conservative;
    conservative.redactNotes = false;
    const RedactionResult rr2 = applyRedaction(doc, conservative);
    REQUIRE(rr2.document.value(QStringLiteral("notes")).toArray().at(0).toString() == QStringLiteral("SECRET-NOTE-TEXT"));
    REQUIRE(sha(canonicalJson(doc)) != sha(canonicalJson(QJsonValue(rr.document))));
    REQUIRE(canonicalJson(rr.document) == canonicalJson(applyRedaction(doc, policy).document));

    // Message/string MAC and absolute path values are redacted even under unrelated keys.
    const QJsonObject embedded{{QStringLiteral("text"), QStringLiteral("AA:BB:CC:DD:EE:FF")}, {QStringLiteral("value"), QStringLiteral("/etc/shadow")}};
    const RedactionResult rr3 = applyRedaction(embedded, conservative);
    REQUIRE(rr3.document.value(QStringLiteral("text")).toString() == QStringLiteral("[REDACTED:mac_address]"));
    REQUIRE(rr3.document.value(QStringLiteral("value")).toString() == QStringLiteral("[REDACTED:filesystem_path]"));
    // Only the bundle's governed observations[].documentCanonical field is exempted from text
    // scanning; a lookalike key elsewhere must still be redacted.
    const QJsonObject lookalike{{QStringLiteral("documentCanonical"), QStringLiteral("/home/alice/secret")}};
    const RedactionResult rr4 = applyRedaction(lookalike, conservative);
    REQUIRE(rr4.document.value(QStringLiteral("documentCanonical")).toString() == QStringLiteral("[REDACTED:filesystem_path]"));
    const QJsonObject governed{{QStringLiteral("observations"), QJsonArray{QJsonObject{{QStringLiteral("documentCanonical"), QStringLiteral("{\"a\":1}")}}}}};
    const RedactionResult rr5 = applyRedaction(governed, conservative);
    REQUIRE(rr5.document.value(QStringLiteral("observations")).toArray().at(0).toObject().value(QStringLiteral("documentCanonical")).toString() == QStringLiteral("{\"a\":1}"));
}

TEST_CASE("corpus schema v1/v2 migrates additively to v3 and observation imports deduplicate", "[forensics][corpus]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString dir = temp.filePath(QStringLiteral("corpus"));
    QString err;
    CorpusIndex idx;
    REQUIRE(idx.createNew(dir, &err));
    REQUIRE(idx.schemaVersion() == CorpusIndex::kSchemaVersion);
    REQUIRE(idx.integrityCheck(&err));

    // Simulate a realistic 0.8 v2 corpus with a preserved lab record, then reopen to migrate to v3.
    CorpusLabRecord lab;
    lab.id = QStringLiteral("lab:existing-v2");
    lab.kind = QStringLiteral("experiment_result");
    lab.title = QStringLiteral("Existing v2 lab record");
    lab.metadata = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.experiment-summary.v1")}, {QStringLiteral("experimentId"), QStringLiteral("exp-existing")}};
    lab.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    REQUIRE(idx.addLabRecord(lab, &err));
    idx.close();
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), QStringLiteral("migrate-v2-to-v3-test"));
        db.setDatabaseName(dir + QStringLiteral("/corpus.sqlite"));
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("DROP TABLE bundle_verifications")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_evidence_links")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_findings")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_hypotheses")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_evidence")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE investigation_cases")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE campaign_experiment_links")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE experiment_campaigns")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE hardware_observations")));
        REQUIRE(q.exec(QStringLiteral("UPDATE corpus_meta SET value='2' WHERE key='schema_version'")));
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = 2")));
        db.close();
        QSqlDatabase::removeDatabase(QStringLiteral("migrate-v2-to-v3-test"));
    }
    REQUIRE(idx.open(dir, &err));
    REQUIRE(idx.schemaVersion() == CorpusIndex::kSchemaVersion);
    const QVector<CorpusLabRecord> labs = idx.labRecords({}, {}, 100, 0, &err);
    REQUIRE(labs.size() == 1);
    REQUIRE(labs.first().id == QStringLiteral("lab:existing-v2"));
    REQUIRE(idx.integrityCheck(&err));

    // Observation import deduplication by canonical digest; repeated import doesn't duplicate rows.
    const QByteArray bytes = readFixture(QStringLiteral("hardware_observation.json"));
    bool inserted = false;
    REQUIRE(idx.importObservationBytes(bytes, &inserted, &err));
    REQUIRE(inserted);
    REQUIRE(idx.importObservationBytes(bytes, &inserted, &err));
    REQUIRE_FALSE(inserted);
    QVector<CorpusObservationRecord> obs = idx.observations({}, {}, {}, 50, 0, &err);
    REQUIRE(obs.size() == 1);
    REQUIRE(obs.first().documentType == QStringLiteral("platform_inventory"));
    REQUIRE(obs.first().observationDomain == QStringLiteral("synthetic_fixture"));
    REQUIRE(obs.first().manufacturer == QStringLiteral("SyntheticBoardCo"));
    REQUIRE(obs.first().synthetic);
    // Different whitespace/key order of the same semantic document still deduplicates via canonical digest.
    QByteArray reformatted = QJsonDocument::fromJson(bytes).toJson(QJsonDocument::Compact);
    REQUIRE(idx.importObservationBytes(reformatted, &inserted, &err));
    REQUIRE_FALSE(inserted);
    REQUIRE(idx.observations({}, {}, {}, 50, 0, &err).size() == 1);
    const QByteArray stored = idx.observationDocumentBytes(obs.first().sha256, &err);
    REQUIRE_FALSE(stored.isEmpty());
    REQUIRE(parseExchangeDocument(stored).ok);
    // Invalid observation creates no partial row.
    const QByteArray invalid = readFixture(QStringLiteral("invalid_major_version.json"));
    REQUIRE_FALSE(idx.importObservationBytes(invalid, &inserted, &err));
    REQUIRE_FALSE(inserted);
    REQUIRE(idx.observations({}, {}, {}, 50, 0, &err).size() == 1);
    const CorpusSummary summary = idx.summary(&err);
    REQUIRE(summary.observationCount >= 1);
    REQUIRE(summary.caseCount == 0);
    REQUIRE(summary.schemaVersion == QString::number(CorpusIndex::kSchemaVersion));
    idx.close();

    // Simulate v1 corpus downgrade (0.7) and reopen through staged migrations.
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), QStringLiteral("migrate-v1-to-v3-test"));
        db.setDatabaseName(dir + QStringLiteral("/corpus.sqlite"));
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("DROP TABLE lab_records")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE bundle_verifications")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_evidence_links")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_findings")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_hypotheses")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE case_evidence")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE investigation_cases")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE campaign_experiment_links")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE experiment_campaigns")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE hardware_observations")));
        REQUIRE(q.exec(QStringLiteral("UPDATE corpus_meta SET value='1' WHERE key='schema_version'")));
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = 1")));
        db.close();
        QSqlDatabase::removeDatabase(QStringLiteral("migrate-v1-to-v3-test"));
    }
    CorpusIndex migrated;
    REQUIRE(migrated.open(dir, &err));
    REQUIRE(migrated.schemaVersion() == CorpusIndex::kSchemaVersion);
    REQUIRE(migrated.integrityCheck(&err));
    migrated.close();
}

TEST_CASE("historical Qt canonical observation digest aliases deduplicate without rewriting stored rows", "[forensics][corpus][interop]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString dir = temp.filePath(QStringLiteral("corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(dir, &err));
    const QByteArray bytes = readFixture(QStringLiteral("conformance/documents/valid_numeric_boundaries.json"));
    const ExchangeDocument doc = parseExchangeDocument(bytes);
    REQUIRE(doc.ok);
    REQUIRE(doc.priorQtCanonicalSha256.size() == 64);
    REQUIRE(doc.canonicalSha256.size() == 64);
    REQUIRE(doc.priorQtCanonicalSha256 != doc.canonicalSha256);
    bool inserted = false;
    REQUIRE(corpus.importObservationBytes(bytes, &inserted, &err));
    REQUIRE(inserted);
    REQUIRE(corpus.observations({}, {}, {}, 50, 0, &err).size() == 1);
    // Simulate an rc.1/rc.2 row keyed by the historical Qt canonical JSON profile.
    corpus.close();
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), QStringLiteral("historical-alias-test"));
        db.setDatabaseName(dir + QStringLiteral("/corpus.sqlite"));
        REQUIRE(db.open());
        QSqlQuery q(db);
        q.prepare(QStringLiteral("UPDATE hardware_observations SET sha256 = ? WHERE sha256 = ?"));
        q.addBindValue(doc.priorQtCanonicalSha256);
        q.addBindValue(doc.canonicalSha256);
        REQUIRE(q.exec());
        db.close();
        QSqlDatabase::removeDatabase(QStringLiteral("historical-alias-test"));
    }
    REQUIRE(corpus.open(dir, &err));
    REQUIRE(corpus.integrityCheck(&err));
    inserted = true;
    REQUIRE(corpus.importObservationBytes(bytes, &inserted, &err));
    REQUIRE_FALSE(inserted);
    const QVector<CorpusObservationRecord> stored = corpus.observations({}, {}, {}, 50, 0, &err);
    REQUIRE(stored.size() == 1);
    REQUIRE(stored.first().sha256 == doc.priorQtCanonicalSha256);
    REQUIRE(corpus.importObservationBytes(bytes, nullptr, &err));
    REQUIRE(corpus.observations({}, {}, {}, 50, 0, &err).size() == 1);
    corpus.close();
}

TEST_CASE("investigation cases persist evidence, hypotheses, findings and traceable availability", "[forensics][case]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString dir = temp.filePath(QStringLiteral("corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(dir, &err));
    REQUIRE(corpus.importObservationBytes(readFixture(QStringLiteral("hardware_observation.json")), nullptr, &err));
    const ExchangeDocument hw = parseExchangeDocument(readFixture(QStringLiteral("hardware_observation.json")));
    const QString obsSha = hw.canonicalSha256;
    REQUIRE(corpus.addInvestigationCase(makeCase(QStringLiteral("case-01"), QStringLiteral("Boot discrepancy case"),
                                                 QJsonObject{{QStringLiteral("firmwareSha256List"), QJsonArray{hex64(QLatin1Char('a'))}},
                                                             {QStringLiteral("notes"), QJsonArray{QStringLiteral("Analyst note as untrusted text")}}}),
                                        &err));
    REQUIRE_FALSE(corpus.addInvestigationCase(makeCase(QStringLiteral("case-01"), QStringLiteral("Duplicate")), &err));
    {
        const bool okEv = corpus.addCaseEvidence(makeEvidence(QStringLiteral("ev-obs"), QStringLiteral("case-01"), QStringLiteral("synthetic_fixture"), obsSha, QStringLiteral("Imported synthetic hardware observation")), &err);
        INFO(err.toStdString());
        REQUIRE(okEv);
    }
    CaseEvidenceRecord firmwareEv = makeEvidence(QStringLiteral("ev-fw"), QStringLiteral("case-01"), QStringLiteral("static_artifact"), hex64(QLatin1Char('a')), QStringLiteral("Firmware artifact reference"));
    firmwareEv.sourceRef = QStringLiteral("firmware:") + hex64(QLatin1Char('a'));
    REQUIRE(corpus.addCaseEvidence(firmwareEv, &err));
    CaseEvidenceRecord missingEv = makeEvidence(QStringLiteral("ev-missing"), QStringLiteral("case-01"), QStringLiteral("physical_hardware_observation"), QString(), QStringLiteral("Unavailable external source"));
    missingEv.availability = QStringLiteral("missing");
    REQUIRE(corpus.addCaseEvidence(missingEv, &err));
    CaseEvidenceRecord unresolvedEv = makeEvidence(QStringLiteral("ev-unresolved"), QStringLiteral("case-01"), QStringLiteral("physical_hardware_observation"), hex64(QLatin1Char('f')), QStringLiteral("Not in corpus"));
    unresolvedEv.sourceRef = QStringLiteral("external:deleted-file");
    REQUIRE(corpus.addCaseEvidence(unresolvedEv, &err));
    REQUIRE_FALSE(corpus.addCaseEvidence(makeEvidence(QStringLiteral("ev-bad"), QStringLiteral("case-missing"), QStringLiteral("static_artifact"), hex64(QLatin1Char('b'))), &err));

    const QVector<CaseEvidenceRecord> evidence = corpus.caseEvidence(QStringLiteral("case-01"), &err);
    REQUIRE(evidence.size() == 4);
    for (const CaseEvidenceRecord &e : evidence) {
        if (e.id == QStringLiteral("ev-obs")) {
            REQUIRE(e.resolvedInCorpus);
            REQUIRE(e.resolutionDetail.contains(QStringLiteral("observation digest exists")));
        } else if (e.id == QStringLiteral("ev-missing")) {
            REQUIRE_FALSE(e.resolvedInCorpus);
            REQUIRE(e.availability == QStringLiteral("missing"));
            REQUIRE(e.resolutionDetail.contains(QStringLiteral("marked missing")));
        } else if (e.id == QStringLiteral("ev-unresolved")) {
            REQUIRE_FALSE(e.resolvedInCorpus);
            REQUIRE(e.resolutionDetail.contains(QStringLiteral("not present in this corpus")));
        }
    }

    CaseHypothesisRecord h;
    h.id = QStringLiteral("hyp-01");
    h.caseId = QStringLiteral("case-01");
    h.title = QStringLiteral("Synthetic hypothesis");
    h.statement = QStringLiteral("Maybe the firmware revision correlates with the synthetic incident; this is unproven.");
    h.status = QStringLiteral("proposed");
    h.createdAt = QStringLiteral("2026-12-19T00:00:03.000Z");
    h.updatedAt = h.createdAt;
    REQUIRE(corpus.addCaseHypothesis(h, &err));
    REQUIRE_FALSE(corpus.addCaseHypothesis(h, &err));
    CaseFindingRecord f;
    f.id = QStringLiteral("find-01");
    f.caseId = QStringLiteral("case-01");
    f.hypothesisId = QStringLiteral("hyp-01");
    f.title = QStringLiteral("Analyst finding");
    f.statement = QStringLiteral("Recorded observation differs between domains; no cause established.");
    f.classification = QStringLiteral("analyst_authored");
    f.createdAt = QStringLiteral("2026-12-19T00:00:04.000Z");
    REQUIRE(corpus.addCaseFinding(f, &err));
    CaseFindingRecord badFinding = f;
    badFinding.id = QStringLiteral("find-bad");
    badFinding.hypothesisId = QStringLiteral("missing-hyp");
    REQUIRE_FALSE(corpus.addCaseFinding(badFinding, &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-01"), QStringLiteral("ev-obs"), QStringLiteral("supporting"), QStringLiteral("Synthetic support link"), QString(), QString(), QString(), QString(), QString()}, &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-01"), QStringLiteral("ev-missing"), QStringLiteral("contradicting"), QStringLiteral("Missing source caution"), QString(), QString(), QString(), QString(), QString()}, &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("finding"), QStringLiteral("find-01"), QStringLiteral("ev-fw"), QStringLiteral("contextual"), QStringLiteral("Firmware identity context"), QString(), QString(), QString(), QString(), QString()}, &err));
    REQUIRE_FALSE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-01"), QStringLiteral("ev-obs"), QStringLiteral("causes"), QString(), QString(), QString(), QString(), QString(), QString()}, &err));
    REQUIRE_FALSE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("missing-hyp"), QStringLiteral("ev-obs"), QStringLiteral("supporting"), QString(), QString(), QString(), QString(), QString(), QString()}, &err));
    REQUIRE(corpus.updateCaseHypothesisStatus(QStringLiteral("hyp-01"), QStringLiteral("inconclusive"), &err));
    REQUIRE(corpus.caseHypotheses(QStringLiteral("case-01"), &err).first().status == QStringLiteral("inconclusive"));
    REQUIRE_FALSE(corpus.updateCaseHypothesisStatus(QStringLiteral("hyp-01"), QStringLiteral("bogus"), &err));
    const QVector<CaseEvidenceLinkRecord> links = corpus.caseEvidenceLinks(QStringLiteral("case-01"), QStringLiteral("hyp-01"), &err);
    REQUIRE(links.size() == 2);

    CorpusQuery q;
    q.mode = QStringLiteral("cases");
    q.status = QStringLiteral("active");
    CorpusQueryResult qr = corpus.query(q, &err);
    REQUIRE(qr.ok);
    REQUIRE(qr.total == 1);
    REQUIRE(qr.cases.first().id == QStringLiteral("case-01"));
    q.mode = QStringLiteral("case_evidence");
    q.caseId = QStringLiteral("case-01");
    qr = corpus.query(q, &err);
    REQUIRE(qr.ok);
    REQUIRE(qr.caseEvidence.size() == 4);
    REQUIRE(qr.caseHypotheses.size() == 1);
    REQUIRE(qr.caseFindings.size() == 1);
    REQUIRE(qr.caseEvidenceLinks.size() == 3);
    q.mode = QStringLiteral("observations");
    q.documentType = QStringLiteral("platform_inventory");
    qr = corpus.query(q, &err);
    REQUIRE(qr.ok);
    REQUIRE(qr.total == 1);

    const QJsonObject full = buildCaseFullJson(corpus, QStringLiteral("case-01"), &err);
    REQUIRE(full.value(QStringLiteral("ok")).toBool());
    REQUIRE(full.value(QStringLiteral("case")).toObject().value(QStringLiteral("id")).toString() == QStringLiteral("case-01"));
    REQUIRE(full.value(QStringLiteral("evidence")).toArray().size() == 4);
    REQUIRE(full.value(QStringLiteral("observations")).toArray().size() == 1);
    REQUIRE(full.value(QStringLiteral("evidenceLinks")).toArray().size() == 3);
    REQUIRE(full.value(QStringLiteral("timeline")).toArray().size() >= 7);

    // Deleting a hypothesis removes its links; deleting a case cascades all records.
    REQUIRE(corpus.deleteCaseHypothesis(QStringLiteral("hyp-01"), &err));
    REQUIRE(corpus.caseEvidenceLinks(QStringLiteral("case-01"), {}, &err).size() == 1);
    REQUIRE(corpus.deleteInvestigationCase(QStringLiteral("case-01"), &err));
    REQUIRE(corpus.investigationCases({}, {}, 50, 0, &err).isEmpty());
    REQUIRE(corpus.caseEvidence(QStringLiteral("case-01"), &err).isEmpty());
    REQUIRE(corpus.caseFindings(QStringLiteral("case-01"), &err).isEmpty());
    REQUIRE(corpus.integrityCheck(&err));
    corpus.close();
}

TEST_CASE("portable case bundles apply redaction before manifest/signature, detect tampering and import transactionally", "[forensics][bundle]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString dir = temp.filePath(QStringLiteral("corpus"));
    const QString cleanDir = temp.filePath(QStringLiteral("clean-corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(dir, &err));
    REQUIRE(corpus.importObservationBytes(readFixture(QStringLiteral("hardware_observation.json")), nullptr, &err));
    const ExchangeDocument hw = parseExchangeDocument(readFixture(QStringLiteral("hardware_observation.json")));
    const QString obsSha = hw.canonicalSha256;
    // Private analyst note/path/serial secret strings that must disappear when redacted.
    const QString secretNote = QStringLiteral("SECRET-NOTE-DO-NOT-LEAK-9381");
    const QString secretPath = QStringLiteral("/home/alice/private/secret-case-file.fd");
    REQUIRE(corpus.addInvestigationCase(makeCase(QStringLiteral("case-bundle"), QStringLiteral("Portable bundle case"),
                                                 QJsonObject{{QStringLiteral("firmwareSha256List"), QJsonArray{hex64(QLatin1Char('a'))}},
                                                             {QStringLiteral("notes"), QJsonArray{secretNote}},
                                                             {QStringLiteral("projectPaths"), QJsonArray{secretPath}}}),
                                        &err));
    CaseEvidenceRecord ev = makeEvidence(QStringLiteral("ev-obs"), QStringLiteral("case-bundle"), QStringLiteral("synthetic_fixture"), obsSha, QStringLiteral("Observation evidence"));
    ev.description = QStringLiteral("Synthetic description with path ") + secretPath;
    {
        const bool okEv = corpus.addCaseEvidence(ev, &err);
        INFO(err.toStdString());
        REQUIRE(okEv);
    }
    REQUIRE(corpus.addCaseHypothesis(CaseHypothesisRecord{QStringLiteral("hyp-b"), QStringLiteral("case-bundle"), QStringLiteral("Hypothesis"), QStringLiteral("Hypothesis statement "), QStringLiteral("proposed"), QStringLiteral("2026-12-19T00:00:03.000Z"), QStringLiteral("2026-12-19T00:00:03.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseFinding(CaseFindingRecord{QStringLiteral("find-b"), QStringLiteral("case-bundle"), QStringLiteral("hyp-b"), QStringLiteral("Finding"), QStringLiteral("Finding statement"), QStringLiteral("analyst_authored"), QStringLiteral("2026-12-19T00:00:04.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-b"), QStringLiteral("ev-obs"),
                                                              QStringLiteral("supporting"), QStringLiteral("Support note "), QString(), QString(), QString(), QString(), QString()},
                                       &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-b"), QStringLiteral("ev-obs"),
                                                              QStringLiteral("contradicting"), QStringLiteral("Contradiction note "), QString(), QString(), QString(), QString(), QString()},
                                       &err));

    const EvidenceSigningKeyPair kp = generateEphemeralTestKeyPair(&err);
    REQUIRE(kp.ok);
    CaseBundleExportOptions opts;
    opts.title = QStringLiteral("Portable synthetic bundle");
    opts.exportedAt = QStringLiteral("2026-12-19T00:00:10.000Z");
    opts.applyRedaction = true;
    opts.redactionPolicy.redactNotes = true;
    opts.redactionPolicy.redactSerialNumbers = true;
    opts.signingPrivateKeyPem = kp.privateKeyPem;
    opts.signerId = QStringLiteral("ephemeral-bundle-test");
    opts.signedAt = QStringLiteral("2026-12-19T00:00:10.000Z");
    opts.platformComparisons.append(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.platform.discrepancy-matrix.v1")},
                                                {QStringLiteral("summary"), QJsonObject{{QStringLiteral("domainRelation"), QStringLiteral("synthetic_mixed")}}},
                                                {QStringLiteral("limitations"), QJsonArray{QStringLiteral("No causation or defect claimed.")}}});
    QByteArray bundleBytes;
    CaseBundleVerification exported;
    {
        const bool okExport = exportCaseBundle(corpus, QStringLiteral("case-bundle"), opts, bundleBytes, exported, &err);
        INFO(err.toStdString());
        REQUIRE(okExport);
    }
    REQUIRE(exported.ok);
    REQUIRE(exported.verification.integrityVerified);
    REQUIRE(exported.verification.signatureValid);
    REQUIRE(exported.redacted);
    REQUIRE_FALSE(bundleBytes.contains(secretNote.toUtf8()));
    REQUIRE_FALSE(bundleBytes.contains(secretPath.toUtf8()));
    REQUIRE(bundleBytes.contains("[REDACTED:analyst_note]"));
    REQUIRE(bundleBytes.contains("[REDACTED:filesystem_path]"));
    REQUIRE_FALSE(bundleBytes.contains("privateKeyPem"));
    REQUIRE_FALSE(bundleBytes.contains("BEGIN PRIVATE KEY"));

    // Verify with signature states: unknown, known-untrusted, explicitly trusted.
    const CaseBundleVerification unknown = verifyCaseBundleBytes(bundleBytes, {}, &err);
    REQUIRE(unknown.ok);
    REQUIRE(unknown.verification.signatureValid);
    REQUIRE(unknown.verification.signerStatus == QStringLiteral("unknown"));
    REQUIRE_FALSE(unknown.verification.signerTrusted);
    CaseBundleVerificationOptions trustedOpts;
    trustedOpts.trustedPublicKeySha256 = {kp.publicKeySha256};
    const CaseBundleVerification trusted = verifyCaseBundleBytes(bundleBytes, trustedOpts, &err);
    REQUIRE(trusted.ok);
    REQUIRE(trusted.verification.signerStatus == QStringLiteral("trusted"));
    REQUIRE(trusted.verification.signerTrusted);
    CaseBundleVerificationOptions reqTrusted;
    reqTrusted.requireSignature = true;
    reqTrusted.requireTrustedSigner = true;
    const CaseBundleVerification rejectedTrust = verifyCaseBundleBytes(bundleBytes, reqTrusted, &err);
    REQUIRE_FALSE(rejectedTrust.ok);
    REQUIRE(err.contains(QStringLiteral("not explicitly trusted")));
    const CaseBundleVerification trustedReq = verifyCaseBundleBytes(bundleBytes, trustedOpts, &err);
    REQUIRE(trustedReq.ok);

    // Tampering with a section is caught; signature and integrity state separate correctly.
    QJsonObject root = QJsonDocument::fromJson(bundleBytes).object();
    QJsonObject tamperedRoot = root;
    tamperedRoot.insert(QStringLiteral("case"), QJsonObject{{QStringLiteral("id"), QStringLiteral("case-tampered")}});
    const QByteArray tampered = QJsonDocument(tamperedRoot).toJson(QJsonDocument::Indented);
    const CaseBundleVerification bad = verifyCaseBundleBytes(tampered, {}, &err);
    REQUIRE_FALSE(bad.ok);
    REQUIRE(bad.verification.integrityFailed);
    REQUIRE(bad.verification.integrityStatus == QStringLiteral("failed"));

    // Bundle claiming firmware bytes is refused; forbidden secret keys refused.
    QJsonObject firmwareClaim = root;
    firmwareClaim.insert(QStringLiteral("containsFirmwareBytes"), true);
    REQUIRE_FALSE(verifyCaseBundleBytes(QJsonDocument(firmwareClaim).toJson(), {}, &err).ok);
    QJsonObject secretKey = root;
    secretKey.insert(QStringLiteral("privateKeyPem"), QStringLiteral("forbidden"));
    REQUIRE_FALSE(verifyCaseBundleBytes(QJsonDocument(secretKey).toJson(), {}, &err).ok);

    // Transactional clean import with explicit trust.
    CorpusIndex clean;
    REQUIRE(clean.createNew(cleanDir, &err));
    QJsonObject imported;
    {
        const bool okImport = importCaseBundle(clean, bundleBytes, trustedOpts, &imported, &err);
        INFO(err.toStdString());
        REQUIRE(okImport);
    }
    REQUIRE(imported.value(QStringLiteral("caseId")).toString() == QStringLiteral("case-bundle"));
    REQUIRE(imported.value(QStringLiteral("evidenceImported")).toInt() == 1);
    REQUIRE(imported.value(QStringLiteral("hypothesesImported")).toInt() == 1);
    REQUIRE(imported.value(QStringLiteral("findingsImported")).toInt() == 1);
    REQUIRE(imported.value(QStringLiteral("linksImported")).toInt() == 2);
    REQUIRE(clean.observations({}, {}, {}, 10, 0, &err).size() == 1);
    const auto reopened = clean.investigationCase(QStringLiteral("case-bundle"), &err);
    REQUIRE(reopened.has_value());
    REQUIRE(reopened->title == QStringLiteral("Portable bundle case"));
    REQUIRE(clean.caseEvidence(QStringLiteral("case-bundle"), &err).size() == 1);
    REQUIRE(clean.caseEvidence(QStringLiteral("case-bundle"), &err).first().resolvedInCorpus);
    REQUIRE(clean.caseEvidenceLinks(QStringLiteral("case-bundle"), {}, &err).size() == 2);
    const QJsonObject verifications = clean.bundleVerifications(QStringLiteral("case-bundle"), 10, &err);
    REQUIRE(verifications.value(QStringLiteral("recordCount")).toInt() == 1);
    REQUIRE(clean.integrityCheck(&err));
    // Duplicate import refused without changing case records.
    REQUIRE_FALSE(importCaseBundle(clean, bundleBytes, trustedOpts, &imported, &err));
    REQUIRE(clean.investigationCases({}, {}, 50, 0, &err).size() == 1);

    // Tampered bundle import refused before creating the target case.
    const QString corruptDir = temp.filePath(QStringLiteral("corrupt-corpus"));
    CorpusIndex corrupt;
    REQUIRE(corrupt.createNew(corruptDir, &err));
    REQUIRE_FALSE(importCaseBundle(corrupt, tampered, {}, &imported, &err));
    REQUIRE(corrupt.investigationCases({}, {}, 50, 0, &err).isEmpty());
    REQUIRE_FALSE(importCaseBundle(corrupt, bundleBytes, [&]() {
        CaseBundleVerificationOptions o;
        o.requireTrustedSigner = true;
        return o; }(), &imported, &err));
    REQUIRE(corrupt.investigationCases({}, {}, 50, 0, &err).isEmpty());
    // Unsigned export has signature absent and verification separates states.
    CaseBundleExportOptions unsignedOpts = opts;
    unsignedOpts.signingPrivateKeyPem.clear();
    unsignedOpts.applyRedaction = false;
    QByteArray unsignedBytes;
    CaseBundleVerification unsignedVer;
    REQUIRE(exportCaseBundle(corpus, QStringLiteral("case-bundle"), unsignedOpts, unsignedBytes, unsignedVer, &err));
    REQUIRE(unsignedVer.verification.integrityVerified);
    REQUIRE_FALSE(unsignedVer.verification.signaturePresent);
    REQUIRE(unsignedVer.verification.signatureStatus == QStringLiteral("absent"));
    CaseBundleVerificationOptions reqSig;
    reqSig.requireSignature = true;
    REQUIRE_FALSE(verifyCaseBundleBytes(unsignedBytes, reqSig, &err).ok);
    REQUIRE(err.contains(QStringLiteral("signature is required")));

    // Report generation includes findings/hypotheses/verification history and escapes HTML.
    CaseReportOptions ropts;
    ropts.title = QStringLiteral("Synthetic case report");
    ropts.generatedAt = QStringLiteral("2026-12-19T00:00:11.000Z");
    ropts.platformComparisons.append(opts.platformComparisons);
    const CaseReportResult report = generateCaseReport(corpus, QStringLiteral("case-bundle"), ropts);
    REQUIRE(report.ok);
    REQUIRE(report.report.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.case-report.v1"));
    REQUIRE(report.report.value(QStringLiteral("findings")).toArray().size() == 1);
    REQUIRE(report.report.value(QStringLiteral("hypotheses")).toArray().size() == 1);
    REQUIRE(report.markdown.contains(QStringLiteral("Supporting evidence")));
    REQUIRE(report.markdown.contains(QStringLiteral("Contradicting evidence")));
    REQUIRE(report.markdown.contains(QStringLiteral("Limitations")));
    REQUIRE(report.html.contains("<!DOCTYPE html>"));
    REQUIRE(report.html.contains("&lt;") == false); // no unescaped raw angle-bracket secrets injected in this fixture
    corpus.close();
    clean.close();
    corrupt.close();
}

TEST_CASE("case bundle canonical observation identity tracks redaction and rejects mismatched pairs", "[forensics][bundle][interop]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(temp.filePath(QStringLiteral("corpus")), &err));
    const QByteArray observationBytes = readFixture(QStringLiteral("hardware_observation.json"));
    const ExchangeDocument original = parseExchangeDocument(observationBytes);
    REQUIRE(original.ok);
    REQUIRE(corpus.importObservationBytes(observationBytes, nullptr, &err));
    REQUIRE(corpus.addInvestigationCase(makeCase(QStringLiteral("case-canonical"), QStringLiteral("Canonical redaction case")), &err));
    CaseEvidenceRecord ev = makeEvidence(QStringLiteral("ev-obs"), QStringLiteral("case-canonical"), QStringLiteral("synthetic_fixture"),
                                         original.canonicalSha256, QStringLiteral("Observation evidence"));
    REQUIRE(corpus.addCaseEvidence(ev, &err));

    CaseBundleExportOptions opts;
    opts.title = QStringLiteral("Canonical observation bundle");
    opts.exportedAt = QStringLiteral("2026-12-19T00:00:10.000Z");
    opts.applyRedaction = true;
    opts.redactionPolicy.redactHostnames = true;
    QByteArray bundleBytes;
    CaseBundleVerification verification;
    REQUIRE(exportCaseBundle(corpus, QStringLiteral("case-canonical"), opts, bundleBytes, verification, &err));
    REQUIRE(verification.ok);
    REQUIRE_FALSE(bundleBytes.contains("lab-node-07"));
    REQUIRE(bundleBytes.contains("[REDACTED:hostname]"));
    const QJsonObject root = QJsonDocument::fromJson(bundleBytes).object();
    const QJsonObject obs = root.value(QStringLiteral("observations")).toArray().at(0).toObject();
    const QString canonical = obs.value(QStringLiteral("documentCanonical")).toString();
    const QByteArray expectedCanonical = canonicalExchangeJson(QJsonDocument(obs.value(QStringLiteral("document")).toObject()).toJson(QJsonDocument::Compact));
    REQUIRE_FALSE(expectedCanonical.isEmpty());
    REQUIRE(canonical.toUtf8() == expectedCanonical);
    const QString redactedSha = sha(expectedCanonical);
    REQUIRE(redactedSha != original.canonicalSha256);
    REQUIRE(obs.value(QStringLiteral("sha256")).toString() == redactedSha);
    REQUIRE(obs.value(QStringLiteral("digestAdjustedForRedaction")).toBool());
    const ExchangeDocument redacted = parseExchangeDocument(expectedCanonical);
    REQUIRE(redacted.ok);
    REQUIRE(redacted.canonicalSha256 == redactedSha);
    REQUIRE(redacted.payload.value(QStringLiteral("identity")).toObject().value(QStringLiteral("hostname")).toString() == QStringLiteral("[REDACTED:hostname]"));
    const QJsonObject evidence = root.value(QStringLiteral("evidence")).toArray().at(0).toObject();
    REQUIRE(evidence.value(QStringLiteral("sha256")).toString() == redactedSha);
    REQUIRE(evidence.value(QStringLiteral("sourceRef")).toString() == QStringLiteral("observation:") + redactedSha);

    CorpusIndex imported;
    REQUIRE(imported.createNew(temp.filePath(QStringLiteral("imported")), &err));
    QJsonObject importedOut;
    REQUIRE(importCaseBundle(imported, bundleBytes, {}, &importedOut, &err));
    const QVector<CorpusObservationRecord> stored = imported.observations({}, {}, {}, 10, 0, &err);
    REQUIRE(stored.size() == 1);
    REQUIRE(stored.first().sha256 == redactedSha);
    const auto storedEvidence = imported.caseEvidence(QStringLiteral("case-canonical"), &err);
    REQUIRE(storedEvidence.size() == 1);
    REQUIRE(storedEvidence.first().resolvedInCorpus);
    REQUIRE(imported.integrityCheck(&err));
    imported.close();

    // A bundle whose document object diverges from documentCanonical is refused with no rows.
    QJsonArray obsArray = root.value(QStringLiteral("observations")).toArray();
    QJsonObject tamperedObs = obsArray.at(0).toObject();
    QJsonObject tamperedDoc = tamperedObs.value(QStringLiteral("document")).toObject();
    tamperedDoc.insert(QStringLiteral("documentId"), QStringLiteral("tampered-document-id"));
    tamperedObs.insert(QStringLiteral("document"), tamperedDoc);
    obsArray[0] = tamperedObs;
    QJsonObject tamperedRoot = root;
    tamperedRoot.insert(QStringLiteral("observations"), obsArray);
    CorpusIndex rejected;
    REQUIRE(rejected.createNew(temp.filePath(QStringLiteral("rejected")), &err));
    QJsonObject rejectedOut;
    REQUIRE_FALSE(rejected.importCaseBundleTransaction(tamperedRoot, QJsonObject{}, sha(canonicalJson(tamperedRoot)), &rejectedOut, &err));
    REQUIRE(err.contains(QStringLiteral("canonical representation")));
    REQUIRE(rejected.observations({}, {}, {}, 10, 0, &err).isEmpty());
    REQUIRE(rejected.investigationCases({}, {}, 10, 0, &err).isEmpty());
    rejected.close();
    corpus.close();
}

TEST_CASE("firmware change impact groups observed changes without asserting behavior or vulnerability", "[forensics][impact]")
{
    const QJsonObject semantic{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.semantic-comparison.v1")},
        {QStringLiteral("ok"), true},
        {QStringLiteral("counts"), QJsonObject{{QStringLiteral("structuralChanges"), 2}}},
        {QStringLiteral("entries"), QJsonArray{
                                        QJsonObject{{QStringLiteral("componentId"), QStringLiteral("c1")}, {QStringLiteral("layer"), QStringLiteral("ffs_file")}, {QStringLiteral("name"), QStringLiteral("BootManagerDxe")}, {QStringLiteral("guid"), QStringLiteral("11111111-1111-1111-1111-111111111111")}, {QStringLiteral("changeClass"), QStringLiteral("modified")}, {QStringLiteral("confidence"), QStringLiteral("probable")}, {QStringLiteral("potentialFunctionalChange"), false}, {QStringLiteral("details"), QStringLiteral("Boot related file changed")}, {QStringLiteral("oldHash"), QStringLiteral("aa")}, {QStringLiteral("newHash"), QStringLiteral("bb")}},
                                        QJsonObject{{QStringLiteral("componentId"), QStringLiteral("c2")}, {QStringLiteral("layer"), QStringLiteral("executable")}, {QStringLiteral("name"), QStringLiteral("Driver.efi")}, {QStringLiteral("changeClass"), QStringLiteral("potential_functional_change")}, {QStringLiteral("confidence"), QStringLiteral("probable")}, {QStringLiteral("potentialFunctionalChange"), true}, {QStringLiteral("requiresFurtherInvestigation"), true}},
                                        QJsonObject{{QStringLiteral("componentId"), QStringLiteral("c3")}, {QStringLiteral("layer"), QStringLiteral("dependency_expression")}, {QStringLiteral("name"), QStringLiteral("depex")}, {QStringLiteral("changeClass"), QStringLiteral("modified")}, {QStringLiteral("confidence"), QStringLiteral("confirmed")}},
                                        QJsonObject{{QStringLiteral("componentId"), QStringLiteral("c4")}, {QStringLiteral("layer"), QStringLiteral("ffs_file")}, {QStringLiteral("name"), QStringLiteral("PlatformPei")}, {QStringLiteral("changeClass"), QStringLiteral("modified")}, {QStringLiteral("confidence"), QStringLiteral("probable")}},
                                        QJsonObject{{QStringLiteral("componentId"), QStringLiteral("c5")}, {QStringLiteral("layer"), QStringLiteral("section")}, {QStringLiteral("name"), QStringLiteral("config")}, {QStringLiteral("changeClass"), QStringLiteral("metadata_only")}, {QStringLiteral("confidence"), QStringLiteral("confirmed")}},
                                    }},
        {QStringLiteral("acpiTables"), QJsonArray{
                                           QJsonObject{{QStringLiteral("signature"), QStringLiteral("FACP")}, {QStringLiteral("oemTableId"), QStringLiteral("TEST")}, {QStringLiteral("change"), QStringLiteral("modified_payload")}, {QStringLiteral("oldLength"), 100}, {QStringLiteral("newLength"), 104}, {QStringLiteral("methodsAdded"), QJsonArray{QStringLiteral("_STA")}}, {QStringLiteral("methodsRemoved"), QJsonArray{}}, {QStringLiteral("oldPayloadHash"), QStringLiteral("cc")}, {QStringLiteral("newPayloadHash"), QStringLiteral("dd")}},
                                           QJsonObject{{QStringLiteral("signature"), QStringLiteral("APIC")}, {QStringLiteral("change"), QStringLiteral("unchanged")}},
                                       }},
        {QStringLiteral("warnings"), QJsonArray{QStringLiteral("structural comparison is bounded")}},
    };
    const QJsonArray embedded{QJsonObject{{QStringLiteral("path"), QStringLiteral("fs/init.sh")}, {QStringLiteral("change"), QStringLiteral("modified")}, {QStringLiteral("details"), QStringLiteral("Synthetic embedded delta")}}};
    const QJsonArray components{QJsonObject{{QStringLiteral("componentId"), QStringLiteral("openssl")}, {QStringLiteral("change"), QStringLiteral("version_changed")}, {QStringLiteral("details"), QStringLiteral("1.1.1 -> 3.0")}}};
    const QJsonArray expCmp{QJsonObject{{QStringLiteral("leftExperimentId"), QStringLiteral("exp-a")}, {QStringLiteral("rightExperimentId"), QStringLiteral("exp-b")}, {QStringLiteral("phasesAdded"), QJsonArray{QStringLiteral("done")}}, {QStringLiteral("phasesRemoved"), QJsonArray{}}, {QStringLiteral("acpiUnchanged"), 5}, {QStringLiteral("serialLinesDifferent"), 120}}};
    const FirmwareChangeImpact impact = buildFirmwareChangeImpact(semantic, QStringLiteral("old"), QStringLiteral("new"), embedded, components, expCmp, {QStringLiteral("campaign:test")});
    REQUIRE(impact.ok);
    REQUIRE(impact.totalRows >= 8);
    auto domain = [&](const QString &name) -> const ChangeImpactDomain * {
        for (const ChangeImpactDomain &d : impact.domains)
            if (d.domain == name)
                return &d;
        return nullptr;
    };
    REQUIRE(changeImpactDomainNames().size() == 10);
    REQUIRE(domain(QStringLiteral("acpi")) != nullptr);
    REQUIRE(domain(QStringLiteral("acpi"))->structuralChangeCount == 1);
    REQUIRE(domain(QStringLiteral("acpi"))->potentialRelevanceCount == 1);
    REQUIRE(domain(QStringLiteral("acpi"))->evidenceRefs.contains(QStringLiteral("semantic-acpi:FACP:TEST")));
    REQUIRE(domain(QStringLiteral("executable_metadata")) != nullptr);
    REQUIRE(domain(QStringLiteral("executable_metadata"))->potentialRelevanceCount == 1);
    REQUIRE(domain(QStringLiteral("dependency_declarations"))->rowCount == 1);
    REQUIRE(domain(QStringLiteral("firmware_configuration_metadata"))->rowCount == 1);
    REQUIRE(domain(QStringLiteral("boot_related_structures"))->rowCount == 1);
    REQUIRE(domain(QStringLiteral("platform_initialization"))->rowCount == 1);
    REQUIRE(domain(QStringLiteral("embedded_filesystems"))->rowCount == 1);
    REQUIRE(domain(QStringLiteral("software_components"))->rowCount == 1);
    REQUIRE(domain(QStringLiteral("experimental_observations"))->rowCount == 1);
    REQUIRE(domain(QStringLiteral("acpi"))->limitation.contains(QStringLiteral("not a vulnerability")));
    REQUIRE(domain(QStringLiteral("boot_related_structures"))->limitation.contains(QStringLiteral("heuristic only")));
    const QJsonObject json = firmwareChangeImpactToJson(impact);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.change-impact.v1"));
    const QString limitations = json.value(QStringLiteral("limitations")).toVariant().toStringList().join(QLatin1Char(' '));
    REQUIRE(limitations.contains(QStringLiteral("never proves runtime behavior")));
    REQUIRE(limitations.contains(QStringLiteral("causality")));
    REQUIRE_FALSE(buildFirmwareChangeImpact(QJsonObject{{QStringLiteral("schema"), QStringLiteral("wrong")}}).ok);
}

TEST_CASE("experiment campaigns validate budgets, cache conservative results and classify regressions", "[forensics][campaign]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString ws = temp.filePath(QStringLiteral("lab-workspace"));
    LabCampaignManifest manifest = syntheticManifest();
    QString err;
    REQUIRE(validateLabCampaignManifest(manifest, &err));
    const QJsonObject estimate = estimateLabCampaignResources(manifest, &err);
    INFO(err.toStdString());
    REQUIRE(estimate.value(QStringLiteral("ok")).toBool());
    REQUIRE(estimate.value(QStringLiteral("experimentCount")).toInt() == 3);
    REQUIRE(estimate.value(QStringLiteral("peakMemoryMiB")).toInt() == 256);
    REQUIRE(estimate.value(QStringLiteral("estimateFitsMemoryBudget")).toBool());
    REQUIRE(estimate.value(QStringLiteral("estimateFitsTimeoutBudget")).toBool());
    REQUIRE(estimate.value(QStringLiteral("estimateFitsDiskBudget")).toBool());

    // Resource-estimate rejection occurs before any QEMU launch.
    LabCampaignManifest tooBig = manifest;
    tooBig.maxConcurrency = 4;
    tooBig.memoryBudgetMiB = 512;
    REQUIRE_FALSE((estimateLabCampaignResources(tooBig, &err).isEmpty() && err.isEmpty()));
    LabCampaignRunOptions ro;
    ro.workspaceDir = ws;
    const LabCampaignResult blocked = runLabCampaign(tooBig, ro, {});
    REQUIRE_FALSE(blocked.ok);
    REQUIRE(blocked.error.contains(QStringLiteral("exceeds configured budget")));

    // Validation rejects unbounded/unsafe variant input.
    LabCampaignManifest bad = manifest;
    bad.variants[0].label = QStringLiteral("bad label");
    REQUIRE_FALSE(validateLabCampaignManifest(bad, &err));
    bad = manifest;
    bad.variants[0].repeats = 100;
    REQUIRE_FALSE(validateLabCampaignManifest(bad, &err));
    LabCampaignManifest tooMany = manifest;
    for (int i = 0; i < 16; ++i) {
        LabCampaignVariant v = manifest.variants.first();
        v.label = QStringLiteral("v%1").arg(i);
        v.repeats = 8;
        tooMany.variants.append(v);
    }
    REQUIRE_FALSE(validateLabCampaignManifest(tooMany, &err));

    // Dry-run plan creates queued items without executing QEMU.
    LabCampaignRunOptions planOpts;
    planOpts.workspaceDir = ws;
    planOpts.dryRun = true;
    const LabCampaignResult planned = runLabCampaign(manifest, planOpts, {});
    REQUIRE(planned.ok);
    REQUIRE(planned.state == QStringLiteral("planned"));
    REQUIRE(planned.items.size() == 3);
    REQUIRE(planned.items.first().state == QStringLiteral("queued"));
    REQUIRE_FALSE(planned.items.first().executed);

    // Workspace persistence and reconciliation of interrupted campaigns.
    REQUIRE(createLabCampaignWorkspace(ws, manifest, nullptr, nullptr, &err));
    const QString campaignDir = ws + QStringLiteral("/campaigns/camp-1");
    REQUIRE(QFileInfo::exists(campaignDir + QStringLiteral("/campaign-manifest.json")));
    REQUIRE(QFileInfo::exists(campaignDir + QStringLiteral("/campaign-result.json")));
    REQUIRE_FALSE(createLabCampaignWorkspace(ws, manifest, nullptr, nullptr, &err)); // no overwrite
    LabCampaignResult interrupted;
    REQUIRE(loadLabCampaignResultFile(campaignDir + QStringLiteral("/campaign-result.json"), interrupted, &err));
    interrupted.state = QStringLiteral("running");
    interrupted.items = {LabCampaignItemResult{0, QStringLiteral("i0"), QStringLiteral("reference"), 0, QStringLiteral("p"), QString(), QStringLiteral("running"), QString(), false, false, QStringLiteral("not_executed")},
                         LabCampaignItemResult{1, QStringLiteral("i1"), QStringLiteral("reference"), 1, QStringLiteral("p"), QString(), QStringLiteral("queued"), QString(), false, false, QStringLiteral("not_executed")}};
    REQUIRE(saveLabCampaignResultFile(campaignDir + QStringLiteral("/campaign-result.json"), interrupted, true, &err));
    const QJsonObject reconciled = reconcileInterruptedCampaign(campaignDir, &err);
    REQUIRE(reconciled.value(QStringLiteral("ok")).toBool());
    REQUIRE(reconciled.value(QStringLiteral("interruptedItems")).toInt() == 2);
    LabCampaignResult reconciledResult;
    REQUIRE(loadLabCampaignResultFile(campaignDir + QStringLiteral("/campaign-result.json"), reconciledResult, &err));
    REQUIRE(reconciledResult.state == QStringLiteral("interrupted"));
    REQUIRE(reconciledResult.items.at(0).state == QStringLiteral("interrupted"));
    REQUIRE(reconciledResult.items.at(1).state == QStringLiteral("interrupted"));
    REQUIRE(reconciledResult.ok == false);

    // Cache key identity includes all material inputs and rejects tampered cache entries.
    const LabExperimentProfile profile = fakeProfile();
    const QString key1 = labExperimentCacheKey(profile, QStringLiteral("10.2.1"), hex64(QLatin1Char('d')));
    REQUIRE(key1.size() == 64);
    REQUIRE(labExperimentCacheKey(profile, QStringLiteral("10.2.1"), hex64(QLatin1Char('d'))) == key1);
    LabExperimentProfile changed = profile;
    changed.timeoutMs = 30000;
    REQUIRE(labExperimentCacheKey(changed, QStringLiteral("10.2.1"), hex64(QLatin1Char('d'))) != key1);
    REQUIRE(labExperimentCacheKey(profile, QStringLiteral("8.2.2"), hex64(QLatin1Char('d'))) != key1);
    LabExperimentProfile changedMem = profile;
    changedMem.memoryMiB = 512;
    REQUIRE(labExperimentCacheKey(changedMem, QStringLiteral("10.2.1"), hex64(QLatin1Char('d'))) != key1);
    LabExperimentResult synthetic;
    synthetic.ok = true;
    synthetic.state = QStringLiteral("completed");
    synthetic.experimentId = QStringLiteral("exp-cache-original");
    synthetic.profileId = profile.id;
    synthetic.profileName = profile.name;
    synthetic.firmwareCodeSha256 = profile.firmwareCodeSha256;
    synthetic.firmwareVarsSha256 = profile.firmwareVarsSha256;
    synthetic.applicationSha256 = profile.applicationSha256;
    synthetic.applicationId = profile.applicationId;
    synthetic.qemuVersion = QStringLiteral("10.2.1");
    synthetic.startedAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    synthetic.finishedAt = QStringLiteral("2026-12-19T00:00:01.000Z");
    synthetic.durationMs = 1000;
    synthetic.serialBytes = 512;
    synthetic.processCleanedUp = true;
    synthetic.markersFound = {QStringLiteral("FSLAB:DONE:0")};
    synthetic.trace = parseLabSerialTrace(QByteArrayLiteral("FSLAB:DONE:0\r\n"));
    synthetic.trace.phases = {};
    synthetic.trace.acpiTables = {LabAcpiObservation{QStringLiteral("FACP"), QStringLiteral("TEST"), QStringLiteral("T"), 244, 3, true, true, 0, 0, false, false, QStringLiteral("guest_acpi_table_protocol_observation"), QStringLiteral("synthetic"), 0, false}};
    LabCampaignItemResult summary;
    summary.experimentId = synthetic.experimentId;
    summary.state = QStringLiteral("completed");
    summary.markersFound = synthetic.markersFound;
    summary.acpiSignatures = {QStringLiteral("FACP")};
    summary.executed = true;
    summary.executionMode = QStringLiteral("executed");
    REQUIRE(writeLabExperimentCacheEntry(ws, key1, synthetic, summary, QStringLiteral("10.2.1"), hex64(QLatin1Char('d')), &err));
    LabCampaignItemResult cached;
    QString relPath;
    QJsonObject cacheProv;
    REQUIRE(readLabExperimentCacheEntry(ws, key1, cached, relPath, cacheProv, &err));
    REQUIRE(cached.experimentId == QStringLiteral("exp-cache-original"));
    REQUIRE(cached.markersFound == synthetic.markersFound);
    REQUIRE(relPath == QStringLiteral("campaign-cache/%1/result.json").arg(key1));
    REQUIRE(cacheProv.value(QStringLiteral("cached")).toBool());
    REQUIRE(cacheProv.value(QStringLiteral("note")).toString().contains(QStringLiteral("not a new execution")));
    // Tampering with cached bytes invalidates reuse instead of returning a historical result as current.
    {
        QFile f(ws + QLatin1Char('/') + relPath);
        REQUIRE(f.open(QIODevice::ReadWrite));
        f.seek(0);
        f.write("X");
        f.close();
    }
    REQUIRE_FALSE(readLabExperimentCacheEntry(ws, key1, cached, relPath, cacheProv, &err));
    REQUIRE(err.contains(QStringLiteral("digest")));
    // Incomplete/truncated observations are not cached.
    LabExperimentResult incomplete = synthetic;
    incomplete.serialTruncated = true;
    const QString key2 = labExperimentCacheKey(changed, QStringLiteral("10.2.1"), hex64(QLatin1Char('d')));
    REQUIRE(writeLabExperimentCacheEntry(ws, key2, incomplete, summary, QStringLiteral("10.2.1"), hex64(QLatin1Char('d')), &err));
    REQUIRE_FALSE(readLabExperimentCacheEntry(ws, key2, cached, relPath, cacheProv, &err));

    // Regression matrix distinguishes semantics, nondeterminism, configuration and failures.
    LabCampaignResult regResult;
    regResult.campaignId = manifest.id;
    regResult.state = QStringLiteral("completed_with_failures");
    LabCampaignItemResult base = summary;
    base.index = 0;
    base.itemId = QStringLiteral("i0");
    base.variantLabel = QStringLiteral("reference");
    base.repeatIndex = 0;
    base.experimentId = QStringLiteral("e0");
    base.firmwareCodeSha256 = profile.firmwareCodeSha256;
    base.applicationSha256 = profile.applicationSha256;
    base.entryMode = QStringLiteral("direct_efi");
    base.durationMs = 1000;
    base.serialBytes = 500;
    base.phases = {QStringLiteral("done")};
    base.smbiosStructureTypes = {QStringLiteral("System Information")};
    base.effectiveConfiguration = QJsonObject{{QStringLiteral("machine"), QStringLiteral("q35")}, {QStringLiteral("acceleration"), QStringLiteral("tcg")}, {QStringLiteral("cpuModel"), QStringLiteral("qemu64")}, {QStringLiteral("cpuCount"), 1}, {QStringLiteral("memoryMiB"), 256}};
    LabCampaignItemResult timing = base;
    timing.index = 1;
    timing.itemId = QStringLiteral("i1");
    timing.experimentId = QStringLiteral("e1");
    timing.durationMs = 1150;
    timing.serialBytes = 520;
    LabCampaignItemResult semanticDiff = base;
    semanticDiff.index = 2;
    semanticDiff.itemId = QStringLiteral("i2");
    semanticDiff.experimentId = QStringLiteral("e2");
    semanticDiff.markersFound = {};
    semanticDiff.markersMissing = {QStringLiteral("FSLAB:DONE:0")};
    semanticDiff.state = QStringLiteral("completed");
    semanticDiff.phases = {};
    semanticDiff.acpiSignatures = {};
    LabCampaignItemResult configDiff = base;
    configDiff.index = 3;
    configDiff.itemId = QStringLiteral("i3");
    configDiff.experimentId = QStringLiteral("e3");
    configDiff.variantLabel = QStringLiteral("instrumented");
    configDiff.applicationSha256 = hex64(QLatin1Char('e'));
    configDiff.effectiveConfiguration.insert(QStringLiteral("memoryMiB"), 512);
    LabCampaignItemResult failed = base;
    failed.index = 4;
    failed.itemId = QStringLiteral("i4");
    failed.experimentId = QStringLiteral("e4");
    failed.state = QStringLiteral("failed");
    failed.error = QStringLiteral("synthetic failure");
    regResult.items = {base, timing, semanticDiff, configDiff, failed};
    regResult.completedExperiments = 4;
    regResult.failedExperiments = 1;
    const QJsonObject reg = analyzeLabCampaignRegression(manifest, regResult);
    REQUIRE(reg.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.lab.campaign-regression.v1"));
    REQUIRE(reg.value(QStringLiteral("baselineAvailable")).toBool());
    REQUIRE(reg.value(QStringLiteral("baselineItemIndex")).toInt() == 0);
    const QJsonObject comps = reg.value(QStringLiteral("comparisons")).toArray().at(1).toObject();
    REQUIRE(comps.value(QStringLiteral("classification")).toString() == QStringLiteral("nondeterministic_difference"));
    REQUIRE_FALSE(comps.value(QStringLiteral("semanticDifference")).toBool());
    REQUIRE(comps.value(QStringLiteral("nondeterministicDifference")).toBool());
    const QJsonObject comps2 = reg.value(QStringLiteral("comparisons")).toArray().at(2).toObject();
    REQUIRE(comps2.value(QStringLiteral("semanticDifference")).toBool());
    REQUIRE(comps2.value(QStringLiteral("classification")).toString() == QStringLiteral("observed_regression"));
    const QJsonObject comps3 = reg.value(QStringLiteral("comparisons")).toArray().at(3).toObject();
    REQUIRE(comps3.value(QStringLiteral("configurationDifference")).toBool());
    REQUIRE_FALSE(comps3.value(QStringLiteral("semanticDifference")).toBool());
    REQUIRE(comps3.value(QStringLiteral("classification")).toString() == QStringLiteral("configuration_difference"));
    const QJsonObject comps4 = reg.value(QStringLiteral("comparisons")).toArray().at(4).toObject();
    REQUIRE(comps4.value(QStringLiteral("classification")).toString() == QStringLiteral("failed_experiment"));
    const QJsonObject summaryMap = reg.value(QStringLiteral("summary")).toObject();
    REQUIRE(summaryMap.value(QStringLiteral("nondeterministicDifference")).toInt() == 1);
    REQUIRE(summaryMap.value(QStringLiteral("semanticDifference")).toInt() == 1);
    REQUIRE(summaryMap.value(QStringLiteral("observedRegression")).toInt() == 1);
    REQUIRE(summaryMap.value(QStringLiteral("failedExperiment")).toInt() == 1);

    const QJsonObject cmp = compareLabCampaignResults(regResult, regResult);
    REQUIRE(cmp.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.lab.campaign-comparison.v1"));
    REQUIRE(cmp.value(QStringLiteral("summary")).toObject().value(QStringLiteral("observed")).toString().isEmpty());
    REQUIRE(cmp.value(QStringLiteral("summary")).toObject().value(QStringLiteral("compared")).toInt() == 5);
    REQUIRE(cmp.value(QStringLiteral("summary")).toObject().value(QStringLiteral("sameSemanticSummary")).toInt() >= 1);
    REQUIRE(cmp.value(QStringLiteral("limitations")).toArray().size() >= 2);
}

TEST_CASE("research graph integrates imported observations, investigation cases and experiment campaigns", "[forensics][graph]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString dir = temp.filePath(QStringLiteral("corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(dir, &err));
    REQUIRE(corpus.importObservationBytes(readFixture(QStringLiteral("hardware_observation.json")), nullptr, &err));
    const ExchangeDocument hw = parseExchangeDocument(readFixture(QStringLiteral("hardware_observation.json")));
    REQUIRE(corpus.addInvestigationCase(makeCase(QStringLiteral("case-graph"), QStringLiteral("Graph case"),
                                                 QJsonObject{{QStringLiteral("firmwareSha256List"), QJsonArray{hex64(QLatin1Char('a'))}}}),
                                        &err));
    const QString evidenceId = QStringLiteral("ev-graph");
    CaseEvidenceRecord ev = makeEvidence(evidenceId, QStringLiteral("case-graph"), QStringLiteral("synthetic_fixture"), hw.canonicalSha256, QStringLiteral("Observation evidence"));
    REQUIRE(corpus.addCaseEvidence(ev, &err));
    REQUIRE(corpus.addCaseHypothesis(CaseHypothesisRecord{QStringLiteral("hyp-graph"), QStringLiteral("case-graph"), QStringLiteral("Hypothesis graph"), QStringLiteral("Statement"), QStringLiteral("proposed"), QStringLiteral("2026-12-19T00:00:03.000Z"), QStringLiteral("2026-12-19T00:00:03.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseFinding(CaseFindingRecord{QStringLiteral("find-graph"), QStringLiteral("case-graph"), QStringLiteral("hyp-graph"), QStringLiteral("Finding graph"), QStringLiteral("Statement"), QStringLiteral("derived_from_evidence"), QStringLiteral("2026-12-19T00:00:04.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-graph"), evidenceId,
                                                              QStringLiteral("contradicting"), QString(), QString(), QString(), QString(), QString(), QString()},
                                       &err));
    LabCampaignManifest manifest = syntheticManifest(QStringLiteral("camp-graph"));
    CorpusCampaignRecord camp;
    camp.id = manifest.id;
    camp.schema = manifest.schema;
    camp.name = manifest.name;
    camp.state = QStringLiteral("completed");
    camp.createdAt = manifest.createdAt;
    camp.updatedAt = QStringLiteral("2026-12-19T00:00:10.000Z");
    camp.manifestSha256 = campaignManifestSha256(manifest);
    camp.manifest = labCampaignManifestToJson(manifest);
    camp.result = QJsonObject{{QStringLiteral("items"), QJsonArray{QJsonObject{{QStringLiteral("experimentId"), QStringLiteral("exp-graph-1")}, {QStringLiteral("state"), QStringLiteral("completed")}, {QStringLiteral("cached"), false}, {QStringLiteral("executionMode"), QStringLiteral("executed")}, {QStringLiteral("firmwareCodeSha256"), hex64(QLatin1Char('a'))}}}}};
    REQUIRE(corpus.upsertCampaign(camp, &err));
    REQUIRE(corpus.campaigns({}, {}, 10, 0, &err).size() == 1);

    ResearchGraphInputs inputs;
    inputs.corpus = &corpus;
    ResearchGraphOptions go;
    go.maxNodes = 400;
    go.maxEdges = 800;
    const ResearchGraphResult graph = buildResearchKnowledgeGraph(inputs, go);
    REQUIRE(graph.ok);
    QSet<QString> nodeTypes, edgeTypes;
    for (const ResearchGraphNode &n : graph.nodes)
        nodeTypes.insert(n.type);
    for (const ResearchGraphEdge &e : graph.edges)
        edgeTypes.insert(e.type);
    REQUIRE(nodeTypes.contains(QStringLiteral("hardware_platform_observation")));
    REQUIRE(nodeTypes.contains(QStringLiteral("investigation_case")));
    REQUIRE(nodeTypes.contains(QStringLiteral("evidence_reference")));
    REQUIRE(nodeTypes.contains(QStringLiteral("hypothesis")));
    REQUIRE(nodeTypes.contains(QStringLiteral("finding")));
    REQUIRE(nodeTypes.contains(QStringLiteral("experiment_campaign")));
    REQUIRE(edgeTypes.contains(QStringLiteral("contains_evidence_reference")));
    REQUIRE(edgeTypes.contains(QStringLiteral("contains_hypothesis")));
    REQUIRE(edgeTypes.contains(QStringLiteral("contains_finding")));
    REQUIRE(edgeTypes.contains(QStringLiteral("evaluates_hypothesis")));
    REQUIRE(edgeTypes.contains(QStringLiteral("contradicted_by_evidence")));
    REQUIRE(edgeTypes.contains(QStringLiteral("references_recorded_artifact")));
    REQUIRE(edgeTypes.contains(QStringLiteral("contains_experiment")));
    bool foundUserDefined = false;
    for (const ResearchGraphEdge &e : graph.edges) {
        if (e.type == QStringLiteral("contradicted_by_evidence")) {
            REQUIRE(e.evidenceClass == QStringLiteral("user_defined"));
            foundUserDefined = e.userDefined;
        }
    }
    REQUIRE(foundUserDefined);
    corpus.close();
}

TEST_CASE("exchange canonical JSON v1 golden vectors match the documented profile", "[forensics][interop][conformance]")
{
    QFile file(fixtureDir() + QStringLiteral("conformance/canonical-json-v1-vectors.json"));
    REQUIRE(file.open(QIODevice::ReadOnly));
    const QJsonObject document = QJsonDocument::fromJson(file.readAll()).object();
    REQUIRE(document.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.exchange.canonical-conformance.v1"));
    REQUIRE(document.value(QStringLiteral("profile")).toString() == QStringLiteral("firmwarescope.exchange.canonical-json.v1"));
    const QJsonArray vectors = document.value(QStringLiteral("vectors")).toArray();
    REQUIRE(vectors.size() >= 75);
    int acceptedCount = 0;
    int rejectedCount = 0;
    for (const QJsonValue &vv : vectors) {
        const QJsonObject v = vv.toObject();
        const QString id = v.value(QStringLiteral("id")).toString();
        QByteArray input;
        if (v.contains(QStringLiteral("inputBase64")))
            input = QByteArray::fromBase64(v.value(QStringLiteral("inputBase64")).toString().toLatin1());
        else
            input = v.value(QStringLiteral("inputJson")).toString().toUtf8();
        QString err;
        const QByteArray canonical = canonicalExchangeJson(input, &err);
        const bool expectedAccepted = v.value(QStringLiteral("expectedStatus")).toString() == QStringLiteral("accepted");
        INFO(id.toStdString());
        if (expectedAccepted) {
            ++acceptedCount;
            REQUIRE(err.isEmpty());
            REQUIRE_FALSE(canonical.isEmpty());
            REQUIRE(canonical == v.value(QStringLiteral("expectedCanonical")).toString().toUtf8());
            const QString digest = QString::fromLatin1(QCryptographicHash::hash(canonical, QCryptographicHash::Sha256).toHex());
            REQUIRE(digest == v.value(QStringLiteral("expectedCanonicalSha256")).toString());
        } else {
            ++rejectedCount;
            REQUIRE_FALSE(err.isEmpty());
            REQUIRE(canonical.isEmpty());
        }
    }
    REQUIRE(acceptedCount >= 50);
    REQUIRE(rejectedCount >= 20);
}

TEST_CASE("exchange conformance document cases validate with expected digests and rejection behavior", "[forensics][interop][conformance]")
{
    const QString manifestPath = fixtureDir() + QStringLiteral("conformance/exchange-document-cases.json");
    QFile file(manifestPath);
    REQUIRE(file.open(QIODevice::ReadOnly));
    const QJsonObject manifest = QJsonDocument::fromJson(file.readAll()).object();
    REQUIRE(manifest.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.exchange.conformance-cases.v1"));
    const QJsonArray cases = manifest.value(QStringLiteral("cases")).toArray();
    REQUIRE(cases.size() >= 25);
    const QDir base = QFileInfo(manifestPath).dir();
    for (const QJsonValue &cv : cases) {
        const QJsonObject c = cv.toObject();
        const QString id = c.value(QStringLiteral("id")).toString();
        const QString path = base.filePath(c.value(QStringLiteral("file")).toString());
        QFile docFile(path);
        INFO(id.toStdString());
        REQUIRE(docFile.open(QIODevice::ReadOnly));
        const QByteArray bytes = docFile.readAll();
        const ExchangeDocument doc = parseExchangeDocument(bytes);
        const bool expectedValid = c.value(QStringLiteral("expectedValid")).toBool();
        REQUIRE(doc.ok == expectedValid);
        if (c.contains(QStringLiteral("expectedFromLegacySchema")))
            REQUIRE(doc.fromLegacySchema == c.value(QStringLiteral("expectedFromLegacySchema")).toBool());
        if (expectedValid) {
            const QString expectedType = c.value(QStringLiteral("documentType")).toString();
            if (!expectedType.isEmpty())
                REQUIRE(doc.documentType == expectedType);
            REQUIRE(doc.canonicalSha256 == c.value(QStringLiteral("expectedCanonicalSha256")).toString());
            const QByteArray sourceCanonical = canonicalExchangeJson(bytes);
            if (doc.fromLegacySchema) {
                const QByteArray convertedCompact = QJsonDocument(doc.convertedDocument).toJson(QJsonDocument::Compact);
                REQUIRE(doc.canonicalExchangeBytes == canonicalExchangeJson(convertedCompact));
                REQUIRE(doc.sourceCanonicalSha256 ==
                        QString::fromLatin1(QCryptographicHash::hash(sourceCanonical, QCryptographicHash::Sha256).toHex()));
            } else {
                REQUIRE(doc.canonicalExchangeBytes == sourceCanonical);
            }
            const QString expectedSource = c.value(QStringLiteral("expectedSourceCanonicalSha256")).toString();
            if (!expectedSource.isEmpty())
                REQUIRE(doc.sourceCanonicalSha256 == expectedSource);
        } else {
            for (const QJsonValue &code : c.value(QStringLiteral("expectedErrorCodes")).toArray()) {
                bool found = false;
                for (const ExchangeDiagnostic &d : doc.diagnostics)
                    if (d.severity == QStringLiteral("error") && d.code == code.toString())
                        found = true;
                REQUIRE(found);
            }
        }
    }
}

TEST_CASE("legacy hardware-scope observation conversion is deterministic and preserves source identity", "[forensics][interop][legacy]")
{
    const QByteArray input = readFixture(QStringLiteral("legacy_virtual_observation.json"));
    const ExchangeDocument first = parseExchangeDocument(input);
    const ExchangeDocument second = parseExchangeDocument(input);
    REQUIRE(first.ok);
    REQUIRE(second.ok);
    REQUIRE(first.fromLegacySchema);
    REQUIRE(first.documentType == QStringLiteral("virtual_laboratory_observation"));
    REQUIRE(first.observationDomain == QStringLiteral("virtual_runtime_observation"));
    REQUIRE(first.documentId == QStringLiteral("legacy-exp-legacy-synthetic"));
    REQUIRE(first.createdAt == QStringLiteral("2026-12-19T00:00:00.000Z"));
    REQUIRE(first.payload.value(QStringLiteral("state")).toString() == QStringLiteral("not_recorded"));
    REQUIRE(first.payload.value(QStringLiteral("experimentId")).toString() == QStringLiteral("exp-legacy-synthetic"));
    REQUIRE(first.payload.value(QStringLiteral("durationMs")).toInt() == 1234);
    REQUIRE(first.payload.value(QStringLiteral("serialBytes")).toInt() == 512);
    REQUIRE(first.payload.value(QStringLiteral("effectiveConfig")).toObject().value(QStringLiteral("machine")).toString() == QStringLiteral("q35"));
    REQUIRE(first.payload.value(QStringLiteral("acpiTables")).toArray().size() == 1);
    REQUIRE(first.payload.value(QStringLiteral("smbios")).toObject().value(QStringLiteral("entryFound")).toBool());
    REQUIRE(first.payload.value(QStringLiteral("legacySource")).toObject().value(QStringLiteral("schema")).toString() ==
            QStringLiteral("firmwarescope.lab.hardware-scope-observation.v1"));
    REQUIRE(first.provenance.sourceKind == QStringLiteral("legacy_virtual_observation"));
    REQUIRE(first.provenance.collectionMethod == QStringLiteral("legacy_virtual_observation_conversion"));
    REQUIRE_FALSE(first.provenance.synthetic);
    REQUIRE(first.provenance.legacySourceSchema == QStringLiteral("firmwarescope.lab.hardware-scope-observation.v1"));
    REQUIRE(first.provenance.legacySourceCanonicalSha256.size() == 64);
    REQUIRE(first.provenance.legacySourceRawSha256.size() == 64);
    REQUIRE(first.sourceCanonicalSha256 == first.provenance.legacySourceCanonicalSha256);
    REQUIRE(first.rawBytesSha256 == QString::fromLatin1(QCryptographicHash::hash(input, QCryptographicHash::Sha256).toHex()));
    REQUIRE(first.canonicalSha256 == second.canonicalSha256);
    REQUIRE(first.canonicalSha256 != first.sourceCanonicalSha256);
    REQUIRE_FALSE(first.convertedDocument.isEmpty());
    const QByteArray expectedBytes = readFixture(QStringLiteral("conformance/documents/legacy_virtual_observation.expected-v1.json"));
    const ExchangeDocument expected = parseExchangeDocument(expectedBytes);
    REQUIRE(expected.ok);
    REQUIRE(expected.documentType == QStringLiteral("virtual_laboratory_observation"));
    REQUIRE(expected.canonicalSha256 == first.canonicalSha256);
    REQUIRE(expected.provenance.legacySourceCanonicalSha256 == first.provenance.legacySourceCanonicalSha256);
    REQUIRE(expected.provenance.legacySourceRawSha256 == first.provenance.legacySourceRawSha256);
    // Re-reading the converted document and normalizing it must not change its identity.
    const ExchangeDocument convertedAgain = parseExchangeDocument(QJsonDocument(first.convertedDocument).toJson(QJsonDocument::Compact));
    REQUIRE(convertedAgain.ok);
    REQUIRE(convertedAgain.canonicalSha256 == first.canonicalSha256);
    for (const QString &name : {QStringLiteral("invalid_legacy_missing_timestamp.json"), QStringLiteral("invalid_legacy_missing_experiment.json"),
                                QStringLiteral("invalid_legacy_bad_generatedby.json")}) {
        QFile badFile(fixtureDir() + QStringLiteral("conformance/documents/") + name);
        REQUIRE(badFile.open(QIODevice::ReadOnly));
        const ExchangeDocument invalid = parseExchangeDocument(badFile.readAll());
        INFO(name.toStdString());
        REQUIRE_FALSE(invalid.ok);
        REQUIRE_FALSE(invalid.diagnostics.isEmpty());
    }
}
