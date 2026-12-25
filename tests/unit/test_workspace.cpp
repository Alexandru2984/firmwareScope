#include "forensics/CaseTemplates.h"
#include "forensics/CaseWorkflow.h"
#include "binary/Binary.h"
#include "firmware/FirmwareParser.h"
#include "knowledge/Knowledge.h"
#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "component/ComponentInventory.h"
#include "formats/EmbeddedFirmware.h"
#include "forensics/InteropExchange.h"
#include "projects/ProjectStore.h"
#include "research/CorpusIndex.h"
#include "workspace/DemoWorkspace.h"
#include "workspace/GlobalSearch.h"
#include "workspace/WorkspaceTools.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_message.hpp>

#include <QByteArray>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QString>
#include <QTemporaryDir>
#include <QVariant>

#include <atomic>

using namespace fs;

namespace {

QByteArray readAll(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return f.readAll();
}

QString sha256File(const QString &path)
{
    return QString::fromLatin1(QCryptographicHash::hash(readAll(path), QCryptographicHash::Sha256).toHex());
}

bool writeFile(const QString &path, const QByteArray &bytes)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly))
        return false;
    return f.write(bytes) == bytes.size();
}

QString fixturePath(const QString &relative)
{
    return QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QLatin1Char('/') + relative;
}

QByteArray observationFixture()
{
    return readAll(fixturePath(QStringLiteral("interop/hardware_observation.json")));
}

QString uniqueConn(const QString &prefix)
{
    static std::atomic<quint64> n{0};
    return QStringLiteral("ws_test_%1_%2").arg(prefix).arg(++n);
}

struct FixturePaths {
    QString firmware;
    QString project;
    QString corpus;
    QString firmwareSha;
};

FixturePaths makeProjectAndCorpus(const QTemporaryDir &temp)
{
    FixturePaths p;
    p.firmware = temp.filePath(QStringLiteral("firmware.bin"));
    REQUIRE(writeFile(p.firmware, QByteArrayLiteral("SYNTHETIC-FIRMWARE-FIXTURE-DO-NOT-EXECUTE")));
    p.firmwareSha = sha256File(p.firmware);
    p.project = temp.filePath(QStringLiteral("workspace.fsproj"));
    QString err;
    ProjectStore project;
    REQUIRE(project.createNew(p.project, &err));
    qint64 imageId = 0;
    REQUIRE(project.addImage(p.firmware, p.firmwareSha, QFileInfo(p.firmware).size(), QFileInfo(p.firmware).lastModified().toMSecsSinceEpoch(),
                             QStringLiteral("Synthetic test image"), &err, &imageId));
    REQUIRE(project.addBookmark(imageId, QStringLiteral("node:1"), QStringLiteral("Synthetic bookmark"), &err));
    REQUIRE(project.addNote(imageId, QStringLiteral("node:2"), QStringLiteral("Synthetic analyst note"), &err));
    REQUIRE(project.addGuidLabel(QStringLiteral("11111111-2222-3333-4444-555555555555"), QStringLiteral("Synthetic GUID label"), QStringLiteral("analyst"), &err));
    REQUIRE(project.addSavedSearch(QStringLiteral("Synthetic saved query"), QStringLiteral("synthetic"), QStringLiteral("knowledge"), &err));
    REQUIRE(project.saveProfile(QStringLiteral("Synthetic profile"), QStringLiteral("hex"), QStringLiteral("{}"), &err));
    REQUIRE(project.addArtifactVersion(QStringLiteral("Synthetic artifact"), p.firmwareSha, QFileInfo(p.firmware).size(), QStringLiteral("Synthetic version note"), &err));
    REQUIRE(project.addComparisonRecord(QStringLiteral("a") + QString(63, QLatin1Char('a')), QStringLiteral("b") + QString(63, QLatin1Char('b')),
                                        QStringLiteral("semantic"), QStringLiteral("{\"summary\":\"Synthetic comparison\"}"), &err));
    project.close();
    p.corpus = temp.filePath(QStringLiteral("corpus"));
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(p.corpus, &err));
    bool inserted = false;
    REQUIRE(corpus.importObservationBytes(observationFixture(), &inserted, &err));
    REQUIRE(inserted);
    const ExchangeDocument obs = parseExchangeDocument(observationFixture());
    REQUIRE(obs.ok);
    InvestigationCaseRecord c;
    c.id = QStringLiteral("case-workspace");
    c.title = QStringLiteral("Synthetic workspace case");
    c.description = QStringLiteral("Synthetic metadata-only case");
    c.status = QStringLiteral("open");
    c.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    REQUIRE(corpus.addInvestigationCase(c, &err));
    CaseEvidenceRecord ev;
    ev.id = QStringLiteral("ev-workspace");
    ev.caseId = c.id;
    ev.kind = QStringLiteral("observation_summary");
    ev.domain = QStringLiteral("synthetic_fixture");
    ev.title = QStringLiteral("Synthetic observation evidence");
    ev.description = QStringLiteral("Synthetic evidence description");
    ev.sha256 = obs.canonicalSha256;
    ev.sourceRef = QStringLiteral("observation:") + obs.canonicalSha256;
    ev.availability = QStringLiteral("available");
    REQUIRE(corpus.addCaseEvidence(ev, &err));
    corpus.close();
    return p;
}

} // namespace

TEST_CASE("workspace backup, verification, health and restore preserve metadata transactionally", "[workspace][backup]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const FixturePaths p = makeProjectAndCorpus(temp);
    const QString projectBefore = sha256File(p.project);
    const QString corpusBefore = sha256File(QDir(p.corpus).filePath(QStringLiteral("corpus.sqlite")));
    const QString firmwareBefore = sha256File(p.firmware);

    // Settings sanitation rejects secret-like keys instead of silently embedding them.
    QJsonObject badSettings{{QStringLiteral("ui"), QJsonObject{{QStringLiteral("theme"), QStringLiteral("dark")}}}};
    badSettings.insert(QStringLiteral("ai"), QJsonObject{{QStringLiteral("apiKey"), QStringLiteral("not-a-real-secret")}});
    QJsonObject sanitized;
    QString err;
    REQUIRE_FALSE(sanitizeWorkspaceSettings(badSettings, sanitized, &err));
    REQUIRE(err.contains(QStringLiteral("forbidden")));
    const QJsonObject settings{{QStringLiteral("ui/theme"), QStringLiteral("dark")}, {QStringLiteral("ui/language"), QStringLiteral("en")}, {QStringLiteral("hex/bytesPerRow"), 16}};
    REQUIRE(sanitizeWorkspaceSettings(settings, sanitized, &err));

    const QString backupDir = temp.filePath(QStringLiteral("workspace-backup"));
    WorkspaceBackupOptions opts;
    opts.projectPath = p.project;
    opts.corpusDir = p.corpus;
    opts.settings = sanitized;
    opts.note = QStringLiteral("Synthetic metadata-only backup");
    const QJsonObject created = createWorkspaceBackup(backupDir, opts, &err);
    INFO(err.toStdString());
    REQUIRE(created.value(QStringLiteral("ok")).toBool());
    REQUIRE(created.value(QStringLiteral("metadataOnly")).toBool());
    REQUIRE(created.value(QStringLiteral("containsFirmwareBytes")).toBool() == false);
    REQUIRE(QFileInfo(backupDir + QStringLiteral("/manifest.json")).isFile());
    REQUIRE(QFileInfo(backupDir + QStringLiteral("/project.fsproj")).isFile());
    REQUIRE(QFileInfo(backupDir + QStringLiteral("/corpus/corpus.sqlite")).isFile());
    REQUIRE(QFileInfo(backupDir + QStringLiteral("/settings.json")).isFile());
    // Consistent snapshots never modify the source databases or firmware image bytes.
    REQUIRE(sha256File(p.project) == projectBefore);
    REQUIRE(sha256File(QDir(p.corpus).filePath(QStringLiteral("corpus.sqlite"))) == corpusBefore);
    REQUIRE(sha256File(p.firmware) == firmwareBefore);
    // Refuses overwrite of an existing backup path and does not leave staging directories.
    REQUIRE_FALSE(createWorkspaceBackup(backupDir, opts, &err).value(QStringLiteral("ok")).toBool());
    REQUIRE(err.contains(QStringLiteral("Refusing"), Qt::CaseInsensitive));

    const QJsonObject verified = verifyWorkspaceBackup(backupDir, &err);
    INFO(err.toStdString());
    REQUIRE(verified.value(QStringLiteral("ok")).toBool());
    REQUIRE(verified.value(QStringLiteral("valid")).toBool());
    REQUIRE(verified.value(QStringLiteral("metadataOnly")).toBool());
    REQUIRE(verified.value(QStringLiteral("components")).toObject().contains(QStringLiteral("project")));
    REQUIRE(verified.value(QStringLiteral("components")).toObject().contains(QStringLiteral("corpus")));
    const QJsonObject manifest = verified.value(QStringLiteral("manifest")).toObject();
    REQUIRE(manifest.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.workspace-backup.v1"));
    REQUIRE(manifest.value(QStringLiteral("containsFirmwareBytes")).toBool() == false);
    REQUIRE(manifest.value(QStringLiteral("project")).toObject().value(QStringLiteral("schemaVersion")).toInt() == ProjectStore::kSchemaVersion);
    REQUIRE(manifest.value(QStringLiteral("corpus")).toObject().value(QStringLiteral("schemaVersion")).toInt() == CorpusIndex::kSchemaVersion);

    // Restore into a brand-new destination preserves records and does not modify the backup.
    const QString backupManifestShaBefore = sha256File(backupDir + QStringLiteral("/manifest.json"));
    const QString restoredDir = temp.filePath(QStringLiteral("restored-workspace"));
    const QJsonObject restored = restoreWorkspaceBackup(backupDir, restoredDir, &err);
    INFO(err.toStdString());
    REQUIRE(restored.value(QStringLiteral("ok")).toBool());
    REQUIRE(restored.value(QStringLiteral("restored")).toBool());
    REQUIRE(sha256File(backupDir + QStringLiteral("/manifest.json")) == backupManifestShaBefore);
    REQUIRE(QFileInfo(restored.value(QStringLiteral("restoredSettingsPath")).toString()).isFile());
    {
        ProjectStore rp;
        REQUIRE(rp.open(restored.value(QStringLiteral("restoredProjectPath")).toString(), &err));
        REQUIRE(rp.images(&err).size() == 1);
        REQUIRE(rp.images(&err).first().sha256.compare(p.firmwareSha, Qt::CaseInsensitive) == 0);
        REQUIRE(rp.bookmarks(rp.images(&err).first().id, &err).size() == 1);
        REQUIRE(rp.bookmarks(rp.images(&err).first().id, &err).first().label == QStringLiteral("Synthetic bookmark"));
        REQUIRE(rp.notes(rp.images(&err).first().id, &err).size() == 1);
        REQUIRE(rp.guidLabels(&err).size() == 1);
        REQUIRE(rp.profiles(&err).size() == 1);
        REQUIRE(rp.comparisonHistory(10, &err).size() == 1);
        rp.close();
    }
    {
        CorpusIndex rc;
        REQUIRE(rc.open(restored.value(QStringLiteral("restoredCorpusDir")).toString(), &err));
        REQUIRE(rc.observations({}, {}, {}, 10, 0, &err).size() == 1);
        REQUIRE(rc.investigationCase(QStringLiteral("case-workspace"), &err).has_value());
        REQUIRE(rc.caseEvidence(QStringLiteral("case-workspace"), &err).size() == 1);
        rc.close();
    }
    // Existing destination refusal.
    REQUIRE_FALSE(restoreWorkspaceBackup(backupDir, restoredDir, &err).value(QStringLiteral("ok")).toBool());
    REQUIRE(err.contains(QStringLiteral("Refusing"), Qt::CaseInsensitive));

    // Health inspection on source workspace: clean, read-only, digest option.
    const QJsonObject health = inspectWorkspaceHealth(p.project, p.corpus, true, &err);
    INFO(err.toStdString());
    REQUIRE(health.value(QStringLiteral("ok")).toBool());
    REQUIRE(health.value(QStringLiteral("healthy")).toBool());
    REQUIRE(health.value(QStringLiteral("readOnlyInspection")).toBool());
    REQUIRE(health.value(QStringLiteral("project")).toObject().value(QStringLiteral("counts")).toObject().value(QStringLiteral("images")).toInt() == 1);
    REQUIRE(health.value(QStringLiteral("corpus")).toObject().value(QStringLiteral("counts")).toObject().value(QStringLiteral("investigation_cases")).toInt() == 1);
    REQUIRE(sha256File(p.project) == projectBefore);

    // Missing/changed image warnings; verification never modifies source.
    QFile::remove(p.firmware);
    const QJsonObject missingHealth = inspectWorkspaceHealth(p.project, {}, false, &err);
    REQUIRE(missingHealth.value(QStringLiteral("ok")).toBool());
    REQUIRE(missingHealth.value(QStringLiteral("healthy")).toBool()); // advisory reference issue, not DB corruption
    REQUIRE(QString::fromUtf8(QJsonDocument(missingHealth.value(QStringLiteral("warnings")).toArray()).toJson(QJsonDocument::Compact)).contains(QStringLiteral("missing")));
    REQUIRE(writeFile(p.firmware, QByteArrayLiteral("DIFFERENT-CONTENT")));
    const QJsonObject changedHealth = inspectWorkspaceHealth(p.project, {}, true, &err);
    REQUIRE(changedHealth.value(QStringLiteral("ok")).toBool());
    REQUIRE(QString::fromUtf8(QJsonDocument(changedHealth.value(QStringLiteral("warnings")).toArray()).toJson(QJsonDocument::Compact)).contains(QStringLiteral("changed")));

    // Corrupt project file reports unhealthy without throwing.
    const QString corrupt = temp.filePath(QStringLiteral("corrupt.fsproj"));
    REQUIRE(writeFile(corrupt, QByteArrayLiteral("not a sqlite database")));
    const QJsonObject corruptHealth = inspectWorkspaceHealth(corrupt, {}, false, &err);
    REQUIRE(corruptHealth.value(QStringLiteral("ok")).toBool());
    REQUIRE_FALSE(corruptHealth.value(QStringLiteral("healthy")).toBool());
    REQUIRE_FALSE(corruptHealth.value(QStringLiteral("errors")).toArray().isEmpty());

    // Tampered backup is rejected before restore with no target directory created.
    QFile tamper(backupDir + QStringLiteral("/project.fsproj"));
    REQUIRE(tamper.open(QIODevice::WriteOnly | QIODevice::Append));
    tamper.write("TAMPER");
    tamper.close();
    const QJsonObject badVerify = verifyWorkspaceBackup(backupDir, &err);
    REQUIRE_FALSE(badVerify.value(QStringLiteral("ok")).toBool());
    REQUIRE_FALSE(badVerify.value(QStringLiteral("valid")).toBool());
    const QString failedTarget = temp.filePath(QStringLiteral("should-not-exist"));
    REQUIRE_FALSE(restoreWorkspaceBackup(backupDir, failedTarget, &err).value(QStringLiteral("ok")).toBool());
    REQUIRE_FALSE(QFileInfo::exists(failedTarget));
    // No staging leftovers remain beside the failed target.
    const QStringList leftovers = QDir(temp.path()).entryList({QStringLiteral("should-not-exist.restore-tmp-*")}, QDir::AllEntries | QDir::Hidden);
    REQUIRE(leftovers.isEmpty());
}

TEST_CASE("workspace restore migrates historical project schema copies only", "[workspace][migration]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString firmware = temp.filePath(QStringLiteral("legacy.bin"));
    REQUIRE(writeFile(firmware, QByteArrayLiteral("LEGACY-PROJECT-SYNTHETIC-FIRMWARE")));
    const QString firmwareSha = sha256File(firmware);
    const QString legacyProject = temp.filePath(QStringLiteral("legacy-v3.fsproj"));
    QString err;
    {
        ProjectStore creator;
        REQUIRE(creator.createDatabase(legacyProject, 3, &err));
    }
    // A real schema-v3 project with an image reference.
    {
        const QString conn = uniqueConn(QStringLiteral("legacy"));
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setDatabaseName(legacyProject);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version")));
        REQUIRE(q.next());
        REQUIRE(q.value(0).toInt() == 3);
        QSqlQuery ins(db);
        ins.prepare(QStringLiteral("INSERT INTO images(path, sha256, size, mtime_ms, label, status, added_at) VALUES(?, ?, ?, 0, 'Legacy image', 'unverified', '2026-01-01T00:00:00Z')"));
        ins.addBindValue(firmware);
        ins.addBindValue(firmwareSha);
        ins.addBindValue(QFileInfo(firmware).size());
        REQUIRE(ins.exec());
        db.close();
        db = QSqlDatabase();
        QSqlDatabase::removeDatabase(conn);
    }
    // Read-only search/health sees the historical schema and flags migration without altering it.
    const QString legacyBefore = sha256File(legacyProject);
    ProjectStore ro;
    REQUIRE_FALSE(ro.openReadOnly(legacyProject, &err));
    REQUIRE(err.contains(QStringLiteral("writable"), Qt::CaseInsensitive));
    REQUIRE(sha256File(legacyProject) == legacyBefore);
    const QJsonObject health = inspectWorkspaceHealth(legacyProject, {}, false, &err);
    REQUIRE(health.value(QStringLiteral("ok")).toBool());
    REQUIRE(health.value(QStringLiteral("healthy")).toBool());
    REQUIRE(health.value(QStringLiteral("project")).toObject().value(QStringLiteral("schemaVersion")).toInt() == 3);
    REQUIRE(health.value(QStringLiteral("project")).toObject().value(QStringLiteral("migrationRequired")).toBool());
    REQUIRE(sha256File(legacyProject) == legacyBefore);

    const QString backupDir = temp.filePath(QStringLiteral("legacy-backup"));
    WorkspaceBackupOptions opts;
    opts.projectPath = legacyProject;
    const QJsonObject created = createWorkspaceBackup(backupDir, opts, &err);
    REQUIRE(created.value(QStringLiteral("ok")).toBool());
    REQUIRE(created.value(QStringLiteral("manifest")).toObject().value(QStringLiteral("project")).toObject().value(QStringLiteral("schemaVersion")).toInt() == 3);
    REQUIRE(sha256File(legacyProject) == legacyBefore);
    const QJsonObject verified = verifyWorkspaceBackup(backupDir, &err);
    REQUIRE(verified.value(QStringLiteral("ok")).toBool());
    REQUIRE(verified.value(QStringLiteral("valid")).toBool());

    const QString restoredDir = temp.filePath(QStringLiteral("legacy-restored"));
    const QJsonObject restored = restoreWorkspaceBackup(backupDir, restoredDir, &err);
    INFO(err.toStdString());
    REQUIRE(restored.value(QStringLiteral("ok")).toBool());
    REQUIRE(restored.value(QStringLiteral("projectMigratedOnRestore")).toBool());
    REQUIRE(restored.value(QStringLiteral("projectBackupSchemaVersion")).toInt() == 3);
    REQUIRE(restored.value(QStringLiteral("projectSchemaVersion")).toInt() == ProjectStore::kSchemaVersion);
    ProjectStore migrated;
    REQUIRE(migrated.open(restored.value(QStringLiteral("restoredProjectPath")).toString(), &err));
    REQUIRE(migrated.images(&err).size() == 1);
    REQUIRE(migrated.images(&err).first().label == QStringLiteral("Legacy image"));
    migrated.close();
    // Source historical project was not migrated by backup/verify/restore.
    REQUIRE(sha256File(legacyProject) == legacyBefore);
}

TEST_CASE("corpus imports a real platform inventory without firmware digest or host serial data", "[workspace][corpus][interop]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QJsonObject doc = QJsonDocument::fromJson(observationFixture()).object();
    QJsonObject payload = doc.value(QStringLiteral("payload")).toObject();
    payload.remove(QStringLiteral("firmwareSha256"));
    QJsonObject identity = payload.value(QStringLiteral("identity")).toObject();
    identity.insert(QStringLiteral("hostname"), QStringLiteral("[REDACTED:hostname]"));
    identity.remove(QStringLiteral("systemSerial"));
    identity.remove(QStringLiteral("systemUuid"));
    payload.insert(QStringLiteral("identity"), identity);
    payload.insert(QStringLiteral("redactedFields"), QJsonArray{QStringLiteral("hostname")});
    payload.insert(QStringLiteral("missingFields"), QJsonArray{QStringLiteral("firmwareSha256"), QStringLiteral("acpiTables"), QStringLiteral("smbiosStructures")});
    doc.insert(QStringLiteral("payload"), payload);
    QJsonObject provenance = doc.value(QStringLiteral("provenance")).toObject();
    provenance.insert(QStringLiteral("synthetic"), false);
    provenance.insert(QStringLiteral("sourceKind"), QStringLiteral("local_read_only_collection"));
    provenance.insert(QStringLiteral("collectionMethod"), QStringLiteral("proc_sysfs_dmi_hwmon"));
    provenance.insert(QStringLiteral("notes"), QStringLiteral("Local read-only test observation without serial or UUID fields."));
    doc.insert(QStringLiteral("provenance"), provenance);
    doc.insert(QStringLiteral("observationDomain"), QStringLiteral("physical_hardware_observation"));
    doc.insert(QStringLiteral("documentId"), QStringLiteral("real-hardware-no-fw-digest"));
    const QByteArray bytes = QJsonDocument(doc).toJson(QJsonDocument::Compact);
    const ExchangeDocument parsed = parseExchangeDocument(bytes);
    REQUIRE(parsed.ok);

    const QString corpusDir = temp.filePath(QStringLiteral("corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(corpusDir, &err));
    bool inserted = false;
    REQUIRE(corpus.importObservationBytes(bytes, &inserted, &err));
    REQUIRE(err.isEmpty());
    REQUIRE(inserted);
    const auto rec = corpus.observation(parsed.canonicalSha256, &err);
    REQUIRE(rec.has_value());
    REQUIRE(rec->firmwareSha.isEmpty());
    REQUIRE_FALSE(rec->synthetic);
    REQUIRE(rec->documentType == QStringLiteral("platform_inventory"));
    REQUIRE(rec->observationDomain == QStringLiteral("physical_hardware_observation"));
    REQUIRE(rec->metadata.value(QStringLiteral("missingFields")).toArray().contains(QStringLiteral("firmwareSha256")));
    REQUIRE(rec->metadata.value(QStringLiteral("redactedFields")).toArray().contains(QStringLiteral("hostname")));
    REQUIRE(corpus.importObservationBytes(bytes, &inserted, &err));
    REQUIRE(err.isEmpty());
    REQUIRE_FALSE(inserted);
    // Other real exchange categories without a firmware digest (benchmark metadata and
    // telemetry windows) must also import with an empty firmware reference, never NULL.
    for (const QString &fixture : {QStringLiteral("benchmark_metadata.json"), QStringLiteral("telemetry_window.json")}) {
        const QByteArray docBytes = readAll(fixturePath(QStringLiteral("interop/") + fixture));
        const ExchangeDocument parsedDoc = parseExchangeDocument(docBytes);
        REQUIRE(parsedDoc.ok);
        REQUIRE(corpus.importObservationBytes(docBytes, &inserted, &err));
        REQUIRE(err.isEmpty());
        REQUIRE(inserted);
        const auto imported = corpus.observation(parsedDoc.canonicalSha256, &err);
        REQUIRE(imported.has_value());
        REQUIRE(imported->firmwareSha.isEmpty());
    }
    corpus.close();

    CorpusIndex ro;
    REQUIRE(ro.openReadOnly(corpusDir, &err));
    const auto rows = ro.observations(QStringLiteral("platform_inventory"), QStringLiteral("physical_hardware_observation"),
                                      QStringLiteral("no-fw-digest"), 10, 0, &err);
    REQUIRE(rows.size() == 1);
    REQUIRE(rows.first().firmwareSha.isEmpty());
    REQUIRE(rows.first().sourceId == parsed.provenance.sourceId);
    ro.close();
}

TEST_CASE("corpus read-only mode, snapshots and deep case search are bounded and non-mutating", "[workspace][corpus]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString corpusDir = temp.filePath(QStringLiteral("corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(corpusDir, &err));
    bool inserted = false;
    REQUIRE(corpus.importObservationBytes(observationFixture(), &inserted, &err));
    InvestigationCaseRecord c;
    c.id = QStringLiteral("case-deep");
    c.title = QStringLiteral("Needle Case Title");
    c.description = QStringLiteral("Case with needle-description");
    c.status = QStringLiteral("open");
    REQUIRE(corpus.addInvestigationCase(c, &err));
    CaseEvidenceRecord ev;
    ev.id = QStringLiteral("ev-deep");
    ev.caseId = c.id;
    ev.kind = QStringLiteral("observation_summary");
    ev.domain = QStringLiteral("synthetic_fixture");
    ev.title = QStringLiteral("Ev title");
    ev.description = QStringLiteral("needle-evidence-description");
    ev.sha256 = parseExchangeDocument(observationFixture()).canonicalSha256;
    ev.sourceRef = QStringLiteral("observation:") + ev.sha256;
    ev.availability = QStringLiteral("available");
    REQUIRE(corpus.addCaseEvidence(ev, &err));
    REQUIRE(corpus.addCaseHypothesis(CaseHypothesisRecord{QStringLiteral("hyp-deep"), c.id, QStringLiteral("Hyp title"), QStringLiteral("needle-hypothesis-statement"), QStringLiteral("proposed"), QStringLiteral("2026-12-19T00:00:00.000Z"), QStringLiteral("2026-12-19T00:00:00.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseFinding(CaseFindingRecord{QStringLiteral("find-deep"), c.id, QStringLiteral("hyp-deep"), QStringLiteral("Find title"), QStringLiteral("needle-finding-statement"), QStringLiteral("analyst_authored"), QStringLiteral("2026-12-19T00:00:00.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-deep"), ev.id,
                                                              QStringLiteral("supporting"), QStringLiteral("needle-link-note"), QString(),
                                                              QString(), QString(), QString(), QString()},
                                       &err));
    const QString snapshotPath = temp.filePath(QStringLiteral("corpus-snapshot.sqlite"));
    REQUIRE(corpus.backupDatabase(snapshotPath, &err));
    REQUIRE(QFileInfo(snapshotPath).size() > 0);
    REQUIRE_FALSE(corpus.backupDatabase(snapshotPath, &err));
    corpus.close();

    const QString dbPath = QDir(corpusDir).filePath(QStringLiteral("corpus.sqlite"));
    const QString dbBefore = sha256File(dbPath);
    CorpusIndex ro;
    REQUIRE(ro.openReadOnly(corpusDir, &err));
    REQUIRE(ro.schemaVersion() == CorpusIndex::kSchemaVersion);
    REQUIRE(ro.integrityCheck(&err));
    REQUIRE(ro.observations({}, {}, {}, 10, 0, &err).size() == 1);
    REQUIRE(ro.searchCaseRecords(QStringLiteral("needle"), {}, 100, 0, &err).size() == 5);
    REQUIRE(ro.searchCaseRecords(QStringLiteral("needle"), QStringLiteral("case_evidence"), 100, 0, &err).size() == 1);
    REQUIRE(ro.searchCaseRecords(QStringLiteral("needle"), QStringLiteral("case_evidence"), 100, 0, &err).first().id == QLatin1String("ev-deep"));
    REQUIRE(ro.searchCaseRecords(QStringLiteral("needle"), QStringLiteral("invalid_kind"), 100, 0, &err).isEmpty());
    REQUIRE(err.contains(QStringLiteral("Unsupported case search kind")));
    REQUIRE(ro.searchCaseRecords(QString(201, QLatin1Char('x')), {}, 100, 0, &err).isEmpty());
    REQUIRE_FALSE(ro.searchCaseRecords(QStringLiteral("needle"), {}, 10, 0, &err).isEmpty());
    ro.close();
    REQUIRE(sha256File(dbPath) == dbBefore);
    // Historical corpus schema rejection on read-only access does not rewrite schema version.
    {
        const QString conn = uniqueConn(QStringLiteral("corpus_downgrade"));
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setDatabaseName(dbPath);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = 2")));
        db.close();
        db = QSqlDatabase();
        QSqlDatabase::removeDatabase(conn);
    }
    const QString downgradedSha = sha256File(dbPath);
    CorpusIndex oldRo;
    REQUIRE_FALSE(oldRo.openReadOnly(corpusDir, &err));
    REQUIRE(err.contains(QStringLiteral("requires a writable open/migration"), Qt::CaseInsensitive));
    REQUIRE(sha256File(dbPath) == downgradedSha);
}

TEST_CASE("case templates provide reusable guidance without fabricating evidence or findings", "[workspace][templates]")
{
    const QVector<InvestigationTemplate> templates = builtInInvestigationTemplates();
    REQUIRE(templates.size() >= 5);
    QSet<QString> ids;
    for (const InvestigationTemplate &t : templates) {
        REQUIRE(t.ok);
        REQUIRE_FALSE(t.id.isEmpty());
        REQUIRE_FALSE(ids.contains(t.id));
        ids.insert(t.id);
        REQUIRE(t.id.contains(QStringLiteral("fabricated")) == false);
        REQUIRE_FALSE(t.limitations.isEmpty());
        REQUIRE_FALSE(t.checklist.isEmpty());
        REQUIRE_FALSE(t.description.isEmpty());
        const auto found = investigationTemplateById(t.id);
        REQUIRE(found.has_value());
        const QJsonObject round = investigationTemplateToJson(*found);
        InvestigationTemplate reparsed;
        QString err;
        REQUIRE(investigationTemplateFromJson(round, reparsed, &err));
        REQUIRE(reparsed.id == t.id);
        REQUIRE(reparsed.checklist == t.checklist);
    }
    REQUIRE(templates.first().id == QStringLiteral("blank"));
    REQUIRE(investigationTemplateById(QStringLiteral("firmware-revision-review")).has_value());

    // Custom template file round trip.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QJsonObject custom{{QStringLiteral("schema"), QStringLiteral("firmwarescope.investigation.template.v1")},
                             {QStringLiteral("formatVersion"), 1},
                             {QStringLiteral("id"), QStringLiteral("custom-review")},
                             {QStringLiteral("title"), QStringLiteral("Custom synthetic review")},
                             {QStringLiteral("description"), QStringLiteral("Custom guidance only.")},
                             {QStringLiteral("version"), QStringLiteral("1.0")},
                             {QStringLiteral("scope"), QStringLiteral("synthetic")},
                             {QStringLiteral("checklist"), QJsonArray{QStringLiteral("Record evidence explicitly.")}},
                             {QStringLiteral("suggestedQuestions"), QJsonArray{QStringLiteral("What remains unproven?")}},
                             {QStringLiteral("limitations"), QJsonArray{QStringLiteral("No fabricated findings.")}}};
    const QString customPath = temp.filePath(QStringLiteral("custom-template.json"));
    REQUIRE(writeFile(customPath, QJsonDocument(custom).toJson()));
    InvestigationTemplate loaded;
    QString err;
    REQUIRE(loadInvestigationTemplateFile(customPath, loaded, &err));
    REQUIRE(loaded.id == QStringLiteral("custom-review"));
    InvestigationCaseRecord c;
    c.id = QStringLiteral("case-template");
    c.title = QStringLiteral("Template case");
    c.status = QStringLiteral("open");
    REQUIRE(applyInvestigationTemplateToCase(loaded, c, &err));
    REQUIRE(c.description == QStringLiteral("Custom guidance only."));
    REQUIRE(c.metadata.value(QStringLiteral("templateId")).toString() == QStringLiteral("custom-review"));
    REQUIRE(c.metadata.value(QStringLiteral("template")).toObject().value(QStringLiteral("fabricatedEvidence")).toBool() == false);
    REQUIRE(c.metadata.value(QStringLiteral("templateChecklist")).toArray().size() == 1);
    REQUIRE(c.metadata.value(QStringLiteral("unresolvedQuestions")).toArray().size() == 1);
    const QJsonObject serialized = investigationCaseToJson(c);
    REQUIRE(serialized.value(QStringLiteral("metadata")).toObject().contains(QStringLiteral("template")));

    // Applying a template to a real corpus case creates no evidence/hypotheses/findings.
    const QString corpusDir = temp.filePath(QStringLiteral("corpus"));
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(corpusDir, &err));
    REQUIRE(corpus.addInvestigationCase(c, &err));
    REQUIRE(corpus.caseEvidence(c.id, &err).isEmpty());
    REQUIRE(corpus.caseHypotheses(c.id, &err).isEmpty());
    REQUIRE(corpus.caseFindings(c.id, &err).isEmpty());
    const auto full = buildCaseFullJson(corpus, c.id, &err);
    REQUIRE(full.value(QStringLiteral("ok")).toBool());
    REQUIRE(full.value(QStringLiteral("evidence")).toArray().isEmpty());
    REQUIRE(full.value(QStringLiteral("hypotheses")).toArray().isEmpty());
    REQUIRE(full.value(QStringLiteral("findings")).toArray().isEmpty());
    corpus.close();

    // Reject invalid schema, oversized checklist, deep JSON and unsafe/empty ids.
    QJsonObject wrong = custom;
    wrong.insert(QStringLiteral("schema"), QStringLiteral("wrong"));
    InvestigationTemplate invalid;
    REQUIRE_FALSE(investigationTemplateFromJson(wrong, invalid, &err));
    QJsonObject tooMany = custom;
    QJsonArray many;
    for (int i = 0; i < 40; ++i)
        many.append(QStringLiteral("item %1").arg(i));
    tooMany.insert(QStringLiteral("checklist"), many);
    REQUIRE_FALSE(investigationTemplateFromJson(tooMany, invalid, &err));
    QJsonObject badId = custom;
    badId.insert(QStringLiteral("id"), QStringLiteral("has space"));
    REQUIRE_FALSE(investigationTemplateFromJson(badId, invalid, &err));
    QJsonObject deep = custom;
    QJsonValue nested = QStringLiteral("leaf");
    for (int i = 0; i < 24; ++i)
        nested = QJsonObject{{QStringLiteral("n"), nested}};
    QJsonObject meta{{QStringLiteral("deep"), nested}};
    deep.insert(QStringLiteral("metadata"), meta);
    REQUIRE_FALSE(investigationTemplateFromJson(deep, invalid, &err));
}

TEST_CASE("global workspace search merges bounded metadata results with exact/substring labels", "[workspace][search]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const FixturePaths p = makeProjectAndCorpus(temp);
    QString err;
    ProjectStore project;
    REQUIRE(project.open(p.project, &err));
    const ProjectImage image = project.images(&err).first();
    REQUIRE(project.addBookmark(image.id, QStringLiteral("needle-bookmark-key"), QStringLiteral("Needle bookmark"), &err));
    REQUIRE(project.addNote(image.id, QStringLiteral("needle-note-key"), QStringLiteral("Needle analyst note"), &err));
    REQUIRE(project.addGuidLabel(QStringLiteral("11111111-2222-3333-4444-555555555555"), QStringLiteral("Needle GUID label"), QStringLiteral("analyst"), &err));
    REQUIRE(project.addSavedSearch(QStringLiteral("Needle search"), QStringLiteral("needle"), QStringLiteral("knowledge"), &err));
    REQUIRE(project.saveProfile(QStringLiteral("Needle profile"), QStringLiteral("hex"), QStringLiteral("{\"k\":\"needle\"}"), &err));
    REQUIRE(project.addArtifactVersion(QStringLiteral("Needle artifact"), p.firmwareSha, QFileInfo(p.firmware).size(), QStringLiteral("needle note"), &err));
    REQUIRE(project.addComparisonRecord(QString(64, QLatin1Char('a')), QString(64, QLatin1Char('b')), QStringLiteral("semantic"),
                                        QStringLiteral("{\"summary\":\"needle comparison\"}"), &err));
    ProjectKnowledgeEntity entity;
    entity.imageSha = p.firmwareSha;
    entity.kind = QStringLiteral("module");
    entity.stableKey = QStringLiteral("needle-module-key");
    entity.name = QStringLiteral("NeedleModule");
    entity.searchText = QStringLiteral("NeedleModule search text needle-entity");
    entity.payloadJson = QStringLiteral("{}");
    REQUIRE(project.upsertKnowledgeEntities({entity}, &err));

    CorpusIndex corpus;
    REQUIRE(corpus.open(p.corpus, &err));
    InvestigationCaseRecord needleCase;
    needleCase.id = QStringLiteral("case-needle");
    needleCase.title = QStringLiteral("Needle investigation case");
    needleCase.description = QStringLiteral("needle case description");
    needleCase.status = QStringLiteral("open");
    REQUIRE(corpus.addInvestigationCase(needleCase, &err));
    CaseEvidenceRecord needleEvidence;
    needleEvidence.id = QStringLiteral("ev-needle");
    needleEvidence.caseId = needleCase.id;
    needleEvidence.kind = QStringLiteral("observation_summary");
    needleEvidence.domain = QStringLiteral("synthetic_fixture");
    needleEvidence.title = QStringLiteral("Needle evidence title");
    needleEvidence.description = QStringLiteral("needle evidence description");
    needleEvidence.sha256 = parseExchangeDocument(observationFixture()).canonicalSha256;
    needleEvidence.sourceRef = QStringLiteral("observation:") + needleEvidence.sha256;
    needleEvidence.availability = QStringLiteral("available");
    REQUIRE(corpus.addCaseEvidence(needleEvidence, &err));
    REQUIRE(corpus.addCaseHypothesis(CaseHypothesisRecord{QStringLiteral("hyp-needle"), QStringLiteral("case-workspace"), QStringLiteral("Needle hypothesis"), QStringLiteral("needle-statement"), QStringLiteral("proposed"), QStringLiteral("2026-12-19T00:00:00.000Z"), QStringLiteral("2026-12-19T00:00:00.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseFinding(CaseFindingRecord{QStringLiteral("find-needle"), QStringLiteral("case-workspace"), QStringLiteral("hyp-needle"), QStringLiteral("Needle finding"), QStringLiteral("needle-finding-statement"), QStringLiteral("analyst_authored"), QStringLiteral("2026-12-19T00:00:00.000Z"), {}}, &err));
    REQUIRE(corpus.addCaseEvidenceLink(CaseEvidenceLinkRecord{QStringLiteral("hypothesis"), QStringLiteral("hyp-needle"), QStringLiteral("ev-workspace"),
                                                              QStringLiteral("supporting"), QStringLiteral("needle-link"), QString(), QString(), QString(), QString()},
                                       &err));
    CorpusCampaignRecord campaign;
    campaign.id = QStringLiteral("needle-campaign");
    campaign.schema = QStringLiteral("firmwarescope.lab.campaign.v1");
    campaign.name = QStringLiteral("Needle campaign");
    campaign.state = QStringLiteral("completed");
    campaign.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    campaign.updatedAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    campaign.manifest = QJsonObject{{QStringLiteral("id"), campaign.id}, {QStringLiteral("name"), campaign.name}};
    REQUIRE(corpus.upsertCampaign(campaign, &err));
    CorpusLabRecord lab;
    lab.id = QStringLiteral("needle-lab-record");
    lab.kind = QStringLiteral("experiment_result");
    lab.title = QStringLiteral("Needle lab record");
    lab.experimentId = QStringLiteral("needle-exp");
    REQUIRE(corpus.addLabRecord(lab, &err));
    corpus.close();
    const QString corpusDbBefore = sha256File(QDir(p.corpus).filePath(QStringLiteral("corpus.sqlite")));

    GlobalSearchQuery q;
    q.text = QStringLiteral("needle");
    q.scope = QStringLiteral("all");
    q.limit = 100;
    const QJsonObject all = searchWorkspace(&project, p.corpus, q, &err);
    INFO(err.toStdString());
    REQUIRE(all.value(QStringLiteral("ok")).toBool());
    REQUIRE(all.value(QStringLiteral("exactMatches")).toInt() >= 0);
    QSet<QString> categories;
    for (const QJsonValue &v : all.value(QStringLiteral("results")).toArray()) {
        const QJsonObject o = v.toObject();
        categories.insert(o.value(QStringLiteral("category")).toString());
        REQUIRE((o.value(QStringLiteral("matchType")).toString() == QStringLiteral("exact") || o.value(QStringLiteral("matchType")).toString() == QStringLiteral("substring")));
        REQUIRE(o.value(QStringLiteral("exact")).toBool() == (o.value(QStringLiteral("matchType")).toString() == QStringLiteral("exact")));
    }
    for (const QString &expected : {QStringLiteral("project_entity"), QStringLiteral("project_bookmark"), QStringLiteral("project_note"),
                                    QStringLiteral("project_guid_label"), QStringLiteral("project_saved_search"), QStringLiteral("project_profile"),
                                    QStringLiteral("project_artifact_version"), QStringLiteral("project_comparison"),
                                    QStringLiteral("investigation_case"), QStringLiteral("case_evidence"), QStringLiteral("case_hypothesis"),
                                    QStringLiteral("case_finding"), QStringLiteral("case_evidence_link"), QStringLiteral("experiment_campaign"),
                                    QStringLiteral("laboratory_record")}) {
        INFO(expected.toStdString());
        REQUIRE(categories.contains(expected));
    }
    // Exact equality is separated from substring.
    GlobalSearchQuery exactQ;
    exactQ.text = QStringLiteral("NeedleModule");
    exactQ.scope = QStringLiteral("knowledge");
    const QJsonObject exact = searchWorkspace(&project, p.corpus, exactQ, &err);
    REQUIRE(exact.value(QStringLiteral("ok")).toBool());
    REQUIRE(exact.value(QStringLiteral("results")).toArray().size() >= 1);
    REQUIRE(exact.value(QStringLiteral("results")).toArray().first().toObject().value(QStringLiteral("exact")).toBool());
    REQUIRE(exact.value(QStringLiteral("results")).toArray().first().toObject().value(QStringLiteral("source")).toString() == QStringLiteral("project"));
    GlobalSearchQuery approxQ;
    approxQ.text = QStringLiteral("needle");
    approxQ.scope = QStringLiteral("cases");
    const QJsonObject approx = searchWorkspace(&project, p.corpus, approxQ, &err);
    REQUIRE(approx.value(QStringLiteral("ok")).toBool());
    REQUIRE(approx.value(QStringLiteral("results")).toArray().first().toObject().value(QStringLiteral("exact")).toBool() == false);
    for (const QJsonValue &v : approx.value(QStringLiteral("results")).toArray())
        REQUIRE(v.toObject().value(QStringLiteral("source")).toString() == QStringLiteral("corpus"));
    // Observation search via synthetic unique field.
    GlobalSearchQuery obsQ;
    obsQ.text = QStringLiteral("SyntheticBoardCo");
    obsQ.scope = QStringLiteral("observations");
    const QJsonObject obs = searchWorkspace(&project, p.corpus, obsQ, &err);
    REQUIRE(obs.value(QStringLiteral("ok")).toBool());
    REQUIRE(obs.value(QStringLiteral("results")).toArray().size() == 1);
    REQUIRE(obs.value(QStringLiteral("results")).toArray().first().toObject().value(QStringLiteral("category")).toString() == QStringLiteral("observation_reference"));
    // Pagination and bounds.
    GlobalSearchQuery pageQ;
    pageQ.text = QStringLiteral("needle");
    pageQ.limit = 3;
    pageQ.offset = 2;
    const QJsonObject page = searchWorkspace(&project, p.corpus, pageQ, &err);
    REQUIRE(page.value(QStringLiteral("ok")).toBool());
    REQUIRE(page.value(QStringLiteral("results")).toArray().size() <= 3);
    REQUIRE(page.value(QStringLiteral("offset")).toInt() == 2);
    // Empty query returns no results with an explicit message; invalid scope/large query fail cleanly.
    GlobalSearchQuery emptyQ;
    const QJsonObject empty = searchWorkspace(&project, p.corpus, emptyQ, &err);
    REQUIRE(empty.value(QStringLiteral("ok")).toBool());
    REQUIRE(empty.value(QStringLiteral("results")).toArray().isEmpty());
    GlobalSearchQuery badScope;
    badScope.text = QStringLiteral("needle");
    badScope.scope = QStringLiteral("bogus");
    REQUIRE_FALSE(searchWorkspace(&project, p.corpus, badScope, &err).value(QStringLiteral("ok")).toBool());
    GlobalSearchQuery huge;
    huge.text = QString(201, QLatin1Char('n'));
    REQUIRE_FALSE(searchWorkspace(&project, p.corpus, huge, &err).value(QStringLiteral("ok")).toBool());
    // Search must not modify corpus DB/WAL content in a visible way; read-only open is used.
    REQUIRE(sha256File(QDir(p.corpus).filePath(QStringLiteral("corpus.sqlite"))) == corpusDbBefore);
    project.close();
}

TEST_CASE("global search component and symbol scopes exclude other corpus records", "[workspace][search]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString corpusDir = temp.filePath(QStringLiteral("corpus"));
    QString err;
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(corpusDir, &err));
    REQUIRE(corpus.addFirmware(fixturePath(QStringLiteral("embedded/fixture.sqfs")), CorpusAddOptions{}, nullptr, nullptr, &err));
    corpus.close();
    const auto categories = [&](const QString &scope) {
        GlobalSearchQuery q;
        q.text = QStringLiteral("lib");
        q.scope = scope;
        q.limit = 200;
        QSet<QString> found;
        for (const QJsonValue &v : searchWorkspace(nullptr, corpusDir, q, &err).value(QStringLiteral("results")).toArray())
            found.insert(v.toObject().value(QStringLiteral("category")).toString());
        return found;
    };
    const QSet<QString> component{QStringLiteral("corpus_component")};
    const QSet<QString> symbol{QStringLiteral("corpus_symbol")};
    REQUIRE(categories(QStringLiteral("components")) == component);
    REQUIRE(categories(QStringLiteral("symbols")) == symbol);
    REQUIRE(categories(QStringLiteral("records")) == component + symbol + QSet<QString>{QStringLiteral("corpus_artifact")});
}

TEST_CASE("synthetic demo workspace generation is labelled, valid and non-destructive", "[workspace][demo]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString demoDir = temp.filePath(QStringLiteral("demo"));
    QString err;
    const QJsonObject created = createSyntheticDemoWorkspace(demoDir, &err);
    INFO(err.toStdString());
    REQUIRE(created.value(QStringLiteral("ok")).toBool());
    REQUIRE(created.value(QStringLiteral("synthetic")).toBool());
    REQUIRE(created.value(QStringLiteral("containsFirmwareBytesFromExternalSources")).toBool() == false);
    REQUIRE(QFileInfo(created.value(QStringLiteral("firmwarePath")).toString()).isFile());
    ProjectStore project;
    REQUIRE(project.open(created.value(QStringLiteral("projectPath")).toString(), &err));
    REQUIRE(project.images(&err).size() == 1);
    REQUIRE(project.images(&err).first().label.contains(QStringLiteral("Synthetic"), Qt::CaseInsensitive));
    REQUIRE(project.bookmarks(project.images(&err).first().id, &err).size() == 1);
    project.close();
    CorpusIndex corpus;
    REQUIRE(corpus.openReadOnly(created.value(QStringLiteral("corpusDir")).toString(), &err));
    REQUIRE(corpus.observations({}, {}, {}, 10, 0, &err).size() == 1);
    REQUIRE(corpus.observations({}, {}, {}, 10, 0, &err).first().synthetic);
    REQUIRE(corpus.investigationCase(created.value(QStringLiteral("caseId")).toString(), &err).has_value());
    REQUIRE(corpus.caseEvidence(created.value(QStringLiteral("caseId")).toString(), &err).size() == 1);
    REQUIRE(corpus.caseHypotheses(created.value(QStringLiteral("caseId")).toString(), &err).isEmpty());
    REQUIRE(corpus.caseFindings(created.value(QStringLiteral("caseId")).toString(), &err).isEmpty());
    corpus.close();
    const QJsonObject again = createSyntheticDemoWorkspace(demoDir, &err);
    REQUIRE_FALSE(again.value(QStringLiteral("ok")).toBool());
    REQUIRE(err.contains(QStringLiteral("Refusing"), Qt::CaseInsensitive));
    const QJsonObject invalid = createSyntheticDemoWorkspace(temp.filePath(QStringLiteral("no/such/parent/demo")), &err);
    REQUIRE_FALSE(invalid.value(QStringLiteral("ok")).toBool());
}

TEST_CASE("knowledge indexing covers ACPI/AML, components and embedded paths for global search", "[workspace][knowledge]")
{
    QString err;
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QJsonObject demo = createSyntheticDemoWorkspace(temp.filePath(QStringLiteral("demo")), &err);
    REQUIRE(demo.value(QStringLiteral("ok")).toBool());
    auto source = FileByteSource::open(demo.value(QStringLiteral("firmwarePath")).toString());
    ParseOptions popts;
    popts.maxDepth = 8;
    popts.maxNodes = 256;
    auto image = parseFirmware(source, popts, {});
    REQUIRE(image != nullptr);
    REQUIRE(image->root != nullptr);

    AcpiScanResult acpi;
    AcpiTable table;
    table.signature = QStringLiteral("FACP");
    table.oemId = QStringLiteral("SYNTHID");
    table.oemTableId = QStringLiteral("SYNTHTBL");
    table.summary = QStringLiteral("Synthetic fixed ACPI description table");
    table.checksumValid = true;
    table.declaredLength = 244;
    table.fields.append(AcpiField{QStringLiteral("SCI_INT"), QStringLiteral("9")});
    acpi.tables.push_back(table);
    AmlAnalysisResult aml;
    aml.ok = true;
    aml.backend = QStringLiteral("acpi-synthetic-test");
    AmlObject obj;
    obj.kind = QStringLiteral("Method");
    obj.name = QStringLiteral("\\_SB.STA");
    obj.simpleName = QStringLiteral("STA");
    obj.tableSignature = QStringLiteral("FACP");
    obj.tableIndex = 0;
    obj.detail = QStringLiteral("Synthetic ACPI status method metadata");
    aml.objects.append(obj);
    ComponentInventoryResult comps;
    comps.ok = true;
    ComponentFinding cf;
    cf.id = QStringLiteral("synthetic-component");
    cf.name = QStringLiteral("SyntheticCryptoLib");
    cf.vendor = QStringLiteral("SyntheticVendor");
    cf.componentType = QStringLiteral("library");
    cf.version = QStringLiteral("1.2.3");
    cf.versionConfidence = QStringLiteral("probable");
    cf.identificationState = QStringLiteral("probable_identification");
    cf.confidence = QStringLiteral("probable");
    cf.evidence = QStringList{QStringLiteral("Synthetic binary marker")};
    cf.sourcePaths = QStringList{QStringLiteral("/usr/lib/libsynthetic.so")};
    comps.components.append(cf);
    EmbeddedImageResult embedded;
    embedded.ok = true;
    EmbeddedNode node;
    node.index = 4;
    node.name = QStringLiteral("synthetic.conf");
    node.path = QStringLiteral("/etc/synthetic.conf");
    node.formatId = QStringLiteral("squashfs");
    node.fileType = QStringLiteral("config");
    node.size = 128;
    node.provenance = QStringLiteral("Synthetic embedded fixture");
    embedded.nodes.append(node);
    EmbeddedAnalysisResult analysis;
    analysis.ok = true;
    EmbeddedPackageRecord pkg;
    pkg.nodeIndex = 4;
    pkg.sourcePath = QStringLiteral("/lib/opkg/status");
    pkg.manager = QStringLiteral("opkg");
    pkg.name = QStringLiteral("synthetic-package");
    pkg.version = QStringLiteral("1.0-1");
    analysis.packages.append(pkg);
    EmbeddedExecutable exe;
    exe.nodeIndex = 4;
    exe.path = QStringLiteral("/usr/bin/synthetic-tool");
    exe.format = QStringLiteral("ELF64");
    exe.arch = QStringLiteral("x86-64");
    exe.sha256 = QString(64, QLatin1Char('e'));
    exe.needed = QStringList{QStringLiteral("libsynthetic.so")};
    analysis.executables.append(exe);

    KnowledgeBuildInput input;
    input.imageSha = demo.value(QStringLiteral("firmwareSha256")).toString();
    input.imageLabel = QStringLiteral("Synthetic demo firmware");
    input.image = image.get();
    input.acpi = &acpi;
    input.aml = &aml;
    input.components = &comps;
    input.embedded = &embedded;
    input.embeddedAnalysis = &analysis;
    const KnowledgeBuildResult built = buildKnowledgeEntities(input, 4000);
    INFO(built.error.toStdString());
    REQUIRE(built.ok);
    QSet<QString> kinds;
    bool acpiNav = false, acpiObjNav = false, compNav = false, embNav = false, pkgNav = false, exeNav = false;
    for (const ProjectKnowledgeEntity &e : built.entities) {
        kinds.insert(e.kind);
        const QJsonObject p = QJsonDocument::fromJson(e.payloadJson.toUtf8()).object();
        const QString nav = p.value(QStringLiteral("navTarget")).toString();
        if (e.kind == QStringLiteral("acpi_table")) {
            REQUIRE(e.searchText.contains(QStringLiteral("SYNTHTBL")));
            REQUIRE(e.searchText.contains(QStringLiteral("SCI_INT")));
            acpiNav = nav.startsWith(QStringLiteral("acpi:"));
        }
        if (e.kind == QStringLiteral("acpi_object")) {
            REQUIRE(e.searchText.contains(QStringLiteral("ST")));
            acpiObjNav = nav.startsWith(QStringLiteral("acpi:"));
        }
        if (e.kind == QStringLiteral("component")) {
            REQUIRE(e.searchText.contains(QStringLiteral("SyntheticCryptoLib")));
            REQUIRE(e.name.contains(QStringLiteral("1.2.3")));
            compNav = nav.startsWith(QStringLiteral("component:"));
        }
        if (e.kind == QStringLiteral("embedded_path")) {
            REQUIRE(e.name == QStringLiteral("/etc/synthetic.conf"));
            embNav = nav.startsWith(QStringLiteral("embedded:"));
        }
        if (e.kind == QStringLiteral("embedded_package")) {
            REQUIRE(e.searchText.contains(QStringLiteral("synthetic-package")));
            pkgNav = nav.startsWith(QStringLiteral("embedded:"));
        }
        if (e.kind == QStringLiteral("embedded_executable")) {
            REQUIRE(e.searchText.contains(QStringLiteral("libsynthetic.so")));
            exeNav = nav.startsWith(QStringLiteral("embedded:"));
        }
    }
    for (const QString &k : {QStringLiteral("acpi_table"), QStringLiteral("acpi_object"), QStringLiteral("component"),
                             QStringLiteral("embedded_path"), QStringLiteral("embedded_package"), QStringLiteral("embedded_executable")}) {
        INFO(k.toStdString());
        REQUIRE(kinds.contains(k));
    }
    REQUIRE(acpiNav);
    REQUIRE(acpiObjNav);
    REQUIRE(compNav);
    REQUIRE(embNav);
    REQUIRE(pkgNav);
    REQUIRE(exeNav);
}

TEST_CASE("workspace backup restore migrates populated historical corpus snapshots and rejects future schemas", "[workspace][migration][corpus]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QString err;
    const QString legacyFirmware = temp.filePath(QStringLiteral("legacy-corpus-firmware.bin"));
    REQUIRE(writeFile(legacyFirmware, QByteArrayLiteral("LEGACY-CORPUS-SYNTHETIC-FIRMWARE")));

    auto downgradeCorpus = [](const QString &dbPath, int version) {
        const QString conn = uniqueConn(QStringLiteral("downgrade"));
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setDatabaseName(dbPath);
        REQUIRE(db.open());
        QSqlQuery q(db);
        if (version <= 3)
            REQUIRE(q.exec(QStringLiteral("DROP TABLE IF EXISTS binary_features")));
        if (version <= 2) {
            for (const QString &table : {QStringLiteral("bundle_verifications"), QStringLiteral("case_evidence_links"),
                                         QStringLiteral("case_findings"), QStringLiteral("case_hypotheses"),
                                         QStringLiteral("case_evidence"), QStringLiteral("investigation_cases"),
                                         QStringLiteral("campaign_experiment_links"), QStringLiteral("experiment_campaigns"),
                                         QStringLiteral("hardware_observations")})
                REQUIRE(q.exec(QStringLiteral("DROP TABLE IF EXISTS %1").arg(table)));
        }
        if (version <= 1)
            REQUIRE(q.exec(QStringLiteral("DROP TABLE lab_records")));
        REQUIRE(q.exec(QStringLiteral("UPDATE corpus_meta SET value='%1' WHERE key='schema_version'").arg(version)));
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = %1").arg(version)));
        db.close();
        db = QSqlDatabase();
        QSqlDatabase::removeDatabase(conn);
    };

    // Populated 0.8-era corpus schema v2 (firmware metadata + preserved laboratory record).
    const QString v2Dir = temp.filePath(QStringLiteral("corpus-v2"));
    {
        CorpusIndex creator;
        REQUIRE(creator.createNew(v2Dir, &err));
        CorpusAddOptions opts;
        opts.label = QStringLiteral("Historical v2 firmware");
        opts.includeEmbedded = false;
        opts.includeComponents = false;
        CorpusFirmwareRecord fw;
        bool inserted = false;
        REQUIRE(creator.addFirmware(legacyFirmware, opts, &fw, &inserted, &err));
        REQUIRE(inserted);
        CorpusLabRecord lab;
        lab.id = QStringLiteral("lab:v2-history");
        lab.kind = QStringLiteral("experiment_result");
        lab.title = QStringLiteral("Historical v2 lab record");
        lab.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
        REQUIRE(creator.addLabRecord(lab, &err));
        creator.close();
    }
    downgradeCorpus(QDir(v2Dir).filePath(QStringLiteral("corpus.sqlite")), 2);
    const QString v2DbBefore = sha256File(QDir(v2Dir).filePath(QStringLiteral("corpus.sqlite")));
    const QJsonObject v2Health = inspectWorkspaceHealth({}, v2Dir, false, &err);
    REQUIRE(v2Health.value(QStringLiteral("ok")).toBool());
    REQUIRE(v2Health.value(QStringLiteral("corpus")).toObject().value(QStringLiteral("schemaVersion")).toInt() == 2);
    REQUIRE(v2Health.value(QStringLiteral("corpus")).toObject().value(QStringLiteral("migrationRequired")).toBool());
    REQUIRE(sha256File(QDir(v2Dir).filePath(QStringLiteral("corpus.sqlite"))) == v2DbBefore);

    const QString v2Backup = temp.filePath(QStringLiteral("backup-v2"));
    WorkspaceBackupOptions bo;
    bo.corpusDir = v2Dir;
    const QJsonObject v2BackupResult = createWorkspaceBackup(v2Backup, bo, &err);
    INFO(err.toStdString());
    REQUIRE(v2BackupResult.value(QStringLiteral("ok")).toBool());
    REQUIRE(v2BackupResult.value(QStringLiteral("manifest")).toObject().value(QStringLiteral("corpus")).toObject().value(QStringLiteral("schemaVersion")).toInt() == 2);
    REQUIRE(sha256File(QDir(v2Dir).filePath(QStringLiteral("corpus.sqlite"))) == v2DbBefore);
    REQUIRE(verifyWorkspaceBackup(v2Backup, &err).value(QStringLiteral("valid")).toBool());
    const QString v2Restored = temp.filePath(QStringLiteral("restored-v2"));
    const QJsonObject v2RestoreResult = restoreWorkspaceBackup(v2Backup, v2Restored, &err);
    INFO(err.toStdString());
    REQUIRE(v2RestoreResult.value(QStringLiteral("ok")).toBool());
    REQUIRE(v2RestoreResult.value(QStringLiteral("corpusBackupSchemaVersion")).toInt() == 2);
    REQUIRE(v2RestoreResult.value(QStringLiteral("corpusSchemaVersion")).toInt() == CorpusIndex::kSchemaVersion);
    REQUIRE(v2RestoreResult.value(QStringLiteral("corpusMigratedOnRestore")).toBool());
    {
        CorpusIndex restored;
        REQUIRE(restored.open(v2RestoreResult.value(QStringLiteral("restoredCorpusDir")).toString(), &err));
        REQUIRE(restored.schemaVersion() == CorpusIndex::kSchemaVersion);
        const auto labs = restored.labRecords({}, {}, 10, 0, &err);
        REQUIRE(labs.size() == 1);
        REQUIRE(labs.first().id == QStringLiteral("lab:v2-history"));
        REQUIRE(restored.firmwares(&err).size() == 1);
        REQUIRE(restored.integrityCheck(&err));
        restored.close();
    }
    // Source historical v2 corpus was not migrated by backup/verify/restore.
    REQUIRE(sha256File(QDir(v2Dir).filePath(QStringLiteral("corpus.sqlite"))) == v2DbBefore);

    // Populated 0.7-era schema v1 corpus (firmware metadata only).
    const QString v1Dir = temp.filePath(QStringLiteral("corpus-v1"));
    {
        CorpusIndex creator;
        REQUIRE(creator.createNew(v1Dir, &err));
        CorpusAddOptions opts;
        opts.label = QStringLiteral("Historical v1 firmware");
        opts.includeEmbedded = false;
        opts.includeComponents = false;
        CorpusFirmwareRecord fw;
        bool inserted = false;
        REQUIRE(creator.addFirmware(legacyFirmware, opts, &fw, &inserted, &err));
        REQUIRE(inserted);
        creator.close();
    }
    downgradeCorpus(QDir(v1Dir).filePath(QStringLiteral("corpus.sqlite")), 1);
    const QString v1DbBefore = sha256File(QDir(v1Dir).filePath(QStringLiteral("corpus.sqlite")));
    const QString v1Backup = temp.filePath(QStringLiteral("backup-v1"));
    WorkspaceBackupOptions bo1;
    bo1.corpusDir = v1Dir;
    const QJsonObject v1BackupResult = createWorkspaceBackup(v1Backup, bo1, &err);
    INFO(err.toStdString());
    REQUIRE(v1BackupResult.value(QStringLiteral("ok")).toBool());
    REQUIRE(v1BackupResult.value(QStringLiteral("manifest")).toObject().value(QStringLiteral("corpus")).toObject().value(QStringLiteral("schemaVersion")).toInt() == 1);
    REQUIRE(verifyWorkspaceBackup(v1Backup, &err).value(QStringLiteral("valid")).toBool());
    REQUIRE(sha256File(QDir(v1Dir).filePath(QStringLiteral("corpus.sqlite"))) == v1DbBefore);
    const QString v1Restored = temp.filePath(QStringLiteral("restored-v1"));
    const QJsonObject v1RestoreResult = restoreWorkspaceBackup(v1Backup, v1Restored, &err);
    INFO(err.toStdString());
    REQUIRE(v1RestoreResult.value(QStringLiteral("ok")).toBool());
    REQUIRE(v1RestoreResult.value(QStringLiteral("corpusBackupSchemaVersion")).toInt() == 1);
    REQUIRE(v1RestoreResult.value(QStringLiteral("corpusSchemaVersion")).toInt() == CorpusIndex::kSchemaVersion);
    {
        CorpusIndex restored;
        REQUIRE(restored.open(v1RestoreResult.value(QStringLiteral("restoredCorpusDir")).toString(), &err));
        REQUIRE(restored.schemaVersion() == CorpusIndex::kSchemaVersion);
        REQUIRE(restored.firmwares(&err).size() == 1);
        REQUIRE(restored.integrityCheck(&err));
        restored.close();
    }
    REQUIRE(sha256File(QDir(v1Dir).filePath(QStringLiteral("corpus.sqlite"))) == v1DbBefore);

    // Newer unsupported schemas must be rejected without modification or downgrade.
    const QString futureDir = temp.filePath(QStringLiteral("corpus-future"));
    REQUIRE(QDir().mkpath(futureDir));
    REQUIRE(QFile::copy(QDir(v2Dir).filePath(QStringLiteral("corpus.sqlite")), QDir(futureDir).filePath(QStringLiteral("corpus.sqlite"))));
    downgradeCorpus(QDir(futureDir).filePath(QStringLiteral("corpus.sqlite")), CorpusIndex::kSchemaVersion + 1);
    const QString futureBefore = sha256File(QDir(futureDir).filePath(QStringLiteral("corpus.sqlite")));
    const QJsonObject futureHealth = inspectWorkspaceHealth({}, futureDir, false, &err);
    REQUIRE_FALSE(futureHealth.value(QStringLiteral("healthy")).toBool());
    REQUIRE_FALSE(futureHealth.value(QStringLiteral("errors")).toArray().isEmpty());
    REQUIRE(sha256File(QDir(futureDir).filePath(QStringLiteral("corpus.sqlite"))) == futureBefore);
    CorpusIndex futureOpen;
    REQUIRE_FALSE(futureOpen.open(futureDir, &err));
    REQUIRE((err.contains(QStringLiteral("newer"), Qt::CaseInsensitive) || err.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive)));
    REQUIRE(sha256File(QDir(futureDir).filePath(QStringLiteral("corpus.sqlite"))) == futureBefore);

    const QString futureProject = temp.filePath(QStringLiteral("future.fsproj"));
    {
        ProjectStore creator;
        REQUIRE(creator.createDatabase(futureProject, ProjectStore::kSchemaVersion, &err));
    }
    {
        const QString conn = uniqueConn(QStringLiteral("futureproj"));
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), conn);
        db.setDatabaseName(futureProject);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = 5")));
        db.close();
        db = QSqlDatabase();
        QSqlDatabase::removeDatabase(conn);
    }
    const QString futureProjectBefore = sha256File(futureProject);
    ProjectStore futureStore;
    REQUIRE_FALSE(futureStore.openReadOnly(futureProject, &err));
    REQUIRE_FALSE(futureStore.open(futureProject, &err));
    REQUIRE(err.contains(QStringLiteral("newer"), Qt::CaseInsensitive));
    REQUIRE(sha256File(futureProject) == futureProjectBefore);
    const QJsonObject futureProjectHealth = inspectWorkspaceHealth(futureProject, {}, false, &err);
    REQUIRE_FALSE(futureProjectHealth.value(QStringLiteral("healthy")).toBool());
    REQUIRE(sha256File(futureProject) == futureProjectBefore);
}
