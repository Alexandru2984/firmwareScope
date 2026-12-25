#include <catch2/catch_test_macros.hpp>

#include "core/Cancellation.h"
#include "development/DevelopmentBuild.h"
#include "development/DevelopmentCapabilities.h"
#include "development/DevelopmentInspection.h"
#include "development/DevelopmentMatrix.h"
#include "development/DevelopmentIntegration.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentTemplates.h"
#include "development/DevelopmentToolchain.h"
#include "development/DevelopmentTypes.h"
#include "development/DevelopmentValidation.h"
#include "development/DevelopmentWorkspace.h"
#include "development/Edk2Descriptors.h"
#include "executables/Executable.h"
#include "forensics/ResearchCaseIntegration.h"
#include "lab/LabCommon.h"
#include "lab/LabTooling.h"
#include "research/CorpusIndex.h"

#include <QDateTime>
#include <QDir>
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

namespace {

bool writeBytes(const QString &path, const QByteArray &bytes)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;
    return f.write(bytes) == bytes.size();
}

QByteArray readBytes(const QString &path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray{};
}

bool createProjectWorkspace(DevelopmentStore &store, const QString &parent, const QString &name, const QString &templateId,
                            QString &workspaceOut, DevelopmentWorkspaceContext &ctxOut, QString *error)
{
    DevelopmentProjectCreateOptions opts;
    opts.workspaceDir = parent + QLatin1Char('/') + name;
    opts.templateId = templateId;
    opts.projectId = name;
    opts.projectName = QStringLiteral("Development test %1").arg(name);
    opts.architecture = QStringLiteral("X64");
    const DevelopmentProjectCreateResult created = createDevelopmentProject(opts, CancellationToken{});
    if (!created.ok) {
        if (error)
            *error = created.error;
        return false;
    }
    workspaceOut = created.workspaceDir;
    return openDevelopmentWorkspace(workspaceOut, store, &ctxOut, true, false, CancellationToken{});
}

struct LocalToolchainReady {
    bool ready = false;
    DevelopmentToolchainInspection inspection;
};

LocalToolchainReady inspectLocalTools()
{
    LocalToolchainReady out;
    out.inspection = inspectDevelopmentToolchains({}, {}, CancellationToken{});
    out.ready = out.inspection.localUefiBuildReady;
    return out;
}

} // namespace

TEST_CASE("bounded EDK II descriptor parsers report metadata, duplicates and unsupported conditional constructs", "[development][descriptors]")
{
    const QString infText = QStringLiteral(
        "# derived from owner-authored synthetic descriptor\n"
        "[Defines]\n"
        "BASE_NAME = ExampleApp\n"
        "MODULE_TYPE = UEFI_APPLICATION\n"
        "ENTRY_POINT = efi_main\n"
        "VERSION_STRING = 1.0\n"
        "LIBRARY_CLASS = ExampleLib|Include/ExampleLib.h\n"
        "[Sources.X64]\n"
        "  Main.c | GCC\n"
        "  Shared.c\n"
        "  Main.c\n"
        "[Packages]\n"
        "  MdePkg/MdePkg.dec\n"
        "  MdePkg/MdePkg.dec\n"
        "[LibraryClasses]\n"
        "  UefiLib\n"
        "  UefiApplicationEntryPoint\n"
        "[Protocols]\n"
        "  gExampleProtocolGuid\n"
        "[Guids]\n"
        "  gExampleGuid\n"
        "[Ppis]\n"
        "  gExamplePpi\n"
        "[PcdsFixedAtBuild]\n"
        "  gExampleTokenSpaceGuid.PcdExample|0x10\n"
        "[Depex]\n"
        "  TRUE\n"
        "[BuildOptions]\n"
        "  GCC:*_*_*_CC_FLAGS = -DFOO\n"
        "[MysterySection]\n"
        "  Unknown = 1\n"
        "!if $(ARCH) == X64\n"
        "BASE_NAME = ConditionalIgnored\n"
        "!endif\n");
    const Edk2InfModel inf = parseEdk2InfText(infText, QStringLiteral("Example.inf"));
    REQUIRE(inf.ok);
    REQUIRE(inf.baseName == QStringLiteral("ExampleApp"));
    REQUIRE(inf.moduleType == QStringLiteral("UEFI_APPLICATION"));
    REQUIRE(inf.entryPoint == QStringLiteral("efi_main"));
    REQUIRE(inf.sources.size() == 3);
    REQUIRE(inf.sources.first().architecture == QStringLiteral("X64"));
    REQUIRE(inf.sources.first().suffixFlags == QStringLiteral("GCC"));
    REQUIRE(inf.packages.size() == 2);
    REQUIRE(inf.libraries.size() == 2);
    REQUIRE(inf.protocols.size() == 1);
    REQUIRE(inf.guids.size() == 1);
    REQUIRE(inf.ppis.size() == 1);
    REQUIRE(inf.pcds.size() == 1);
    REQUIRE(inf.pcds.first().name == QStringLiteral("PcdExample"));
    REQUIRE(inf.pcds.first().value == QStringLiteral("0x10"));
    REQUIRE(inf.depexDeclarations.contains(QStringLiteral("TRUE")));
    REQUIRE(inf.buildOptions.size() == 1);
    REQUIRE(inf.unsupportedSections.contains(QStringLiteral("MYSTerysection")) == false);
    REQUIRE(!inf.unsupportedSections.isEmpty());
    REQUIRE(inf.conditionalDirectives.size() >= 2);
    REQUIRE(std::any_of(inf.diagnostics.cbegin(), inf.diagnostics.cend(), [](const DescriptorDiagnostic &d) { return d.code == QStringLiteral("duplicate_declaration"); }));
    REQUIRE(std::any_of(inf.diagnostics.cbegin(), inf.diagnostics.cend(), [](const DescriptorDiagnostic &d) { return d.code == QStringLiteral("unsupported_section"); }));
    const QJsonObject infJson = edk2InfToJson(inf);
    REQUIRE(infJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.edk2-inf.v1"));
    REQUIRE(infJson.value(QStringLiteral("declarationLevelOnly")).toBool());
    REQUIRE(infJson.value(QStringLiteral("sources")).toArray().size() == 3);

    const QString decText = QStringLiteral(
        "[Defines]\nPACKAGE_NAME = ExamplePkg\nPACKAGE_GUID = 11111111-2222-3333-4444-555555555555\nPACKAGE_VERSION = 0.5\n"
        "[Includes]\nInclude\n[LibraryClasses.common]\n  ExampleLib|Include/ExampleLib.h\n[Guids]\n  gGuidOne = { 1, 2, 3 }\n"
        "[Protocols]\n  gProtocolOne = { 4, 5, 6 }\n[Ppis]\n  gPpiOne = { 7, 8, 9 }\n"
        "[PcdsFeatureFlag]\n  gToken.FeaturePcd|TRUE\n[UnknownDec]\n  X = Y\n");
    const Edk2DecModel dec = parseEdk2DecText(decText, QStringLiteral("Example.dec"));
    REQUIRE(dec.ok);
    REQUIRE(dec.packageName == QStringLiteral("ExamplePkg"));
    REQUIRE(dec.packageVersion == QStringLiteral("0.5"));
    REQUIRE(dec.includes.size() == 1);
    REQUIRE(dec.libraryClasses.size() == 1);
    REQUIRE(dec.libraryClasses.first().architecture.isEmpty());
    REQUIRE(dec.guids.size() == 1);
    REQUIRE(dec.protocols.size() == 1);
    REQUIRE(dec.ppis.size() == 1);
    REQUIRE(dec.pcds.size() == 1);
    REQUIRE(dec.pcds.first().pcdType == QStringLiteral("FeatureFlag"));
    REQUIRE(!dec.unsupportedSections.isEmpty());

    const QString dscText = QStringLiteral(
        "[Defines]\nPLATFORM_NAME = ExamplePlatform\nSUPPORTED_ARCHITECTURES = X64|AARCH64\nBUILD_TARGETS = DEBUG|RELEASE\n"
        "FLASH_DEFINITION = Platform/Example.fdf\n[LibraryClasses.X64]\n  ExampleLib|Library/ExampleLib.inf\n"
        "[Components]\n  Application/One/One.inf\n  Application/One/One.inf\n  MdeModulePkg/Universal/Thing/Thing.inf {\n    <LibraryClasses>\n      Foo|Bar\n    }\n"
        "!include Conditional.dsc\n[PcdsDynamicDefault]\n  gToken.DynamicPcd|1\n[BuildOptions]\n  GCC:*_*_*_CC_FLAGS = -O2\n[Other]\n  Z=1\n");
    const Edk2DscModel dsc = parseEdk2DscText(dscText, QStringLiteral("Example.dsc"));
    REQUIRE(dsc.ok);
    REQUIRE(dsc.platformName == QStringLiteral("ExamplePlatform"));
    REQUIRE(dsc.supportedArchitectures == QStringList{QStringLiteral("X64"), QStringLiteral("AARCH64")});
    REQUIRE(dsc.buildTargets == QStringList{QStringLiteral("DEBUG"), QStringLiteral("RELEASE")});
    REQUIRE(dsc.flashDefinition == QStringLiteral("Platform/Example.fdf"));
    REQUIRE(dsc.components.size() == 2); // duplicate direct path preserved
    REQUIRE(dsc.components.first().path == QStringLiteral("Application/One/One.inf"));
    REQUIRE(dsc.components.last().path == QStringLiteral("Application/One/One.inf"));
    REQUIRE(!dsc.conditionalOrUnsupportedDeclarations.isEmpty());
    REQUIRE(dsc.pcds.size() == 1);
    REQUIRE(dsc.pcds.first().pcdType == QStringLiteral("DynamicDefault"));
    REQUIRE(dsc.buildOptions.size() == 1);
    REQUIRE(dsc.conditionalDirectives.contains(QStringLiteral("!include Conditional.dsc")));
    REQUIRE(!dsc.unsupportedSections.isEmpty());
    REQUIRE(std::any_of(dsc.diagnostics.cbegin(), dsc.diagnostics.cend(), [](const DescriptorDiagnostic &d) { return d.code == QStringLiteral("duplicate_declaration"); }));

    const QString fdfText = QStringLiteral(
        "[Defines]\nDEFINE FV_NAME = ExampleFv\n[FD.ExampleFd]\nBaseAddress = 0x0\nSize = 0x100000\n[FV.ExampleFv]\nBlockSize = 0x1000\n"
        "FvNameGuid = 11111111-2222-3333-4444-555555555555\nINF Application/One/One.inf\n0x1000|0x2000\n"
        "[Rule.Common.UEFI_APPLICATION]\n  FILE FREEFORM { }\n");
    const Edk2FdfModel fdf = parseEdk2FdfText(fdfText, QStringLiteral("Example.fdf"));
    REQUIRE(fdf.ok);
    REQUIRE(fdf.firmwareDevices.contains(QStringLiteral("ExampleFd")));
    REQUIRE(fdf.firmwareVolumes.contains(QStringLiteral("ExampleFv")));
    REQUIRE(fdf.regions.size() >= 2);
    REQUIRE(!fdf.components.isEmpty());
    REQUIRE(fdf.components.first().path.toLower().endsWith(QStringLiteral(".inf")));
    REQUIRE(fdf.rules.size() >= 1);

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString badUtf8 = temp.filePath(QStringLiteral("bad.inf"));
    REQUIRE(writeBytes(badUtf8, QByteArray::fromHex("5b446566696e65735d0a0aff")));
    const Edk2InfModel badInf = parseEdk2InfFile(badUtf8);
    REQUIRE_FALSE(badInf.ok);
    REQUIRE(std::any_of(badInf.diagnostics.cbegin(), badInf.diagnostics.cend(), [](const DescriptorDiagnostic &d) { return d.code == QStringLiteral("invalid_encoding"); }));
    const QJsonObject unsupported = inspectEdk2DescriptorFile(temp.filePath(QStringLiteral("unknown.txt")));
    REQUIRE_FALSE(unsupported.value(QStringLiteral("ok")).toBool());
    REQUIRE(unsupported.value(QStringLiteral("kind")).toString() == QStringLiteral("unknown"));
}

TEST_CASE("original development templates generate independent verifiable projects without overwriting", "[development][templates]")
{
    const QVector<DevelopmentTemplateInfo> templates = developmentTemplates();
    REQUIRE(templates.size() == 6);
    QSet<QString> ids;
    for (const DevelopmentTemplateInfo &t : templates) {
        REQUIRE_FALSE(ids.contains(t.id));
        ids.insert(t.id);
        REQUIRE(t.benignReadOnly);
        REQUIRE(!t.expectedSerialMarkers.isEmpty());
    }
    REQUIRE(ids.contains(QStringLiteral("minimal_console")));
    REQUIRE(ids.contains(QStringLiteral("versioned_hello")));
    REQUIRE(ids.contains(QStringLiteral("system_info_observer")));
    REQUIRE(ids.contains(QStringLiteral("diagnostic_markers")));
    REQUIRE(ids.contains(QStringLiteral("serial_observation")));
    REQUIRE(ids.contains(QStringLiteral("library_application")));

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const DevelopmentProjectPreview preview = previewDevelopmentProject(QStringLiteral("minimal_console"), QStringLiteral("previewproj"), QStringLiteral("Preview Project"), QStringLiteral("X64"));
    REQUIRE(preview.ok);
    REQUIRE(preview.files.size() >= 8);
    REQUIRE(preview.preview.value(QStringLiteral("overwriteExisting")).toBool(false) == false);
    REQUIRE(QDir(temp.path()).entryList(QDir::AllEntries | QDir::NoDotAndDotDot).isEmpty());

    for (const QString &id : ids) {
        const QString dir = temp.filePath(QStringLiteral("proj-%1").arg(id));
        DevelopmentProjectCreateOptions opts;
        opts.workspaceDir = dir;
        opts.templateId = id;
        opts.projectId = (QStringLiteral("proj-") + id).left(64);
        opts.projectName = QStringLiteral("Original template %1").arg(id);
        const DevelopmentProjectCreateResult created = createDevelopmentProject(opts, CancellationToken{});
        INFO(created.error.toStdString());
        REQUIRE(created.ok);
        REQUIRE_FALSE(created.buildAuthorized);
        REQUIRE(QFileInfo::exists(dir + QStringLiteral("/project-manifest.json")));
        DevelopmentProjectManifest manifest;
        QString merr;
        REQUIRE(loadDevelopmentProjectManifestFile(dir + QStringLiteral("/project-manifest.json"), manifest, &merr));
        REQUIRE(manifest.trustClass == QString::fromLatin1(kTrustOwnerAuthored));
        REQUIRE_FALSE(manifest.buildAuthorized);
        REQUIRE(manifest.templateId == id);
        REQUIRE(manifest.architecture == QStringLiteral("X64"));
        REQUIRE(manifest.entryPoint == QStringLiteral("efi_main"));
        REQUIRE(manifest.declaredSourceFiles.size() >= 3);
        const DevelopmentSourceInspection inspection = inspectDevelopmentSourceTree(dir, CancellationToken{});
        INFO(inspection.error.toStdString());
        REQUIRE(inspection.ok);
        REQUIRE(inspection.projectManifestValid);
        REQUIRE(inspection.packageCount == 1);
        REQUIRE(inspection.moduleCount == (id == QStringLiteral("library_application") ? 2 : 1));
        REQUIRE(inspection.platformCount == 1);
        REQUIRE(inspection.flashDefinitionCount == 1);
        REQUIRE(inspection.sourceFileCount >= 1);
        REQUIRE(inspection.nodes.size() >= 5);
        REQUIRE(inspection.edges.size() >= 5);
        bool sawObservedSource = false;
        for (const DevelopmentDependencyEdge &e : inspection.edges) {
            if (e.relation == QStringLiteral("declares_source") && e.state == QStringLiteral("observed"))
                sawObservedSource = true;
        }
        REQUIRE(sawObservedSource);
        bool sawCompilerError = false;
        for (const DescriptorDiagnostic &d : inspection.diagnostics) {
            if (d.severity == QStringLiteral("error"))
                sawCompilerError = true;
        }
        REQUIRE_FALSE(sawCompilerError);
        if (id == QStringLiteral("library_application")) {
            bool sawLibraryObserved = false;
            for (const DevelopmentDependencyEdge &e : inspection.edges) {
                if (e.relation == QStringLiteral("uses_library_class") && e.state == QStringLiteral("observed"))
                    sawLibraryObserved = true;
            }
            REQUIRE(sawLibraryObserved);
        }
    }
    // Existing destination is refused without modifying it.
    const QString existing = temp.filePath(QStringLiteral("proj-minimal_console"));
    const QString originalManifest = QString::fromUtf8(readBytes(existing + QStringLiteral("/project-manifest.json")));
    DevelopmentProjectCreateOptions collision;
    collision.workspaceDir = existing;
    collision.templateId = QStringLiteral("minimal_console");
    collision.projectId = QStringLiteral("collision");
    collision.projectName = QStringLiteral("Collision");
    const DevelopmentProjectCreateResult collisionResult = createDevelopmentProject(collision, CancellationToken{});
    REQUIRE_FALSE(collisionResult.ok);
    REQUIRE(collisionResult.error.contains(QStringLiteral("already exists"), Qt::CaseInsensitive));
    REQUIRE(originalManifest == QString::fromUtf8(readBytes(existing + QStringLiteral("/project-manifest.json"))));
    // Traversal and invalid identifiers are rejected.
    DevelopmentProjectCreateOptions badName;
    badName.workspaceDir = temp.filePath(QStringLiteral("bad/project"));
    badName.templateId = QStringLiteral("minimal_console");
    badName.projectId = QStringLiteral("../escape");
    badName.projectName = QStringLiteral("Bad");
    REQUIRE_FALSE(createDevelopmentProject(badName, CancellationToken{}).ok);
    // Cancellation before publish leaves no destination directory.
    DevelopmentProjectCreateOptions cancelledOpts;
    const QString cancelledDir = temp.filePath(QStringLiteral("cancelled-project"));
    cancelledOpts.workspaceDir = cancelledDir;
    cancelledOpts.templateId = QStringLiteral("minimal_console");
    cancelledOpts.projectId = QStringLiteral("cancelledproject");
    cancelledOpts.projectName = QStringLiteral("Cancelled Project");
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_FALSE(createDevelopmentProject(cancelledOpts, cancelled).ok);
    REQUIRE_FALSE(QFileInfo::exists(cancelledDir));
    const QStringList leftovers = QDir(temp.path()).entryList({QStringLiteral(".fsdev-create-*")}, QDir::Dirs | QDir::Hidden);
    REQUIRE(leftovers.isEmpty());
}

TEST_CASE("development store schema migrations preserve rows, roll back failures and reject future schemas", "[development][store][migration]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString v1Path = temp.filePath(QStringLiteral("v1.sqlite"));
    QString err;
    REQUIRE(createDevelopmentDatabaseV1(v1Path, &err));
    const QString v1Conn = QStringLiteral("fsdev_test_v1_") + QUuid::createUuid().toString(QUuid::Id128);
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), v1Conn);
        db.setDatabaseName(v1Path);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("INSERT INTO workspaces(id, project_name, source_root, revision_label, architecture, template_id, trust_class, build_authorized, manifest_json, metadata_json, created_at, updated_at) VALUES('legacy','Legacy Project','/tmp/legacy','v1','X64','minimal_console','owner_authored_original',0,'{}','{}','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")));
        REQUIRE(q.exec(QStringLiteral("INSERT INTO build_profiles(id, name, project_id, profile_json, created_at, updated_at) VALUES('legacyprof','Legacy Profile','legacy','{}','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")));
        db.close();
    }
    QSqlDatabase::removeDatabase(v1Conn);
    // Read-only open of older schema is refused explicitly without modifying it.
    {
        DevelopmentStore ro;
        REQUIRE_FALSE(ro.openReadOnly(v1Path, &err));
        REQUIRE(err.contains(QStringLiteral("migration"), Qt::CaseInsensitive));
    }
    // Simulated migration failure rolls back all steps and leaves schema v1 untouched.
    const QString failPath = temp.filePath(QStringLiteral("v1-fail.sqlite"));
    REQUIRE(createDevelopmentDatabaseV1(failPath, &err));
    REQUIRE_FALSE(migrateDevelopmentDatabase(failPath, 1, &err));
    REQUIRE(err.contains(QStringLiteral("Simulated"), Qt::CaseInsensitive));
    const QString failConn = QStringLiteral("fsdev_test_fail_") + QUuid::createUuid().toString(QUuid::Id128);
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), failConn);
        db.setDatabaseName(failPath);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version")));
        REQUIRE(q.next());
        REQUIRE(q.value(0).toInt() == 1);
        QSqlQuery q2(db);
        REQUIRE(q2.exec(QStringLiteral("SELECT name FROM sqlite_master WHERE type='table' AND name='workspace_preferences'")));
        REQUIRE_FALSE(q2.next());
        db.close();
    }
    QSqlDatabase::removeDatabase(failConn);
    REQUIRE(migrateDevelopmentDatabase(v1Path, -1, &err));
    {
        DevelopmentStore store;
        REQUIRE(store.open(v1Path, &err));
        REQUIRE(store.schemaVersion() == kDevelopmentStoreSchemaVersion);
        DevelopmentWorkspaceRecord ws;
        REQUIRE(store.workspace(QStringLiteral("legacy"), ws, &err));
        REQUIRE(ws.projectName == QStringLiteral("Legacy Project"));
        DevelopmentBuildProfileRecord prof;
        REQUIRE(store.buildProfile(QStringLiteral("legacyprof"), prof, &err));
        REQUIRE(prof.name == QStringLiteral("Legacy Profile"));
        REQUIRE(store.setPreference(QStringLiteral("activeRevision"), QJsonObject{{QStringLiteral("value"), QStringLiteral("v1")}}, &err));
        QJsonObject pref;
        REQUIRE(store.preference(QStringLiteral("activeRevision"), pref, &err));
        REQUIRE(pref.value(QStringLiteral("value")).toString() == QStringLiteral("v1"));
        REQUIRE(store.preferences(&err).contains(QStringLiteral("activeRevision")));
        store.close();
    }
    // Future schema is rejected without modification.
    const QString futurePath = temp.filePath(QStringLiteral("future.sqlite"));
    const QString futureConn = QStringLiteral("fsdev_test_future_") + QUuid::createUuid().toString(QUuid::Id128);
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), futureConn);
        db.setDatabaseName(futurePath);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = 99")));
        REQUIRE(q.exec(QStringLiteral("CREATE TABLE future_only(id TEXT)")));
        db.close();
    }
    QSqlDatabase::removeDatabase(futureConn);
    {
        DevelopmentStore store;
        REQUIRE_FALSE(store.open(futurePath, &err));
        REQUIRE(err.contains(QStringLiteral("newer"), Qt::CaseInsensitive));
    }
    const QString checkConn = QStringLiteral("fsdev_test_future_check_") + QUuid::createUuid().toString(QUuid::Id128);
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), checkConn);
        db.setDatabaseName(futurePath);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version")));
        REQUIRE(q.next());
        REQUIRE(q.value(0).toInt() == 99);
        db.close();
    }
    QSqlDatabase::removeDatabase(checkConn);
    // CRUD and transactional artifact replacement on a new schema v2 store.
    const QString newPath = temp.filePath(QStringLiteral("v2.sqlite"));
    {
        DevelopmentStore store;
        REQUIRE(store.createNew(newPath, &err));
        REQUIRE(store.schemaVersion() == 3);
        DevelopmentWorkspaceRecord ws;
        ws.id = QStringLiteral("ws1");
        ws.projectName = QStringLiteral("WS One");
        ws.sourceRoot = temp.path();
        ws.revisionLabel = QStringLiteral("v1");
        ws.architecture = QStringLiteral("X64");
        ws.templateId = QStringLiteral("minimal_console");
        ws.trustClass = QStringLiteral("owner_authored_original");
        ws.manifestJson = QStringLiteral("{}");
        const bool wsSaved = store.upsertWorkspace(ws, &err);
        INFO(err.toStdString());
        REQUIRE(wsSaved);
        REQUIRE(store.listWorkspaces(&err).size() == 1);
        DevelopmentToolchainRecord tc;
        tc.id = QStringLiteral("tc1");
        tc.name = QStringLiteral("Toolchain one");
        tc.kind = QStringLiteral("trusted_local_development_toolchain");
        tc.registeredAt = QStringLiteral("2026-01-01T00:00:00Z");
        REQUIRE(store.upsertToolchain(tc, &err));
        REQUIRE(store.listToolchains(&err).size() == 1);
        DevelopmentToolchainRecord tcOut;
        REQUIRE(store.toolchain(QStringLiteral("tc1"), tcOut, &err));
        REQUIRE(tcOut.name == tc.name);
        REQUIRE(store.deleteToolchain(QStringLiteral("tc1"), &err));
        REQUIRE(store.listToolchains(&err).isEmpty());

        DevelopmentBuildProfile profile;
        profile.id = QStringLiteral("prof1");
        profile.name = QStringLiteral("Debug profile");
        profile.projectId = QStringLiteral("ws1");
        profile.toolchainId = QStringLiteral("tc1");
        profile.target = QStringLiteral("DEBUG");
        REQUIRE(saveDevelopmentBuildProfile(store, profile, false, &err));
        REQUIRE(store.listBuildProfiles(QStringLiteral("ws1"), &err).size() == 1);
        DevelopmentBuildProfile changed = profile;
        changed.name = QStringLiteral("Changed");
        REQUIRE_FALSE(saveDevelopmentBuildProfile(store, changed, false, &err));
        REQUIRE(saveDevelopmentBuildProfile(store, changed, true, &err));

        DevelopmentBuildRecord build;
        build.id = QStringLiteral("dev-1");
        build.profileId = QStringLiteral("prof1");
        build.state = QStringLiteral("running");
        build.createdAt = QStringLiteral("2026-01-01T00:00:00Z");
        build.manifestJson = QStringLiteral("{}");
        REQUIRE(store.insertBuild(build, &err));
        build.state = QStringLiteral("completed");
        build.manifestJson = QStringLiteral("{\"a\":1}");
        REQUIRE(store.updateBuild(build, &err));
        REQUIRE(store.listBuilds(200, &err).size() == 1);
        DevelopmentBuildRecord buildOut;
        REQUIRE(store.build(QStringLiteral("dev-1"), buildOut, &err));
        REQUIRE(buildOut.state == QStringLiteral("completed"));
        QVector<DevelopmentBuildArtifactRecord> arts;
        DevelopmentBuildArtifactRecord art;
        art.buildId = QStringLiteral("dev-1");
        art.id = QStringLiteral("app.efi");
        art.kind = QStringLiteral("uefi_application");
        art.path = QStringLiteral("/tmp/app.efi");
        art.sha256 = QString(64, QLatin1Char('a'));
        art.size = 10;
        arts.append(art);
        REQUIRE(store.replaceBuildArtifacts(QStringLiteral("dev-1"), arts, &err));
        REQUIRE(store.buildArtifacts(QStringLiteral("dev-1"), &err).size() == 1);
        REQUIRE(store.replaceBuildArtifacts(QStringLiteral("dev-1"), {}, &err));
        REQUIRE(store.buildArtifacts(QStringLiteral("dev-1"), &err).isEmpty());

        DevelopmentValidationRecord val;
        val.id = QStringLiteral("val-1");
        val.buildId = QStringLiteral("dev-1");
        val.profileId = QStringLiteral("valprof1");
        val.state = QStringLiteral("passed");
        val.resultJson = QStringLiteral("{}");
        REQUIRE(store.insertValidation(val, &err));
        REQUIRE(store.listValidations(QStringLiteral("dev-1"), &err).size() == 1);
        DevelopmentValidationRecord valOut;
        REQUIRE(store.validation(QStringLiteral("val-1"), valOut, &err));
        REQUIRE(valOut.state == QStringLiteral("passed"));

        DevelopmentComparisonRecord cmp;
        cmp.id = QStringLiteral("cmp-1");
        cmp.kind = QStringLiteral("build");
        cmp.leftId = QStringLiteral("dev-1");
        cmp.rightId = QStringLiteral("dev-2");
        cmp.resultJson = QStringLiteral("{}");
        REQUIRE(store.insertComparison(cmp, &err));
        REQUIRE(store.listComparisons(QStringLiteral("build"), &err).size() == 1);
        DevelopmentComparisonRecord cmpOut;
        REQUIRE(store.comparison(QStringLiteral("cmp-1"), cmpOut, &err));

        DevelopmentSourceRevisionRecord rev;
        rev.id = QStringLiteral("rev-1");
        rev.revisionLabel = QStringLiteral("v1");
        rev.sourceDigest = QString(64, QLatin1Char('b'));
        rev.fileManifestJson = QStringLiteral("{}");
        REQUIRE(store.insertSourceRevision(rev, &err));
        REQUIRE(store.listSourceRevisions(200, &err).size() == 1);
        store.close();
    }
}

TEST_CASE("source editor file APIs enforce UTF-8, atomic saves, external-change detection and path safety", "[development][editor]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    DevelopmentStore store;
    QString ws;
    DevelopmentWorkspaceContext ctx;
    QString err;
    REQUIRE(createProjectWorkspace(store, temp.path(), QStringLiteral("editorproj"), QStringLiteral("minimal_console"), ws, ctx, &err));
    store.close();
    const QString sourcePath = QStringLiteral("Application/MinimalConsole/MinimalConsole.c");
    const DevelopmentFileRead first = readDevelopmentSourceFile(ws, sourcePath);
    REQUIRE(first.ok);
    REQUIRE_FALSE(first.readOnly);
    REQUIRE(first.sha256.size() == 64);
    REQUIRE(first.text.contains(QStringLiteral("efi_main")));
    const QByteArray edited = (first.text + QStringLiteral("/* editor benign comment */\n")).toUtf8();
    const DevelopmentFileWriteResult saved = writeDevelopmentSourceFile(ws, sourcePath, edited, DevelopmentFileWriteOptions{false, first.sha256, true});
    REQUIRE(saved.ok);
    REQUIRE_FALSE(saved.created);
    REQUIRE(saved.sha256 != first.sha256);
    const DevelopmentFileRead second = readDevelopmentSourceFile(ws, sourcePath);
    REQUIRE(second.ok);
    REQUIRE(second.text.contains(QStringLiteral("editor benign comment")));
    const DevelopmentFileWriteResult stale = writeDevelopmentSourceFile(ws, sourcePath, QByteArrayLiteral("/* stale */"), DevelopmentFileWriteOptions{false, first.sha256, false});
    REQUIRE_FALSE(stale.ok);
    REQUIRE(stale.externalModification);
    REQUIRE(readDevelopmentSourceFile(ws, sourcePath).text.contains(QStringLiteral("editor benign comment")));
    // New file creation is no-clobber and traversal/symlink attempts are refused.
    const QString createdRel = QStringLiteral("Application/MinimalConsole/new_note.txt");
    REQUIRE(writeDevelopmentSourceFile(ws, createdRel, QByteArrayLiteral("note\n"), DevelopmentFileWriteOptions{true, {}, false}).ok);
    REQUIRE_FALSE(writeDevelopmentSourceFile(ws, createdRel, QByteArrayLiteral("again\n"), DevelopmentFileWriteOptions{true, {}, false}).ok);
    REQUIRE_FALSE(readDevelopmentSourceFile(ws, QStringLiteral("../outside.txt")).ok);
    REQUIRE_FALSE(writeDevelopmentSourceFile(ws, QStringLiteral("../outside.txt"), QByteArrayLiteral("bad"), DevelopmentFileWriteOptions{true, {}, false}).ok);
    REQUIRE_FALSE(writeDevelopmentSourceFile(ws, QStringLiteral(".firmwareScope/evil.txt"), QByteArrayLiteral("bad"), DevelopmentFileWriteOptions{true, {}, false}).ok);
    REQUIRE_FALSE(writeDevelopmentSourceFile(ws, QStringLiteral(".fsv/bridges/evil.efi"), QByteArrayLiteral("bad"), DevelopmentFileWriteOptions{true, {}, false}).ok);
    REQUIRE_FALSE(writeDevelopmentSourceFile(ws, QStringLiteral(".v/experiments/evil.efi"), QByteArrayLiteral("bad"), DevelopmentFileWriteOptions{true, {}, false}).ok);
    REQUIRE_FALSE(writeDevelopmentSourceFile(ws, sourcePath, QByteArray::fromHex("fffe"), DevelopmentFileWriteOptions{false, {}, false}).ok);
    const QString linkRel = QStringLiteral("Application/MinimalConsole/link.c");
    REQUIRE(QFile::link(ws + QLatin1Char('/') + sourcePath, ws + QLatin1Char('/') + linkRel));
    REQUIRE_FALSE(readDevelopmentSourceFile(ws, linkRel).ok);
    REQUIRE_FALSE(writeDevelopmentSourceFile(ws, linkRel, QByteArrayLiteral("x"), DevelopmentFileWriteOptions{false, {}, false}).ok);
    const QString invalidUtf8 = ws + QStringLiteral("/Application/MinimalConsole/invalid.txt");
    REQUIRE(writeBytes(invalidUtf8, QByteArray::fromHex("c3 28")));
    const DevelopmentFileRead invalid = readDevelopmentSourceFile(ws, QStringLiteral("Application/MinimalConsole/invalid.txt"));
    REQUIRE_FALSE(invalid.ok);
    REQUIRE(invalid.error.contains(QStringLiteral("UTF-8"), Qt::CaseInsensitive));
    // Search returns file/line/column hits across inspected project files.
    const DevelopmentSearchResult search = searchDevelopmentSourceFiles(ws, QStringLiteral("efi_main"), 31);
    REQUIRE(search.ok);
    REQUIRE(search.scannedFiles >= 1);
    REQUIRE_FALSE(search.hits.isEmpty());
    REQUIRE(search.hits.first().path.contains(QStringLiteral("MinimalConsole.c")));
    REQUIRE(search.hits.first().line >= 1);
    REQUIRE(search.hits.first().column >= 1);
    // Read-only file save fails explicitly.
    const QString roPath = ws + QLatin1Char('/') + createdRel;
    REQUIRE(QFile::setPermissions(roPath, QFile::ReadOwner | QFile::ReadGroup | QFile::ReadOther));
    const DevelopmentFileRead roRead = readDevelopmentSourceFile(ws, createdRel);
    REQUIRE(roRead.ok);
    REQUIRE(roRead.readOnly);
    const DevelopmentFileWriteResult roWrite = writeDevelopmentSourceFile(ws, createdRel, QByteArrayLiteral("ro"), DevelopmentFileWriteOptions{false, roRead.sha256, false});
    REQUIRE_FALSE(roWrite.ok);
    REQUIRE(QFile::setPermissions(roPath, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther));
}

TEST_CASE("development toolchain registration, validation and tamper detection are explicit", "[development][toolchain]")
{
    const LocalToolchainReady local = inspectLocalTools();
    if (local.inspection.tools.isEmpty()) {
        WARN("No local development tools were discovered; optional toolchain tests skipped without failing reduced sanitizer/TSan environments.");
        return;
    }
    REQUIRE(local.inspection.ok);
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    DevelopmentStore store;
    const QString dbPath = temp.filePath(QStringLiteral("tools.sqlite"));
    QString err;
    REQUIRE(store.createNew(dbPath, &err));
    DevelopmentToolchainRegisterOptions opts;
    opts.id = QStringLiteral("local-tools");
    opts.name = QStringLiteral("Local test tools");
    opts.explicitDirectory = local.inspection.explicitDirectory; // empty when PATH discovery
    opts.edk2SourcePath = QString();
    DevelopmentToolchainRecord rec;
    if (!local.ready && !local.inspection.tools.isEmpty()) {
        // Registration is still allowed to record an incompatible/unavailable local discovery state when tools exist.
    }
    const bool tcRegistered = registerDevelopmentToolchain(store, opts, &rec, &err, CancellationToken{});
    INFO(err.toStdString());
    REQUIRE(tcRegistered);
    INFO(rec.id.toStdString());
    REQUIRE(store.listToolchains(&err).size() == 1);
    const QJsonObject toolsJson = lookupDevelopmentToolchainJson(rec);
    REQUIRE(toolsJson.value(QStringLiteral("ok")).toBool());
    REQUIRE(toolsJson.value(QStringLiteral("tools")).isArray());
    const QJsonObject validation = validateDevelopmentToolchain(rec, QStringLiteral("trusted_local_freestanding_uefi"), &err, CancellationToken{});
    REQUIRE(validation.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.toolchain-validation.v1"));
    // Automatic backend selection reports the local UEFI backend ready without requiring EDK II-only tools.
    const QJsonObject autoValidation = validateDevelopmentToolchain(rec, QString(), &err, CancellationToken{});
    if (local.ready) {
        REQUIRE(autoValidation.value(QStringLiteral("status")).toString() == QStringLiteral("valid"));
        REQUIRE(autoValidation.value(QStringLiteral("readyLocalUefi")).toBool());
        REQUIRE(autoValidation.value(QStringLiteral("backendReady")).toBool());
    } else {
        REQUIRE_FALSE(autoValidation.value(QStringLiteral("readyLocalUefi")).toBool());
    }
    if (!local.ready) {
        REQUIRE(validation.value(QStringLiteral("status")).toString() != QStringLiteral("valid"));
        REQUIRE_FALSE(validation.value(QStringLiteral("backendReady")).toBool());
    } else {
        REQUIRE(validation.value(QStringLiteral("status")).toString() == QStringLiteral("valid"));
        REQUIRE(validation.value(QStringLiteral("backendReady")).toBool());
        // Simulate recorded hash drift without touching system binaries.
        QJsonObject mutated = toolsJson;
        QJsonArray arr = mutated.value(QStringLiteral("tools")).toArray();
        for (int i = 0; i < arr.size(); ++i) {
            QJsonObject t = arr.at(i).toObject();
            if (t.value(QStringLiteral("id")).toString() == QStringLiteral("mingw-gcc")) {
                t.insert(QStringLiteral("sha256"), QString(64, QLatin1Char('0')));
                arr.replace(i, t);
                break;
            }
        }
        mutated.insert(QStringLiteral("tools"), arr);
        DevelopmentToolchainRecord changed = rec;
        changed.toolsJson = QString::fromUtf8(QJsonDocument(mutated).toJson(QJsonDocument::Compact));
        const QJsonObject tampered = validateDevelopmentToolchain(changed, QStringLiteral("trusted_local_freestanding_uefi"), &err, CancellationToken{});
        REQUIRE(tampered.value(QStringLiteral("status")).toString() == QStringLiteral("modified"));
        REQUIRE_FALSE(tampered.value(QStringLiteral("backendReady")).toBool());
        REQUIRE(!tampered.value(QStringLiteral("modifiedTools")).toArray().isEmpty());
    }
    // Invalid registration ids/paths are rejected.
    DevelopmentToolchainRegisterOptions bad;
    bad.id = QStringLiteral("../bad");
    bad.name = QStringLiteral("Bad");
    REQUIRE_FALSE(registerDevelopmentToolchain(store, bad, nullptr, &err, CancellationToken{}));
    opts.id = QStringLiteral("missing-path");
    opts.explicitDirectory = temp.filePath(QStringLiteral("does-not-exist"));
    REQUIRE_FALSE(registerDevelopmentToolchain(store, opts, nullptr, &err, CancellationToken{}));
    store.close();
}

TEST_CASE("controlled development build stages sources, records history, validates diagnostics and compares deterministically", "[development][build]")
{
    const LocalToolchainReady local = inspectLocalTools();
    if (!local.ready) {
        WARN("Trusted local freestanding UEFI compiler/linker (gcc-mingw-w64-x86-64) is unavailable; optional controlled build tests skipped without failing reduced sanitizer/TSan environments.");
        return;
    }

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QString ws;
    QString err;
    DevelopmentWorkspaceContext ctx;
    {
        DevelopmentStore store;
        REQUIRE(createProjectWorkspace(store, temp.path(), QStringLiteral("buildproj"), QStringLiteral("minimal_console"), ws, ctx, &err));
        REQUIRE(store.listWorkspaces(&err).size() == 1);
        REQUIRE(store.listSourceRevisions(200, &err).size() == 1);
        // Unregistered profile is refused and recorded as failed preflight.
        const DevelopmentBuildResult missingProfile = runDevelopmentBuild(ws, QStringLiteral("missing-profile"), CancellationToken{});
        REQUIRE_FALSE(missingProfile.ok);
        REQUIRE(missingProfile.state == QStringLiteral("failed"));
        REQUIRE(!missingProfile.diagnostics.isEmpty());
        REQUIRE(missingProfile.diagnostics.first().category == QStringLiteral("preflight"));
        store.close();
    }
    {
        DevelopmentStore store;
        REQUIRE(store.open(developmentStorePath(ws), &err));
        DevelopmentToolchainRegisterOptions tcOpts;
        tcOpts.id = QStringLiteral("local");
        tcOpts.name = QStringLiteral("Local registered toolchain");
        DevelopmentToolchainRecord tc;
        const bool tcRegistered = registerDevelopmentToolchain(store, tcOpts, &tc, &err, CancellationToken{});
        INFO(err.toStdString());
        REQUIRE(tcRegistered);
        DevelopmentBuildProfile profile;
        profile.id = QStringLiteral("debug");
        profile.name = QStringLiteral("Debug X64 controlled profile");
        profile.projectId = QStringLiteral("buildproj");
        profile.architecture = QStringLiteral("X64");
        profile.backend = QStringLiteral("trusted_local_freestanding_uefi");
        profile.toolchainId = QStringLiteral("local");
        profile.target = QStringLiteral("DEBUG");
        profile.optimization = QStringLiteral("-O0");
        profile.reproducibleTimestamp = true;
        profile.timeoutMs = 60000;
        REQUIRE(saveDevelopmentBuildProfile(store, profile, false, &err));
        // Unknown/command-like fields are rejected from build profiles.
        QJsonObject raw = developmentBuildProfileToJson(profile);
        raw.insert(QStringLiteral("command"), QStringLiteral("sh -c evil"));
        err.clear();
        (void)developmentBuildProfileFromJson(raw, &err);
        REQUIRE_FALSE(err.isEmpty());
        REQUIRE(err.contains(QStringLiteral("unsupported field"), Qt::CaseInsensitive));
        raw.remove(QStringLiteral("command"));
        raw.insert(QStringLiteral("compileDefines"), QJsonObject{{QStringLiteral("BAD;NAME"), QStringLiteral("x")}});
        const DevelopmentBuildProfile badDef = developmentBuildProfileFromJson(raw, &err);
        REQUIRE_FALSE(err.isEmpty());
        REQUIRE_FALSE(validateDevelopmentBuildProfile(badDef, &err));
        store.close();
    }
    // Build before authorization is refused.
    {
        const DevelopmentBuildResult unauthorized = runDevelopmentBuild(ws, QStringLiteral("debug"), CancellationToken{});
        REQUIRE_FALSE(unauthorized.ok);
        REQUIRE(unauthorized.state == QStringLiteral("failed"));
        REQUIRE(std::any_of(unauthorized.diagnostics.cbegin(), unauthorized.diagnostics.cend(), [](const DescriptorDiagnostic &d) { return d.code == QStringLiteral("preflight_authorization_required"); }));
        REQUIRE(unauthorized.artifacts.isEmpty());
    }
    REQUIRE_FALSE(authorizeDevelopmentWorkspaceBuild(ws, true, QString(), &err));
    REQUIRE(authorizeDevelopmentWorkspaceBuild(ws, true, QStringLiteral("Owner authorizes benign original project build"), &err));
    DevelopmentProjectManifest authorizedManifest;
    REQUIRE(loadDevelopmentProjectManifestFile(ws + QStringLiteral("/project-manifest.json"), authorizedManifest, &err));
    REQUIRE(authorizedManifest.buildAuthorized);
    REQUIRE(authorizedManifest.metadata.value(QStringLiteral("lastBuildAuthorization")).toObject().value(QStringLiteral("reason")).toString().contains(QStringLiteral("Owner authorizes")));

    const DevelopmentBuildResult first = runDevelopmentBuild(ws, QStringLiteral("debug"), CancellationToken{});
    INFO(first.error.toStdString());
    REQUIRE(first.ok);
    REQUIRE(first.state == QStringLiteral("completed"));
    REQUIRE(QFileInfo::exists(first.outputPath));
    REQUIRE(first.outputSha256.size() == 64);
    REQUIRE(first.artifacts.size() >= 1);
    REQUIRE(first.manifest.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.build-manifest.v1"));
    REQUIRE(first.manifest.value(QStringLiteral("ok")).toBool());
    REQUIRE(first.manifest.value(QStringLiteral("sourceDigest")).toString().size() == 64);
    const QJsonObject sta = first.sourceToArtifact;
    REQUIRE(sta.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.source-to-artifact.v1"));
    REQUIRE(sta.value(QStringLiteral("links")).toArray().size() == 1);
    REQUIRE(sta.value(QStringLiteral("links")).toArray().first().toObject().value(QStringLiteral("evidenceClass")).toString() == QStringLiteral("exact_build_manifest"));
    REQUIRE(first.artifactAnalysis.value(QStringLiteral("valid")).toBool());
    REQUIRE(first.artifactAnalysis.value(QStringLiteral("formatKey")).toString() == QStringLiteral("pe32plus"));
    REQUIRE(first.artifactAnalysis.value(QStringLiteral("architectureKey")).toString() == QStringLiteral("x64"));
    {
        const QByteArray built = readBytes(first.outputPath);
        REQUIRE(built.size() >= 512);
        const ExecutableInfo info = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(built.constData()), static_cast<size_t>(built.size())));
        REQUIRE(info.valid);
        REQUIRE(info.formatKey == QStringLiteral("pe32plus"));
        REQUIRE(info.bits == 64);
        REQUIRE(info.subsystem.toLower().contains(QStringLiteral("efi")));
    }
    // Second comparable build and deterministic artifact comparison.
    const DevelopmentBuildResult second = runDevelopmentBuild(ws, QStringLiteral("debug"), CancellationToken{});
    INFO(second.error.toStdString());
    REQUIRE(second.ok);
    const QJsonObject comparison = compareDevelopmentBuilds(first.record, second.record);
    INFO(QJsonDocument(comparison).toJson(QJsonDocument::Compact).toStdString());
    INFO(first.warnings.join(QStringLiteral(" | ")).toStdString());
    REQUIRE(comparison.value(QStringLiteral("ok")).toBool());
    REQUIRE(comparison.value(QStringLiteral("sourceSame")).toBool());
    REQUIRE(comparison.value(QStringLiteral("profileSame")).toBool());
    REQUIRE(comparison.value(QStringLiteral("toolchainSame")).toBool());
    REQUIRE(comparison.value(QStringLiteral("identicalArtifactHashes")).toBool());
    REQUIRE(comparison.value(QStringLiteral("conclusion")).toString().contains(QStringLiteral("reproducibility"), Qt::CaseInsensitive));
    REQUIRE(comparison.value(QStringLiteral("limitations")).toArray().size() == 1);

    // Real compiler diagnostic fixture: edit source with a syntax error, build must fail with structured diagnostic.
    const QString srcRel = QStringLiteral("Application/MinimalConsole/MinimalConsole.c");
    const DevelopmentFileRead src = readDevelopmentSourceFile(ws, srcRel);
    REQUIRE(src.ok);
    const QByteArray broken = (src.text + QStringLiteral("\nint fsdev_intentional_compile_error = ;\n")).toUtf8();
    const DevelopmentFileWriteResult edit = writeDevelopmentSourceFile(ws, srcRel, broken, DevelopmentFileWriteOptions{false, src.sha256, true});
    REQUIRE(edit.ok);
    const DevelopmentBuildResult failed = runDevelopmentBuild(ws, QStringLiteral("debug"), CancellationToken{});
    REQUIRE_FALSE(failed.ok);
    REQUIRE(failed.state == QStringLiteral("failed"));
    REQUIRE(failed.artifacts.isEmpty());
    bool sawCompilerError = false;
    for (const DescriptorDiagnostic &d : failed.diagnostics) {
        if (d.category == QStringLiteral("compiler") && d.severity == QStringLiteral("error") && d.location.path == srcRel && d.location.line > 0) {
            sawCompilerError = true;
            REQUIRE(d.buildId == failed.buildId);
            REQUIRE_FALSE(d.message.isEmpty());
        }
    }
    REQUIRE(sawCompilerError);
    // Cancellation is explicit and leaves no completion state.
    CancellationToken cancelled;
    cancelled.cancel();
    const DevelopmentBuildResult cancelledResult = runDevelopmentBuild(ws, QStringLiteral("debug"), cancelled);
    REQUIRE_FALSE(cancelledResult.ok);
    REQUIRE(cancelledResult.state == QStringLiteral("cancelled"));

    // Persisted history retains completed and failed records and artifacts for successful builds.
    DevelopmentStore store;
    REQUIRE(store.open(developmentStorePath(ws), &err));
    const QVector<DevelopmentBuildRecord> history = store.listBuilds(20, &err);
    REQUIRE(history.size() >= 4);
    bool sawCompleted = false, sawFailed = false, sawCancelled = false;
    for (const DevelopmentBuildRecord &b : history) {
        sawCompleted = sawCompleted || b.state == QStringLiteral("completed");
        sawFailed = sawFailed || b.state == QStringLiteral("failed");
        sawCancelled = sawCancelled || b.state == QStringLiteral("cancelled");
    }
    REQUIRE(sawCompleted);
    REQUIRE(sawFailed);
    REQUIRE(sawCancelled);
    REQUIRE(store.buildArtifacts(first.buildId, &err).size() >= 1);
    REQUIRE(store.buildArtifacts(failed.buildId, &err).isEmpty());
    store.close();
}

TEST_CASE("trusted virtual validation runs isolated QEMU/OVMF assertions and compares observations", "[development][validation]")
{
    const LocalToolchainReady local = inspectLocalTools();
    if (!local.ready) {
        WARN("Trusted local freestanding UEFI compiler/linker is unavailable; optional isolated validation test skipped without failing reduced sanitizer/TSan environments.");
        return;
    }
    const LabQemuCapabilities qemu = discoverLabQemu({}, CancellationToken{});
    const LabOvmfCatalog ovmf = discoverLabOvmf({}, {}, {}, false, {}, CancellationToken{});
    bool trustedCode = false, trustedVars = false;
    for (const LabOvmfEntry &e : ovmf.entries) {
        if (e.trusted && e.role == QStringLiteral("code"))
            trustedCode = true;
        if (e.trusted && e.role == QStringLiteral("vars"))
            trustedVars = true;
    }
    if (!qemu.found || !trustedCode || !trustedVars) {
        WARN("QEMU and trusted system OVMF code/variables artifacts are unavailable; optional isolated virtual validation acceptance skipped without failing reduced sanitizer/TSan environments.");
        return;
    }

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QString ws;
    QString err;
    DevelopmentWorkspaceContext ctx;
    {
        DevelopmentStore store;
        REQUIRE(createProjectWorkspace(store, temp.path(), QStringLiteral("valproj"), QStringLiteral("minimal_console"), ws, ctx, &err));
        DevelopmentToolchainRegisterOptions tcOpts;
        tcOpts.id = QStringLiteral("local");
        tcOpts.name = QStringLiteral("Local registered toolchain");
        REQUIRE(registerDevelopmentToolchain(store, tcOpts, nullptr, &err, CancellationToken{}));
        DevelopmentBuildProfile profile;
        profile.id = QStringLiteral("debug");
        profile.name = QStringLiteral("Debug profile");
        profile.projectId = QStringLiteral("valproj");
        profile.toolchainId = QStringLiteral("local");
        profile.backend = QStringLiteral("trusted_local_freestanding_uefi");
        profile.target = QStringLiteral("DEBUG");
        profile.optimization = QStringLiteral("-O0");
        profile.timeoutMs = 60000;
        REQUIRE(saveDevelopmentBuildProfile(store, profile, false, &err));
        DevelopmentValidationProfile valProfile;
        valProfile.id = QStringLiteral("console-pass");
        valProfile.name = QStringLiteral("Minimal console marker validation");
        valProfile.projectId = QStringLiteral("valproj");
        valProfile.expectedMarkers = ctx.manifest.expectedSerialMarkers;
        valProfile.expectedSerialContains = {QStringLiteral("FSDEV:TEMPLATE=minimal_console")};
        valProfile.completionMarker = QStringLiteral("FSDEV:DONE:0");
        valProfile.timeoutMs = 20000;
        REQUIRE(validateDevelopmentValidationProfile(valProfile, &err));
        REQUIRE(saveDevelopmentValidationProfile(store, valProfile, false, &err));
        DevelopmentValidationProfile loaded;
        REQUIRE(loadDevelopmentValidationProfile(store, QStringLiteral("console-pass"), loaded, &err));
        REQUIRE(loaded.expectedMarkers == valProfile.expectedMarkers);
        DevelopmentValidationProfile changed = valProfile;
        changed.timeoutMs = 25000;
        REQUIRE_FALSE(saveDevelopmentValidationProfile(store, changed, false, &err));
        REQUIRE(saveDevelopmentValidationProfile(store, changed, true, &err));
        store.close();
    }
    REQUIRE(authorizeDevelopmentWorkspaceBuild(ws, true, QStringLiteral("Owner authorizes benign original validation build"), &err));
    const DevelopmentBuildResult build = runDevelopmentBuild(ws, QStringLiteral("debug"), CancellationToken{});
    INFO(build.error.toStdString());
    REQUIRE(build.ok);
    const DevelopmentValidationResult first = runDevelopmentValidation(ws, build.buildId, QStringLiteral("console-pass"), CancellationToken{});
    INFO(first.error.toStdString());
    INFO(first.warnings.join(QStringLiteral(" | ")).toStdString());
    if (first.state == QStringLiteral("error") &&
        (first.error.contains(QStringLiteral("QEMU"), Qt::CaseInsensitive) || first.error.contains(QStringLiteral("OVMF"), Qt::CaseInsensitive))) {
        WARN("QEMU/OVMF runtime validation unavailable; optional detailed assertion test skipped without failing reduced environments: " + first.error.toStdString());
        return;
    }
    REQUIRE(first.ok);
    REQUIRE(first.state == QStringLiteral("passed"));
    REQUIRE(first.result.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.validation-result.v1"));
    REQUIRE(first.result.value(QStringLiteral("ok")).toBool());
    REQUIRE(first.result.value(QStringLiteral("sourceChangedSinceBuild")).toBool() == false);
    REQUIRE(first.result.value(QStringLiteral("applicationStarted")).toBool());
    REQUIRE(first.result.value(QStringLiteral("completionObserved")).toBool());
    REQUIRE(first.result.value(QStringLiteral("missingAssertions")).toArray().isEmpty());
    for (const QJsonValue &av : first.result.value(QStringLiteral("assertions")).toArray())
        REQUIRE(av.toObject().value(QStringLiteral("observed")).toBool());
    const QJsonArray observed = first.result.value(QStringLiteral("runtime")).toObject().value(QStringLiteral("markersObserved")).toArray();
    REQUIRE_FALSE(observed.isEmpty());
    bool sawDone = false;
    for (const QJsonValue &m : observed)
        sawDone = sawDone || m.toString().contains(QStringLiteral("FSDEV:DONE:0"));
    REQUIRE(sawDone);
    REQUIRE(first.result.value(QStringLiteral("firmware")).toObject().value(QStringLiteral("trustClass")).toString() == QStringLiteral("trusted_system_ovmf"));
    REQUIRE(first.result.value(QStringLiteral("runtime")).toObject().value(QStringLiteral("processCleanedUp")).toBool());
    REQUIRE(!first.serialLogPath.isEmpty());
    REQUIRE(QFileInfo::exists(ws + QLatin1Char('/') + first.serialLogPath));

    // Modify source after build; artifact remains the recorded build artifact, and validation records sourceChangedSinceBuild.
    const DevelopmentFileRead src = readDevelopmentSourceFile(ws, QStringLiteral("Application/MinimalConsole/MinimalConsole.c"));
    REQUIRE(src.ok);
    REQUIRE(writeDevelopmentSourceFile(ws, QStringLiteral("Application/MinimalConsole/MinimalConsole.c"),
                                       (src.text + QStringLiteral("/* post-build source note */\n")).toUtf8(),
                                       DevelopmentFileWriteOptions{false, src.sha256, false})
                .ok);
    const DevelopmentValidationResult second = runDevelopmentValidation(ws, build.buildId, QStringLiteral("console-pass"), CancellationToken{});
    INFO(second.error.toStdString());
    REQUIRE(second.ok);
    REQUIRE(second.result.value(QStringLiteral("sourceChangedSinceBuild")).toBool());
    const QJsonObject valCmp = compareDevelopmentValidationResults(first.result, second.result);
    REQUIRE(valCmp.value(QStringLiteral("ok")).toBool());
    REQUIRE(valCmp.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.validation-comparison.v1"));
    REQUIRE(valCmp.value(QStringLiteral("leftArtifactSha256")).toString() == valCmp.value(QStringLiteral("rightArtifactSha256")).toString());
    REQUIRE(valCmp.value(QStringLiteral("markersCommon")).toArray().size() >= 1);
    REQUIRE(valCmp.value(QStringLiteral("limitations")).toArray().size() == 1);

    // Persisted history and tamper refusal.
    DevelopmentStore store;
    REQUIRE(store.open(developmentStorePath(ws), &err));
    const QVector<DevelopmentValidationRecord> vals = store.listValidations(build.buildId, &err);
    REQUIRE(vals.size() == 2);
    store.close();
    const QString artifactPath = build.outputPath;
    const QString moved = artifactPath + QStringLiteral(".moved");
    REQUIRE(QFile::rename(artifactPath, moved));
    const DevelopmentValidationResult tampered = runDevelopmentValidation(ws, build.buildId, QStringLiteral("console-pass"), CancellationToken{});
    REQUIRE_FALSE(tampered.ok);
    REQUIRE(tampered.state == QStringLiteral("error"));
    REQUIRE((tampered.error.contains(QStringLiteral("missing"), Qt::CaseInsensitive) || tampered.error.contains(QStringLiteral("outside"), Qt::CaseInsensitive)));
    REQUIRE(QFile::rename(moved, artifactPath));
}

TEST_CASE("development records integrate with metadata-only corpus and persistent case evidence", "[development][integration][corpus]")
{
    const LocalToolchainReady local = inspectLocalTools();
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QString ws;
    QString err;
    DevelopmentWorkspaceContext ctx;
    DevelopmentStore store;
    REQUIRE(createProjectWorkspace(store, temp.path(), QStringLiteral("integproj"), QStringLiteral("versioned_hello"), ws, ctx, &err));
    DevelopmentBuildResult build;
    bool built = false;
    DevelopmentBuildProfile profile;
    profile.id = QStringLiteral("rel");
    profile.name = QStringLiteral("Release profile");
    profile.projectId = QStringLiteral("integproj");
    profile.toolchainId = QStringLiteral("local");
    profile.backend = QStringLiteral("trusted_local_freestanding_uefi");
    profile.target = QStringLiteral("RELEASE");
    profile.optimization = QStringLiteral("-O2");
    REQUIRE(saveDevelopmentBuildProfile(store, profile, false, &err));
    store.close();
    REQUIRE(authorizeDevelopmentWorkspaceBuild(ws, true, QStringLiteral("Owner authorizes benign original integration build"), &err));
    if (local.ready) {
        REQUIRE(store.open(developmentStorePath(ws), &err));
        DevelopmentToolchainRegisterOptions tcOpts;
        tcOpts.id = QStringLiteral("local");
        tcOpts.name = QStringLiteral("Local registered toolchain");
        REQUIRE(registerDevelopmentToolchain(store, tcOpts, nullptr, &err, CancellationToken{}));
        store.close();
        build = runDevelopmentBuild(ws, QStringLiteral("rel"), CancellationToken{});
        REQUIRE(build.ok);
        built = true;
        REQUIRE(store.open(developmentStorePath(ws), &err));
    }
    const QString corpusDir = temp.filePath(QStringLiteral("devcorpus"));
    CorpusIndex corpus;
    REQUIRE(corpus.createNew(corpusDir, &err));
    DevelopmentWorkspaceContext reopened;
    DevelopmentStore storeForIndex;
    REQUIRE(openDevelopmentWorkspace(ws, storeForIndex, &reopened, true, false, CancellationToken{}));
    REQUIRE(indexDevelopmentWorkspaceInCorpus(corpus, reopened, &err));
    const QVector<CorpusLabRecord> projectRecords = corpus.labRecords(QStringLiteral("development_project"), {}, 10, 0, &err);
    REQUIRE(projectRecords.size() == 1);
    REQUIRE(projectRecords.first().metadata.value(QStringLiteral("projectId")).toString() == QStringLiteral("integproj"));
    REQUIRE(projectRecords.first().metadata.value(QStringLiteral("buildAuthorized")).toBool());
    REQUIRE(corpus.labRecords(QStringLiteral("development_source_revision"), {}, 10, 0, &err).size() == 1);
    if (built) {
        REQUIRE(indexDevelopmentBuildInCorpus(corpus, storeForIndex, build.buildId, &err));
        const QVector<CorpusLabRecord> buildRecords = corpus.labRecords(QStringLiteral("development_build"), {}, 10, 0, &err);
        REQUIRE(buildRecords.size() == 1);
        REQUIRE(buildRecords.first().metadata.value(QStringLiteral("buildId")).toString() == build.buildId);
        REQUIRE(buildRecords.first().metadata.value(QStringLiteral("state")).toString() == QStringLiteral("completed"));
        REQUIRE(buildRecords.first().metadata.value(QStringLiteral("sourceFileCount")).toInt() >= 1);
        REQUIRE(corpus.labRecords(QStringLiteral("development_source_to_artifact"), {}, 10, 0, &err).size() == 1);
        REQUIRE(corpus.labRecords(QStringLiteral("development_artifact"), {}, 10, 0, &err).size() >= 1);
    }
    const QJsonObject report = buildDevelopmentWorkspaceReport(storeForIndex, reopened.manifest, reopened.inspection, &err);
    REQUIRE(report.value(QStringLiteral("ok")).toBool());
    REQUIRE(report.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.workspace-report.v1"));
    REQUIRE(report.value(QStringLiteral("store")).toObject().value(QStringLiteral("buildProfiles")).toArray().size() >= 1);
    const QString md = renderDevelopmentWorkspaceReportMarkdown(report);
    REQUIRE(md.contains(QStringLiteral("Development Studio workspace report")));
    REQUIRE(md.contains(QStringLiteral("integproj")));
    REQUIRE(md.contains(QStringLiteral("Limitations")));
    // Persistent case evidence attachment from a real build manifest uses validated kind/schema mapping.
    if (built) {
        InvestigationCaseRecord ic;
        ic.id = QStringLiteral("dev-case");
        ic.title = QStringLiteral("Development build evidence case");
        ic.description = QStringLiteral("Synthetic case for metadata-only development evidence.");
        ic.status = QStringLiteral("open");
        REQUIRE(corpus.addInvestigationCase(ic, &err));
        const QJsonObject buildReport = QJsonDocument::fromJson(storeForIndex.build(build.buildId, build.record, &err) ? build.record.manifestJson.toUtf8() : QByteArrayLiteral("{}")).object();
        REQUIRE(buildReport.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.build-manifest.v1"));
        REQUIRE(buildReport.value(QStringLiteral("ok")).toBool());
        const ResearchCaseEvidenceResult attached = recordResearchReportInCase(corpus, ic.id, QStringLiteral("development_build"), buildReport,
                                                                               QByteArray{}, QStringLiteral("Controlled development build evidence"));
        REQUIRE(attached.ok);
        REQUIRE(attached.evidence.kind == QStringLiteral("development_build"));
        REQUIRE(attached.evidence.domain == QStringLiteral("static_artifact"));
        REQUIRE(attached.metadata.value(QStringLiteral("autoGeneratedFinding")).toBool(true) == false);
        REQUIRE(attached.metadata.value(QStringLiteral("linkedArtifactSha256")).toArray().contains(QJsonValue(build.outputSha256)));
        REQUIRE(attached.evidence.sha256 == build.outputSha256);
        REQUIRE(corpus.caseHypotheses(ic.id, &err).isEmpty());
        REQUIRE(corpus.caseFindings(ic.id, &err).isEmpty());
        // Wrong kind/schema pair is rejected.
        const ResearchCaseEvidenceResult mismatch = convertResearchReportToCaseEvidence(buildReport, {}, ic.id, QStringLiteral("development_validation"));
        REQUIRE_FALSE(mismatch.ok);
        REQUIRE(mismatch.error.contains(QStringLiteral("schema")));
    }
    storeForIndex.close();
    store.close();
    corpus.close();
}

TEST_CASE("architecture registry separates static capability, toolchains, platforms and recorded verification", "[development][architecture][capabilities]")
{
    const DevelopmentArchitectureCatalog catalog = inspectDevelopmentArchitectures({}, CancellationToken{});
    REQUIRE(catalog.ok);
    REQUIRE(catalog.architectures.size() == 4);
    REQUIRE(catalog.platforms.size() == 4);
    QSet<QString> ids;
    for (const DevelopmentArchitectureCapability &a : catalog.architectures) {
        ids.insert(a.architecture);
        REQUIRE(a.artifactValidationSupported);
        REQUIRE(!a.executableFormats.isEmpty());
        REQUIRE(!a.staticAnalysisSupport.isEmpty());
        REQUIRE(a.recordedCompletedBuilds == 0);
        REQUIRE(a.recordedPassedValidations == 0);
        REQUIRE_FALSE(a.actualBuildVerified);
        REQUIRE_FALSE(a.actualRuntimeVerified);
        const QJsonObject j = a.toJson();
        REQUIRE(j.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.architecture-capability.v1"));
        REQUIRE(j.contains(QStringLiteral("compilerAvailable")));
        REQUIRE(j.contains(QStringLiteral("buildBackendStates")));
        REQUIRE(j.contains(QStringLiteral("emulatorAvailable")));
        REQUIRE(j.contains(QStringLiteral("platformState")));
    }
    REQUIRE(ids == QSet<QString>({QStringLiteral("X64"), QStringLiteral("IA32"), QStringLiteral("AARCH64"), QStringLiteral("RISCV64")}));
    // Backend/architecture compatibility is explicit and never inferred from a generic executable inspector.
    REQUIRE(developmentBackendSupportsArchitecture(QStringLiteral("trusted_local_freestanding_uefi"), QStringLiteral("X64")));
    QString comboErr;
    REQUIRE_FALSE(developmentBackendSupportsArchitecture(QStringLiteral("trusted_local_freestanding_uefi"), QStringLiteral("AARCH64"), &comboErr));
    REQUIRE(comboErr.contains(QStringLiteral("X64"), Qt::CaseInsensitive));
    REQUIRE(developmentBackendSupportsArchitecture(QStringLiteral("registered_edk2_tree"), QStringLiteral("AARCH64")));
    REQUIRE(developmentBackendSupportsArchitecture(QStringLiteral("registered_edk2_tree"), QStringLiteral("RISCV64")));
    REQUIRE_FALSE(developmentBackendSupportsArchitecture(QStringLiteral("registered_edk2_tree"), QStringLiteral("MIPS")));
    for (const DevelopmentVirtualPlatformCapability &p : catalog.platforms) {
        const QJsonObject j = p.toJson();
        REQUIRE(j.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.dev.virtual-platform.v1"));
        REQUIRE(j.contains(QStringLiteral("isolationCapabilities")));
        REQUIRE(j.contains(QStringLiteral("missingPrerequisites")));
        if (p.runnable) {
            REQUIRE(p.emulatorAvailable);
            REQUIRE(p.trustedFirmwareAvailable);
            REQUIRE(!p.firmwareCodeSha256.isEmpty());
            REQUIRE(!p.firmwareVarsSha256.isEmpty());
        } else {
            REQUIRE(!p.missingPrerequisites.isEmpty());
        }
    }
    const DevelopmentEdk2Readiness missing = inspectDevelopmentEdk2Readiness(QString(), CancellationToken{});
    REQUIRE_FALSE(missing.sourceFound);
    REQUIRE(missing.state == QStringLiteral("source_unavailable"));
    REQUIRE_FALSE(missing.verifiedBuild);
    REQUIRE(!missing.missingPrerequisites.isEmpty());
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const DevelopmentEdk2Readiness emptyDir = inspectDevelopmentEdk2Readiness(temp.path(), CancellationToken{});
    REQUIRE(emptyDir.sourceFound);
    REQUIRE_FALSE(emptyDir.sourceValid);
    REQUIRE(emptyDir.state == QStringLiteral("invalid_source"));
    REQUIRE_FALSE(emptyDir.verifiedBuild);

    // Architecture-qualified build/validation profiles: structurally valid upstream profile remains
    // honest unavailable through build preflight when no verified EDK II installation exists.
    const LocalToolchainReady local = inspectLocalTools();
    if (local.inspection.tools.isEmpty()) {
        WARN("No local development tools discovered; optional upstream backend preflight test skipped.");
        return;
    }
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    QString ws, err;
    REQUIRE(createProjectWorkspace(store, temp.path(), QStringLiteral("archproj"), QStringLiteral("minimal_console"), ws, ctx, &err));
    DevelopmentToolchainRegisterOptions topts;
    topts.id = QStringLiteral("local");
    topts.name = QStringLiteral("Local capability toolchain");
    REQUIRE(registerDevelopmentToolchain(store, topts, nullptr, &err, CancellationToken{}));
    DevelopmentBuildProfile freeA64;
    freeA64.id = QStringLiteral("free-a64");
    freeA64.name = QStringLiteral("Unsupported freestanding AArch64");
    freeA64.projectId = QStringLiteral("archproj");
    freeA64.toolchainId = QStringLiteral("local");
    freeA64.architecture = QStringLiteral("AARCH64");
    freeA64.backend = QStringLiteral("trusted_local_freestanding_uefi");
    REQUIRE_FALSE(validateDevelopmentBuildProfile(freeA64, &err));
    DevelopmentBuildProfile upA64;
    upA64.id = QStringLiteral("upstream-a64");
    upA64.name = QStringLiteral("Upstream AArch64 structured profile");
    upA64.projectId = QStringLiteral("archproj");
    upA64.toolchainId = QStringLiteral("local");
    upA64.architecture = QStringLiteral("AARCH64");
    upA64.backend = QStringLiteral("registered_edk2_tree");
    REQUIRE(saveDevelopmentBuildProfile(store, upA64, false, &err));
    store.close();
    REQUIRE(authorizeDevelopmentWorkspaceBuild(ws, true, QStringLiteral("Owner authorizes benign architecture capability integration build"), &err));
    const DevelopmentBuildResult upstream = runDevelopmentBuild(ws, QStringLiteral("upstream-a64"), CancellationToken{});
    REQUIRE_FALSE(upstream.ok);
    REQUIRE(upstream.state == QStringLiteral("failed"));
    REQUIRE(std::any_of(upstream.diagnostics.cbegin(), upstream.diagnostics.cend(), [](const DescriptorDiagnostic &d) {
        return d.code == QStringLiteral("preflight_edk2_unavailable") && d.category == QStringLiteral("preflight");
    }));
    REQUIRE(upstream.artifacts.isEmpty());
    REQUIRE(upstream.manifest.value(QStringLiteral("architecture")).toString() == QStringLiteral("AARCH64"));
    REQUIRE(upstream.manifest.value(QStringLiteral("backend")).toString() == QStringLiteral("registered_edk2_tree"));
    REQUIRE(upstream.manifest.value(QStringLiteral("edk2Readiness")).toObject().value(QStringLiteral("verifiedBuild")).toBool(true) == false);

    // Validation profile may be configured for other architectures, but real execution preflight
    // refuses the missing platform before any QEMU process can start.
    DevelopmentValidationProfile a64Val;
    a64Val.id = QStringLiteral("a64-console");
    a64Val.name = QStringLiteral("AArch64 console validation profile");
    a64Val.projectId = QStringLiteral("archproj");
    a64Val.architecture = QStringLiteral("AARCH64");
    a64Val.platformId = QStringLiteral("aarch64_virt_qemu_efi");
    a64Val.expectedMarkers = {QStringLiteral("FSDEV:DONE:0")};
    a64Val.completionMarker = QStringLiteral("FSDEV:DONE:0");
    REQUIRE(validateDevelopmentValidationProfile(a64Val, &err));
    REQUIRE(store.open(developmentStorePath(ws), &err));
    REQUIRE(saveDevelopmentValidationProfile(store, a64Val, false, &err));
    DevelopmentBuildProfile x64;
    x64.id = QStringLiteral("debug-x64");
    x64.name = QStringLiteral("X64 debug profile");
    x64.projectId = QStringLiteral("archproj");
    x64.toolchainId = QStringLiteral("local");
    x64.architecture = QStringLiteral("X64");
    x64.backend = QStringLiteral("trusted_local_freestanding_uefi");
    REQUIRE(saveDevelopmentBuildProfile(store, x64, false, &err));
    store.close();

    // Build matrix planning classifies upstream-unavailable and unsupported requests honestly.
    const QVector<QJsonObject> reqs = {
        QJsonObject{{QStringLiteral("id"), QStringLiteral("x64-debug")}, {QStringLiteral("architecture"), QStringLiteral("X64")}, {QStringLiteral("backend"), QStringLiteral("trusted_local_freestanding_uefi")}, {QStringLiteral("profileId"), QStringLiteral("debug-x64")}},
        QJsonObject{{QStringLiteral("id"), QStringLiteral("a64-upstream")}, {QStringLiteral("architecture"), QStringLiteral("AARCH64")}, {QStringLiteral("backend"), QStringLiteral("registered_edk2_tree")}, {QStringLiteral("profileId"), QStringLiteral("upstream-a64")}},
        QJsonObject{{QStringLiteral("id"), QStringLiteral("unsupported-mismatch")}, {QStringLiteral("architecture"), QStringLiteral("AARCH64")}, {QStringLiteral("backend"), QStringLiteral("trusted_local_freestanding_uefi")}, {QStringLiteral("profileId"), QStringLiteral("debug-x64")}}};
    const DevelopmentBuildMatrix planned = planDevelopmentBuildMatrix(ws, QStringLiteral("Capability plan"), reqs, QStringLiteral("v1"), 2, true, CancellationToken{}, &err);
    REQUIRE(planned.id.startsWith(QStringLiteral("bmat-")));
    REQUIRE(planned.items.size() == 3);
    REQUIRE(planned.items.at(1).state == QStringLiteral("unavailable"));
    REQUIRE(planned.items.at(2).state == QStringLiteral("unsupported"));
    REQUIRE(planned.items.at(0).state == (inspectLocalTools().ready ? QStringLiteral("ready") : QStringLiteral("unavailable")));
    REQUIRE(planned.summary.value(QStringLiteral("completed")).toInt() == 0);

    if (local.ready) {
        const DevelopmentBuildMatrix run1 = runDevelopmentBuildMatrix(ws, planned.id, true, 2, CancellationToken{}, {}, &err);
        REQUIRE(run1.items.at(0).state == QStringLiteral("completed"));
        REQUIRE_FALSE(run1.items.at(0).cacheHit);
        REQUIRE(run1.items.at(1).state == QStringLiteral("unavailable"));
        REQUIRE(run1.items.at(2).state == QStringLiteral("unsupported"));
        REQUIRE(run1.state == QStringLiteral("completed_with_unavailable"));
        REQUIRE(run1.items.at(0).buildId.size() > 0);
        REQUIRE(run1.items.at(0).artifactSha256.size() == 64);
        const DevelopmentBuildMatrix run2 = runDevelopmentBuildMatrix(ws, planned.id, true, 2, CancellationToken{}, {}, &err);
        INFO(err.toStdString());
        REQUIRE(run2.items.at(0).state == QStringLiteral("completed"));
        REQUIRE(run2.items.at(0).cacheHit);
        REQUIRE(run2.items.at(0).cacheSourceBuildId == run1.items.at(0).buildId);
        REQUIRE(run2.items.at(0).artifactSha256 == run1.items.at(0).artifactSha256);
        REQUIRE(run2.summary.value(QStringLiteral("cacheHits")).toInt() == 1);
        REQUIRE(run2.summary.value(QStringLiteral("newExecutions")).toInt() == 0);
        DevelopmentStore verify;
        REQUIRE(verify.open(developmentStorePath(ws), &err));
        DevelopmentBuildMatrix loaded;
        REQUIRE(loadDevelopmentBuildMatrix(verify, planned.id, loaded, &err));
        REQUIRE(loaded.items.at(0).cacheHit);
        const QJsonObject bcmp = compareDevelopmentBuildMatrix(verify, loaded, &err);
        REQUIRE(bcmp.value(QStringLiteral("ok")).toBool());
        REQUIRE(bcmp.value(QStringLiteral("completedItems")).toInt() == 1);
        REQUIRE(bcmp.value(QStringLiteral("rows")).toArray().size() == 3);
        REQUIRE(bcmp.value(QStringLiteral("conclusion")).toString().contains(QStringLiteral("no semantic equivalence"), Qt::CaseInsensitive));
        // Validation matrix: X64 build with compatible platform is ready; mismatched AArch64 profile
        // for an X64 build is unsupported and never marked validated.
        DevelopmentValidationProfile x64Val;
        x64Val.id = QStringLiteral("x64-console");
        x64Val.name = QStringLiteral("X64 console validation");
        x64Val.projectId = QStringLiteral("archproj");
        x64Val.architecture = QStringLiteral("X64");
        x64Val.platformId = QStringLiteral("x86_64_q35_ovmf");
        x64Val.expectedMarkers = {QStringLiteral("FSDEV:DONE:0")};
        x64Val.completionMarker = QStringLiteral("FSDEV:DONE:0");
        REQUIRE(saveDevelopmentValidationProfile(verify, x64Val, false, &err));
        const QString buildId = run1.items.at(0).buildId;
        const QVector<QJsonObject> vreqs = {
            QJsonObject{{QStringLiteral("id"), QStringLiteral("v-x64")}, {QStringLiteral("buildId"), buildId}, {QStringLiteral("platformId"), QStringLiteral("x86_64_q35_ovmf")}, {QStringLiteral("validationProfileId"), QStringLiteral("x64-console")}},
            QJsonObject{{QStringLiteral("id"), QStringLiteral("v-a64")}, {QStringLiteral("buildId"), buildId}, {QStringLiteral("platformId"), QStringLiteral("aarch64_virt_qemu_efi")}, {QStringLiteral("validationProfileId"), QStringLiteral("a64-console")}}};
        const DevelopmentValidationMatrix vplan = planDevelopmentValidationMatrix(ws, QStringLiteral("Capability validation plan"), vreqs, planned.id, 2, CancellationToken{}, &err);
        REQUIRE(vplan.items.size() == 2);
        REQUIRE(vplan.items.at(1).state == QStringLiteral("unsupported"));
        const bool platformReady = vplan.items.at(0).state == QStringLiteral("ready");
        REQUIRE(vplan.summary.value(QStringLiteral("passed")).toInt() == 0);
        const DevelopmentValidationMatrix vrun = runDevelopmentValidationMatrix(ws, vplan.id, 2, CancellationToken{}, {}, &err);
        if (platformReady) {
            REQUIRE(vrun.items.at(0).state == QStringLiteral("completed"));
            REQUIRE(vrun.items.at(0).validationState == QStringLiteral("passed"));
            REQUIRE(vrun.items.at(0).validationId.size() > 0);
        }
        REQUIRE(vrun.items.at(1).state == QStringLiteral("unsupported"));
        REQUIRE(vrun.items.at(1).validationState.isEmpty());
        const QJsonObject vcmp = compareDevelopmentValidationMatrix(verify, vrun, &err);
        REQUIRE(vcmp.value(QStringLiteral("ok")).toBool());
        REQUIRE(vcmp.value(QStringLiteral("rows")).toArray().size() == 2);
        // Pre-cancelled matrix execution classifies ready items cancelled and never runs them.
        const DevelopmentBuildMatrix cancelPlan = planDevelopmentBuildMatrix(ws, QStringLiteral("Cancelled matrix"), {reqs.at(0)}, QStringLiteral("v1"), 2, false, CancellationToken{}, &err);
        CancellationToken cancelledToken;
        cancelledToken.cancel();
        const DevelopmentBuildMatrix cancelledRun = runDevelopmentBuildMatrix(ws, cancelPlan.id, false, 2, cancelledToken, {}, &err);
        REQUIRE(cancelledRun.state == QStringLiteral("cancelled"));
        REQUIRE(cancelledRun.items.at(0).state == QStringLiteral("cancelled"));
        REQUIRE(cancelledRun.items.at(0).buildId.isEmpty());
        REQUIRE(cancelledRun.summary.value(QStringLiteral("completed")).toInt() == 0);
        verify.close();
    } else {
        WARN("Local trusted freestanding compiler absent; matrix execution/cache/validation integration skipped in reduced environment.");
        DevelopmentStore verify;
        REQUIRE(verify.open(developmentStorePath(ws), &err));
        DevelopmentValidationMatrix vplan = planDevelopmentValidationMatrix(ws, QStringLiteral("No-build validation plan"),
                                                                            {QJsonObject{{QStringLiteral("id"), QStringLiteral("v-missing")}, {QStringLiteral("buildId"), QStringLiteral("missing-build")}, {QStringLiteral("platformId"), QStringLiteral("x86_64_q35_ovmf")}, {QStringLiteral("validationProfileId"), QStringLiteral("a64-console")}}},
                                                                            {}, 1, CancellationToken{}, &err);
        REQUIRE(vplan.items.size() == 1);
        REQUIRE(vplan.items.at(0).state == QStringLiteral("unavailable"));
        REQUIRE(vplan.summary.value(QStringLiteral("passed")).toInt() == 0);
        verify.close();
    }
}

TEST_CASE("development store schema v3 migrates v2 matrices additively and rolls back failures", "[development][store][migration][matrix]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString path = temp.filePath(QStringLiteral("v2-matrix.sqlite"));
    QString err;
    {
        DevelopmentStore seed;
        REQUIRE(seed.createNew(path, &err));
        DevelopmentWorkspaceRecord ws;
        ws.id = QStringLiteral("ws-matrix");
        ws.projectName = QStringLiteral("Matrix Project");
        ws.sourceRoot = temp.path();
        ws.architecture = QStringLiteral("X64");
        ws.manifestJson = QStringLiteral("{}");
        REQUIRE(seed.upsertWorkspace(ws, &err));
        seed.close();
    }
    const QString seedConn = QStringLiteral("fsdev_v2_seed_") + QUuid::createUuid().toString(QUuid::Id128);
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), seedConn);
        db.setDatabaseName(path);
        REQUIRE(db.open());
        QSqlQuery q(db);
        REQUIRE(q.exec(QStringLiteral("DROP TABLE development_build_matrices")));
        REQUIRE(q.exec(QStringLiteral("DROP TABLE development_validation_matrices")));
        REQUIRE(q.exec(QStringLiteral("PRAGMA user_version = 2")));
        db.close();
    }
    QSqlDatabase::removeDatabase(seedConn);
    {
        DevelopmentStore migrated;
        REQUIRE(migrated.open(path, &err));
        REQUIRE(migrated.schemaVersion() == 3);
        DevelopmentWorkspaceRecord ws;
        REQUIRE(migrated.workspace(QStringLiteral("ws-matrix"), ws, &err));
        REQUIRE(ws.projectName == QStringLiteral("Matrix Project"));
        DevelopmentBuildMatrixRecord rec;
        rec.id = QStringLiteral("bmat-legacy");
        rec.projectId = QStringLiteral("ws-matrix");
        rec.name = QStringLiteral("Migrated matrix");
        rec.state = QStringLiteral("planned");
        rec.matrixJson = QStringLiteral("{}");
        REQUIRE(migrated.upsertBuildMatrix(rec, &err));
        REQUIRE(migrated.listBuildMatrices(10, &err).size() == 1);
        DevelopmentValidationMatrixRecord vrec;
        vrec.id = QStringLiteral("vmat-legacy");
        vrec.projectId = QStringLiteral("ws-matrix");
        vrec.name = QStringLiteral("Migrated validation matrix");
        vrec.state = QStringLiteral("planned");
        vrec.matrixJson = QStringLiteral("{}");
        REQUIRE(migrated.upsertValidationMatrix(vrec, &err));
        REQUIRE(migrated.listValidationMatrices(10, &err).size() == 1);
        migrated.close();
    }
}
