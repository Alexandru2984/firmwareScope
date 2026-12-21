#include "development/DevelopmentValidation.h"

#include "development/DevelopmentCapabilities.h"

#include "core/ProcessRunner.h"
#include "development/DevelopmentWorkspace.h"
#include "lab/LabCommon.h"
#include "lab/LabTypes.h"
#include "lab/LabVirtualMachine.h"
#include "lab/LabEvidence.h"
#include "lab/LabTooling.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QMap>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QScopeGuard>
#include <QRegularExpression>
#include <QSet>
#include <QUuid>

#include <algorithm>

namespace fs {
namespace {

bool safeToken(const QString &value)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$"));
    return !value.isEmpty() && value.size() <= 96 && re.match(value).hasMatch();
}

bool printableAscii(const QString &value, int maxLen)
{
    if (value.isEmpty() || value.size() > maxLen)
        return false;
    for (const QChar c : value) {
        if (c.unicode() < 0x20 || c.unicode() > 0x7e)
            return false;
    }
    return true;
}

QString profileKey(const QString &id)
{
    return QStringLiteral("valprof:") + id;
}

QJsonArray stringsToArray(const QStringList &list)
{
    return QJsonArray::fromStringList(list);
}

QStringList stringListFrom(const QJsonValue &v, int maxItems, int maxLen)
{
    QStringList out;
    for (const QJsonValue &x : v.toArray()) {
        if (out.size() >= maxItems)
            break;
        const QString s = x.toString().left(maxLen);
        if (!s.isEmpty() && !out.contains(s))
            out.append(s);
    }
    return out;
}

QJsonObject validationResultBase()
{
    return QJsonObject{{QStringLiteral("schema"), QString::fromLatin1(kDevelopmentValidationResultSchema)},
                       {QStringLiteral("formatVersion"), 1}};
}

bool createBridgeArtifact(const QString &ctxRoot, const QString &buildId, const QString &artifactId,
                          const QString &sourceArtifactPath, const QString &artifactSha, qint64 artifactSize,
                          const QJsonObject &buildManifest, QString &bridgePathOut, QString *error)
{
    const QString validationRoot = ctxRoot + QStringLiteral("/.v");
    const QFileInfo vfi(validationRoot);
    if (vfi.exists() && (vfi.isSymLink() || !vfi.isDir())) {
        if (error)
            *error = trDev("Validation workspace path is symbolic or not a directory.");
        return false;
    }
    if (!QDir().mkpath(validationRoot + QStringLiteral("/bridges")) || !QDir().mkpath(validationRoot + QStringLiteral("/builds"))) {
        if (error)
            *error = trDev("Cannot prepare validation workspace directories.");
        return false;
    }
    const QString safeBuild = labSafeName(buildId, 60);
    const QString bridgeDir = validationRoot + QStringLiteral("/bridges/") + safeBuild;
    const QString bridgeManifestDir = validationRoot + QStringLiteral("/builds/bridge-") + safeBuild;
    const QString bridgeArtifact = bridgeDir + QLatin1Char('/') + labSafeName(artifactId, 60) + QStringLiteral(".efi");
    const QString manifestPath = bridgeManifestDir + QStringLiteral("/artifact-manifest.json");
    if (QFileInfo::exists(bridgeArtifact)) {
        QString existingSha;
        if (!labSha256File(bridgeArtifact, 32 * 1024 * 1024, existingSha, nullptr) || existingSha.compare(artifactSha, Qt::CaseInsensitive) != 0) {
            if (error)
                *error = trDev("Bridge validation artifact already exists with different content; refusing to overwrite or silently substitute it.");
            return false;
        }
    } else {
        if (!QDir().mkpath(bridgeDir) || !QDir().mkpath(bridgeManifestDir)) {
            if (error)
                *error = trDev("Cannot create bridge validation artifact directory.");
            return false;
        }
        QByteArray bytes;
        if (!labReadRegularFile(sourceArtifactPath, 32 * 1024 * 1024, bytes)) {
            if (error)
                *error = trDev("Cannot read registered development build artifact for validation bridge.");
            return false;
        }
        if (labSha256Bytes(bytes) != artifactSha) {
            if (error)
                *error = trDev("Registered development artifact changed while preparing validation bridge.");
            return false;
        }
        QString werr;
        if (!labWriteFileAtomic(bridgeArtifact, bytes, false, false, &werr)) {
            if (error)
                *error = werr;
            return false;
        }
    }
    QJsonObject manifest{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.build-manifest.v1")},
        {QStringLiteral("ok"), true},
        {QStringLiteral("buildId"), QStringLiteral("bridge-") + safeBuild},
        {QStringLiteral("kind"), QStringLiteral("lab_app")},
        {QStringLiteral("variant"), QStringLiteral("reference")},
        {QStringLiteral("profile"), QStringLiteral("development_validation_bridge")},
        {QStringLiteral("state"), QStringLiteral("completed")},
        {QStringLiteral("error"), QString()},
        {QStringLiteral("workspaceDir"), validationRoot},
        {QStringLiteral("buildDir"), bridgeManifestDir},
        {QStringLiteral("logPath"), QString()},
        {QStringLiteral("startedAt"), buildManifest.value(QStringLiteral("startedAt")).toString()},
        {QStringLiteral("finishedAt"), buildManifest.value(QStringLiteral("finishedAt")).toString()},
        {QStringLiteral("durationMs"), buildManifest.value(QStringLiteral("durationMs")).toDouble()},
        {QStringLiteral("repository"), QStringLiteral("FirmwareScope development workspace")},
        {QStringLiteral("sourceCommit"), buildManifest.value(QStringLiteral("sourceRevisionId")).toString()},
        {QStringLiteral("sourceTreeState"), QStringLiteral("development_build_manifest")},
        {QStringLiteral("sourceDirty"), false},
        {QStringLiteral("sourceDigest"), buildManifest.value(QStringLiteral("sourceDigest")).toString()},
        {QStringLiteral("toolchain"), QStringLiteral("registered local development toolchain")},
        {QStringLiteral("instrumentation"), QStringLiteral("Original owner-authored development template application bridged from a verified development build artifact; no source modifications applied.")},
        {QStringLiteral("artifacts"), QJsonArray{QJsonObject{{QStringLiteral("id"), labSafeName(artifactId, 60)},
                                                             {QStringLiteral("kind"), QStringLiteral("lab_app")},
                                                             {QStringLiteral("path"), bridgeArtifact},
                                                             {QStringLiteral("sha256"), artifactSha},
                                                             {QStringLiteral("size"), static_cast<double>(artifactSize)},
                                                             {QStringLiteral("provenance"), trDev("Exact byte copy of verified development build artifact %1 from build %2; original artifact not modified.").arg(artifactId.left(80), buildId.left(80))},
                                                             {QStringLiteral("variant"), QStringLiteral("reference")},
                                                             {QStringLiteral("metadata"), QJsonObject{{QStringLiteral("developmentBuildId"), buildId},
                                                                                                      {QStringLiteral("developmentArtifactId"), artifactId},
                                                                                                      {QStringLiteral("sourceDigest"), buildManifest.value(QStringLiteral("sourceDigest")).toString()}}}}}},
        {QStringLiteral("warnings"), QJsonArray{trDev("Bridge manifest records an exact byte copy of a verified development build artifact for isolated validation; it is not a laboratory source build.")}},
        {QStringLiteral("limitations"), QJsonArray{trDev("Bridge artifacts are metadata/byte copies validated against the recorded development build hash; keep the development workspace store intact for full provenance.")}},
    };
    if (!QDir().mkpath(bridgeManifestDir)) {
        if (error)
            *error = trDev("Cannot create bridge manifest directory.");
        return false;
    }
    if (QFileInfo::exists(manifestPath)) {
        QByteArray existingBytes;
        if (!labReadRegularFile(manifestPath, 4 * 1024 * 1024, existingBytes)) {
            if (error)
                *error = trDev("Existing bridge manifest is unreadable.");
            return false;
        }
        const QJsonObject existing = QJsonDocument::fromJson(existingBytes).object();
        if (existing.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.lab.build-manifest.v1") ||
            existing.value(QStringLiteral("artifacts")).toArray().isEmpty() ||
            existing.value(QStringLiteral("artifacts")).toArray().first().toObject().value(QStringLiteral("sha256")).toString() != artifactSha) {
            if (error)
                *error = trDev("Existing bridge manifest conflicts with the registered development build artifact.");
            return false;
        }
    } else {
        QString werr;
        if (!labWriteFileAtomic(manifestPath, QJsonDocument(manifest).toJson(QJsonDocument::Indented), false, false, &werr)) {
            if (error)
                *error = werr;
            return false;
        }
    }
    bridgePathOut = bridgeArtifact;
    if (error)
        error->clear();
    return true;
}

} // namespace

QJsonObject developmentValidationProfileToJson(const DevelopmentValidationProfile &p)
{
    return QJsonObject{
        {QStringLiteral("schema"), p.schema},
        {QStringLiteral("formatVersion"), p.formatVersion},
        {QStringLiteral("id"), p.id},
        {QStringLiteral("name"), p.name},
        {QStringLiteral("projectId"), p.projectId},
        {QStringLiteral("architecture"), p.architecture},
        {QStringLiteral("platformId"), p.platformId},
        {QStringLiteral("expectedMarkers"), stringsToArray(p.expectedMarkers)},
        {QStringLiteral("expectedSerialContains"), stringsToArray(p.expectedSerialContains)},
        {QStringLiteral("completionMarker"), p.completionMarker},
        {QStringLiteral("ovmfCodePath"), p.ovmfCodePath},
        {QStringLiteral("ovmfVarsPath"), p.ovmfVarsPath},
        {QStringLiteral("machine"), p.machine},
        {QStringLiteral("acceleration"), p.acceleration},
        {QStringLiteral("cpuModel"), p.cpuModel},
        {QStringLiteral("cpuCount"), p.cpuCount},
        {QStringLiteral("memoryMiB"), p.memoryMiB},
        {QStringLiteral("timeoutMs"), p.timeoutMs},
    };
}

DevelopmentValidationProfile developmentValidationProfileFromJson(const QJsonObject &o, QString *error)
{
    DevelopmentValidationProfile p;
    p.schema = o.value(QStringLiteral("schema")).toString().left(120);
    p.formatVersion = o.value(QStringLiteral("formatVersion")).toInt(0);
    p.id = o.value(QStringLiteral("id")).toString().trimmed().left(96);
    p.name = o.value(QStringLiteral("name")).toString().trimmed().left(200);
    p.projectId = o.value(QStringLiteral("projectId")).toString().trimmed().left(96);
    p.architecture = normalizedDevelopmentArchitecture(o.value(QStringLiteral("architecture")).toString(QStringLiteral("X64"))).left(32);
    p.platformId = o.value(QStringLiteral("platformId")).toString().trimmed().left(96);
    if (p.platformId.isEmpty())
        p.platformId = p.architecture == QStringLiteral("X64") ? QStringLiteral("x86_64_q35_ovmf") : QString();
    p.expectedMarkers = stringListFrom(o.value(QStringLiteral("expectedMarkers")), 16, 160);
    p.expectedSerialContains = stringListFrom(o.value(QStringLiteral("expectedSerialContains")), 16, 160);
    p.completionMarker = o.value(QStringLiteral("completionMarker")).toString().trimmed().left(160);
    p.ovmfCodePath = o.value(QStringLiteral("ovmfCodePath")).toString().trimmed().left(400);
    p.ovmfVarsPath = o.value(QStringLiteral("ovmfVarsPath")).toString().trimmed().left(400);
    p.machine = o.value(QStringLiteral("machine")).toString().trimmed().left(64);
    p.acceleration = o.value(QStringLiteral("acceleration")).toString().trimmed().left(16);
    p.cpuModel = o.value(QStringLiteral("cpuModel")).toString().trimmed().left(64);
    p.cpuCount = o.value(QStringLiteral("cpuCount")).toInt(1);
    p.memoryMiB = o.value(QStringLiteral("memoryMiB")).toInt(256);
    p.timeoutMs = o.value(QStringLiteral("timeoutMs")).toInt(20000);
    static const QSet<QString> allowed = {QStringLiteral("schema"), QStringLiteral("formatVersion"), QStringLiteral("id"), QStringLiteral("name"),
                                          QStringLiteral("projectId"), QStringLiteral("architecture"), QStringLiteral("platformId"),
                                          QStringLiteral("expectedMarkers"), QStringLiteral("expectedSerialContains"),
                                          QStringLiteral("completionMarker"), QStringLiteral("ovmfCodePath"), QStringLiteral("ovmfVarsPath"),
                                          QStringLiteral("machine"), QStringLiteral("acceleration"), QStringLiteral("cpuModel"),
                                          QStringLiteral("cpuCount"), QStringLiteral("memoryMiB"), QStringLiteral("timeoutMs")};
    for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
        if (!allowed.contains(it.key())) {
            if (error)
                *error = trDev("Validation profile contains unsupported field '%1'.").arg(it.key().left(80));
            return p;
        }
    }
    if (error) {
        QString err;
        if (!validateDevelopmentValidationProfile(p, &err))
            *error = err;
        else
            error->clear();
    }
    return p;
}

bool validateDevelopmentValidationProfile(const DevelopmentValidationProfile &p, QString *error)
{
    auto fail = [&](const QString &msg) {
        if (error)
            *error = msg;
        return false;
    };
    if (p.schema != QLatin1String(kDevelopmentValidationProfileSchema))
        return fail(trDev("Unsupported validation profile schema '%1'.").arg(p.schema.left(100)));
    if (p.formatVersion != 1)
        return fail(trDev("Unsupported validation profile format version %1 (supported: 1).").arg(p.formatVersion));
    if (!safeToken(p.id) || p.id.size() > 80 || p.name.trimmed().isEmpty() || p.name.size() > 200 || !safeToken(p.projectId))
        return fail(trDev("Validation profile id, name or project identifier is missing or invalid."));
    if (!isKnownDevelopmentArchitecture(p.architecture))
        return fail(trDev("Unsupported validation profile architecture '%1' (recognized: X64, IA32, AARCH64, RISCV64).").arg(p.architecture.left(32)));
    if (!safeToken(p.platformId) || p.platformId.size() > 96)
        return fail(trDev("Validation profile virtual platform identifier is missing or invalid."));
    if (p.expectedMarkers.isEmpty() || p.expectedMarkers.size() > 16)
        return fail(trDev("Validation profile requires 1 to 16 expected typed serial markers."));
    for (const QString &m : p.expectedMarkers) {
        if (!(m.startsWith(QStringLiteral("FSDEV:")) || m.startsWith(QStringLiteral("FSLAB:"))) || !printableAscii(m, 160))
            return fail(trDev("Expected marker '%1' must start with FSDEV: or FSLAB: and be printable ASCII up to 160 characters.").arg(m.left(80)));
    }
    if (p.expectedSerialContains.size() > 16)
        return fail(trDev("Validation profile allows at most 16 expected serial text fragments."));
    for (const QString &s : p.expectedSerialContains) {
        if (!printableAscii(s, 160))
            return fail(trDev("Expected serial text fragment must be printable ASCII up to 160 characters."));
    }
    if (!(p.completionMarker.startsWith(QStringLiteral("FSDEV:")) || p.completionMarker.startsWith(QStringLiteral("FSLAB:"))) ||
        !printableAscii(p.completionMarker, 160))
        return fail(trDev("Completion marker must start with FSDEV: or FSLAB: and be printable ASCII up to 160 characters."));
    if (!labPlainToken(p.machine, 64) || !labPlainToken(p.cpuModel, 64))
        return fail(trDev("Validation profile machine or CPU model token is invalid."));
    if (p.acceleration != QStringLiteral("tcg") && p.acceleration != QStringLiteral("kvm"))
        return fail(trDev("Validation profile acceleration must be tcg or kvm."));
    if (p.cpuCount < 1 || p.cpuCount > 8)
        return fail(trDev("Validation profile CPU count must be between 1 and 8."));
    if (p.memoryMiB < 64 || p.memoryMiB > 2048)
        return fail(trDev("Validation profile memory must be between 64 and 2048 MiB."));
    if (p.timeoutMs < 2000 || p.timeoutMs > 300000)
        return fail(trDev("Validation profile timeout must be between 2000 and 300000 milliseconds."));
    if (p.ovmfCodePath.isEmpty() != p.ovmfVarsPath.isEmpty())
        return fail(trDev("Specify both OVMF code and variables paths together, or leave both empty for trusted system discovery."));
    for (const QString &path : {p.ovmfCodePath, p.ovmfVarsPath}) {
        if (path.isEmpty())
            continue;
        if (!path.startsWith(QLatin1Char('/')) || path.size() > 400 || path.contains(QLatin1Char('\0')) || path.contains(QLatin1Char('\n')))
            return fail(trDev("Explicit OVMF paths must be bounded absolute paths."));
    }
    if (error)
        error->clear();
    return true;
}

QString developmentValidationProfileHash(const DevelopmentValidationProfile &p)
{
    return labSha256Bytes(QJsonDocument(developmentValidationProfileToJson(p)).toJson(QJsonDocument::Compact));
}

bool saveDevelopmentValidationProfile(DevelopmentStore &store, const DevelopmentValidationProfile &profile, bool allowReplace, QString *error)
{
    if (!store.isOpen() || store.isReadOnly()) {
        if (error)
            *error = trDev("Development store must be open writable to save a validation profile.");
        return false;
    }
    QString err;
    if (!validateDevelopmentValidationProfile(profile, &err)) {
        if (error)
            *error = err;
        return false;
    }
    const QString key = profileKey(profile.id);
    QJsonObject existing;
    QString perr;
    if (store.preference(key, existing, &perr) && !allowReplace) {
        const DevelopmentValidationProfile prior = developmentValidationProfileFromJson(existing);
        if (developmentValidationProfileHash(prior) != developmentValidationProfileHash(profile)) {
            if (error)
                *error = trDev("Validation profile '%1' already exists with different content; pass explicit replace/force to update it.").arg(profile.id.left(80));
            return false;
        }
    }
    return store.setPreference(key, developmentValidationProfileToJson(profile), error);
}

bool loadDevelopmentValidationProfile(const DevelopmentStore &store, const QString &id, DevelopmentValidationProfile &out, QString *error)
{
    QJsonObject stored;
    if (!store.preference(profileKey(id), stored, error)) {
        if (error && error->isEmpty())
            *error = trDev("Validation profile '%1' was not found.").arg(id.left(80));
        return false;
    }
    QString err;
    out = developmentValidationProfileFromJson(stored, &err);
    if (!err.isEmpty()) {
        if (error)
            *error = err;
        return false;
    }
    if (error)
        error->clear();
    return true;
}

DevelopmentValidationResult runDevelopmentValidation(const QString &workspaceDir, const QString &buildId, const QString &validationProfileId,
                                                     const CancellationToken &token, const std::function<void(const QString &, int)> &progress)
{
    DevelopmentValidationResult result;
    result.buildId = buildId.left(96);
    result.validationProfileId = validationProfileId.left(96);
    result.state = QStringLiteral("error");
    result.validationId = QStringLiteral("val-%1-%2").arg(QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")), QUuid::createUuid().toString(QUuid::Id128).left(8));
    result.limitations = {
        trDev("Isolated virtual validation uses trusted system OVMF and QEMU software emulation in an existing bounded laboratory profile; observations are virtual-machine console markers only, not physical hardware behavior."),
        trDev("Validation assertions verify declared benign output markers/text and clean process completion; observed output equality does not prove complete behavioral equivalence."),
    };
    QElapsedTimer timer;
    timer.start();
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    try {
        if (!openDevelopmentWorkspace(workspaceDir, store, &ctx, false, false, token)) {
            result.error = ctx.error.isEmpty() ? trDev("Cannot open development workspace store.") : ctx.error;
            return result;
        }
    } catch (const Cancelled &) {
        result.state = QStringLiteral("cancelled");
        result.error = trDev("Development validation was cancelled while opening the workspace.");
        return result;
    }
    auto finishError = [&](const QString &stateName, const QString &message, const QString &category, const QString &code) {
        result.state = stateName;
        result.error = message.left(600);
        QJsonObject res = validationResultBase();
        res.insert(QStringLiteral("validationId"), result.validationId);
        res.insert(QStringLiteral("ok"), false);
        res.insert(QStringLiteral("summary"), trDev("Isolated development validation could not start: %1").arg(message.left(300)));
        res.insert(QStringLiteral("buildId"), result.buildId);
        res.insert(QStringLiteral("validationProfileId"), result.validationProfileId);
        res.insert(QStringLiteral("projectId"), ctx.manifest.projectId);
        res.insert(QStringLiteral("state"), stateName);
        res.insert(QStringLiteral("error"), message.left(600));
        res.insert(QStringLiteral("assertions"), QJsonArray{});
        res.insert(QStringLiteral("assignmentNote"), trDev("Preflight failed before isolated QEMU execution; no runtime assertions were evaluated."));
        result.result = res;
        DescriptorDiagnostic d;
        d.severity = QStringLiteral("error");
        d.category = category;
        d.code = code;
        d.buildId = result.buildId;
        d.message = message.left(900);
        result.result.insert(QStringLiteral("preflightDiagnostic"), descriptorDiagnosticToJson(d));
        result.experimentSummary = QJsonObject{};
        store.close();
        if (progress)
            progress(message.left(200), 0);
        return result;
    };
    if (!ctx.manifest.buildAuthorized || ctx.manifest.trustClass != QLatin1String(kTrustOwnerAuthored))
        return finishError(QStringLiteral("error"), trDev("Workspace is not an authorized owner-authored development workspace; isolated validation is refused."), QStringLiteral("preflight"), QStringLiteral("preflight_authorization"));

    DevelopmentBuildRecord buildRec;
    QString berr;
    if (!store.build(buildId, buildRec, &berr))
        return finishError(QStringLiteral("error"), trDev("Registered development build '%1' was not found.").arg(buildId.left(80)), QStringLiteral("preflight"), QStringLiteral("preflight_build_missing"));
    if (buildRec.state != QStringLiteral("completed"))
        return finishError(QStringLiteral("error"), trDev("Only a completed registered development build may enter isolated validation (state=%1).").arg(buildRec.state.left(32)), QStringLiteral("preflight"), QStringLiteral("preflight_build_incomplete"));
    const QJsonDocument manifestDoc = QJsonDocument::fromJson(buildRec.manifestJson.toUtf8());
    if (!manifestDoc.isObject())
        return finishError(QStringLiteral("error"), trDev("Registered build manifest is not readable JSON."), QStringLiteral("preflight"), QStringLiteral("preflight_build_manifest"));
    const QJsonObject buildManifest = manifestDoc.object();
    if (buildManifest.value(QStringLiteral("schema")).toString() != QLatin1String(kDevelopmentBuildManifestSchema) ||
        buildManifest.value(QStringLiteral("projectId")).toString() != ctx.manifest.projectId)
        return finishError(QStringLiteral("error"), trDev("Registered build manifest schema or project identity does not match this workspace."), QStringLiteral("preflight"), QStringLiteral("preflight_build_mismatch"));
    const QVector<DevelopmentBuildArtifactRecord> buildArtifacts = store.buildArtifacts(buildId, &berr);
    const DevelopmentBuildArtifactRecord *appArtifact = nullptr;
    for (const DevelopmentBuildArtifactRecord &a : buildArtifacts) {
        if (a.kind == QStringLiteral("uefi_application")) {
            appArtifact = &a;
            break;
        }
    }
    if (!appArtifact)
        return finishError(QStringLiteral("error"), trDev("Registered build has no recorded UEFI application artifact."), QStringLiteral("preflight"), QStringLiteral("preflight_artifact_missing"));
    const QFileInfo artInfo(appArtifact->path);
    if (!artInfo.exists() || !artInfo.isFile() || artInfo.isSymLink() || !labPathInside(ctx.workspaceRoot, artInfo.canonicalFilePath()))
        return finishError(QStringLiteral("error"), trDev("Registered build artifact is missing, symbolic or outside the workspace."), QStringLiteral("preflight"), QStringLiteral("preflight_artifact_unsafe"));
    {
        QString currentSha;
        if (!labSha256File(artInfo.canonicalFilePath(), 32 * 1024 * 1024, currentSha, nullptr) || currentSha.compare(appArtifact->sha256, Qt::CaseInsensitive) != 0)
            return finishError(QStringLiteral("error"), trDev("Registered build artifact changed since registration; validation refused."), QStringLiteral("preflight"), QStringLiteral("preflight_artifact_changed"));
    }

    DevelopmentValidationProfile valProfile;
    QString verr;
    if (!loadDevelopmentValidationProfile(store, validationProfileId, valProfile, &verr))
        return finishError(QStringLiteral("error"), trDev("Validation profile '%1' could not be loaded: %2").arg(validationProfileId.left(80), verr.left(300)), QStringLiteral("preflight"), QStringLiteral("preflight_validation_profile_missing"));
    if (valProfile.projectId != ctx.manifest.projectId)
        return finishError(QStringLiteral("error"), trDev("Validation profile project '%1' does not match workspace project '%2'.").arg(valProfile.projectId.left(80), ctx.manifest.projectId.left(80)), QStringLiteral("preflight"), QStringLiteral("preflight_validation_profile_mismatch"));
    {
        const QString buildArch = buildManifest.value(QStringLiteral("architecture")).toString().isEmpty()
                                      ? buildManifest.value(QStringLiteral("profile")).toObject().value(QStringLiteral("architecture")).toString(QStringLiteral("X64"))
                                      : buildManifest.value(QStringLiteral("architecture")).toString();
        if (normalizedDevelopmentArchitecture(buildArch) != valProfile.architecture) {
            return finishError(QStringLiteral("error"), trDev("Build artifact architecture '%1' does not match validation profile architecture '%2'; incompatible combinations are rejected before virtual execution.").arg(normalizedDevelopmentArchitecture(buildArch), valProfile.architecture),
                               QStringLiteral("preflight"), QStringLiteral("preflight_architecture_mismatch"));
        }
        const QVector<DevelopmentVirtualPlatformCapability> platforms = developmentVirtualPlatforms(ctx.workspaceRoot, token);
        const DevelopmentVirtualPlatformCapability *platform = findDevelopmentVirtualPlatform(platforms, valProfile.platformId);
        if (!platform)
            return finishError(QStringLiteral("error"), trDev("Validation profile virtual platform '%1' is not registered or is unsupported.").arg(valProfile.platformId.left(80)), QStringLiteral("preflight"), QStringLiteral("preflight_platform_unknown"));
        if (platform->architecture != valProfile.architecture)
            return finishError(QStringLiteral("error"), trDev("Selected virtual platform architecture '%1' does not match validation profile architecture '%2'.").arg(platform->architecture, valProfile.architecture), QStringLiteral("preflight"), QStringLiteral("preflight_platform_architecture_mismatch"));
        if (!platform->runnable) {
            return finishError(QStringLiteral("error"), trDev("Virtual platform '%1' is unavailable: %2").arg(platform->id.left(80), platform->missingPrerequisites.join(QStringLiteral("; ")).left(400)), QStringLiteral("preflight"), QStringLiteral("preflight_platform_unavailable"));
        }
        if (platform->architecture != QStringLiteral("X64") || platform->id != QStringLiteral("x86_64_q35_ovmf"))
            return finishError(QStringLiteral("error"), trDev("Virtual platform '%1' (%2) is discovered but no verified runner integration is enabled for it in this build; unsupported architectures are never presented as executed.").arg(platform->id.left(80), platform->architecture), QStringLiteral("preflight"), QStringLiteral("preflight_platform_runner_unsupported"));
    }

    const LabOvmfCatalog ovmfCatalog = discoverLabOvmf({}, valProfile.ovmfCodePath, valProfile.ovmfVarsPath, false, {}, token);
    const LabOvmfEntry *codeEntry = nullptr;
    const LabOvmfEntry *varsEntry = nullptr;
    const QString requestedCode = valProfile.ovmfCodePath.isEmpty() ? QString() : QFileInfo(valProfile.ovmfCodePath).canonicalFilePath();
    const QString requestedVars = valProfile.ovmfVarsPath.isEmpty() ? QString() : QFileInfo(valProfile.ovmfVarsPath).canonicalFilePath();
    for (const LabOvmfEntry &e : ovmfCatalog.entries) {
        if (!e.trusted)
            continue;
        const QString entryCanon = QFileInfo(e.path).canonicalFilePath();
        if (e.role == QStringLiteral("code") && !codeEntry && (requestedCode.isEmpty() || entryCanon == requestedCode))
            codeEntry = &e;
        if (e.role == QStringLiteral("vars") && !varsEntry && (requestedVars.isEmpty() || entryCanon == requestedVars))
            varsEntry = &e;
    }
    if (!codeEntry || !varsEntry)
        return finishError(QStringLiteral("error"), trDev("No trusted system OVMF code/variables artifacts are available for the validation profile; untrusted OVMF is never executed."), QStringLiteral("preflight"), QStringLiteral("preflight_ovmf_untrusted"));
    const LabQemuCapabilities qemu = discoverLabQemu({}, token, 8000);
    if (!qemu.found)
        return finishError(QStringLiteral("error"), trDev("QEMU is not available for isolated validation: %1").arg(qemu.error.left(300)), QStringLiteral("preflight"), QStringLiteral("preflight_qemu_unavailable"));
    QString bridgePath;
    if (!createBridgeArtifact(ctx.workspaceRoot, buildId, appArtifact->id, artInfo.canonicalFilePath(), appArtifact->sha256,
                              appArtifact->size, buildManifest, bridgePath, &verr))
        return finishError(QStringLiteral("error"), verr, QStringLiteral("preflight"), QStringLiteral("preflight_bridge"));

    const QString validationWorkspace = ctx.workspaceRoot + QStringLiteral("/.v");
    LabExperimentProfile lab;
    lab.id = QStringLiteral("dev-val-") + buildId.left(60);
    lab.name = trDev("Development validation %1").arg(buildId.left(80)).left(160);
    lab.description = trDev("Isolated virtual validation of a registered, authorized original development build artifact using trusted OVMF and QEMU software emulation.");
    lab.firmwareCodePath = QFileInfo(codeEntry->path).canonicalFilePath();
    lab.firmwareCodeSha256 = codeEntry->sha256;
    lab.firmwareVarsPath = QFileInfo(varsEntry->path).canonicalFilePath();
    lab.firmwareVarsSha256 = varsEntry->sha256;
    lab.firmwareTrustClass = codeEntry->trustClass;
    lab.firmwareProvenance = codeEntry->provenance;
    lab.applicationPath = bridgePath;
    lab.applicationSha256 = appArtifact->sha256;
    lab.applicationId = labSafeName(appArtifact->id, 64);
    lab.entryMode = QStringLiteral("direct_efi");
    lab.machine = valProfile.machine;
    lab.acceleration = valProfile.acceleration;
    lab.cpuModel = valProfile.cpuModel;
    lab.cpuCount = valProfile.cpuCount;
    lab.memoryMiB = valProfile.memoryMiB;
    lab.display = QStringLiteral("none");
    lab.timeoutMs = valProfile.timeoutMs;
    lab.maxSerialBytes = 4 * 1024 * 1024;
    lab.sandbox = true;
    lab.expectedMarkers = valProfile.expectedMarkers;
    if (!valProfile.completionMarker.isEmpty() && !lab.expectedMarkers.contains(valProfile.completionMarker))
        lab.expectedMarkers.append(valProfile.completionMarker);
    lab.requiredCapabilities = {QStringLiteral("qmp"), QStringLiteral("tcg"), QStringLiteral("sandbox"), QStringLiteral("ovmf_code"), QStringLiteral("ovmf_vars")};
    QString fieldErr;
    if (!validateLabExperimentProfile(lab, &qemu, nullptr, &fieldErr, false))
        return finishError(QStringLiteral("error"), trDev("Validated laboratory profile rejected the development validation request: %1").arg(fieldErr.left(400)), QStringLiteral("preflight"), QStringLiteral("preflight_lab_profile"));
    if (progress)
        progress(trDev("Starting isolated QEMU/OVMF validation of registered build artifact."), 15);
    LabRunOptions runOpts;
    runOpts.workspaceDir = validationWorkspace;
    runOpts.writeResult = true;
    runOpts.recoverOrphansBeforeRun = false;
    runOpts.allowExplicitUserFirmware = false;
    runOpts.startupTimeoutMs = 12000;
    runOpts.maxSerialLines = 8000;
    // Unix QMP socket paths are limited to ~107 bytes; deep owned workspaces can exceed this.
    // Use a tiny single-use short socket directory cleaned immediately after the run; bounded
    // experiment logs/state remain in the project-local workspace.
    const QString shortSocketDir = QDir::tempPath() + QStringLiteral("/fsv-") + QUuid::createUuid().toString(QUuid::Id128).left(10);
    if (!QDir().mkpath(shortSocketDir) || QFileInfo(shortSocketDir).isSymLink() || !QFileInfo(shortSocketDir).isDir())
        return finishError(QStringLiteral("error"), trDev("Cannot create bounded short QMP socket directory."), QStringLiteral("preflight"), QStringLiteral("preflight_validation_socket"));
    const auto shortSocketGuard = qScopeGuard([shortSocketDir]() { QDir(shortSocketDir).removeRecursively(); });
    runOpts.qmpSocketPath = shortSocketDir + QStringLiteral("/q.sock");
    if (QFileInfo(validationWorkspace).isSymLink())
        return finishError(QStringLiteral("error"), trDev("Validation workspace path is a symbolic link."), QStringLiteral("preflight"), QStringLiteral("preflight_workspace_link"));
    const LabExperimentResult exp = runLabExperiment(lab, runOpts, token, [&](const LabRunProgress &p) {
        if (progress)
            progress(p.message.left(200), std::clamp(p.elapsedMs > 0 ? 30 + static_cast<int>((p.elapsedMs / std::max(1, valProfile.timeoutMs)) * 50) : 30, 15, 85));
    });
    QString experimentResultPath;
    if (!exp.manifestPath.isEmpty())
        experimentResultPath = QDir(ctx.workspaceRoot).relativeFilePath(exp.manifestPath).left(500);
    QString serialLogRel;
    if (!exp.serialLogPath.isEmpty())
        serialLogRel = QDir(ctx.workspaceRoot).relativeFilePath(exp.serialLogPath).left(500);
    QJsonArray assertions;
    QSet<QString> observedMarkers;
    for (const QString &m : exp.trace.markers)
        observedMarkers.insert(m);
    bool applicationStarted = false;
    bool allObserved = true;
    for (const QString &m : valProfile.expectedMarkers) {
        const bool observed = labMarkerPresent(exp.trace, m) || observedMarkers.contains(m);
        if (observed)
            applicationStarted = true;
        allObserved = allObserved && observed;
        assertions.append(QJsonObject{{QStringLiteral("id"), QStringLiteral("marker:") + m.left(160)},
                                      {QStringLiteral("kind"), QStringLiteral("serial_marker")},
                                      {QStringLiteral("expected"), m},
                                      {QStringLiteral("observed"), observed},
                                      {QStringLiteral("required"), true}});
    }
    for (const QString &fragment : valProfile.expectedSerialContains) {
        bool observed = false;
        for (const LabSerialLine &line : exp.trace.lines) {
            if (line.text.contains(fragment)) {
                observed = true;
                break;
            }
        }
        allObserved = allObserved && observed;
        assertions.append(QJsonObject{{QStringLiteral("id"), QStringLiteral("serial:") + fragment.left(160)},
                                      {QStringLiteral("kind"), QStringLiteral("serial_contains")},
                                      {QStringLiteral("expected"), fragment},
                                      {QStringLiteral("observed"), observed},
                                      {QStringLiteral("required"), true}});
    }
    const bool completionObserved = labMarkerPresent(exp.trace, valProfile.completionMarker);
    allObserved = allObserved && completionObserved;
    assertions.append(QJsonObject{{QStringLiteral("id"), QStringLiteral("completion:") + valProfile.completionMarker.left(150)},
                                  {QStringLiteral("kind"), QStringLiteral("completion_marker")},
                                  {QStringLiteral("expected"), valProfile.completionMarker},
                                  {QStringLiteral("observed"), completionObserved},
                                  {QStringLiteral("required"), true}});
    QString qemuStderrTail;
    if (!exp.qemuStderrPath.isEmpty()) {
        QByteArray stderrBytes;
        if (labReadRegularFile(exp.qemuStderrPath, 64 * 1024, stderrBytes) && !stderrBytes.trimmed().isEmpty())
            qemuStderrTail = QString::fromUtf8(stderrBytes.right(600)).simplified();
    }
    if (!qemuStderrTail.isEmpty() && exp.state != QStringLiteral("completed"))
        result.warnings.append(trDev("QEMU stderr tail (bounded): %1").arg(qemuStderrTail));
    QString state;
    if (token.cancelled() || exp.cancelled)
        state = QStringLiteral("cancelled");
    else if (!exp.processCleanedUp)
        state = QStringLiteral("error");
    else if (allObserved)
        state = QStringLiteral("passed");
    else if (!applicationStarted)
        state = QStringLiteral("incomplete");
    else
        state = QStringLiteral("failed");
    QJsonArray missingAssertions;
    for (const QJsonValue &av : assertions) {
        const QJsonObject ao = av.toObject();
        if (!ao.value(QStringLiteral("observed")).toBool())
            missingAssertions.append(ao.value(QStringLiteral("id")).toString());
    }
    QJsonObject res = validationResultBase();
    res.insert(QStringLiteral("validationId"), result.validationId);
    res.insert(QStringLiteral("ok"), state == QStringLiteral("passed"));
    res.insert(QStringLiteral("summary"), trDev("Isolated development validation %1: state=%2, build=%3, artifactSha256=%4, observedMarkers=%5, missingAssertions=%6.")
                                              .arg(result.validationId.left(80), state.left(24), buildId.left(80), appArtifact->sha256.left(24))
                                              .arg(observedMarkers.size())
                                              .arg(missingAssertions.size()));
    res.insert(QStringLiteral("state"), state);
    res.insert(QStringLiteral("executionState"), exp.state);
    res.insert(QStringLiteral("error"), exp.error.left(600));
    res.insert(QStringLiteral("projectId"), ctx.manifest.projectId);
    res.insert(QStringLiteral("architecture"), valProfile.architecture);
    res.insert(QStringLiteral("platformId"), valProfile.platformId);
    res.insert(QStringLiteral("buildId"), buildId);
    res.insert(QStringLiteral("validationProfileId"), valProfile.id);
    res.insert(QStringLiteral("validationProfileHash"), developmentValidationProfileHash(valProfile));
    res.insert(QStringLiteral("buildSourceDigest"), buildRec.sourceDigest);
    res.insert(QStringLiteral("workspaceSourceDigestAtValidation"), ctx.inspection.sourceDigest);
    res.insert(QStringLiteral("sourceChangedSinceBuild"), buildRec.sourceDigest != ctx.inspection.sourceDigest);
    res.insert(QStringLiteral("artifact"), QJsonObject{{QStringLiteral("id"), appArtifact->id},
                                                       {QStringLiteral("sha256"), appArtifact->sha256},
                                                       {QStringLiteral("size"), static_cast<double>(appArtifact->size)},
                                                       {QStringLiteral("relativePath"), QDir(ctx.workspaceRoot).relativeFilePath(appArtifact->path).left(500)},
                                                       {QStringLiteral("verifiedCurrent"), true}});
    res.insert(QStringLiteral("firmware"), QJsonObject{{QStringLiteral("ovmfCodeSha256"), codeEntry->sha256},
                                                       {QStringLiteral("ovmfVarsSha256"), varsEntry->sha256},
                                                       {QStringLiteral("trustClass"), codeEntry->trustClass},
                                                       {QStringLiteral("machine"), valProfile.machine},
                                                       {QStringLiteral("acceleration"), valProfile.acceleration},
                                                       {QStringLiteral("cpuModel"), valProfile.cpuModel},
                                                       {QStringLiteral("cpuCount"), valProfile.cpuCount},
                                                       {QStringLiteral("memoryMiB"), valProfile.memoryMiB},
                                                       {QStringLiteral("timeoutMs"), valProfile.timeoutMs},
                                                       {QStringLiteral("qemuVersion"), exp.qemuVersion},
                                                       {QStringLiteral("experimentId"), exp.experimentId},
                                                       {QStringLiteral("experimentState"), exp.state}});
    res.insert(QStringLiteral("assertions"), assertions);
    res.insert(QStringLiteral("missingAssertions"), missingAssertions);
    res.insert(QStringLiteral("applicationStarted"), applicationStarted);
    res.insert(QStringLiteral("completionObserved"), completionObserved);
    res.insert(QStringLiteral("runtime"), QJsonObject{{QStringLiteral("markersObserved"), stringsToArray(exp.trace.markers.mid(0, 128))},
                                                      {QStringLiteral("markerCount"), static_cast<int>(exp.trace.markers.size())},
                                                      {QStringLiteral("serialLineCount"), static_cast<int>(exp.trace.lines.size())},
                                                      {QStringLiteral("serialBytes"), static_cast<double>(exp.serialBytes)},
                                                      {QStringLiteral("durationMs"), static_cast<double>(exp.durationMs)},
                                                      {QStringLiteral("qemuStartupMs"), static_cast<double>(exp.qemuStartupMs)},
                                                      {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(exp.timeToFirstMarkerMs)},
                                                      {QStringLiteral("processCleanedUp"), exp.processCleanedUp},
                                                      {QStringLiteral("timedOut"), exp.timedOut},
                                                      {QStringLiteral("cancelled"), exp.cancelled},
                                                      {QStringLiteral("markersComplete"), exp.markersComplete},
                                                      {QStringLiteral("serialTruncated"), exp.serialTruncated},
                                                      {QStringLiteral("assertionsPassed"), allObserved && exp.processCleanedUp && !exp.cancelled}});
    res.insert(QStringLiteral("experimentResultPath"), experimentResultPath);
    res.insert(QStringLiteral("serialLogPath"), serialLogRel);
    QStringList resultWarnings = exp.warnings.mid(0, 32);
    for (const QString &w : result.warnings) {
        if (resultWarnings.size() < 48 && !resultWarnings.contains(w))
            resultWarnings.append(w);
    }
    res.insert(QStringLiteral("warnings"), stringsToArray(resultWarnings));
    res.insert(QStringLiteral("limitations"), stringsToArray(result.limitations));
    res.insert(QStringLiteral("observedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    result.state = state;
    result.error = state == QStringLiteral("passed") ? QString() : (exp.error.isEmpty() ? (missingAssertions.isEmpty() ? trDev("Validation did not complete successfully.") : trDev("Validation assertions were not all observed.")) : exp.error.left(600));
    result.ok = state == QStringLiteral("passed");
    result.durationMs = timer.elapsed();
    result.result = res;
    result.serialLogPath = serialLogRel;
    result.experimentResultPath = experimentResultPath;
    result.experimentSummary = res.value(QStringLiteral("runtime")).toObject();
    result.warnings = exp.warnings.mid(0, 32);
    result.limitations += exp.limitations.mid(0, 16);

    DevelopmentValidationRecord rec;
    rec.id = result.validationId;
    rec.buildId = buildId;
    rec.profileId = valProfile.id;
    rec.state = state;
    rec.resultJson = QString::fromUtf8(QJsonDocument(res).toJson(QJsonDocument::Compact));
    rec.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    if (!store.insertValidation(rec, &verr))
        result.warnings.append(trDev("Validation result could not be persisted in development history: %1").arg(verr.left(240)));
    else
        result.record = rec;
    store.close();
    if (progress)
        progress(state == QStringLiteral("passed") ? trDev("Isolated validation passed all recorded assertions.") : trDev("Isolated validation finished with state '%1'.").arg(state), 100);
    return result;
}

QJsonObject compareDevelopmentValidationResults(const QJsonObject &left, const QJsonObject &right)
{
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.validation-comparison.v1")},
                    {QStringLiteral("ok"), false},
                    {QStringLiteral("error"), QString()},
                    {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Comparison covers bounded recorded validation observations, assertions and environment metadata only. Timing differences are single-host virtual-machine observations, not physical hardware performance; equal outputs do not prove complete behavioral equivalence.")}}};
    if (left.value(QStringLiteral("schema")).toString() != QLatin1String(kDevelopmentValidationResultSchema) ||
        right.value(QStringLiteral("schema")).toString() != QLatin1String(kDevelopmentValidationResultSchema)) {
        out.insert(QStringLiteral("error"), trDev("Both validation results must use the supported validation-result schema."));
        return out;
    }
    out.insert(QStringLiteral("ok"), true);
    out.insert(QStringLiteral("leftValidationId"), left.value(QStringLiteral("validationId")).toString());
    out.insert(QStringLiteral("rightValidationId"), right.value(QStringLiteral("validationId")).toString());
    out.insert(QStringLiteral("leftBuildId"), left.value(QStringLiteral("buildId")).toString());
    out.insert(QStringLiteral("rightBuildId"), right.value(QStringLiteral("buildId")).toString());
    out.insert(QStringLiteral("stateChanged"), left.value(QStringLiteral("state")).toString() != right.value(QStringLiteral("state")).toString());
    out.insert(QStringLiteral("leftState"), left.value(QStringLiteral("state")).toString());
    out.insert(QStringLiteral("rightState"), right.value(QStringLiteral("state")).toString());
    const QJsonObject lf = left.value(QStringLiteral("firmware")).toObject();
    const QJsonObject rf = right.value(QStringLiteral("firmware")).toObject();
    QStringList envDiff;
    for (const QString &key : {QStringLiteral("ovmfCodeSha256"), QStringLiteral("ovmfVarsSha256"), QStringLiteral("machine"), QStringLiteral("acceleration"),
                               QStringLiteral("cpuModel"), QStringLiteral("cpuCount"), QStringLiteral("memoryMiB"), QStringLiteral("timeoutMs"), QStringLiteral("qemuVersion")}) {
        if (lf.value(key) != rf.value(key))
            envDiff.append(key);
    }
    out.insert(QStringLiteral("environmentDifferences"), stringsToArray(envDiff));
    const QJsonObject la = left.value(QStringLiteral("artifact")).toObject();
    const QJsonObject ra = right.value(QStringLiteral("artifact")).toObject();
    out.insert(QStringLiteral("leftArtifactSha256"), la.value(QStringLiteral("sha256")).toString());
    out.insert(QStringLiteral("rightArtifactSha256"), ra.value(QStringLiteral("sha256")).toString());
    out.insert(QStringLiteral("artifactChanged"), la.value(QStringLiteral("sha256")).toString() != ra.value(QStringLiteral("sha256")).toString());
    out.insert(QStringLiteral("sourceChangedSinceBuildLeft"), left.value(QStringLiteral("sourceChangedSinceBuild")).toBool(false));
    out.insert(QStringLiteral("sourceChangedSinceBuildRight"), right.value(QStringLiteral("sourceChangedSinceBuild")).toBool(false));
    const QStringList lMarkers = stringListFrom(left.value(QStringLiteral("runtime")).toObject().value(QStringLiteral("markersObserved")), 128, 900);
    const QStringList rMarkers = stringListFrom(right.value(QStringLiteral("runtime")).toObject().value(QStringLiteral("markersObserved")), 128, 900);
    const QSet<QString> lSet(lMarkers.begin(), lMarkers.end());
    const QSet<QString> rSet(rMarkers.begin(), rMarkers.end());
    QStringList added, removed, common;
    for (const QString &m : rMarkers) {
        if (!lSet.contains(m) && !added.contains(m))
            added.append(m);
    }
    for (const QString &m : lMarkers) {
        if (!rSet.contains(m) && !removed.contains(m))
            removed.append(m);
    }
    for (const QString &m : lMarkers) {
        if (rSet.contains(m) && !common.contains(m))
            common.append(m);
    }
    std::sort(added.begin(), added.end());
    std::sort(removed.begin(), removed.end());
    std::sort(common.begin(), common.end());
    out.insert(QStringLiteral("markersCommon"), stringsToArray(common));
    out.insert(QStringLiteral("markersAdded"), stringsToArray(added.mid(0, 128)));
    out.insert(QStringLiteral("markersRemoved"), stringsToArray(removed.mid(0, 128)));
    const QJsonObject lrun = left.value(QStringLiteral("runtime")).toObject();
    const QJsonObject rrun = right.value(QStringLiteral("runtime")).toObject();
    out.insert(QStringLiteral("durationDeltaMs"), rrun.value(QStringLiteral("durationMs")).toDouble() - lrun.value(QStringLiteral("durationMs")).toDouble());
    out.insert(QStringLiteral("durationLeftMs"), lrun.value(QStringLiteral("durationMs")).toDouble());
    out.insert(QStringLiteral("durationRightMs"), rrun.value(QStringLiteral("durationMs")).toDouble());
    out.insert(QStringLiteral("markerCountDelta"), rrun.value(QStringLiteral("markerCount")).toInt() - lrun.value(QStringLiteral("markerCount")).toInt());
    QStringList assertionChanges;
    auto assertionMap = [](const QJsonObject &res) {
        QMap<QString, bool> observed;
        for (const QJsonValue &v : res.value(QStringLiteral("assertions")).toArray()) {
            const QJsonObject a = v.toObject();
            observed.insert(a.value(QStringLiteral("id")).toString(), a.value(QStringLiteral("observed")).toBool());
        }
        return observed;
    };
    const QMap<QString, bool> lAssert = assertionMap(left);
    const QMap<QString, bool> rAssert = assertionMap(right);
    QSet<QString> keys;
    for (auto it = lAssert.constBegin(); it != lAssert.constEnd(); ++it)
        keys.insert(it.key());
    for (auto it = rAssert.constBegin(); it != rAssert.constEnd(); ++it)
        keys.insert(it.key());
    QStringList ordered = keys.values();
    ordered.sort();
    for (const QString &key : ordered) {
        const bool lv = lAssert.value(key, false);
        const bool rv = rAssert.value(key, false);
        if (lAssert.contains(key) != rAssert.contains(key) || lv != rv) {
            if (assertionChanges.size() < 64)
                assertionChanges.append(QStringLiteral("%1: left=%2 right=%3").arg(key.left(200), lv ? QStringLiteral("observed") : QStringLiteral("missing"), rv ? QStringLiteral("observed") : QStringLiteral("missing")));
        }
    }
    out.insert(QStringLiteral("assertionChanges"), stringsToArray(assertionChanges));
    out.insert(QStringLiteral("leftMissingAssertions"), left.value(QStringLiteral("missingAssertions")).toArray());
    out.insert(QStringLiteral("rightMissingAssertions"), right.value(QStringLiteral("missingAssertions")).toArray());
    out.insert(QStringLiteral("conclusion"),
               left.value(QStringLiteral("state")).toString() == right.value(QStringLiteral("state")).toString() && added.isEmpty() && removed.isEmpty() && assertionChanges.isEmpty()
                   ? trDev("Both validations recorded the same state, observed markers and assertion results within this bounded virtual test; this is not proof of general behavioral equivalence.")
                   : trDev("Validation observations differ; review marker, assertion, artifact and environment differences before drawing conclusions."));
    return out;
}

} // namespace fs
