#include "development/DevelopmentBuild.h"

#include "development/DevelopmentCapabilities.h"

#include "core/ProcessRunner.h"
#include "core/Version.h"
#include "development/DevelopmentToolchain.h"
#include "development/DevelopmentWorkspace.h"
#include "executables/Executable.h"
#include "lab/LabCommon.h"
#include "lab/LabVirtualMachine.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QSqlDatabase>
#include <QUuid>

#include <algorithm>

namespace fs {
namespace {

QString buildNowUtc()
{
    const QString epoch = qEnvironmentVariable("SOURCE_DATE_EPOCH").trimmed();
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.toLongLong(&ok);
        if (ok && secs > 0)
            return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QString buildIdNow()
{
    const QString epoch = qEnvironmentVariable("SOURCE_DATE_EPOCH").trimmed();
    QDateTime dt = QDateTime::currentDateTimeUtc();
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.toLongLong(&ok);
        if (ok && secs > 0)
            dt = QDateTime::fromSecsSinceEpoch(secs, Qt::UTC);
    }
    return QStringLiteral("dev-%1-%2").arg(dt.toString(QStringLiteral("yyyyMMdd-HHmmss")), QUuid::createUuid().toString(QUuid::Id128).left(8));
}

bool safeProfileToken(const QString &value)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$"));
    return !value.isEmpty() && value.size() <= 96 && re.match(value).hasMatch();
}

bool safeDefineName(const QString &name)
{
    static const QRegularExpression re(QStringLiteral("^[A-Z][A-Z0-9_]{0,31}$"));
    return re.match(name).hasMatch();
}

bool safeDefineValue(const QString &value)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9_.-]{1,64}$"));
    return re.match(value).hasMatch();
}

QString binName(const QString &path)
{
    return QFileInfo(path).fileName().left(120);
}

QJsonObject peSummary(const ExecutableInfo &info)
{
    QJsonArray sections;
    for (const ExecutableSection &s : info.sections) {
        if (sections.size() >= 64)
            break;
        sections.append(QJsonObject{{QStringLiteral("name"), s.name.left(32)},
                                    {QStringLiteral("virtualAddress"), static_cast<double>(s.virtualAddress)},
                                    {QStringLiteral("virtualSize"), static_cast<double>(s.virtualSize)},
                                    {QStringLiteral("rawOffset"), static_cast<double>(s.rawOffset)},
                                    {QStringLiteral("rawSize"), static_cast<double>(s.rawSize)},
                                    {QStringLiteral("executable"), s.executable},
                                    {QStringLiteral("readable"), s.readable},
                                    {QStringLiteral("writable"), s.writable}});
    }
    QStringList importLibs;
    for (const ExecutableImport &imp : info.imports) {
        if (!imp.library.isEmpty() && !importLibs.contains(imp.library) && importLibs.size() < 64)
            importLibs.append(imp.library.left(120));
    }
    return QJsonObject{{QStringLiteral("valid"), info.valid},
                       {QStringLiteral("parseStatus"), info.parseStatus},
                       {QStringLiteral("format"), info.format.left(40)},
                       {QStringLiteral("formatKey"), info.formatKey.left(32)},
                       {QStringLiteral("architecture"), info.arch.left(40)},
                       {QStringLiteral("architectureKey"), info.archKey.left(32)},
                       {QStringLiteral("bits"), info.bits},
                       {QStringLiteral("entryPoint"), QStringLiteral("0x%1").arg(info.entryPoint, 0, 16)},
                       {QStringLiteral("imageBase"), info.hasImageBase ? QStringLiteral("0x%1").arg(info.imageBase, 0, 16) : QString()},
                       {QStringLiteral("subsystem"), info.subsystem.left(80)},
                       {QStringLiteral("sectionCount"), static_cast<int>(info.sections.size())},
                       {QStringLiteral("importCount"), static_cast<int>(info.imports.size())},
                       {QStringLiteral("exportCount"), static_cast<int>(info.exports.size())},
                       {QStringLiteral("importLibraries"), QJsonArray::fromStringList(importLibs)},
                       {QStringLiteral("sections"), sections},
                       {QStringLiteral("warnings"), QJsonArray::fromStringList(info.warnings.mid(0, 16))},
                       {QStringLiteral("truncated"), info.truncated}};
}

QVector<DescriptorDiagnostic> parseCompilerDiagnosticsImpl(const QString &logText, const QString &buildId,
                                                           const QString &workspaceRoot, int maxDiagnostics, bool includeLinker)
{
    QVector<DescriptorDiagnostic> out;
    const int limit = std::clamp(maxDiagnostics, 1, 2048);
    static const QRegularExpression gccRe(QStringLiteral("^(.+?):(\\d+):(\\d+):\\s*(fatal error|error|warning|note):\\s*(.+)$"));
    static const QRegularExpression gccNoColRe(QStringLiteral("^(.+?):(\\d+):\\s*(fatal error|error|warning):\\s*(.+)$"));
    static const QRegularExpression ldRe(QStringLiteral("^(?:.*[/\\\\])?(?:ld|ld\\.exe):\\s*(.*(?:error|cannot find|undefined reference|multiple definition|unrecognized option|unknown option|relocation).*)$"),
                                         QRegularExpression::CaseInsensitiveOption);
    QSet<QString> seen;
    const QString rootCanon = QDir(workspaceRoot).canonicalPath();
    for (const QString &rawLine : logText.split(QLatin1Char('\n'))) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QStringLiteral("[fsdev:")))
            continue;
        DescriptorDiagnostic d;
        d.buildId = buildId.left(80);
        bool matched = false;
        QRegularExpressionMatch m = gccRe.match(line);
        if (m.hasMatch()) {
            d.category = QStringLiteral("compiler");
            d.severity = m.captured(4) == QStringLiteral("note") ? QStringLiteral("info")
                                                                 : (m.captured(4) == QStringLiteral("warning") ? QStringLiteral("warning") : QStringLiteral("error"));
            d.code = QStringLiteral("compiler_") + d.severity;
            d.location.path = m.captured(1).left(300);
            d.location.line = m.captured(2).toInt();
            d.location.text = line.left(240);
            d.message = m.captured(5).left(900);
            matched = true;
        } else {
            m = gccNoColRe.match(line);
            if (m.hasMatch()) {
                d.category = QStringLiteral("compiler");
                d.severity = m.captured(3) == QStringLiteral("warning") ? QStringLiteral("warning") : QStringLiteral("error");
                d.code = QStringLiteral("compiler_") + d.severity;
                d.location.path = m.captured(1).left(300);
                d.location.line = m.captured(2).toInt();
                d.location.text = line.left(240);
                d.message = m.captured(4).left(900);
                matched = true;
            } else if (includeLinker) {
                m = ldRe.match(line);
                if (m.hasMatch()) {
                    d.category = QStringLiteral("linker");
                    d.severity = QStringLiteral("error");
                    d.code = QStringLiteral("linker_error");
                    d.message = m.captured(1).left(900);
                    d.location.text = line.left(240);
                    matched = true;
                }
            }
        }
        if (!matched)
            continue;
        if (QFileInfo(d.location.path).isAbsolute() && !rootCanon.isEmpty()) {
            const QString abs = QDir::cleanPath(d.location.path);
            if (abs.startsWith(rootCanon + QLatin1Char('/')))
                d.location.path = abs.mid(rootCanon.size() + 1);
            else
                d.location.path = QFileInfo(abs).fileName().left(300);
        }
        const QString key = d.severity + QLatin1Char('|') + d.location.path + QLatin1Char('|') + QString::number(d.location.line) +
                            QLatin1Char('|') + d.message;
        if (seen.contains(key))
            continue;
        seen.insert(key);
        out.append(d);
        if (out.size() >= limit)
            break;
    }
    return out;
}

} // namespace

DevelopmentBuildResult runDevelopmentUpstreamBuild(const DevelopmentWorkspaceContext &ctx, DevelopmentStore &store,
                                                   const DevelopmentBuildProfile &profile, const QString &buildId,
                                                   const QString &startedAt, QElapsedTimer &timer,
                                                   DevelopmentBuildRecord record, DevelopmentBuildResult result,
                                                   const std::function<void(const QString &, int)> &progress,
                                                   const CancellationToken &token)
{
    result.backend = profile.backend;
    result.limitations = {
        trDev("Upstream EDK II builds use a registered verified local EDK II source tree and BaseTools wrapper with fixed structured arguments (architecture, GCC5 toolchain tag, platform DSC, target and job bound) and no shell. This is a controlled upstream build attempt; success requires actual wrapper completion and produced PE/COFF artifact inspection."),
        trDev("Project outputs are written into the owned development workspace .firmwareScope build directory; the registered external EDK II source tree is read-only and never modified."),
        trDev("Success or failure of fixture tests never substitutes for real upstream EDK II BaseTools project-build acceptance."),
    };
    const QString buildDir = ctx.workspaceRoot + QStringLiteral("/.firmwareScope/builds/") + buildId;
    const QString stageDir = buildDir + QStringLiteral("/stage");
    const QString stageProject = stageDir + QStringLiteral("/project");
    const QString artifactsDir = buildDir + QStringLiteral("/artifacts");
    result.manifestPath = buildDir + QStringLiteral("/build-manifest.json");
    result.logPath = buildDir + QStringLiteral("/build.log");
    QString logText;
    bool logTruncated = false;
    const auto appendLog = [&](const QString &line) {
        if (logText.size() >= 4 * 1024 * 1024) {
            logTruncated = true;
            return;
        }
        logText += QString(line.left(8000));
        if (!logText.endsWith(QLatin1Char('\n')))
            logText += QLatin1Char('\n');
        if (logText.size() > 4 * 1024 * 1024) {
            logText = logText.left(4 * 1024 * 1024);
            logTruncated = true;
        }
    };
    QVector<DevelopmentBuildArtifactRecord> artifacts;
    QVector<DescriptorDiagnostic> diagnostics;
    QJsonObject toolchainJson;
    QJsonObject toolchainValidation;
    DevelopmentEdk2Readiness readiness;
    QStringList warnings;
    const QString moduleSafe = ctx.manifest.moduleName;
    QString artifactPath, artifactSha;
    QJsonObject artifactAnalysis, sourceToArtifact;
    QString finalState = QStringLiteral("failed");
    QString finalError;
    const QString profileHash = developmentBuildProfileHash(profile);
    auto addPreflight = [&](const QString &code, const QString &message) {
        DescriptorDiagnostic d;
        d.severity = QStringLiteral("error");
        d.code = code.left(80);
        d.category = QStringLiteral("preflight");
        d.buildId = buildId;
        d.message = message.left(900);
        diagnostics.append(d);
        appendLog(QStringLiteral("[fsdev:preflight] %1: %2").arg(code.left(80), message.left(500)));
    };
    auto buildManifest = [&]() {
        QJsonArray sourceFiles, arts, diags;
        for (const DevelopmentFileEntry &f : ctx.inspection.files)
            sourceFiles.append(QJsonObject{{QStringLiteral("path"), f.path}, {QStringLiteral("kind"), f.kind}, {QStringLiteral("size"), static_cast<double>(f.size)}, {QStringLiteral("sha256"), f.sha256}});
        for (const DevelopmentBuildArtifactRecord &a : artifacts)
            arts.append(QJsonObject{{QStringLiteral("id"), a.id}, {QStringLiteral("kind"), a.kind}, {QStringLiteral("relativePath"), QDir(ctx.workspaceRoot).relativeFilePath(a.path).left(600)}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("size"), static_cast<double>(a.size)}});
        for (const DescriptorDiagnostic &d : diagnostics.mid(0, 512))
            diags.append(descriptorDiagnosticToJson(d));
        const QString s = finalState;
        return QJsonObject{
            {QStringLiteral("schema"), QString::fromLatin1(kDevelopmentBuildManifestSchema)},
            {QStringLiteral("formatVersion"), 1},
            {QStringLiteral("manifestVersion"), 2},
            {QStringLiteral("architecture"), profile.architecture},
            {QStringLiteral("backendIdentity"), QJsonObject{{QStringLiteral("backend"), profile.backend},
                                                            {QStringLiteral("capabilityClass"), QStringLiteral("upstream_edk2_controlled")},
                                                            {QStringLiteral("verifiedByActualBuild"), s == QStringLiteral("completed")},
                                                            {QStringLiteral("wrapperPath"), readiness.wrapperPath.left(500)},
                                                            {QStringLiteral("sourceTreeState"), toolchainJson.value(QStringLiteral("edk2Source")).toObject().value(QStringLiteral("sourceTreeState")).toString()},
                                                            {QStringLiteral("sourceCommit"), toolchainJson.value(QStringLiteral("edk2Source")).toObject().value(QStringLiteral("commit")).toString()}}},
            {QStringLiteral("reproducibilityConditions"), QJsonObject{{QStringLiteral("relativePaths"), true},
                                                                      {QStringLiteral("reproducibleTimestampRequested"), profile.reproducibleTimestamp},
                                                                      {QStringLiteral("reproducibleTimestampApplied"), profile.reproducibleTimestamp},
                                                                      {QStringLiteral("LC_ALL"), QStringLiteral("C")},
                                                                      {QStringLiteral("TZ"), QStringLiteral("UTC")},
                                                                      {QStringLiteral("SOURCE_DATE_EPOCH"), profile.reproducibleTimestamp ? QStringLiteral("0") : QString()}}},
            {QStringLiteral("buildId"), buildId},
            {QStringLiteral("state"), s},
            {QStringLiteral("ok"), s == QStringLiteral("completed")},
            {QStringLiteral("primaryArtifactSha256"), artifactSha},
            {QStringLiteral("summary"), trDev("Development build %1: state=%2, backend=%3, project=%4, sourceDigest=%5, artifacts=%6.")
                                            .arg(buildId.left(80), s.left(24), profile.backend.left(80), ctx.manifest.projectId.left(80), ctx.inspection.sourceDigest.left(24))
                                            .arg(artifacts.size())},
            {QStringLiteral("error"), finalError.left(600)},
            {QStringLiteral("projectId"), ctx.manifest.projectId},
            {QStringLiteral("projectName"), ctx.manifest.projectName},
            {QStringLiteral("templateId"), ctx.manifest.templateId},
            {QStringLiteral("workspaceId"), ctx.manifest.workspaceId},
            {QStringLiteral("revisionLabel"), ctx.manifest.revisionLabel},
            {QStringLiteral("sourceRevisionId"), ctx.sourceRevisionId},
            {QStringLiteral("backend"), profile.backend},
            {QStringLiteral("startedAt"), startedAt},
            {QStringLiteral("finishedAt"), buildNowUtc()},
            {QStringLiteral("durationMs"), static_cast<double>(timer.elapsed())},
            {QStringLiteral("profile"), developmentBuildProfileToJson(profile)},
            {QStringLiteral("profileHash"), profileHash},
            {QStringLiteral("toolchain"), toolchainJson},
            {QStringLiteral("toolchainValidation"), toolchainValidation},
            {QStringLiteral("edk2Readiness"), readiness.toJson()},
            {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest},
            {QStringLiteral("sourceFiles"), sourceFiles},
            {QStringLiteral("environment"), QJsonObject{{QStringLiteral("platform"), QStringLiteral("linux")},
                                                        {QStringLiteral("architecture"), profile.architecture},
                                                        {QStringLiteral("target"), profile.target},
                                                        {QStringLiteral("optimization"), profile.optimization},
                                                        {QStringLiteral("LC_ALL"), QStringLiteral("C")},
                                                        {QStringLiteral("TZ"), QStringLiteral("UTC")},
                                                        {QStringLiteral("SOURCE_DATE_EPOCH"), profile.reproducibleTimestamp ? QStringLiteral("0") : QString()},
                                                        {QStringLiteral("jobsBound"), profile.jobs},
                                                        {QStringLiteral("timeoutMsBound"), profile.timeoutMs}}},
            {QStringLiteral("artifacts"), arts},
            {QStringLiteral("artifactAnalysis"), artifactAnalysis},
            {QStringLiteral("sourceToArtifact"), sourceToArtifact},
            {QStringLiteral("diagnostics"), diags},
            {QStringLiteral("logTruncated"), logTruncated},
            {QStringLiteral("warnings"), QJsonArray::fromStringList(warnings)},
            {QStringLiteral("limitations"), QJsonArray::fromStringList(result.limitations)},
            {QStringLiteral("parsedMetadataOnly"), true},
        };
    };
    auto finish = [&](const QString &state, const QString &err) {
        finalState = state;
        finalError = err.left(600);
        if (state != QStringLiteral("completed")) {
            artifacts.clear();
            artifactPath.clear();
            artifactSha.clear();
            if (QFileInfo::exists(artifactsDir))
                QDir(artifactsDir).removeRecursively();
        }
        if (QFileInfo::exists(stageDir))
            QDir(stageDir).removeRecursively();
        appendLog(QStringLiteral("[fsdev:build] state=%1 durationMs=%2").arg(state).arg(timer.elapsed()));
        record.state = state;
        record.backend = profile.backend;
        record.finishedAt = buildNowUtc();
        record.durationMs = timer.elapsed();
        record.profileHash = profileHash;
        record.logExcerpt = logText.left(64 * 1024);
        record.error = finalError;
        result.manifest = buildManifest();
        QJsonObject cacheIdentity{{QStringLiteral("projectId"), ctx.manifest.projectId},
                                  {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest},
                                  {QStringLiteral("architecture"), profile.architecture},
                                  {QStringLiteral("backend"), profile.backend},
                                  {QStringLiteral("profileHash"), profileHash},
                                  {QStringLiteral("toolchainId"), profile.toolchainId}};
        result.manifest.insert(QStringLiteral("cacheIdentity"), cacheIdentity);
        result.manifest.insert(QStringLiteral("cacheKey"), labSha256Bytes(QJsonDocument(cacheIdentity).toJson(QJsonDocument::Compact)));
        record.manifestJson = QString::fromUtf8(QJsonDocument(result.manifest).toJson(QJsonDocument::Compact));
        if (QDir().mkpath(buildDir)) {
            labWriteRecord(result.logPath, logText.toUtf8(), result.warnings);
            labWriteRecord(result.manifestPath, QJsonDocument(result.manifest).toJson(QJsonDocument::Indented), result.warnings);
        }
        QString uerr;
        if (!store.replaceBuildArtifacts(buildId, state == QStringLiteral("completed") ? artifacts : QVector<DevelopmentBuildArtifactRecord>{}, &uerr))
            result.warnings.append(trDev("Could not record build artifacts in history: %1").arg(uerr.left(240)));
        uerr.clear();
        if (!store.updateBuild(record, &uerr))
            result.warnings.append(trDev("Could not update final build history: %1").arg(uerr.left(240)));
        result.state = state;
        result.error = finalError;
        result.ok = state == QStringLiteral("completed");
        result.record = record;
        result.durationMs = timer.elapsed();
        result.artifacts = artifacts;
        result.diagnostics = diagnostics;
        result.artifactAnalysis = artifactAnalysis;
        result.sourceToArtifact = sourceToArtifact;
        result.outputPath = artifactPath;
        result.outputSha256 = artifactSha;
        result.profile = profile;
        result.toolchainValidation = toolchainValidation;
        result.warnings += warnings;
        result.record = record;
        store.close();
        if (progress)
            progress(state == QStringLiteral("completed") ? trDev("Development build completed.") : finalError.left(200), state == QStringLiteral("completed") ? 100 : 0);
    };

    try {
        DevelopmentToolchainRecord rec;
        QString terr;
        if (!store.toolchain(profile.toolchainId, rec, &terr)) {
            addPreflight(QStringLiteral("preflight_toolchain_missing"), trDev("Registered toolchain '%1' was not found in this workspace store.").arg(profile.toolchainId.left(80)));
            finish(QStringLiteral("failed"), trDev("Registered toolchain was not found."));
            return result;
        }
        toolchainJson = lookupDevelopmentToolchainJson(rec);
        toolchainValidation = validateDevelopmentToolchain(rec, profile.backend, &terr, token);
        {
            DevelopmentToolchainRecord refreshed = rec;
            refreshed.validationJson = QString::fromUtf8(QJsonDocument(toolchainValidation).toJson(QJsonDocument::Compact));
            refreshed.validatedAt = toolchainValidation.value(QStringLiteral("checkedAt")).toString();
            store.upsertToolchain(refreshed, nullptr);
        }
        const QString edk2SourcePath = toolchainJson.value(QStringLiteral("edk2Source")).toObject().value(QStringLiteral("path")).toString();
        readiness = inspectDevelopmentEdk2Readiness(edk2SourcePath, token);
        if (!toolchainValidation.value(QStringLiteral("backendReady")).toBool(false) || readiness.state == QStringLiteral("source_unavailable") ||
            readiness.state == QStringLiteral("invalid_source") || !readiness.baseToolsBuilt || !readiness.wrapperExecutable) {
            QStringList missing = readiness.missingPrerequisites;
            if (missing.isEmpty()) {
                for (const QJsonValue &v : toolchainValidation.value(QStringLiteral("issues")).toArray())
                    missing.append(v.toString());
            }
            const QString msg = trDev("Upstream EDK II backend unavailable (readiness=%1): %2")
                                    .arg(readiness.state, missing.join(QStringLiteral("; ")).left(500));
            addPreflight(QStringLiteral("preflight_edk2_unavailable"), msg);
            appendLog(trDev("[fsdev:preflight] EDK2 source tree path=%1 state=%2 wrapper=%3 baseToolsBuilt=%4")
                          .arg(edk2SourcePath.left(200), readiness.state.left(80), readiness.wrapperPath.left(200))
                          .arg(readiness.baseToolsBuilt));
            finish(QStringLiteral("failed"), msg);
            return result;
        }
        if (progress)
            progress(trDev("Registered EDK II readiness verified; staging bounded project source snapshot."), 10);
        if (QDir().mkpath(stageProject) || QDir().mkpath(artifactsDir)) {
            // mkpath existing returns false; ensure directories exist.
        }
        if (!QFileInfo(stageProject).isDir() || !QFileInfo(artifactsDir).isDir()) {
            addPreflight(QStringLiteral("preflight_build_dir"), trDev("Cannot create bounded build staging/artifact directories."));
            finish(QStringLiteral("failed"), trDev("Cannot create build staging directory."));
            return result;
        }
        qint64 totalStaged = 0;
        for (const DevelopmentFileEntry &f : ctx.inspection.files) {
            if (token.cancelled()) {
                finish(QStringLiteral("cancelled"), trDev("Development build was cancelled while staging sources."));
                return result;
            }
            QByteArray bytes;
            if (!labReadRegularFile(ctx.workspaceRoot + QLatin1Char('/') + f.path, 4 * 1024 * 1024, bytes)) {
                addPreflight(QStringLiteral("preflight_source_read"), trDev("Cannot read project file '%1' during source staging.").arg(f.path.left(200)));
                finish(QStringLiteral("failed"), trDev("Project source file could not be staged."));
                return result;
            }
            totalStaged += bytes.size();
            if (totalStaged > 64LL * 1024 * 1024 || labSha256Bytes(bytes) != f.sha256) {
                addPreflight(QStringLiteral("preflight_source_changed"), trDev("Project source changed during preflight staging."));
                finish(QStringLiteral("failed"), trDev("Project source changed during preflight staging."));
                return result;
            }
            const QString dest = stageProject + QLatin1Char('/') + f.path;
            if (!labPathInside(stageProject, dest) || !QDir().mkpath(QFileInfo(dest).absolutePath()) ||
                !labWriteFileAtomic(dest, bytes, false, false, nullptr)) {
                addPreflight(QStringLiteral("preflight_stage_path"), trDev("Unsafe staged source path '%1'.").arg(f.path.left(200)));
                finish(QStringLiteral("failed"), trDev("Project source file could not be staged."));
                return result;
            }
        }
        const QString platformDsc = ctx.manifest.platformDsc;
        if (platformDsc.isEmpty() || !QFileInfo::exists(stageProject + QLatin1Char('/') + platformDsc)) {
            addPreflight(QStringLiteral("preflight_edk2_platform_missing"), trDev("Registered project does not contain a declared platform DSC for the upstream EDK II build."));
            finish(QStringLiteral("failed"), trDev("Upstream EDK II project configuration is unavailable."));
            return result;
        }
        const QString efiArch = developmentEdk2ArchitectureToken(profile.architecture);
        if (efiArch.isEmpty()) {
            addPreflight(QStringLiteral("preflight_edk2_architecture"), trDev("Unsupported upstream EDK II architecture token for '%1'.").arg(profile.architecture.left(32)));
            finish(QStringLiteral("failed"), trDev("Unsupported architecture for upstream EDK II build."));
            return result;
        }
        QStringList args{QStringLiteral("-a"), efiArch, QStringLiteral("-t"), QStringLiteral("GCC5"),
                         QStringLiteral("-p"), QDir(stageProject).relativeFilePath(stageProject + QLatin1Char('/') + platformDsc),
                         QStringLiteral("-b"), profile.target, QStringLiteral("-n"), QString::number(profile.jobs),
                         QStringLiteral("-y"), QDir(stageProject).relativeFilePath(buildDir + QStringLiteral("/edk2-build-report.log"))};
        QHash<QString, QString> env;
        env.insert(QStringLiteral("WORKSPACE"), stageProject);
        env.insert(QStringLiteral("PACKAGES_PATH"), stageProject);
        env.insert(QStringLiteral("EDK_TOOLS_PATH"), edk2SourcePath + QStringLiteral("/BaseTools"));
        env.insert(QStringLiteral("PYTHON_COMMAND"), QStringLiteral("python3"));
        env.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
        env.insert(QStringLiteral("TZ"), QStringLiteral("UTC"));
        if (profile.reproducibleTimestamp)
            env.insert(QStringLiteral("SOURCE_DATE_EPOCH"), QStringLiteral("0"));
        appendLog(trDev("[fsdev:build] upstream EDK II wrapper executable=%1 args=%2").arg(readiness.wrapperPath.left(240), args.join(QLatin1Char(' ')).left(600)));
        if (progress)
            progress(trDev("Registered EDK II BaseTools readiness validated; starting controlled upstream wrapper invocation."), 20);
        const ChildProcessResult r = runChildProcess(readiness.wrapperPath, args, stageProject, env, token, profile.timeoutMs);
        if (!r.stdoutBytes.isEmpty())
            appendLog(QString::fromUtf8(r.stdoutBytes));
        if (!r.stderrBytes.isEmpty())
            appendLog(QString::fromUtf8(r.stderrBytes));
        appendLog(QStringLiteral("[fsdev:build] upstream wrapper started=%1 exit=%2 cancelled=%3 timedOut=%4 durationMs=%5")
                      .arg(r.started)
                      .arg(r.exitCode)
                      .arg(r.cancelled)
                      .arg(r.timedOut)
                      .arg(r.durationMs));
        const QVector<DescriptorDiagnostic> parsed = parseDevelopmentCompilerDiagnostics(logText, buildId, ctx.workspaceRoot, 512);
        for (const DescriptorDiagnostic &d : parsed) {
            if (diagnostics.size() < 512)
                diagnostics.append(d);
        }
        if (r.cancelled || token.cancelled()) {
            finish(QStringLiteral("cancelled"), trDev("Development build was cancelled and temporary processes/files were cleaned."));
            return result;
        }
        if (r.timedOut || timer.elapsed() >= profile.timeoutMs) {
            finish(QStringLiteral("timed_out"), trDev("Development build timed out at the configured bound."));
            return result;
        }
        if (!r.started || !r.normalExit || r.exitCode != 0) {
            finish(QStringLiteral("failed"), trDev("Upstream EDK II wrapper failed; see structured diagnostics and bounded build log."));
            return result;
        }
        QString located;
        QDirIterator it(stageProject, {QStringLiteral("*.efi")}, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
        int visited = 0;
        while (it.hasNext() && visited < 2048) {
            const QString candidate = it.next();
            ++visited;
            const QFileInfo cfi(candidate);
            if (cfi.size() >= 512 && cfi.size() <= 32LL * 1024 * 1024 && candidate.contains(QStringLiteral("/Build/"))) {
                located = cfi.absoluteFilePath();
                break;
            }
        }
        if (located.isEmpty()) {
            addPreflight(QStringLiteral("postbuild_edk2_artifact_missing"), trDev("Upstream EDK II wrapper reported success but no bounded PE/COFF .efi artifact was found under the owned build output."));
            finish(QStringLiteral("failed"), trDev("Upstream EDK II build produced no identified PE/COFF application artifact."));
            return result;
        }
        QByteArray artifactBytes;
        if (!labReadRegularFile(located, 32 * 1024 * 1024, artifactBytes) || artifactBytes.size() < 512) {
            addPreflight(QStringLiteral("postbuild_edk2_artifact_read"), trDev("Upstream EDK II artifact could not be read for static inspection."));
            finish(QStringLiteral("failed"), trDev("Upstream EDK II artifact unreadable."));
            return result;
        }
        artifactPath = artifactsDir + QLatin1Char('/') + moduleSafe + QStringLiteral(".efi");
        if (!labWriteFileAtomic(artifactPath, artifactBytes, false, false, nullptr)) {
            finish(QStringLiteral("failed"), trDev("Cannot retain upstream EDK II artifact in the owned workspace."));
            return result;
        }
        artifactSha = labSha256Bytes(artifactBytes);
        const ExecutableInfo pe = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(artifactBytes.constData()), static_cast<size_t>(artifactBytes.size())), token);
        if (!pe.valid) {
            DescriptorDiagnostic d;
            d.severity = QStringLiteral("error");
            d.code = QStringLiteral("artifact_pe_invalid");
            d.category = QStringLiteral("artifact");
            d.buildId = buildId;
            d.message = trDev("Static PE/COFF inspection did not validate the produced application image.").left(900);
            diagnostics.append(d);
            finish(QStringLiteral("failed"), trDev("Produced application artifact did not pass static PE inspection."));
            return result;
        }
        const QString expectedKey = profile.architecture == QStringLiteral("X64") ? QStringLiteral("x64") : profile.architecture == QStringLiteral("IA32")  ? QStringLiteral("i386")
                                                                                                        : profile.architecture == QStringLiteral("AARCH64") ? QStringLiteral("aarch64")
                                                                                                                                                            : QStringLiteral("riscv64");
        const QString actualKey = pe.arch.toLower();
        const bool archMatch = actualKey == expectedKey || (expectedKey == QStringLiteral("i386") && actualKey == QStringLiteral("ia32")) || (expectedKey == QStringLiteral("riscv64") && actualKey.contains(QStringLiteral("risc")));
        if (!archMatch) {
            DescriptorDiagnostic d;
            d.severity = QStringLiteral("error");
            d.code = QStringLiteral("artifact_architecture_mismatch");
            d.category = QStringLiteral("artifact");
            d.buildId = buildId;
            d.message = trDev("Produced artifact architecture '%1' does not match selected build architecture '%2'.").arg(pe.arch.left(40), profile.architecture.left(32));
            diagnostics.append(d);
            finish(QStringLiteral("failed"), d.message);
            return result;
        }
        artifactAnalysis = peSummary(pe);
        artifactAnalysis.insert(QStringLiteral("artifactSha256"), artifactSha);
        artifactAnalysis.insert(QStringLiteral("artifactId"), moduleSafe + QStringLiteral(".efi"));
        artifactAnalysis.insert(QStringLiteral("analysisSource"), QStringLiteral("existing_read_only_executable_inspector"));
        DevelopmentBuildArtifactRecord appArt;
        appArt.buildId = buildId;
        appArt.id = moduleSafe + QStringLiteral(".efi");
        appArt.kind = QStringLiteral("uefi_application");
        appArt.path = artifactPath;
        appArt.sha256 = artifactSha;
        appArt.size = artifactBytes.size();
        appArt.metadataJson = QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("moduleName"), moduleSafe}, {QStringLiteral("buildId"), buildId}, {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest}, {QStringLiteral("profileHash"), profileHash}, {QStringLiteral("architecture"), profile.architecture}, {QStringLiteral("format"), pe.formatKey}, {QStringLiteral("evidenceClass"), QStringLiteral("upstream_edk2_controlled_build_and_static_pe_inspection")}}).toJson(QJsonDocument::Compact));
        artifacts.append(appArt);
        sourceToArtifact = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.source-to-artifact.v1")},
                                       {QStringLiteral("links"), QJsonArray{QJsonObject{{QStringLiteral("moduleName"), moduleSafe}, {QStringLiteral("moduleInf"), ctx.manifest.moduleInf}, {QStringLiteral("declaredEntryPoint"), ctx.manifest.entryPoint}, {QStringLiteral("declaredModuleType"), ctx.manifest.moduleType}, {QStringLiteral("artifactId"), appArt.id}, {QStringLiteral("artifactSha256"), artifactSha}, {QStringLiteral("evidenceClass"), QStringLiteral("exact_upstream_build_manifest")}, {QStringLiteral("basis"), QStringLiteral("staged_source_hashes+registered_upstream_edk2_baseTools+wrapper_exit+artifact_hash")}, {QStringLiteral("statementLevelMappingClaimed"), false}}}},
                                       {QStringLiteral("limitation"), trDev("Exact upstream build provenance links staged source hashes and the recorded EDK II toolchain identity to the produced artifact; it does not claim statement-to-instruction mapping or proof of runtime behavior.")}};
        finish(QStringLiteral("completed"), QString());
        return result;
    } catch (const Cancelled &) {
        finish(QStringLiteral("cancelled"), trDev("Development build was cancelled and temporary processes/files were cleaned."));
        return result;
    }
}

QJsonObject developmentBuildProfileToJson(const DevelopmentBuildProfile &p)
{
    return QJsonObject{
        {QStringLiteral("schema"), p.schema},
        {QStringLiteral("formatVersion"), p.formatVersion},
        {QStringLiteral("id"), p.id},
        {QStringLiteral("name"), p.name},
        {QStringLiteral("projectId"), p.projectId},
        {QStringLiteral("architecture"), p.architecture},
        {QStringLiteral("backend"), p.backend},
        {QStringLiteral("toolchainId"), p.toolchainId},
        {QStringLiteral("target"), p.target},
        {QStringLiteral("optimization"), p.optimization},
        {QStringLiteral("reproducibleTimestamp"), p.reproducibleTimestamp},
        {QStringLiteral("includeDebugInfo"), p.includeDebugInfo},
        {QStringLiteral("jobs"), p.jobs},
        {QStringLiteral("timeoutMs"), p.timeoutMs},
        {QStringLiteral("sourceRevision"), p.sourceRevision},
        {QStringLiteral("compileDefines"), p.compileDefines},
    };
}

DevelopmentBuildProfile developmentBuildProfileFromJson(const QJsonObject &o, QString *error)
{
    DevelopmentBuildProfile p;
    p.schema = o.value(QStringLiteral("schema")).toString().left(120);
    p.formatVersion = o.value(QStringLiteral("formatVersion")).toInt(0);
    p.id = o.value(QStringLiteral("id")).toString().trimmed().left(96);
    p.name = o.value(QStringLiteral("name")).toString().trimmed().left(200);
    p.projectId = o.value(QStringLiteral("projectId")).toString().trimmed().left(96);
    p.architecture = normalizedDevelopmentArchitecture(o.value(QStringLiteral("architecture")).toString()).left(32);
    p.backend = o.value(QStringLiteral("backend")).toString().trimmed().left(80);
    p.toolchainId = o.value(QStringLiteral("toolchainId")).toString().trimmed().left(96);
    p.target = o.value(QStringLiteral("target")).toString().trimmed().toUpper().left(16);
    p.optimization = o.value(QStringLiteral("optimization")).toString().trimmed().left(16);
    p.reproducibleTimestamp = o.value(QStringLiteral("reproducibleTimestamp")).toBool(true);
    p.includeDebugInfo = o.value(QStringLiteral("includeDebugInfo")).toBool(false);
    p.jobs = o.value(QStringLiteral("jobs")).toInt(1);
    p.timeoutMs = o.value(QStringLiteral("timeoutMs")).toInt(120000);
    p.sourceRevision = o.value(QStringLiteral("sourceRevision")).toString().trimmed().left(120);
    p.compileDefines = o.value(QStringLiteral("compileDefines")).toObject();
    static const QSet<QString> allowedKeys = {
        QStringLiteral("schema"), QStringLiteral("formatVersion"), QStringLiteral("id"), QStringLiteral("name"),
        QStringLiteral("projectId"), QStringLiteral("architecture"), QStringLiteral("backend"), QStringLiteral("toolchainId"),
        QStringLiteral("target"), QStringLiteral("optimization"), QStringLiteral("reproducibleTimestamp"),
        QStringLiteral("includeDebugInfo"), QStringLiteral("jobs"), QStringLiteral("timeoutMs"), QStringLiteral("sourceRevision"),
        QStringLiteral("compileDefines")};
    for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
        if (!allowedKeys.contains(it.key())) {
            if (error)
                *error = trDev("Build profile contains unsupported field '%1'; arbitrary build configuration/commands are not accepted.").arg(it.key().left(80));
            return p;
        }
    }
    if (error) {
        QString err;
        if (!validateDevelopmentBuildProfile(p, &err))
            *error = err;
        else
            error->clear();
    }
    return p;
}

bool validateDevelopmentBuildProfile(const DevelopmentBuildProfile &p, QString *error)
{
    auto fail = [&](const QString &msg) {
        if (error)
            *error = msg;
        return false;
    };
    if (p.schema != QLatin1String(kDevelopmentBuildProfileSchema))
        return fail(trDev("Unsupported build profile schema '%1'.").arg(p.schema.left(100)));
    if (p.formatVersion != 1)
        return fail(trDev("Unsupported build profile format version %1 (supported: 1).").arg(p.formatVersion));
    if (!safeProfileToken(p.id) || p.name.trimmed().isEmpty() || p.name.size() > 200 || !safeProfileToken(p.projectId))
        return fail(trDev("Build profile id, name or project identifier is missing or invalid."));
    if (!isKnownDevelopmentArchitecture(p.architecture))
        return fail(trDev("Unsupported target architecture '%1' (recognized: X64, IA32, AARCH64, RISCV64).").arg(p.architecture.left(32)));
    if (p.backend != QStringLiteral("trusted_local_freestanding_uefi") && p.backend != QStringLiteral("registered_edk2_tree"))
        return fail(trDev("Unsupported build backend '%1' (allowed: trusted_local_freestanding_uefi, registered_edk2_tree).").arg(p.backend.left(80)));
    QString comboError;
    if (!developmentBackendSupportsArchitecture(p.backend, p.architecture, &comboError))
        return fail(comboError.left(600));
    if (!safeProfileToken(p.toolchainId))
        return fail(trDev("Build profile toolchain identifier is missing or invalid."));
    if (p.target != QStringLiteral("DEBUG") && p.target != QStringLiteral("RELEASE"))
        return fail(trDev("Build target must be DEBUG or RELEASE."));
    if (p.optimization != QStringLiteral("-O0") && p.optimization != QStringLiteral("-O1") &&
        p.optimization != QStringLiteral("-O2") && p.optimization != QStringLiteral("-Os"))
        return fail(trDev("Build optimization must be one of -O0, -O1, -O2 or -Os."));
    if (p.jobs < 1 || p.jobs > 4)
        return fail(trDev("Build jobs must be between 1 and 4."));
    if (p.timeoutMs < 10000 || p.timeoutMs > 1200000)
        return fail(trDev("Build timeout must be between 10000 and 1200000 milliseconds."));
    if (p.sourceRevision.size() > 120)
        return fail(trDev("Source revision label is too long."));
    if (p.compileDefines.size() > 16)
        return fail(trDev("At most 16 structured compile defines are allowed."));
    for (auto it = p.compileDefines.constBegin(); it != p.compileDefines.constEnd(); ++it) {
        if (!safeDefineName(it.key()) || !it.value().isString() || !safeDefineValue(it.value().toString()))
            return fail(trDev("Compile define '%1' is invalid; names must be uppercase identifiers and values plain tokens.").arg(it.key().left(60)));
    }
    if (error)
        error->clear();
    return true;
}

QString developmentBuildProfileHash(const DevelopmentBuildProfile &p)
{
    const QByteArray bytes = QJsonDocument(developmentBuildProfileToJson(p)).toJson(QJsonDocument::Compact);
    return labSha256Bytes(bytes);
}

bool saveDevelopmentBuildProfile(DevelopmentStore &store, const DevelopmentBuildProfile &profile, bool allowReplace, QString *error)
{
    if (!store.isOpen() || store.isReadOnly()) {
        if (error)
            *error = trDev("Development store must be open writable to save a build profile.");
        return false;
    }
    QString err;
    if (!validateDevelopmentBuildProfile(profile, &err)) {
        if (error)
            *error = err;
        return false;
    }
    DevelopmentBuildProfileRecord existing;
    QString lerr;
    if (store.buildProfile(profile.id, existing, &lerr)) {
        DevelopmentBuildProfile prior = developmentBuildProfileFromJson(QJsonDocument::fromJson(existing.profileJson.toUtf8()).object());
        if (!allowReplace && developmentBuildProfileHash(prior) != developmentBuildProfileHash(profile)) {
            if (error)
                *error = trDev("Build profile '%1' already exists with different content; pass explicit replace/force to update it.").arg(profile.id.left(80));
            return false;
        }
    }
    DevelopmentBuildProfileRecord rec;
    rec.id = profile.id;
    rec.name = profile.name;
    rec.projectId = profile.projectId;
    rec.profileJson = QString::fromUtf8(QJsonDocument(developmentBuildProfileToJson(profile)).toJson(QJsonDocument::Indented));
    return store.upsertBuildProfile(rec, error);
}

QVector<DescriptorDiagnostic> parseDevelopmentCompilerDiagnostics(const QString &logText, const QString &buildId,
                                                                  const QString &workspaceRoot, int maxDiagnostics)
{
    return parseCompilerDiagnosticsImpl(logText, buildId, workspaceRoot, maxDiagnostics, true);
}

DevelopmentBuildResult runDevelopmentBuild(const QString &workspaceDir, const QString &profileId, const CancellationToken &token,
                                           const std::function<void(const QString &, int)> &progress)
{
    DevelopmentBuildResult result;
    result.profileId = profileId.left(96);
    result.buildId = buildIdNow();
    result.state = QStringLiteral("failed");
    result.limitations = {
        trDev("Controlled local builds compile staged original template sources with a registered trusted local freestanding PE/COFF compiler/linker using allowlisted structured arguments; full upstream EDK II BaseTools project builds are not claimed."),
        trDev("Artifacts are static PE/COFF outputs inspected read-only; source-to-artifact links are exact build-manifest relationships, not statement-to-instruction mapping."),
        trDev("Build execution never occurs unless the owner-authored workspace is explicitly authorized and the registered toolchain paths/versions/hashes still validate."),
    };
    QElapsedTimer timer;
    timer.start();
    const QString startedAt = buildNowUtc();
    DevelopmentStore store;
    DevelopmentWorkspaceContext ctx;
    bool opened = false;
    if (token.cancelled()) {
        result.state = QStringLiteral("cancelled");
        result.error = trDev("Development build was cancelled before starting.");
        CancellationToken none;
        if (openDevelopmentWorkspace(workspaceDir, store, &ctx, true, false, none)) {
            result.workspaceDir = ctx.workspaceRoot;
            result.sourceDigest = ctx.inspection.sourceDigest;
            DevelopmentBuildRecord rec;
            rec.id = result.buildId;
            rec.profileId = safeProfileToken(profileId) ? profileId : QStringLiteral("invalid-profile");
            rec.state = QStringLiteral("cancelled");
            rec.startedAt = startedAt;
            rec.finishedAt = startedAt;
            rec.createdAt = startedAt;
            rec.sourceDigest = result.sourceDigest;
            rec.error = result.error;
            const QJsonObject manifest{{QStringLiteral("schema"), QString::fromLatin1(kDevelopmentBuildManifestSchema)},
                                       {QStringLiteral("formatVersion"), 1},
                                       {QStringLiteral("buildId"), result.buildId},
                                       {QStringLiteral("state"), QStringLiteral("cancelled")},
                                       {QStringLiteral("ok"), false},
                                       {QStringLiteral("error"), result.error},
                                       {QStringLiteral("projectId"), ctx.manifest.projectId},
                                       {QStringLiteral("summary"), trDev("Development build %1 was cancelled before starting.").arg(result.buildId.left(80))}};
            rec.manifestJson = QString::fromUtf8(QJsonDocument(manifest).toJson(QJsonDocument::Compact));
            store.insertBuild(rec, nullptr);
            result.record = rec;
            result.manifest = manifest;
            store.close();
        }
        return result;
    }
    try {
        opened = openDevelopmentWorkspace(workspaceDir, store, &ctx, true, false, token);
    } catch (const Cancelled &) {
        result.state = QStringLiteral("cancelled");
        result.error = trDev("Development build was cancelled while opening the workspace.");
        return result;
    }
    if (!opened) {
        result.error = ctx.error.isEmpty() ? trDev("Cannot open development workspace.") : ctx.error;
        DescriptorDiagnostic d;
        d.severity = QStringLiteral("error");
        d.code = QStringLiteral("preflight_workspace");
        d.category = QStringLiteral("preflight");
        d.buildId = result.buildId;
        d.message = result.error.left(900);
        result.diagnostics.append(d);
        return result;
    }
    result.workspaceDir = ctx.workspaceRoot;
    result.sourceDigest = ctx.inspection.sourceDigest;
    const QString buildDir = ctx.workspaceRoot + QStringLiteral("/.firmwareScope/builds/") + result.buildId;
    const QString stageDir = buildDir + QStringLiteral("/stage");
    const QString stageProject = stageDir + QStringLiteral("/project");
    const QString artifactsDir = buildDir + QStringLiteral("/artifacts");
    result.manifestPath = buildDir + QStringLiteral("/build-manifest.json");
    result.logPath = buildDir + QStringLiteral("/build.log");
    const QString profileIdForRecord = safeProfileToken(profileId) ? profileId : QStringLiteral("invalid-profile");
    DevelopmentBuildRecord record;
    record.id = result.buildId;
    record.profileId = profileIdForRecord;
    record.state = QStringLiteral("running");
    record.startedAt = startedAt;
    record.createdAt = startedAt;
    record.sourceDigest = result.sourceDigest;
    QString logText;
    bool logTruncated = false;
    const auto appendLog = [&](const QString &line) {
        if (logText.size() >= 4 * 1024 * 1024) {
            logTruncated = true;
            return;
        }
        logText += QString(line.left(8000));
        if (!logText.endsWith(QLatin1Char('\n')))
            logText += QLatin1Char('\n');
        if (logText.size() > 4 * 1024 * 1024) {
            logText = logText.left(4 * 1024 * 1024);
            logTruncated = true;
        }
    };
    QString insertErr;
    if (!store.insertBuild(record, &insertErr)) {
        result.error = insertErr;
        DescriptorDiagnostic d;
        d.severity = QStringLiteral("error");
        d.code = QStringLiteral("preflight_history");
        d.category = QStringLiteral("preflight");
        d.buildId = result.buildId;
        d.message = result.error.left(900);
        result.diagnostics.append(d);
        store.close();
        return result;
    }

    QVector<DevelopmentBuildArtifactRecord> artifacts;
    DevelopmentBuildProfile profile;
    bool profileLoaded = false;
    QJsonObject toolchainValidation;
    QJsonObject toolchainJson;
    QStringList warnings;
    QString sourceRevisionId = ctx.sourceRevisionId;
    QJsonObject artifactAnalysis;
    QJsonObject sourceToArtifact;
    QString state = QStringLiteral("running");
    QString finalError;
    bool reproducibleTimestampApplied = true;

    auto makeManifest = [&]() {
        QJsonArray sourceFiles;
        for (const DevelopmentFileEntry &f : ctx.inspection.files) {
            sourceFiles.append(QJsonObject{{QStringLiteral("path"), f.path}, {QStringLiteral("kind"), f.kind}, {QStringLiteral("size"), static_cast<double>(f.size)}, {QStringLiteral("sha256"), f.sha256}});
        }
        QJsonArray arts;
        for (const DevelopmentBuildArtifactRecord &a : artifacts) {
            arts.append(QJsonObject{{QStringLiteral("id"), a.id}, {QStringLiteral("kind"), a.kind}, {QStringLiteral("relativePath"), QDir(ctx.workspaceRoot).relativeFilePath(a.path).left(600)}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("size"), static_cast<double>(a.size)}});
        }
        QJsonArray diags;
        for (const DescriptorDiagnostic &d : result.diagnostics.mid(0, 1024))
            diags.append(descriptorDiagnosticToJson(d));
        QJsonObject env{{QStringLiteral("platform"), QStringLiteral("linux")},
                        {QStringLiteral("architecture"), QStringLiteral("X64")},
                        {QStringLiteral("target"), profileLoaded ? profile.target : QString()},
                        {QStringLiteral("optimization"), profileLoaded ? profile.optimization : QString()},
                        {QStringLiteral("reproducibleTimestampRequested"), profileLoaded ? profile.reproducibleTimestamp : false},
                        {QStringLiteral("reproducibleTimestampApplied"), reproducibleTimestampApplied},
                        {QStringLiteral("LC_ALL"), QStringLiteral("C")},
                        {QStringLiteral("TZ"), QStringLiteral("UTC")},
                        {QStringLiteral("SOURCE_DATE_EPOCH"), QStringLiteral("0")},
                        {QStringLiteral("jobsBound"), profileLoaded ? profile.jobs : 1},
                        {QStringLiteral("timeoutMsBound"), profileLoaded ? profile.timeoutMs : 0}};
        QString primaryArtifactSha;
        for (const DevelopmentBuildArtifactRecord &a : artifacts) {
            if (a.kind == QStringLiteral("uefi_application")) {
                primaryArtifactSha = a.sha256;
                break;
            }
        }
        if (primaryArtifactSha.isEmpty() && !artifacts.isEmpty())
            primaryArtifactSha = artifacts.first().sha256;
        return QJsonObject{
            {QStringLiteral("schema"), QString::fromLatin1(kDevelopmentBuildManifestSchema)},
            {QStringLiteral("formatVersion"), 1},
            {QStringLiteral("manifestVersion"), 2},
            {QStringLiteral("architecture"), profileLoaded ? profile.architecture : QString()},
            {QStringLiteral("backendIdentity"), QJsonObject{{QStringLiteral("backend"), profileLoaded ? profile.backend : QString()},
                                                            {QStringLiteral("capabilityClass"), profileLoaded ? (profile.backend == QStringLiteral("registered_edk2_tree") ? QStringLiteral("upstream_edk2_controlled") : QStringLiteral("freestanding_local_uefi")) : QString()},
                                                            {QStringLiteral("verifiedByActualBuild"), state == QStringLiteral("completed")}}},
            {QStringLiteral("reproducibilityConditions"), QJsonObject{{QStringLiteral("relativePaths"), true},
                                                                      {QStringLiteral("reproducibleTimestampRequested"), profileLoaded ? profile.reproducibleTimestamp : false},
                                                                      {QStringLiteral("reproducibleTimestampApplied"), reproducibleTimestampApplied},
                                                                      {QStringLiteral("LC_ALL"), QStringLiteral("C")},
                                                                      {QStringLiteral("TZ"), QStringLiteral("UTC")},
                                                                      {QStringLiteral("SOURCE_DATE_EPOCH"), QStringLiteral("0")}}},
            {QStringLiteral("buildId"), result.buildId},
            {QStringLiteral("state"), state},
            {QStringLiteral("ok"), state == QStringLiteral("completed")},
            {QStringLiteral("primaryArtifactSha256"), primaryArtifactSha},
            {QStringLiteral("summary"), trDev("Development build %1: state=%2, backend=%3, project=%4, sourceDigest=%5, artifacts=%6.")
                                            .arg(result.buildId.left(80), state.left(24), profileLoaded ? profile.backend.left(80) : QString(),
                                                 ctx.manifest.projectId.left(80), ctx.inspection.sourceDigest.left(24))
                                            .arg(artifacts.size())},
            {QStringLiteral("error"), finalError.left(600)},
            {QStringLiteral("projectId"), ctx.manifest.projectId},
            {QStringLiteral("projectName"), ctx.manifest.projectName},
            {QStringLiteral("templateId"), ctx.manifest.templateId},
            {QStringLiteral("workspaceId"), ctx.manifest.workspaceId},
            {QStringLiteral("revisionLabel"), ctx.manifest.revisionLabel},
            {QStringLiteral("sourceRevisionId"), sourceRevisionId},
            {QStringLiteral("backend"), profileLoaded ? profile.backend : QString()},
            {QStringLiteral("startedAt"), startedAt},
            {QStringLiteral("finishedAt"), buildNowUtc()},
            {QStringLiteral("durationMs"), static_cast<double>(timer.elapsed())},
            {QStringLiteral("profile"), profileLoaded ? developmentBuildProfileToJson(profile) : QJsonObject{}},
            {QStringLiteral("profileHash"), profileLoaded ? developmentBuildProfileHash(profile) : QString()},
            {QStringLiteral("toolchain"), toolchainJson},
            {QStringLiteral("toolchainValidation"), toolchainValidation},
            {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest},
            {QStringLiteral("sourceFiles"), sourceFiles},
            {QStringLiteral("environment"), env},
            {QStringLiteral("artifacts"), arts},
            {QStringLiteral("artifactAnalysis"), artifactAnalysis},
            {QStringLiteral("sourceToArtifact"), sourceToArtifact},
            {QStringLiteral("diagnostics"), diags},
            {QStringLiteral("logTruncated"), logTruncated},
            {QStringLiteral("warnings"), QJsonArray::fromStringList(warnings)},
            {QStringLiteral("limitations"), QJsonArray::fromStringList(result.limitations)},
            {QStringLiteral("parsedMetadataOnly"), true},
        };
    };

    auto addPreflightDiag = [&](const QString &code, const QString &message) {
        DescriptorDiagnostic d;
        d.severity = QStringLiteral("error");
        d.code = code.left(80);
        d.category = QStringLiteral("preflight");
        d.buildId = result.buildId;
        d.message = message.left(900);
        if (result.diagnostics.size() < 512)
            result.diagnostics.append(d);
        appendLog(QStringLiteral("[fsdev:preflight] %1: %2").arg(code.left(80), message.left(500)));
    };

    auto finish = [&](const QString &finalState, const QString &errText) {
        state = finalState;
        finalError = errText.left(600);
        result.state = finalState;
        result.error = finalError;
        result.ok = finalState == QStringLiteral("completed");
        if (finalState != QStringLiteral("completed")) {
            artifacts.clear();
            result.artifacts.clear();
            result.outputPath.clear();
            result.outputSha256.clear();
            if (QFileInfo::exists(artifactsDir))
                QDir(artifactsDir).removeRecursively();
        }
        if (QFileInfo::exists(stageDir))
            QDir(stageDir).removeRecursively();
        appendLog(QStringLiteral("[fsdev:build] state=%1 durationMs=%2").arg(finalState).arg(timer.elapsed()));
        record.state = finalState;
        record.backend = profileLoaded ? profile.backend : QString();
        record.finishedAt = buildNowUtc();
        record.durationMs = timer.elapsed();
        record.profileHash = profileLoaded ? developmentBuildProfileHash(profile) : QString();
        record.logExcerpt = logText.left(64 * 1024);
        record.error = finalError;
        result.manifest = makeManifest();
        QJsonObject cacheIdentity{{QStringLiteral("projectId"), ctx.manifest.projectId},
                                  {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest},
                                  {QStringLiteral("architecture"), profileLoaded ? profile.architecture : QString()},
                                  {QStringLiteral("backend"), profileLoaded ? profile.backend : QString()},
                                  {QStringLiteral("profileHash"), profileLoaded ? developmentBuildProfileHash(profile) : QString()},
                                  {QStringLiteral("toolchainId"), profileLoaded ? profile.toolchainId : QString()}};
        result.manifest.insert(QStringLiteral("cacheIdentity"), cacheIdentity);
        result.manifest.insert(QStringLiteral("cacheKey"), labSha256Bytes(QJsonDocument(cacheIdentity).toJson(QJsonDocument::Compact)));
        record.manifestJson = QString::fromUtf8(QJsonDocument(result.manifest).toJson(QJsonDocument::Compact));
        if (QDir().mkpath(buildDir)) {
            labWriteRecord(result.logPath, logText.toUtf8(), result.warnings);
            labWriteRecord(result.manifestPath, QJsonDocument(result.manifest).toJson(QJsonDocument::Indented), result.warnings);
        }
        QString uerr;
        if (!store.replaceBuildArtifacts(result.buildId, finalState == QStringLiteral("completed") ? result.artifacts : QVector<DevelopmentBuildArtifactRecord>{}, &uerr))
            result.warnings.append(trDev("Could not record build artifacts in history: %1").arg(uerr.left(240)));
        uerr.clear();
        if (!store.updateBuild(record, &uerr))
            result.warnings.append(trDev("Could not update final build history: %1").arg(uerr.left(240)));
        result.record = record;
        result.durationMs = timer.elapsed();
        result.profile = profile;
        result.toolchainValidation = toolchainValidation;
        result.warnings += warnings;
        store.close();
        if (progress)
            progress(finalState == QStringLiteral("completed") ? trDev("Development build completed.") : finalError.left(200),
                     finalState == QStringLiteral("completed") ? 100 : 0);
    };

    DevelopmentBuildProfileRecord storedProfile;
    QString perr;
    if (!store.buildProfile(profileId, storedProfile, &perr)) {
        addPreflightDiag(QStringLiteral("preflight_profile_missing"), trDev("Build profile '%1' is not registered in this workspace store.").arg(profileId.left(80)));
        finish(QStringLiteral("failed"), trDev("Build profile is not registered in this workspace store."));
        return result;
    }
    profile = developmentBuildProfileFromJson(QJsonDocument::fromJson(storedProfile.profileJson.toUtf8()).object(), &perr);
    if (!perr.isEmpty()) {
        addPreflightDiag(QStringLiteral("preflight_profile_invalid"), perr);
        finish(QStringLiteral("failed"), perr);
        return result;
    }
    profileLoaded = true;
    if (profile.projectId != ctx.manifest.projectId) {
        addPreflightDiag(QStringLiteral("preflight_profile_project_mismatch"),
                         trDev("Build profile project '%1' does not match workspace project '%2'.").arg(profile.projectId.left(80), ctx.manifest.projectId.left(80)));
        finish(QStringLiteral("failed"), trDev("Build profile project does not match the workspace."));
        return result;
    }
    if (ctx.manifest.trustClass != QLatin1String(kTrustOwnerAuthored)) {
        addPreflightDiag(QStringLiteral("preflight_trust_boundary"),
                         trDev("Workspace trust class '%1' is not authorized for controlled build execution.").arg(ctx.manifest.trustClass.left(80)));
        finish(QStringLiteral("failed"), trDev("Workspace trust class is not authorized for controlled build execution."));
        return result;
    }
    if (!ctx.manifest.buildAuthorized) {
        addPreflightDiag(QStringLiteral("preflight_authorization_required"),
                         trDev("Controlled builds are not authorized for this workspace. Use the explicit workspace authorization workflow with a recorded reason."));
        finish(QStringLiteral("failed"), trDev("Workspace is not authorized for controlled builds."));
        return result;
    }
    if (profile.backend == QStringLiteral("registered_edk2_tree"))
        return runDevelopmentUpstreamBuild(ctx, store, profile, result.buildId, startedAt, timer, record, result, progress, token);
    DevelopmentToolchainRecord toolchainRecord;
    QString terr;
    if (!store.toolchain(profile.toolchainId, toolchainRecord, &terr)) {
        addPreflightDiag(QStringLiteral("preflight_toolchain_missing"), trDev("Registered toolchain '%1' was not found in this workspace store.").arg(profile.toolchainId.left(80)));
        finish(QStringLiteral("failed"), trDev("Registered toolchain was not found."));
        return result;
    }
    toolchainJson = lookupDevelopmentToolchainJson(toolchainRecord);
    try {
        toolchainValidation = validateDevelopmentToolchain(toolchainRecord, profile.backend, &terr, token);
    } catch (const Cancelled &) {
        finish(QStringLiteral("cancelled"), trDev("Development build was cancelled during toolchain validation."));
        return result;
    }
    {
        DevelopmentToolchainRecord refreshed = toolchainRecord;
        refreshed.validationJson = QString::fromUtf8(QJsonDocument(toolchainValidation).toJson(QJsonDocument::Compact));
        refreshed.validatedAt = toolchainValidation.value(QStringLiteral("checkedAt")).toString();
        store.upsertToolchain(refreshed, nullptr);
    }
    if (toolchainValidation.value(QStringLiteral("status")).toString() != QStringLiteral("valid") ||
        !toolchainValidation.value(QStringLiteral("backendReady")).toBool(false)) {
        QStringList issueTexts;
        for (const QJsonValue &iv : toolchainValidation.value(QStringLiteral("issues")).toArray())
            issueTexts.append(iv.toString());
        const QString msg = trDev("Registered toolchain validation failed (status=%1): %2")
                                .arg(toolchainValidation.value(QStringLiteral("status")).toString(),
                                     issueTexts.isEmpty() ? trDev("backend not ready") : issueTexts.join(QStringLiteral("; ")).left(400));
        addPreflightDiag(QStringLiteral("preflight_toolchain_invalid"), msg);
        finish(QStringLiteral("failed"), msg);
        return result;
    }
    QString compilerPath, linkerPath;
    for (const QJsonValue &tv : toolchainJson.value(QStringLiteral("tools")).toArray()) {
        const QJsonObject t = tv.toObject();
        const QString id = t.value(QStringLiteral("id")).toString();
        if (id == QStringLiteral("mingw-gcc") && t.value(QStringLiteral("available")).toBool())
            compilerPath = t.value(QStringLiteral("path")).toString();
        else if (id == QStringLiteral("mingw-ld") && t.value(QStringLiteral("available")).toBool())
            linkerPath = t.value(QStringLiteral("path")).toString();
    }
    if (compilerPath.isEmpty() || linkerPath.isEmpty()) {
        addPreflightDiag(QStringLiteral("preflight_toolchain_paths"), trDev("Registered local toolchain is missing mingw-gcc or mingw-ld paths."));
        finish(QStringLiteral("failed"), trDev("Registered toolchain is incomplete."));
        return result;
    }

    const QStringList declaredC = ctx.manifest.declaredSourceFiles
                                      .filter(QRegularExpression(QStringLiteral("\\.c$"), QRegularExpression::CaseInsensitiveOption))
                                      .mid(0, 64);
    if (declaredC.isEmpty()) {
        addPreflightDiag(QStringLiteral("preflight_no_sources"), trDev("Project manifest does not declare any C source file to compile."));
        finish(QStringLiteral("failed"), trDev("No declared C source files were found."));
        return result;
    }
    QSet<QString> knownFiles;
    for (const DevelopmentFileEntry &f : ctx.inspection.files)
        knownFiles.insert(f.path);
    for (const QString &src : declaredC) {
        if (!knownFiles.contains(src)) {
            addPreflightDiag(QStringLiteral("preflight_source_missing"), trDev("Declared source file '%1' is not present in the inspected workspace tree.").arg(src.left(200)));
            finish(QStringLiteral("failed"), trDev("Declared source file is missing."));
            return result;
        }
    }
    if (token.cancelled()) {
        finish(QStringLiteral("cancelled"), trDev("Development build was cancelled before staging sources."));
        return result;
    }
    if (!QDir().mkpath(stageProject) || !QDir().mkpath(artifactsDir)) {
        addPreflightDiag(QStringLiteral("preflight_build_dir"), trDev("Cannot create bounded build staging/artifact directories."));
        finish(QStringLiteral("failed"), trDev("Cannot create build staging directory."));
        return result;
    }
    qint64 totalStaged = 0;
    for (const DevelopmentFileEntry &f : ctx.inspection.files) {
        if (token.cancelled()) {
            finish(QStringLiteral("cancelled"), trDev("Development build was cancelled while staging sources."));
            return result;
        }
        QByteArray bytes;
        if (!labReadRegularFile(ctx.workspaceRoot + QLatin1Char('/') + f.path, 4 * 1024 * 1024, bytes)) {
            addPreflightDiag(QStringLiteral("preflight_source_read"), trDev("Cannot read project file '%1' during source staging.").arg(f.path.left(200)));
            finish(QStringLiteral("failed"), trDev("Project source file could not be staged."));
            return result;
        }
        totalStaged += bytes.size();
        if (totalStaged > 64LL * 1024 * 1024) {
            addPreflightDiag(QStringLiteral("preflight_stage_bound"), trDev("Project source staging exceeds the 64 MiB bound."));
            finish(QStringLiteral("failed"), trDev("Project source exceeds the build staging bound."));
            return result;
        }
        if (labSha256Bytes(bytes) != f.sha256) {
            addPreflightDiag(QStringLiteral("preflight_source_changed"), trDev("Project file '%1' changed between inspection and staging; reload workspace state before building.").arg(f.path.left(200)));
            finish(QStringLiteral("failed"), trDev("Project source changed during preflight staging."));
            return result;
        }
        const QString dest = stageProject + QLatin1Char('/') + f.path;
        if (!labPathInside(stageProject, dest) || !QDir().mkpath(QFileInfo(dest).absolutePath())) {
            addPreflightDiag(QStringLiteral("preflight_stage_path"), trDev("Unsafe staged source path '%1'.").arg(f.path.left(200)));
            finish(QStringLiteral("failed"), trDev("Unsafe staged source path."));
            return result;
        }
        QString werr;
        if (!labWriteFileAtomic(dest, bytes, false, false, &werr)) {
            addPreflightDiag(QStringLiteral("preflight_stage_write"), werr);
            finish(QStringLiteral("failed"), trDev("Cannot stage project source file."));
            return result;
        }
    }
    for (const QString &inc : ctx.manifest.declaredIncludeDirectories) {
        const QFileInfo idir(stageProject + QLatin1Char('/') + inc);
        if (!idir.exists() || !idir.isDir()) {
            addPreflightDiag(QStringLiteral("preflight_include_missing"), trDev("Declared include directory '%1' does not exist in the project.").arg(inc.left(200)));
            finish(QStringLiteral("failed"), trDev("Declared include directory is missing."));
            return result;
        }
    }
    appendLog(trDev("[fsdev:preflight] project=%1 profile=%2 backend=%3 sourceDigest=%4 toolchain=%5 status=valid")
                  .arg(ctx.manifest.projectId.left(80), profile.id.left(80), profile.backend.left(80), ctx.inspection.sourceDigest.left(64), profile.toolchainId.left(80)));
    if (progress)
        progress(trDev("Sources staged and preflight validation completed; starting controlled compiler invocation."), 15);

    QVector<QString> objectPaths;
    bool commandFail = false;
    bool commandCancelled = false;
    bool commandTimedOut = false;
    auto commandTimeout = [&]() -> int {
        const qint64 remaining = static_cast<qint64>(profile.timeoutMs) - timer.elapsed();
        if (remaining <= 0)
            return 0;
        return static_cast<int>(std::min<qint64>(remaining, 60000));
    };
    auto runCommand = [&](const QString &program, const QStringList &args, const QString &label) {
        const int timeout = commandTimeout();
        if (timeout <= 0) {
            commandTimedOut = true;
            return ChildProcessResult{};
        }
        QHash<QString, QString> env;
        env.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
        env.insert(QStringLiteral("TZ"), QStringLiteral("UTC"));
        if (profile.reproducibleTimestamp)
            env.insert(QStringLiteral("SOURCE_DATE_EPOCH"), QStringLiteral("0"));
        appendLog(QStringLiteral("[fsdev:build] %1 executable=%2 args=%3").arg(label.left(200), binName(program), args.join(QLatin1Char(' ')).left(600)));
        const ChildProcessResult r = runChildProcess(program, args, stageProject, env, token, timeout);
        if (!r.stdoutBytes.isEmpty())
            appendLog(QString::fromUtf8(r.stdoutBytes));
        if (!r.stderrBytes.isEmpty())
            appendLog(QString::fromUtf8(r.stderrBytes));
        if (r.cancelled || token.cancelled())
            commandCancelled = true;
        else if (r.timedOut || timer.elapsed() >= profile.timeoutMs)
            commandTimedOut = true;
        else if (!r.started || !r.normalExit || r.exitCode != 0)
            commandFail = true;
        appendLog(QStringLiteral("[fsdev:build] %1 started=%2 exit=%3 cancelled=%4 timedOut=%5 durationMs=%6")
                      .arg(label.left(200))
                      .arg(r.started)
                      .arg(r.exitCode)
                      .arg(r.cancelled)
                      .arg(r.timedOut)
                      .arg(r.durationMs));
        return r;
    };
    const QStringList baseCompilerArgs = {
        QStringLiteral("-ffreestanding"),
        QStringLiteral("-fno-stack-protector"),
        QStringLiteral("-fno-stack-check"),
        QStringLiteral("-fshort-wchar"),
        QStringLiteral("-mno-red-zone"),
        QStringLiteral("-fno-builtin"),
        QStringLiteral("-Wall"),
        QStringLiteral("-Wextra"),
        QStringLiteral("-Werror"),
        QStringLiteral("-std=c11"),
        profile.optimization,
        QStringLiteral("-ffile-prefix-map=") + stageProject + QStringLiteral("=."),
    };
    int objectIndex = 0;
    for (const QString &srcRel : declaredC) {
        if (commandFail || commandCancelled || commandTimedOut || token.cancelled())
            break;
        const QString objRel = QStringLiteral("../obj/%1.o").arg(objectIndex++);
        if (!QDir().mkpath(stageDir + QStringLiteral("/obj"))) {
            commandFail = true;
            break;
        }
        QStringList args = baseCompilerArgs;
        if (profile.includeDebugInfo)
            args << QStringLiteral("-g");
        for (const QString &inc : ctx.manifest.declaredIncludeDirectories)
            args << QStringLiteral("-I") << inc;
        args << QStringLiteral("-DFSDEV_FREESTANDING_BUILD=1");
        args << (profile.target == QStringLiteral("DEBUG") ? QStringLiteral("-DFSDEV_BUILD_DEBUG=1") : QStringLiteral("-DFSDEV_BUILD_RELEASE=1"));
        for (auto it = profile.compileDefines.constBegin(); it != profile.compileDefines.constEnd(); ++it)
            args << (QStringLiteral("-D") + it.key() + QLatin1Char('=') + it.value().toString());
        args << QStringLiteral("-c") << srcRel << QStringLiteral("-o") << objRel;
        runCommand(compilerPath, args, QStringLiteral("compile %1").arg(srcRel.left(180)));
        objectPaths.append(objRel);
        if (progress)
            progress(trDev("Compiled %1 (%2/%3).").arg(srcRel.left(160)).arg(objectPaths.size()).arg(declaredC.size()),
                     20 + int((objectPaths.size() * 50) / std::max<qsizetype>(1, declaredC.size())));
    }
    const QString moduleSafe = ctx.manifest.moduleName;
    QString artifactPath;
    QString mapPath;
    if (!commandFail && !commandCancelled && !commandTimedOut && !token.cancelled()) {
        artifactPath = artifactsDir + QLatin1Char('/') + moduleSafe + QStringLiteral(".efi");
        mapPath = artifactsDir + QLatin1Char('/') + moduleSafe + QStringLiteral(".map");
        QStringList linkArgs{QStringLiteral("-subsystem"), QStringLiteral("10"), QStringLiteral("-e"), QStringLiteral("efi_main"), QStringLiteral("-nostdlib")};
        if (profile.reproducibleTimestamp)
            linkArgs << QStringLiteral("--no-insert-timestamp");
        const QString linkMapRel = QDir(stageProject).relativeFilePath(mapPath);
        const QString linkArtifactRel = QDir(stageProject).relativeFilePath(artifactPath);
        linkArgs << QStringLiteral("-Map") << linkMapRel;
        linkArgs << objectPaths << QStringLiteral("-o") << linkArtifactRel;
        const ChildProcessResult firstLink = runCommand(linkerPath, linkArgs, QStringLiteral("link %1").arg(moduleSafe.left(80)));
        if (commandFail && profile.reproducibleTimestamp) {
            const QString combined = QString::fromUtf8(firstLink.stdoutBytes) + QString::fromUtf8(firstLink.stderrBytes);
            if (combined.contains(QStringLiteral("unrecognized option"), Qt::CaseInsensitive) ||
                combined.contains(QStringLiteral("unknown option"), Qt::CaseInsensitive) ||
                combined.contains(QStringLiteral("unsupported option"), Qt::CaseInsensitive)) {
                appendLog(trDev("[fsdev:build] linker does not support --no-insert-timestamp; retrying without deterministic timestamp flag (reproducibility will be measured, not assumed)."));
                warnings.append(trDev("Linker did not support --no-insert-timestamp; deterministic timestamp flag was not applied."));
                reproducibleTimestampApplied = false;
                commandFail = false;
                commandCancelled = false;
                commandTimedOut = false;
                linkArgs.removeAll(QStringLiteral("--no-insert-timestamp"));
                runCommand(linkerPath, linkArgs, QStringLiteral("link %1 fallback").arg(moduleSafe.left(80)));
            }
        }
    }
    const QVector<DescriptorDiagnostic> parsedDiags = parseCompilerDiagnosticsImpl(logText, result.buildId, ctx.workspaceRoot, 512, true);
    for (const DescriptorDiagnostic &d : parsedDiags) {
        if (result.diagnostics.size() >= 512)
            break;
        result.diagnostics.append(d);
    }
    {
        QVector<DescriptorDiagnostic> dedup;
        QSet<QString> seen;
        for (const DescriptorDiagnostic &d : result.diagnostics) {
            const QString key = d.category + QLatin1Char('|') + d.severity + QLatin1Char('|') + d.location.path + QLatin1Char('|') +
                                QString::number(d.location.line) + QLatin1Char('|') + d.message;
            if (seen.contains(key) || dedup.size() >= 512)
                continue;
            seen.insert(key);
            dedup.append(d);
        }
        result.diagnostics = dedup;
    }
    if (commandCancelled || token.cancelled()) {
        finish(QStringLiteral("cancelled"), trDev("Development build was cancelled and temporary processes/files were cleaned."));
        return result;
    }
    if (commandTimedOut) {
        finish(QStringLiteral("timed_out"), trDev("Development build timed out at the configured bound."));
        return result;
    }
    if (commandFail || artifactPath.isEmpty()) {
        finish(QStringLiteral("failed"), trDev("Development build failed during compiler/linker execution; see structured diagnostics and bounded build log."));
        return result;
    }

    QString validationError;
    QString artifactSha;
    if (!validateLabApplicationImageFile(artifactPath, &validationError, &artifactSha, nullptr)) {
        DescriptorDiagnostic d;
        d.severity = QStringLiteral("error");
        d.code = QStringLiteral("artifact_validation_failed");
        d.category = QStringLiteral("artifact");
        d.buildId = result.buildId;
        d.message = validationError.left(900);
        result.diagnostics.append(d);
        appendLog(QStringLiteral("[fsdev:artifact] validation failed: %1").arg(validationError.left(500)));
        finish(QStringLiteral("failed"), validationError.left(600));
        return result;
    }
    QByteArray artifactBytes;
    if (!labReadRegularFile(artifactPath, 32 * 1024 * 1024, artifactBytes) || artifactBytes.size() < 512) {
        addPreflightDiag(QStringLiteral("artifact_read_failed"), trDev("Built artifact could not be read for static inspection."));
        finish(QStringLiteral("failed"), trDev("Built artifact could not be read for static inspection."));
        return result;
    }
    const ExecutableInfo pe = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(artifactBytes.constData()), static_cast<size_t>(artifactBytes.size())), token);
    if (!pe.valid) {
        DescriptorDiagnostic d;
        d.severity = QStringLiteral("error");
        d.code = QStringLiteral("artifact_pe_invalid");
        d.category = QStringLiteral("artifact");
        d.buildId = result.buildId;
        d.message = trDev("Static PE/COFF inspection did not validate the produced application image.").left(900);
        result.diagnostics.append(d);
        finish(QStringLiteral("failed"), trDev("Produced application artifact did not pass static PE inspection."));
        return result;
    }
    artifactAnalysis = peSummary(pe);
    artifactAnalysis.insert(QStringLiteral("artifactSha256"), artifactSha);
    artifactAnalysis.insert(QStringLiteral("artifactId"), moduleSafe + QStringLiteral(".efi"));
    artifactAnalysis.insert(QStringLiteral("analysisSource"), QStringLiteral("existing_read_only_executable_inspector"));
    DevelopmentBuildArtifactRecord appArt;
    appArt.buildId = result.buildId;
    appArt.id = moduleSafe + QStringLiteral(".efi");
    appArt.kind = QStringLiteral("uefi_application");
    appArt.path = artifactPath;
    appArt.sha256 = artifactSha;
    appArt.size = artifactBytes.size();
    appArt.metadataJson = QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("moduleName"), moduleSafe},
                                                                      {QStringLiteral("moduleInf"), ctx.manifest.moduleInf},
                                                                      {QStringLiteral("buildId"), result.buildId},
                                                                      {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest},
                                                                      {QStringLiteral("profileHash"), developmentBuildProfileHash(profile)},
                                                                      {QStringLiteral("sha256"), artifactSha},
                                                                      {QStringLiteral("size"), static_cast<double>(artifactBytes.size())},
                                                                      {QStringLiteral("format"), pe.formatKey},
                                                                      {QStringLiteral("architecture"), pe.arch},
                                                                      {QStringLiteral("subsystem"), pe.subsystem},
                                                                      {QStringLiteral("evidenceClass"), QStringLiteral("exact_build_manifest_and_static_pe_inspection")}})
                                                .toJson(QJsonDocument::Compact));
    artifacts.append(appArt);
    QByteArray mapBytes;
    const bool mapRead = labReadRegularFile(mapPath, 4 * 1024 * 1024, mapBytes);
    QString mapSha;
    if (mapRead) {
        mapSha = labSha256Bytes(mapBytes);
        DevelopmentBuildArtifactRecord mapArt;
        mapArt.buildId = result.buildId;
        mapArt.id = moduleSafe + QStringLiteral(".map");
        mapArt.kind = QStringLiteral("link_map");
        mapArt.path = mapPath;
        mapArt.sha256 = mapSha;
        mapArt.size = mapBytes.size();
        mapArt.metadataJson = QString::fromUtf8(QJsonDocument(QJsonObject{{QStringLiteral("moduleName"), moduleSafe},
                                                                          {QStringLiteral("buildId"), result.buildId},
                                                                          {QStringLiteral("sourceDigest"), ctx.inspection.sourceDigest},
                                                                          {QStringLiteral("entrySymbolSeen"), mapBytes.contains("efi_main")},
                                                                          {QStringLiteral("evidenceClass"), QStringLiteral("linker_map_metadata")}})
                                                    .toJson(QJsonDocument::Compact));
        artifacts.append(mapArt);
    } else {
        warnings.append(trDev("Linker map artifact was not produced or could not be read; source-to-artifact link relies on the build manifest only."));
    }
    QJsonObject link;
    link.insert(QStringLiteral("moduleName"), moduleSafe);
    link.insert(QStringLiteral("moduleInf"), ctx.manifest.moduleInf);
    link.insert(QStringLiteral("declaredEntryPoint"), ctx.manifest.entryPoint);
    link.insert(QStringLiteral("declaredModuleType"), ctx.manifest.moduleType);
    link.insert(QStringLiteral("artifactId"), appArt.id);
    link.insert(QStringLiteral("artifactSha256"), artifactSha);
    link.insert(QStringLiteral("evidenceClass"), QStringLiteral("exact_build_manifest"));
    link.insert(QStringLiteral("basis"), QStringLiteral("staged_source_hashes+registered_toolchain+artifact_hash+link_map"));
    link.insert(QStringLiteral("mapArtifactId"), mapRead ? moduleSafe + QStringLiteral(".map") : QString());
    link.insert(QStringLiteral("mapEntrySymbolSeen"), mapRead && mapBytes.contains("efi_main"));
    link.insert(QStringLiteral("statementLevelMappingClaimed"), false);
    sourceToArtifact.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.source-to-artifact.v1"));
    sourceToArtifact.insert(QStringLiteral("links"), QJsonArray{link});
    sourceToArtifact.insert(QStringLiteral("limitation"),
                            trDev("Exact build provenance links the declared module and staged source hashes to this produced artifact in the same recorded build. It does not claim statement-to-instruction mapping, source reconstruction or proof of runtime behavior."));
    result.artifacts = artifacts;
    result.artifactAnalysis = artifactAnalysis;
    result.sourceToArtifact = sourceToArtifact;
    result.outputPath = artifactPath;
    result.outputSha256 = artifactSha;
    appendLog(trDev("[fsdev:artifact] id=%1 sha256=%2 size=%3 format=%4 architecture=%5 subsystem=%6")
                  .arg(appArt.id, artifactSha, QString::number(artifactBytes.size()), pe.formatKey, pe.arch, pe.subsystem.left(80)));
    if (progress)
        progress(trDev("Built artifact validated and registered with source-to-artifact provenance."), 95);
    finish(QStringLiteral("completed"), QString());
    return result;
}

QJsonObject compareDevelopmentBuilds(const DevelopmentBuildRecord &left, const DevelopmentBuildRecord &right)
{
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.build-comparison.v1")},
                    {QStringLiteral("ok"), false},
                    {QStringLiteral("error"), QString()},
                    {QStringLiteral("leftBuildId"), left.id},
                    {QStringLiteral("rightBuildId"), right.id},
                    {QStringLiteral("limitations"), QJsonArray{QStringLiteral("Comparison uses recorded build metadata, source-file hashes, status/version records, diagnostics and artifact lists only. Similar artifacts do not prove source-code or behavioral equivalence; differing durations are single-host measurements, not hardware performance conclusions.")}}};
    auto inObj = [](const QString &text) {
        const QJsonDocument d = QJsonDocument::fromJson(text.toUtf8());
        return d.isObject() ? d.object() : QJsonObject{};
    };
    const QJsonObject lm = inObj(left.manifestJson);
    const QJsonObject rm = inObj(right.manifestJson);
    if (lm.isEmpty() || rm.isEmpty())
        out.insert(QStringLiteral("error"), trDev("Both build records must contain readable recorded manifests before comparison."));
    else {
        out.insert(QStringLiteral("ok"), true);
        out.insert(QStringLiteral("stateChanged"), left.state != right.state);
        out.insert(QStringLiteral("leftState"), left.state);
        out.insert(QStringLiteral("rightState"), right.state);
        out.insert(QStringLiteral("durationDeltaMs"), static_cast<double>(right.durationMs - left.durationMs));
        const bool profileSame = left.profileHash == right.profileHash && lm.value(QStringLiteral("profile")) == rm.value(QStringLiteral("profile"));
        auto validationIdentity = [](QJsonObject v) {
            v.remove(QStringLiteral("checkedAt"));
            return v;
        };
        const bool toolchainSame = lm.value(QStringLiteral("toolchain")) == rm.value(QStringLiteral("toolchain")) &&
                                   validationIdentity(lm.value(QStringLiteral("toolchainValidation")).toObject()) ==
                                       validationIdentity(rm.value(QStringLiteral("toolchainValidation")).toObject());
        const bool sourceSame = left.sourceDigest == right.sourceDigest && lm.value(QStringLiteral("sourceFiles")) == rm.value(QStringLiteral("sourceFiles"));
        out.insert(QStringLiteral("profileSame"), profileSame);
        out.insert(QStringLiteral("toolchainSame"), toolchainSame);
        out.insert(QStringLiteral("sourceSame"), sourceSame);
        auto diffObjects = [](const QJsonObject &a, const QJsonObject &b) {
            QStringList diffs;
            QSet<QString> keys;
            for (auto it = a.constBegin(); it != a.constEnd(); ++it)
                keys.insert(it.key());
            for (auto it = b.constBegin(); it != b.constEnd(); ++it)
                keys.insert(it.key());
            QStringList ordered = keys.values();
            ordered.sort();
            for (const QString &k : ordered) {
                if (a.value(k) != b.value(k) && diffs.size() < 32)
                    diffs.append(k.left(80));
            }
            return diffs;
        };
        out.insert(QStringLiteral("profileDifferences"), QJsonArray::fromStringList(diffObjects(lm.value(QStringLiteral("profile")).toObject(), rm.value(QStringLiteral("profile")).toObject())));
        out.insert(QStringLiteral("toolchainDifferences"), QJsonArray::fromStringList(diffObjects(lm.value(QStringLiteral("toolchain")).toObject(), rm.value(QStringLiteral("toolchain")).toObject())));
        auto filesMap = [](const QJsonObject &m) {
            QMap<QString, QString> files;
            for (const QJsonValue &fv : m.value(QStringLiteral("sourceFiles")).toArray()) {
                const QJsonObject fo = fv.toObject();
                files.insert(fo.value(QStringLiteral("path")).toString(), fo.value(QStringLiteral("sha256")).toString());
            }
            return files;
        };
        const QMap<QString, QString> lf = filesMap(lm);
        const QMap<QString, QString> rf = filesMap(rm);
        QJsonArray added, removed, modified;
        for (auto it = rf.constBegin(); it != rf.constEnd(); ++it) {
            if (!lf.contains(it.key()))
                added.append(it.key());
            else if (lf.value(it.key()) != it.value())
                modified.append(it.key());
        }
        for (auto it = lf.constBegin(); it != lf.constEnd(); ++it) {
            if (!rf.contains(it.key()))
                removed.append(it.key());
        }
        out.insert(QStringLiteral("sourceFilesAdded"), added);
        out.insert(QStringLiteral("sourceFilesRemoved"), removed);
        out.insert(QStringLiteral("sourceFilesModified"), modified);
        auto artifactsMap = [](const QJsonObject &m) {
            QMap<QString, QPair<QString, QJsonValue>> arts;
            for (const QJsonValue &av : m.value(QStringLiteral("artifacts")).toArray()) {
                const QJsonObject ao = av.toObject();
                arts.insert(ao.value(QStringLiteral("kind")).toString() + QLatin1Char(':') + ao.value(QStringLiteral("id")).toString(),
                            {ao.value(QStringLiteral("sha256")).toString(), ao.value(QStringLiteral("size"))});
            }
            return arts;
        };
        const auto la = artifactsMap(lm);
        const auto ra = artifactsMap(rm);
        QJsonArray artAdded, artRemoved, artChanged, artSame;
        bool allEqual = !la.isEmpty() && la.size() == ra.size();
        for (auto it = ra.constBegin(); it != ra.constEnd(); ++it) {
            if (!la.contains(it.key())) {
                artAdded.append(it.key());
                allEqual = false;
            } else if (la.value(it.key()).first != it.value().first || la.value(it.key()).second != it.value().second) {
                artChanged.append(it.key());
                allEqual = false;
            } else {
                artSame.append(it.key());
            }
        }
        for (auto it = la.constBegin(); it != la.constEnd(); ++it) {
            if (!ra.contains(it.key())) {
                artRemoved.append(it.key());
                allEqual = false;
            }
        }
        out.insert(QStringLiteral("artifactsAdded"), artAdded);
        out.insert(QStringLiteral("artifactsRemoved"), artRemoved);
        out.insert(QStringLiteral("artifactsChanged"), artChanged);
        out.insert(QStringLiteral("artifactsUnchanged"), artSame);
        out.insert(QStringLiteral("identicalArtifactHashes"), allEqual);
        auto countDiagnostics = [](const QJsonObject &m) {
            int errors = 0, warnings = 0, infos = 0;
            QStringList messages;
            for (const QJsonValue &dv : m.value(QStringLiteral("diagnostics")).toArray()) {
                const QJsonObject d = dv.toObject();
                const QString sev = d.value(QStringLiteral("severity")).toString();
                if (sev == QStringLiteral("error"))
                    ++errors;
                else if (sev == QStringLiteral("warning"))
                    ++warnings;
                else
                    ++infos;
                if (messages.size() < 32)
                    messages.append(sev + QLatin1Char(':') + d.value(QStringLiteral("message")).toString().left(160));
            }
            return QJsonObject{{QStringLiteral("errors"), errors}, {QStringLiteral("warnings"), warnings}, {QStringLiteral("infos"), infos}, {QStringLiteral("messages"), QJsonArray::fromStringList(messages)}};
        };
        const QJsonObject ld = countDiagnostics(lm);
        const QJsonObject rd = countDiagnostics(rm);
        out.insert(QStringLiteral("leftDiagnostics"), ld);
        out.insert(QStringLiteral("rightDiagnostics"), rd);
        out.insert(QStringLiteral("diagnosticsChanged"), ld != rd);
        QString conclusion;
        if (sourceSame && profileSame && toolchainSame && allEqual && left.state == QStringLiteral("completed") && right.state == QStringLiteral("completed"))
            conclusion = trDev("Recorded source, profile, toolchain and artifact hashes are identical; this is a measured reproducibility observation for these builds only.");
        else if (allEqual && left.state == QStringLiteral("completed") && right.state == QStringLiteral("completed"))
            conclusion = trDev("Artifact hashes are identical but source/profile/toolchain metadata differs; inspect metadata differences before claiming reproducibility.");
        else if (sourceSame && profileSame && toolchainSame)
            conclusion = trDev("Source, profile and toolchain metadata are the same but artifact hashes differ; investigate build nondeterminism or environment differences.");
        else
            conclusion = trDev("Builds differ in recorded source, profile, toolchain, diagnostics or artifact evidence; differences are static metadata observations and do not establish behavioral equivalence.");
        out.insert(QStringLiteral("conclusion"), conclusion);
    }
    out.insert(QStringLiteral("leftBuild"), QJsonObject{{QStringLiteral("id"), left.id}, {QStringLiteral("state"), left.state}, {QStringLiteral("profileId"), left.profileId}, {QStringLiteral("sourceDigest"), left.sourceDigest}, {QStringLiteral("durationMs"), static_cast<double>(left.durationMs)}});
    out.insert(QStringLiteral("rightBuild"), QJsonObject{{QStringLiteral("id"), right.id}, {QStringLiteral("state"), right.state}, {QStringLiteral("profileId"), right.profileId}, {QStringLiteral("sourceDigest"), right.sourceDigest}, {QStringLiteral("durationMs"), static_cast<double>(right.durationMs)}});
    return out;
}

} // namespace fs
