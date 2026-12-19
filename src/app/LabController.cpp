#include "app/AppController.h"

#include "core/Hash.h"
#include "core/Version.h"
#include "lab/LabCommon.h"
#include "lab/LabEdk2.h"
#include "lab/LabEvidence.h"
#include "lab/LabTooling.h"
#include "lab/LabVirtualMachine.h"
#include "research/CorpusIndex.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QPointer>
#include <QStandardPaths>

#include <algorithm>

namespace fs {
namespace {

QString trAppL(const char *text)
{
    return QCoreApplication::translate("AppController", text);
}

QString defaultLabWorkspace()
{
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return (base.isEmpty() ? QDir::homePath() + QStringLiteral("/.local/share/FirmwareScope") : base) + QStringLiteral("/laboratory");
}

QVariantList stringVariantList(const QStringList &list)
{
    QVariantList out;
    for (const QString &s : list)
        out.append(s);
    return out;
}

QVariantMap labProfileVariant(const LabExperimentProfile &p)
{
    return labExperimentProfileToJson(p).toVariantMap();
}

bool labBuildProfileFromUi(const QString &workspace, const QString &profilePath, const QString &codePathIn, const QString &varsPathIn,
                           const QString &appVariantIn, const QString &name, const QString &profileId, const QString &machine,
                           const QString &accel, const QString &cpuModel, int cpus, int memoryMiB, int timeoutMs,
                           const QString &expectedMarkers, bool trustUserFirmware, const QString &trustReason,
                           const QString &entryModeIn, LabExperimentProfile &out, QString &error)
{
    if (workspace.trimmed().isEmpty()) {
        error = trAppL("Laboratory workspace is not configured.");
        return false;
    }
    QString codePath = codePathIn.trimmed().isEmpty() ? QStringLiteral("/usr/share/OVMF/OVMF_CODE_4M.fd") : codePathIn.trimmed();
    QString varsPath = varsPathIn.trimmed().isEmpty() ? QStringLiteral("/usr/share/OVMF/OVMF_VARS_4M.fd") : varsPathIn.trimmed();
    const QString codeCanon = QFileInfo(codePath).canonicalFilePath();
    const QString varsCanon = QFileInfo(varsPath).canonicalFilePath();
    LabOvmfEntry cm, vm;
    if (!validateLabOvmfCodeFile(codeCanon, &cm, &error))
        return false;
    if (!validateLabOvmfVarsFile(varsCanon, &vm, &error))
        return false;
    out = LabExperimentProfile{};
    out.id = profileId.trimmed().isEmpty() ? QStringLiteral("lab-profile") : profileId.trimmed().left(96);
    out.name = name.trimmed().isEmpty() ? trAppL("OVMF laboratory experiment") : name.trimmed().left(160);
    out.description = trAppL("Isolated virtual UEFI laboratory experiment created in the laboratory workspace");
    out.firmwareCodePath = QFileInfo(codeCanon).absoluteFilePath();
    out.firmwareVarsPath = QFileInfo(varsCanon).absoluteFilePath();
    out.firmwareCodeSha256 = cm.sha256;
    out.firmwareVarsSha256 = vm.sha256;
    auto isSystem = [](const QString &path) {
        const QString c = QFileInfo(path).canonicalFilePath();
        return c.startsWith(QStringLiteral("/usr/share/OVMF/")) || c.startsWith(QStringLiteral("/usr/share/ovmf/")) || c.startsWith(QStringLiteral("/usr/share/qemu/")) || c.startsWith(QStringLiteral("/usr/lib/ovmf/"));
    };
    if (isSystem(codeCanon) && isSystem(varsCanon)) {
        out.firmwareTrustClass = QStringLiteral("trusted_system_ovmf");
        out.firmwareProvenance = trAppL("system-installed OVMF discovered in standard distribution paths");
    } else if (trustUserFirmware) {
        if (trustReason.trimmed().isEmpty()) {
            error = trAppL("Explicit user trust requires a non-empty recorded trust reason.");
            return false;
        }
        out.firmwareTrustClass = QStringLiteral("trusted_user_supplied");
        out.trustReason = trustReason.trimmed().left(500);
        out.firmwareProvenance = trAppL("explicit user-trusted OVMF; reason: %1").arg(out.trustReason.left(300));
    } else if (labWorkspaceArtifactTrusted(workspace, codeCanon, cm.sha256, QStringLiteral("ovmf_code"), &error) && labWorkspaceArtifactTrusted(workspace, varsCanon, vm.sha256, QStringLiteral("ovmf_vars"), &error)) {
        out.firmwareTrustClass = QStringLiteral("trusted_local_build");
        out.firmwareProvenance = trAppL("locally built OVMF artifact backed by workspace build manifest");
    } else {
        error = trAppL("OVMF artifacts are not system-installed or backed by a trusted local build manifest. Enable explicit user trust with a reason only for owner-authorized OVMF artifacts.");
        return false;
    }
    const QString variant = appVariantIn.trimmed().isEmpty() ? QStringLiteral("reference") : appVariantIn.trimmed();
    LabBuildArtifact app;
    if (!findWorkspaceLabArtifact(workspace, QStringLiteral("lab_app"), variant, app, &error))
        return false;
    out.applicationPath = QFileInfo(app.path).absoluteFilePath();
    out.applicationSha256 = app.sha256;
    out.applicationId = app.id;
    out.entryMode = entryModeIn.trimmed().isEmpty() ? QStringLiteral("direct_efi") : entryModeIn.trimmed();
    if (out.entryMode == QStringLiteral("shell_lab_app")) {
        LabBuildArtifact shellArt;
        if (!findWorkspaceLabArtifact(workspace, QStringLiteral("shell"), QStringLiteral("reference"), shellArt, &error))
            return false;
        out.shellPath = QFileInfo(shellArt.path).absoluteFilePath();
        out.shellSha256 = shellArt.sha256;
    } else if (out.entryMode != QStringLiteral("direct_efi")) {
        error = trAppL("Entry mode must be direct_efi or shell_lab_app.");
        return false;
    }
    out.machine = machine.trimmed().isEmpty() ? QStringLiteral("q35") : machine.trimmed();
    out.acceleration = accel.trimmed().isEmpty() ? QStringLiteral("tcg") : accel.trimmed();
    out.cpuModel = cpuModel.trimmed().isEmpty() ? QStringLiteral("qemu64") : cpuModel.trimmed();
    out.cpuCount = std::clamp(cpus, 1, 8);
    out.memoryMiB = std::clamp(memoryMiB, 64, 2048);
    out.timeoutMs = std::clamp(timeoutMs, 1000, 600000);
    out.expectedMarkers.clear();
    for (const QString &m : expectedMarkers.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString trimmed = m.trimmed();
        if (!trimmed.isEmpty())
            out.expectedMarkers.append(trimmed);
    }
    if (out.expectedMarkers.isEmpty())
        out.expectedMarkers.append(QStringLiteral("FSLAB:DONE:0"));
    const QStringList issues = validateLabExperimentProfileFields(out);
    if (!issues.isEmpty()) {
        error = issues.join(QStringLiteral("; "));
        return false;
    }
    if (profilePath.isEmpty()) {
        error = trAppL("Profile output path is empty.");
        return false;
    }
    return true;
}

} // namespace

void AppController::labSetWorkspace(const QString &path)
{
    const QString trimmed = path.trimmed();
    const QString dir = trimmed.isEmpty() ? defaultLabWorkspace() : trimmed;
    if (QFileInfo(dir).isSymLink()) {
        showMessage(QStringLiteral("error"), trAppL("Laboratory workspace cannot be a symbolic link."));
        return;
    }
    labWorkspace_ = QDir(dir).absolutePath();
    labInfo_.insert(QStringLiteral("workspace"), labWorkspace_);
    saveSetting(QStringLiteral("workspace/lastLabWorkspace"), labWorkspace_);
    refreshLastWorkspaceInfo();
    emit onboardingChanged();
    emit labChanged();
}

void AppController::labRefreshTools()
{
    if (labWorkspace_.isEmpty())
        labSetWorkspace({});
    const QString workspace = labWorkspace_;
    if (!QDir().mkpath(workspace)) {
        showMessage(QStringLiteral("error"), trAppL("Cannot create laboratory workspace directory."));
        return;
    }
    struct RunState {
        LabQemuCapabilities qemu;
        LabOvmfCatalog ovmf;
        LabToolchainInfo toolchain;
        QVector<LabEdk2SourceInfo> sources;
        QString error;
    };
    auto result = std::make_shared<RunState>();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("tools"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Discovering QEMU, OVMF, EDK II toolchain and registered sources…"));
    labInfo_.insert(QStringLiteral("error"), QString());
    emit labChanged();
    startJob(trAppL("Laboratory tool discovery"), QStringLiteral("laboratory"), [result, workspace](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        report(10, trAppL("Inspecting QEMU capabilities via documented help/version commands…"));
        result->qemu = discoverLabQemu({}, token);
        report(40, trAppL("Validating OVMF firmware artifacts and provenance…"));
        result->ovmf = discoverLabOvmf();
        report(65, trAppL("Discovering local UEFI/EDK II development tools…"));
        result->toolchain = discoverLabToolchain({}, {}, token);
        report(88, trAppL("Reading registered EDK II sources…"));
        result->sources = listLabEdk2Sources(workspace, &result->error);
        report(100, trAppL("Laboratory tool discovery complete")); }, [this, result]() {
        QJsonObject tools = result->qemu.toJson();
        tools.insert(QStringLiteral("qmpSupported"), result->qemu.qmpSupported);
        tools.insert(QStringLiteral("sandboxSupported"), result->qemu.sandboxSupported);
        tools.insert(QStringLiteral("softwareEmulationAvailable"), result->qemu.softwareEmulationAvailable);
        tools.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.ui-tools.v1"));
        QVariantMap tm = tools.toVariantMap();
        tm.insert(QStringLiteral("ovmf"), result->ovmf.toJson().toVariantMap());
        tm.insert(QStringLiteral("toolchain"), result->toolchain.toJson().toVariantMap());
        tm.insert(QStringLiteral("sources"), [&]() {
            QVariantList arr;
            for (const LabEdk2SourceInfo &s : result->sources)
                arr.append(labEdk2SourceToJson(s).toVariantMap());
            return arr;
        }());
        labToolsInfo_ = tm;
        labOvmfEntries_.clear();
        for (const LabOvmfEntry &e : result->ovmf.entries)
            labOvmfEntries_.append(labOvmfEntryToJson(e).toVariantMap());
        labSources_.clear();
        for (const LabEdk2SourceInfo &s : result->sources)
            labSources_.append(labEdk2SourceToJson(s).toVariantMap());
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        labInfo_.insert(QStringLiteral("task"), QStringLiteral("tools"));
        labInfo_.insert(QStringLiteral("message"), trAppL("QEMU %1; %2 OVMF catalog entries; %3 registered EDK II source(s).")
                                                           .arg(result->qemu.found ? result->qemu.version : trAppL("unavailable"))
                                                           .arg(result->ovmf.entries.size())
                                                           .arg(result->sources.size()));
        emit labToolsChanged();
        emit labChanged();
        showMessage(result->qemu.found ? QStringLiteral("info") : QStringLiteral("warning"), labInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppL("Laboratory tool discovery cancelled.") : error;
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("error"), msg);
        labInfo_.insert(QStringLiteral("message"), msg);
        emit labChanged();
        showMessage(QStringLiteral("warning"), msg); });
}

void AppController::labRegisterEdk2Source(const QString &path, const QString &repository)
{
    if (labWorkspace_.isEmpty())
        labSetWorkspace({});
    const QString workspace = labWorkspace_;
    struct RunState {
        LabEdk2SourceInfo source;
        QString error;
    };
    auto result = std::make_shared<RunState>();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("register-source"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Validating and registering EDK II source tree…"));
    emit labChanged();
    startJob(trAppL("Register EDK II source tree"), QStringLiteral("laboratory"), [result, workspace, path, repository](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        report(25, trAppL("Checking source tree structure and Git revision…"));
        if (!registerLabEdk2Source(workspace, path, repository, {}, &result->source, &result->error))
            return;
        report(90, trAppL("Source registration record written…"));
        (void)token; }, [this, workspace, result]() {
        if (!result->error.isEmpty()) {
            labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
            labInfo_.insert(QStringLiteral("error"), result->error);
            emit labChanged();
            showMessage(QStringLiteral("error"), result->error);
            return;
        }
        labSources_ = {};
        for (const LabEdk2SourceInfo &s : listLabEdk2Sources(workspace))
            labSources_.append(labEdk2SourceToJson(s).toVariantMap());
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
        labInfo_.insert(QStringLiteral("message"), trAppL("Registered EDK II source at commit %1.").arg(result->source.commit.left(16)));
        emit labToolsChanged();
        emit labChanged();
        showMessage(QStringLiteral("info"), labInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("error"), error);
        emit labChanged();
        showMessage(QStringLiteral("warning"), error); });
}

void AppController::labBuildLabApp(const QString &variant)
{
    if (labWorkspace_.isEmpty())
        labSetWorkspace({});
    const QString workspace = labWorkspace_;
    const QString v = variant.trimmed() == QStringLiteral("instrumented") ? QStringLiteral("instrumented") : QStringLiteral("reference");
    auto result = std::make_shared<LabBuildResult>();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("build-lab-app"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Building owner-authored UEFI laboratory applications (%1)…").arg(v));
    emit labChanged();
    startJob(trAppL("Build laboratory UEFI applications"), QStringLiteral("laboratory"), [result, workspace, v](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = buildLabUefiApplications(workspace, v, token, [&](const QString &message, qint64 pct) { report(static_cast<int>(std::clamp<qint64>(pct, 0, 100)), message); }); }, [this, result]() {
        labBuildLog_ = result->logExcerpt;
        labBuildArtifacts_.clear();
        for (const LabBuildArtifact &a : result->artifacts) {
            QVariantMap m;
            m.insert(QStringLiteral("id"), a.id);
            m.insert(QStringLiteral("kind"), a.kind);
            m.insert(QStringLiteral("variant"), a.variant);
            m.insert(QStringLiteral("path"), a.path);
            m.insert(QStringLiteral("sha256"), a.sha256);
            m.insert(QStringLiteral("size"), static_cast<double>(a.size));
            m.insert(QStringLiteral("provenance"), a.provenance);
            labBuildArtifacts_.append(m);
        }
        labBuildInfo_ = labBuildResultToJson(*result).toVariantMap();
        labInfo_.insert(QStringLiteral("state"), result->ok ? QStringLiteral("done") : QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("task"), QStringLiteral("build-lab-app"));
        labInfo_.insert(QStringLiteral("message"), result->ok ? trAppL("Laboratory applications built (%1 artifact(s)).").arg(result->artifacts.size()) : result->error);
        labInfo_.insert(QStringLiteral("error"), result->ok ? QString() : result->error);
        emit labBuildChanged();
        emit labChanged();
        showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("error"), labInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppL("Laboratory build cancelled.") : error;
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("error"), msg);
        emit labChanged();
        showMessage(QStringLiteral("warning"), msg); });
}

void AppController::labBuildOvmf(const QString &sourcePath, const QString &profile, bool buildShell)
{
    if (labWorkspace_.isEmpty())
        labSetWorkspace({});
    const QString workspace = labWorkspace_;
    auto result = std::make_shared<LabBuildResult>();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("build-ovmf"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Running bounded EDK II OVMF build in registered source tree…"));
    emit labChanged();
    startJob(trAppL("EDK II OVMF firmware build"), QStringLiteral("laboratory"), [result, workspace, sourcePath, profile, buildShell](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        const LabEdk2SourceInfo source = inspectLabEdk2Source(sourcePath, token);
        if (!source.valid) {
            result->error = source.error;
            result->state = QStringLiteral("failed");
            return;
        }
        LabEdk2BuildOptions opts;
        opts.profile = profile.trimmed().toLower() == QStringLiteral("release") ? QStringLiteral("release") : QStringLiteral("debug");
        opts.buildShell = buildShell;
        *result = runLabEdk2OvmfBuild(workspace, source, opts, token, [&](const QString &message, qint64 pct) { report(static_cast<int>(std::clamp<qint64>(pct, 0, 100)), message); }); }, [this, result]() {
        labBuildLog_ = result->logExcerpt;
        labBuildArtifacts_.clear();
        for (const LabBuildArtifact &a : result->artifacts) {
            QVariantMap m{{QStringLiteral("id"), a.id}, {QStringLiteral("kind"), a.kind}, {QStringLiteral("variant"), a.variant},
                          {QStringLiteral("path"), a.path}, {QStringLiteral("sha256"), a.sha256}, {QStringLiteral("size"), static_cast<double>(a.size)},
                          {QStringLiteral("provenance"), a.provenance}};
            labBuildArtifacts_.append(m);
        }
        labBuildInfo_ = labBuildResultToJson(*result).toVariantMap();
        labInfo_.insert(QStringLiteral("state"), result->ok ? QStringLiteral("done") : QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("message"), result->ok ? trAppL("EDK II OVMF build completed with %1 artifact(s).").arg(result->artifacts.size()) : result->error);
        labInfo_.insert(QStringLiteral("error"), result->ok ? QString() : result->error);
        emit labBuildChanged();
        emit labChanged();
        showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("error"), labInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppL("EDK II OVMF build cancelled.") : error;
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("error"), msg);
        emit labChanged();
        showMessage(QStringLiteral("warning"), msg); });
}

bool AppController::labCreateProfile(const QString &profilePath, const QString &codePath, const QString &varsPath, const QString &appVariant,
                                     const QString &name, const QString &profileId, const QString &machine, const QString &accel,
                                     const QString &cpuModel, int cpus, int memoryMiB, int timeoutMs, const QString &expectedMarkers,
                                     bool trustUserFirmware, const QString &trustReason, const QString &entryMode)
{
    if (labWorkspace_.isEmpty())
        labSetWorkspace({});
    LabExperimentProfile p;
    QString err;
    if (!labBuildProfileFromUi(labWorkspace_, profilePath, codePath, varsPath, appVariant, name, profileId, machine, accel, cpuModel,
                               cpus, memoryMiB, timeoutMs, expectedMarkers, trustUserFirmware, trustReason, entryMode, p, err)) {
        labProfileInfo_ = QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), err}};
        emit labProfileChanged();
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    if (!saveLabExperimentProfileFile(profilePath, p, false, &err)) {
        labProfileInfo_ = QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), err}};
        emit labProfileChanged();
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    labProfilePath_ = QFileInfo(profilePath).absoluteFilePath();
    labProfileInfo_ = QVariantMap{{QStringLiteral("ok"), true}, {QStringLiteral("error"), QString()}, {QStringLiteral("path"), labProfilePath_}, {QStringLiteral("profile"), labProfileVariant(p)}};
    emit labProfileChanged();
    showMessage(QStringLiteral("info"), trAppL("Saved validated laboratory profile to %1.").arg(labProfilePath_));
    return true;
}

bool AppController::labLoadProfile(const QString &profilePath)
{
    LabExperimentProfile p;
    QString err;
    if (!loadLabExperimentProfileFile(profilePath, p, &err)) {
        labProfileInfo_ = QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), err}, {QStringLiteral("path"), profilePath}};
        emit labProfileChanged();
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    const QStringList issues = validateLabExperimentProfileFields(p);
    if (!issues.isEmpty()) {
        err = issues.join(QStringLiteral("; "));
        labProfileInfo_ = QVariantMap{{QStringLiteral("ok"), false}, {QStringLiteral("error"), err}, {QStringLiteral("path"), profilePath}};
        emit labProfileChanged();
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    labProfilePath_ = QFileInfo(profilePath).absoluteFilePath();
    labProfileInfo_ = QVariantMap{{QStringLiteral("ok"), true}, {QStringLiteral("error"), QString()}, {QStringLiteral("path"), labProfilePath_}, {QStringLiteral("profile"), labProfileVariant(p)}};
    emit labProfileChanged();
    showMessage(QStringLiteral("info"), trAppL("Loaded experiment profile '%1'.").arg(p.name.left(120)));
    return true;
}

void AppController::labRunExperiment(const QString &profilePath, bool trustUserFirmware, const QString &trustReason)
{
    if (labWorkspace_.isEmpty())
        labSetWorkspace({});
    const QString path = profilePath.trimmed().isEmpty() ? labProfilePath_ : profilePath.trimmed();
    LabExperimentProfile profile;
    QString err;
    if (path.isEmpty() || !loadLabExperimentProfileFile(path, profile, &err)) {
        const QString msg = path.isEmpty() ? trAppL("Select or create an experiment profile first.") : err;
        showMessage(QStringLiteral("error"), msg);
        return;
    }
    const QStringList issues = validateLabExperimentProfileFields(profile);
    if (!issues.isEmpty()) {
        showMessage(QStringLiteral("error"), issues.join(QStringLiteral("; ")));
        return;
    }
    if (trustUserFirmware && trustReason.trimmed().isEmpty()) {
        showMessage(QStringLiteral("error"), trAppL("Explicit user trust requires a non-empty recorded trust reason."));
        return;
    }
    labProfilePath_ = QFileInfo(path).absoluteFilePath();
    labProfileInfo_ = QVariantMap{{QStringLiteral("ok"), true}, {QStringLiteral("error"), QString()}, {QStringLiteral("path"), labProfilePath_}, {QStringLiteral("profile"), labProfileVariant(profile)}};
    emit labProfileChanged();
    const QString workspace = labWorkspace_;
    auto control = std::make_shared<LabRunControl>();
    labControl_ = control;
    auto result = std::make_shared<LabExperimentResult>();
    labExperimentInfo_ = QVariantMap{{QStringLiteral("state"), QStringLiteral("validating")}, {QStringLiteral("ok"), false}, {QStringLiteral("message"), trAppL("Preparing isolated laboratory experiment…")}};
    labConsoleLines_.clear();
    labTimelineEvents_.clear();
    labAcpiRows_.clear();
    labSmbiosRows_.clear();
    labMemoryRows_.clear();
    labNvramRows_.clear();
    labQmpEvents_.clear();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("experiment"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Isolated QEMU/OVMF experiment in progress…"));
    emit labExperimentChanged();
    emit labChanged();
    QPointer<AppController> self(this);
    startJob(trAppL("Laboratory experiment: %1").arg(profile.name.left(80)), QStringLiteral("laboratory"), [result, profile, workspace, trustUserFirmware, trustReason, control, self](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 LabRunOptions opts;
                 opts.workspaceDir = workspace;
                 opts.allowExplicitUserFirmware = trustUserFirmware;
                 opts.explicitUserTrustReason = trustReason;
                 opts.control = control.get();
                 report(2, trAppL("Validating trusted firmware and workspace build artifacts…"));
                 *result = runLabExperiment(profile, opts, token, [&](const LabRunProgress &p) {
                     report(5 + std::min(90, p.serialLines / 2), p.message);
                     if (!self)
                         return;
                     const QVariantMap info{{QStringLiteral("state"), p.state},
                                            {QStringLiteral("message"), p.message.left(300)},
                                            {QStringLiteral("elapsedMs"), static_cast<double>(p.elapsedMs)},
                                            {QStringLiteral("serialLines"), p.serialLines},
                                            {QStringLiteral("markers"), p.markerCount},
                                            {QStringLiteral("qmpEvents"), p.qmpEventCount}};
                     const QStringList tail = p.tailLines;
                     QMetaObject::invokeMethod(self, [self, info, tail]() {
                         if (!self)
                             return;
                         self->labExperimentInfo_ = info;
                         if (!tail.isEmpty()) {
                             QVariantList lines;
                             for (const QString &t : tail) {
                                 lines.append(QVariantMap{{QStringLiteral("text"), t}, {QStringLiteral("severity"),
                                                                                         t.contains(QStringLiteral("FSLAB:ERROR")) ? QStringLiteral("error")
                                                                                         : (t.contains(QStringLiteral("FSLAB:WARN")) ? QStringLiteral("warning") : QStringLiteral("info"))}});
                             }
                             self->labConsoleLines_ = lines;
                         }
                         emit self->labExperimentChanged();
                     }, Qt::QueuedConnection);
                 }); }, [this, result, control]() {
                 if (labControl_ == control)
                     labControl_.reset();
                 labBuildInfo_ = {};
                 const QString resultPath = result->manifestPath.isEmpty() ? result->workDir + QStringLiteral("/experiment-result.json") : result->manifestPath;
                 labLastResultPath_ = resultPath;
                 if (!result->workDir.isEmpty())
                     (void)labLoadResult(resultPath);
                 labInfo_.insert(QStringLiteral("state"), result->ok ? QStringLiteral("done") : QStringLiteral("failed"));
                 labInfo_.insert(QStringLiteral("task"), QStringLiteral("experiment"));
                 const QString msg = result->ok ? trAppL("Laboratory experiment completed (%1 ms, serial %2 bytes).").arg(result->durationMs).arg(result->serialBytes)
                                                : trAppL("Laboratory experiment ended in state '%1': %2").arg(result->state, result->error.left(240));
                 labInfo_.insert(QStringLiteral("message"), msg);
                 labInfo_.insert(QStringLiteral("error"), result->ok ? QString() : result->error);
                 emit labChanged();
                 showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("warning"), msg); }, [this](const QString &error) {
                 const QString msg = error == QStringLiteral("__fs_cancelled__") ? trAppL("Laboratory experiment cancelled.") : error;
                 labControl_.reset();
                 labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                 labInfo_.insert(QStringLiteral("error"), msg);
                 labInfo_.insert(QStringLiteral("message"), msg);
                 labExperimentInfo_.insert(QStringLiteral("state"), QStringLiteral("cancelled"));
                 labExperimentInfo_.insert(QStringLiteral("error"), msg);
                 emit labChanged();
                 emit labExperimentChanged();
                 showMessage(QStringLiteral("warning"), msg); });
}

void AppController::labPauseExperiment()
{
    if (labControl_) {
        labControl_->pauseRequested.store(true);
        showMessage(QStringLiteral("info"), trAppL("Pause requested via QMP for the running laboratory experiment."));
    }
}

void AppController::labResumeExperiment()
{
    if (labControl_) {
        labControl_->resumeRequested.store(true);
        showMessage(QStringLiteral("info"), trAppL("Resume requested via QMP for the paused laboratory experiment."));
    }
}

void AppController::labCancel()
{
    if (labControl_)
        labControl_->stopRequested.store(true);
    cancelJobsByTag(QStringLiteral("laboratory"));
}

bool AppController::labLoadResult(const QString &resultPath)
{
    LabExperimentResult result;
    QString err;
    if (!loadLabExperimentResultFile(resultPath, result, &err)) {
        showMessage(QStringLiteral("error"), err);
        return false;
    }
    labLastResultPath_ = QFileInfo(resultPath).absoluteFilePath();
    labExperimentInfo_ = labSummaryJsonForUi(result);
    labConsoleLines_.clear();
    for (const LabSerialLine &l : result.trace.lines.mid(0, 20000)) {
        labConsoleLines_.append(QVariantMap{{QStringLiteral("index"), l.index}, {QStringLiteral("elapsedMs"), static_cast<double>(l.elapsedMs)}, {QStringLiteral("timestampUtc"), l.timestampUtc}, {QStringLiteral("severity"), l.severity}, {QStringLiteral("text"), l.text.left(1000)}});
    }
    labTimelineEvents_.clear();
    for (const LabSerialEvent &e : result.trace.events.mid(0, 2000)) {
        labTimelineEvents_.append(QVariantMap{{QStringLiteral("lineIndex"), e.lineIndex}, {QStringLiteral("elapsedMs"), static_cast<double>(e.elapsedMs)}, {QStringLiteral("timestampUtc"), e.timestampUtc}, {QStringLiteral("kind"), e.kind}, {QStringLiteral("marker"), e.marker}, {QStringLiteral("severity"), e.severity}, {QStringLiteral("text"), e.text.left(400)}, {QStringLiteral("data"), e.data.toVariantMap()}});
    }
    labAcpiRows_.clear();
    for (const LabAcpiObservation &a : result.trace.acpiTables) {
        labAcpiRows_.append(QVariantMap{{QStringLiteral("signature"), a.signature}, {QStringLiteral("oemId"), a.oemId}, {QStringLiteral("oemTableId"), a.oemTableId}, {QStringLiteral("length"), a.length}, {QStringLiteral("revision"), a.revision}, {QStringLiteral("checksumValid"), a.checksumValid}, {QStringLiteral("address"), QStringLiteral("0x") + QString::number(a.physicalAddress, 16)}, {QStringLiteral("source"), a.source}});
    }
    labSmbiosRows_.clear();
    for (const LabSmbiosStructure &s : result.trace.smbios.structures) {
        labSmbiosRows_.append(QVariantMap{{QStringLiteral("type"), s.type}, {QStringLiteral("typeName"), s.typeName}, {QStringLiteral("handle"), s.handle}, {QStringLiteral("length"), s.length}, {QStringLiteral("strings"), stringVariantList(s.strings)}});
    }
    labMemoryRows_.clear();
    for (const LabMemoryDescriptor &d : result.trace.memoryMap.mid(0, 2000)) {
        labMemoryRows_.append(QVariantMap{{QStringLiteral("index"), d.index}, {QStringLiteral("typeName"), d.typeName}, {QStringLiteral("start"), QStringLiteral("0x") + QString::number(d.physicalStart, 16)}, {QStringLiteral("pages"), QString::number(d.pages)}, {QStringLiteral("attributes"), QStringLiteral("0x") + QString::number(d.attributes, 16)}, {QStringLiteral("malformed"), d.malformed}, {QStringLiteral("reason"), d.malformedReason}});
    }
    labNvramRows_.clear();
    for (const LabNvramVariableDiff &v : result.nvramDiff.variables) {
        labNvramRows_.append(QVariantMap{{QStringLiteral("name"), v.name}, {QStringLiteral("guid"), v.guid}, {QStringLiteral("change"), v.change}, {QStringLiteral("beforeSha"), v.beforeSha256.left(16)}, {QStringLiteral("afterSha"), v.afterSha256.left(16)}, {QStringLiteral("beforeLength"), v.beforeLength}, {QStringLiteral("afterLength"), v.afterLength}});
    }
    labQmpEvents_.clear();
    for (const LabQmpEvent &e : result.qmpEvents) {
        labQmpEvents_.append(QVariantMap{{QStringLiteral("timestampUtc"), e.timestampUtc}, {QStringLiteral("elapsedMs"), static_cast<double>(e.elapsedMs)}, {QStringLiteral("event"), e.event}, {QStringLiteral("data"), e.data.toVariantMap()}, {QStringLiteral("malformed"), e.malformed}, {QStringLiteral("error"), e.error}});
    }
    emit labExperimentChanged();
    return true;
}

QVariantMap AppController::labSummaryJsonForUi(const LabExperimentResult &r) const
{
    QVariantMap m;
    m.insert(QStringLiteral("experimentId"), r.experimentId);
    m.insert(QStringLiteral("ok"), r.ok);
    m.insert(QStringLiteral("state"), r.state);
    m.insert(QStringLiteral("error"), r.error);
    m.insert(QStringLiteral("profileName"), r.profileName);
    m.insert(QStringLiteral("durationMs"), static_cast<double>(r.durationMs));
    m.insert(QStringLiteral("preparationMs"), static_cast<double>(r.preparationMs));
    m.insert(QStringLiteral("qemuStartupMs"), static_cast<double>(r.qemuStartupMs));
    m.insert(QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(r.timeToFirstMarkerMs));
    m.insert(QStringLiteral("serialBytes"), static_cast<double>(r.serialBytes));
    m.insert(QStringLiteral("markersExpected"), stringVariantList(r.expectedMarkers));
    m.insert(QStringLiteral("markersFound"), stringVariantList(r.markersFound));
    m.insert(QStringLiteral("markersMissing"), stringVariantList(r.markersMissing));
    m.insert(QStringLiteral("phases"), stringVariantList(r.trace.phases));
    m.insert(QStringLiteral("qemuVersion"), r.qemuVersion);
    m.insert(QStringLiteral("firmwareCodeSha256"), r.firmwareCodeSha256);
    m.insert(QStringLiteral("firmwareVarsSha256"), r.firmwareVarsSha256);
    m.insert(QStringLiteral("applicationSha256"), r.applicationSha256);
    m.insert(QStringLiteral("applicationId"), r.applicationId);
    m.insert(QStringLiteral("workDir"), r.workDir);
    m.insert(QStringLiteral("resultPath"), r.manifestPath);
    m.insert(QStringLiteral("serialLogPath"), r.serialLogPath);
    m.insert(QStringLiteral("effectiveConfig"), r.effectiveConfig.toVariantMap());
    m.insert(QStringLiteral("memoryOverlapCount"), r.trace.memoryOverlapCount);
    m.insert(QStringLiteral("memoryMalformedCount"), r.trace.memoryMalformedCount);
    m.insert(QStringLiteral("memoryCoveredPages"), static_cast<double>(r.trace.memoryCoveredPages));
    m.insert(QStringLiteral("acpiCount"), r.trace.acpiTables.size());
    m.insert(QStringLiteral("smbiosCount"), r.trace.smbios.structures.size());
    m.insert(QStringLiteral("nvramAdded"), r.nvramDiff.added);
    m.insert(QStringLiteral("nvramRemoved"), r.nvramDiff.removed);
    m.insert(QStringLiteral("nvramModified"), r.nvramDiff.modified);
    m.insert(QStringLiteral("warnings"), stringVariantList(r.warnings));
    m.insert(QStringLiteral("limitations"), stringVariantList(r.limitations));
    return m;
}

void AppController::labCompareResults(const QString &leftPath, const QString &rightPath)
{
    struct RunState {
        LabExperimentComparison cmp;
        QString error;
    };
    auto result = std::make_shared<RunState>();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("compare"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Comparing recorded laboratory experiments…"));
    emit labChanged();
    startJob(trAppL("Compare laboratory experiments"), QStringLiteral("laboratory"), [result, leftPath, rightPath](const CancellationToken &, const std::function<void(int, const QString &)> &report) {
        LabExperimentResult l, r;
        report(20, trAppL("Loading recorded experiment results…"));
        if (!loadLabExperimentResultFile(leftPath, l, &result->error) || !loadLabExperimentResultFile(rightPath, r, &result->error))
            return;
        report(70, trAppL("Comparing serial, QMP, ACPI, SMBIOS and NVRAM observations…"));
        result->cmp = compareLabExperiments(l, r); }, [this, result, leftPath, rightPath]() {
        labComparisonInfo_ = result->cmp.toJson().toVariantMap();
        labComparisonInfo_.insert(QStringLiteral("leftPath"), leftPath);
        labComparisonInfo_.insert(QStringLiteral("rightPath"), rightPath);
        if (!result->error.isEmpty())
            labComparisonInfo_.insert(QStringLiteral("error"), result->error);
        labInfo_.insert(QStringLiteral("state"), result->cmp.ok ? QStringLiteral("done") : QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("message"), result->cmp.ok ? result->cmp.conclusions.value(0) : result->error);
        emit labComparisonChanged();
        emit labChanged();
        showMessage(result->cmp.ok ? QStringLiteral("info") : QStringLiteral("warning"), labInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("error"), error);
        emit labChanged();
        showMessage(QStringLiteral("warning"), error); });
}

void AppController::labCorrelateRuntime(const QString &firmwarePath, const QString &resultPath)
{
    struct RunState {
        LabStaticObservations st;
        LabRuntimeCorrelation corr;
        QString error;
    };
    auto result = std::make_shared<RunState>();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("correlate"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Collecting static firmware evidence and correlating runtime observations…"));
    emit labChanged();
    startJob(trAppL("Static-to-runtime evidence correlation"), QStringLiteral("laboratory"), [result, firmwarePath, resultPath](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
        report(10, trAppL("Parsing static firmware artifact and scanning ACPI structures…"));
        LabStaticObserveOptions opts;
        opts.analyzeAcpi = true;
        opts.useExternalIasl = true;
        result->st = collectLabStaticObservations(firmwarePath, opts, token);
        if (!result->st.ok) {
            result->error = result->st.error;
            return;
        }
        LabExperimentResult exp;
        report(65, trAppL("Loading recorded laboratory observation…"));
        if (!loadLabExperimentResultFile(resultPath, exp, &result->error))
            return;
        report(85, trAppL("Associating static structure, markers and runtime tables with explicit evidence classes…"));
        result->corr = correlateLabRuntimeEvidence(result->st, exp, token);
        if (!result->corr.ok)
            result->error = result->corr.error; }, [this, result, firmwarePath, resultPath]() {
        labCorrelationInfo_ = result->corr.toJson().toVariantMap();
        labCorrelationInfo_.insert(QStringLiteral("static"), labStaticObservationsToJson(result->st).toVariantMap());
        labCorrelationInfo_.insert(QStringLiteral("firmwarePath"), firmwarePath);
        labCorrelationInfo_.insert(QStringLiteral("resultPath"), resultPath);
        if (!result->error.isEmpty())
            labCorrelationInfo_.insert(QStringLiteral("error"), result->error);
        labLastStaticFirmwarePath_ = firmwarePath;
        labInfo_.insert(QStringLiteral("state"), result->corr.ok ? QStringLiteral("done") : QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("message"), result->corr.ok
                                                         ? trAppL("Correlated %1 runtime ACPI table(s) with %2 static table(s); %3 matched header metadata.")
                                                               .arg(result->corr.acpiRuntimeCount).arg(result->corr.acpiStaticCount).arg(result->corr.acpiMatched)
                                                         : result->error);
        emit labComparisonChanged();
        emit labChanged();
        showMessage(result->corr.ok ? QStringLiteral("info") : QStringLiteral("warning"), labInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("error"), error);
        emit labChanged();
        showMessage(QStringLiteral("warning"), error); });
}

void AppController::labExportDossier(const QString &leftPath, const QString &rightPath, const QString &firmwarePath,
                                     const QString &outputPath, const QString &title, const QString &note, bool overwrite)
{
    struct RunState {
        QByteArray bytes;
        LabDossierInspection inspection;
        QString error;
    };
    auto result = std::make_shared<RunState>();
    labInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    labInfo_.insert(QStringLiteral("task"), QStringLiteral("dossier"));
    labInfo_.insert(QStringLiteral("message"), trAppL("Building validated metadata-only laboratory dossier…"));
    emit labChanged();
    startJob(trAppL("Export laboratory research dossier"), QStringLiteral("laboratory"), [result, leftPath, rightPath, firmwarePath, outputPath, title, note, overwrite](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 LabDossierInput input;
                 input.title = title;
                 input.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
                 if (!note.trimmed().isEmpty())
                     input.notes.append(note.trimmed());
                 report(10, trAppL("Loading recorded laboratory results…"));
                 LabExperimentResult l;
                 if (!loadLabExperimentResultFile(leftPath, l, &result->error))
                     return;
                 input.experiments.append(l);
                 LabExperimentResult r;
                 const bool haveSecond = !rightPath.trimmed().isEmpty() && rightPath.trimmed() != leftPath.trimmed()
                                         && loadLabExperimentResultFile(rightPath, r, &result->error);
                 if (haveSecond)
                     input.experiments.append(r);
                 report(35, trAppL("Collecting static firmware evidence if selected…"));
                 if (!firmwarePath.trimmed().isEmpty()) {
                     LabStaticObserveOptions opts;
                     opts.analyzeAcpi = true;
                     const LabStaticObservations st = collectLabStaticObservations(firmwarePath, opts, token);
                     if (st.ok)
                         input.staticObservations.append(st);
                 }
                 LabExperimentComparison cmp;
                 if (input.experiments.size() >= 2) {
                     cmp = compareLabExperiments(input.experiments.at(0), input.experiments.at(1));
                     input.comparison = &cmp;
                 }
                 LabRuntimeCorrelation corr;
                 if (!input.staticObservations.isEmpty()) {
                     corr = correlateLabRuntimeEvidence(input.staticObservations.first(), input.experiments.first(), token);
                     if (corr.ok)
                         input.correlation = &corr;
                 }
                 report(70, trAppL("Serializing and validating research dossier envelope…"));
                 result->bytes = exportLabResearchDossier(input, &result->error);
                 if (result->bytes.isEmpty())
                     return;
                 result->inspection = inspectLabResearchDossier(result->bytes, &result->error);
                 if (!result->inspection.ok)
                     return;
                 if (!labWriteFileAtomic(outputPath, result->bytes, overwrite, false, &result->error))
                     return;
                 report(100, trAppL("Laboratory dossier exported and validated")); }, [this, result, outputPath]() {
        labDossierInfo_ = result->inspection.toJson().toVariantMap();
        labDossierInfo_.insert(QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath());
        labDossierInfo_.insert(QStringLiteral("bytes"), result->bytes.size());
        if (!result->error.isEmpty())
            labDossierInfo_.insert(QStringLiteral("error"), result->error);
        labInfo_.insert(QStringLiteral("state"), result->inspection.ok ? QStringLiteral("done") : QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("message"), result->inspection.ok
                                                         ? trAppL("Laboratory dossier written to %1 (%2 bytes).").arg(QFileInfo(outputPath).absoluteFilePath()).arg(result->bytes.size())
                                                         : result->error);
        emit labDossierChanged();
        emit labChanged();
        showMessage(result->inspection.ok ? QStringLiteral("info") : QStringLiteral("error"), labInfo_.value(QStringLiteral("message")).toString()); }, [this](const QString &error) {
        labInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        labInfo_.insert(QStringLiteral("error"), error);
        emit labChanged();
        showMessage(QStringLiteral("warning"), error); });
}

void AppController::labInspectDossier(const QString &path)
{
    QByteArray bytes;
    QString err;
    if (!labReadRegularFile(path, 32 * 1024 * 1024, bytes, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    const LabDossierInspection insp = inspectLabResearchDossier(bytes, &err);
    labDossierInfo_ = insp.toJson().toVariantMap();
    labDossierInfo_.insert(QStringLiteral("path"), QFileInfo(path).absoluteFilePath());
    emit labDossierChanged();
    showMessage(insp.ok ? QStringLiteral("info") : QStringLiteral("warning"),
                insp.ok ? trAppL("Laboratory dossier validated: %1 experiment(s), %2 evidence entries.").arg(insp.experimentCount).arg(insp.evidenceCount)
                        : insp.error.left(300));
}

void AppController::labExportObservation(const QString &resultPath, const QString &outputPath, bool overwrite)
{
    LabExperimentResult r;
    QString err;
    if (!loadLabExperimentResultFile(resultPath, r, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    const QJsonObject obs = buildHardwareScopeObservationExport(r);
    if (!labWriteFileAtomic(outputPath, QJsonDocument(obs).toJson(QJsonDocument::Indented), overwrite, false, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    showMessage(QStringLiteral("info"), trAppL("Wrote HardwareScope-ready observation export to %1.").arg(QFileInfo(outputPath).absoluteFilePath()));
}

void AppController::labIndexResultToCorpus(const QString &resultPath, const QString &corpusDir)
{
    LabExperimentResult r;
    QString err;
    if (!loadLabExperimentResultFile(resultPath, r, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    CorpusIndex idx;
    if (!idx.open(corpusDir, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    if (!indexLabExperimentInCorpus(idx, r, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    showMessage(QStringLiteral("info"), trAppL("Indexed laboratory observation metadata into corpus %1.").arg(idx.rootPath()));
}

void AppController::labRecoverWorkspace()
{
    if (labWorkspace_.isEmpty())
        labSetWorkspace({});
    QString err;
    const QJsonObject rec = recoverLabWorkspace(labWorkspace_, true, &err);
    showMessage(QStringLiteral("info"), trAppL("Recovery scan: %1 checked, %2 live recorded process(es), %3 orphan(s) stopped, %4 unrelated process(es) skipped.")
                                            .arg(rec.value(QStringLiteral("checked")).toInt())
                                            .arg(rec.value(QStringLiteral("orphansFound")).toInt())
                                            .arg(rec.value(QStringLiteral("stopped")).toInt())
                                            .arg(rec.value(QStringLiteral("skippedUnrelated")).toInt()));
}

QList<AiContextSection> AppController::buildLaboratoryAssistantSections(const QString &scope, QString &scopeTitle, QString &error)
{
    Q_UNUSED(scope);
    QList<AiContextSection> sections;
    error.clear();
    scopeTitle = trAppL("Laboratory observations");
    if (!labExperimentInfo_.isEmpty()) {
        AiContextSection s;
        s.id = QStringLiteral("lab:experiment");
        s.title = trAppL("Recorded laboratory experiment summary");
        s.evidenceType = QStringLiteral("tool_output");
        s.confidence = QStringLiteral("tool_interpretation");
        s.priority = 10;
        const QJsonObject o = QJsonObject::fromVariantMap(labExperimentInfo_);
        s.content = QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact)).left(8000);
        s.locator = QStringLiteral("laboratory experiment %1").arg(labExperimentInfo_.value(QStringLiteral("experimentId")).toString());
        sections.append(s);
    }
    if (!labTimelineEvents_.isEmpty()) {
        AiContextSection s;
        s.id = QStringLiteral("lab:timeline");
        s.title = trAppL("Isolated laboratory serial marker timeline");
        s.evidenceType = QStringLiteral("heuristic_observation");
        s.confidence = QStringLiteral("heuristic");
        s.priority = 20;
        QJsonArray arr;
        for (const QVariant &v : labTimelineEvents_.mid(0, 64)) {
            const QVariantMap m = v.toMap();
            arr.append(QJsonObject{{QStringLiteral("elapsedMs"), QJsonValue::fromVariant(m.value(QStringLiteral("elapsedMs")))},
                                   {QStringLiteral("kind"), QJsonValue::fromVariant(m.value(QStringLiteral("kind")))},
                                   {QStringLiteral("marker"), QJsonValue::fromVariant(m.value(QStringLiteral("marker")))},
                                   {QStringLiteral("severity"), QJsonValue::fromVariant(m.value(QStringLiteral("severity")))}});
        }
        s.content = QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact)).left(6000);
        s.locator = QStringLiteral("laboratory serial timeline (bounded markers; absence is not proof code did not execute)");
        sections.append(s);
    }
    if (!labAcpiRows_.isEmpty() || !labSmbiosRows_.isEmpty()) {
        AiContextSection s;
        s.id = QStringLiteral("lab:runtime_observations");
        s.title = trAppL("Guest-reported ACPI and SMBIOS observations");
        s.evidenceType = QStringLiteral("tool_output");
        s.confidence = QStringLiteral("tool_interpretation");
        s.priority = 30;
        QJsonObject o{{QStringLiteral("acpi"), QJsonArray::fromVariantList(labAcpiRows_.mid(0, 32))},
                      {QStringLiteral("smbios"), QJsonArray::fromVariantList(labSmbiosRows_.mid(0, 32))}};
        o.insert(QStringLiteral("limitation"), trAppL("Guest-reported virtual environment metadata only; not physical hardware measurements."));
        s.content = QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact)).left(6000);
        sections.append(s);
    }
    if (!labCorrelationInfo_.isEmpty()) {
        AiContextSection s;
        s.id = QStringLiteral("lab:correlation");
        s.title = trAppL("Static-to-runtime evidence correlation");
        s.evidenceType = QStringLiteral("comparison_result");
        s.confidence = QStringLiteral("probable");
        s.priority = 35;
        s.content = QString::fromUtf8(QJsonDocument(QJsonObject::fromVariantMap(labCorrelationInfo_)).toJson(QJsonDocument::Compact)).left(8000);
        sections.append(s);
    }
    if (!labComparisonInfo_.isEmpty()) {
        AiContextSection s;
        s.id = QStringLiteral("lab:comparison");
        s.title = trAppL("Laboratory experiment comparison");
        s.evidenceType = QStringLiteral("comparison_result");
        s.confidence = QStringLiteral("tool_interpretation");
        s.priority = 40;
        s.content = QString::fromUtf8(QJsonDocument(QJsonObject::fromVariantMap(labComparisonInfo_)).toJson(QJsonDocument::Compact)).left(8000);
        sections.append(s);
    }
    if (!labExperimentInfo_.value(QStringLiteral("warnings")).toList().isEmpty()) {
        AiContextSection s;
        s.id = QStringLiteral("lab:warnings");
        s.title = trAppL("Laboratory warnings and limitations");
        s.evidenceType = QStringLiteral("parser_finding");
        s.confidence = QStringLiteral("confirmed");
        s.priority = 15;
        QJsonObject o{{QStringLiteral("warnings"), QJsonArray::fromVariantList(labExperimentInfo_.value(QStringLiteral("warnings")).toList())},
                      {QStringLiteral("limitations"), QJsonArray::fromVariantList(labExperimentInfo_.value(QStringLiteral("limitations")).toList())}};
        s.content = QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact)).left(4000);
        sections.append(s);
    }
    if (sections.isEmpty()) {
        error = trAppL("No laboratory observation is loaded. Run or load an isolated experiment first; static-only evidence is not an execution observation.");
        return {};
    }
    return sections;
}

} // namespace fs
