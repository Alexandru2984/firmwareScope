#include "cli/LabCli.h"

#include "cli/Cli.h"
#include "core/Version.h"
#include "firmware/FirmwareParser.h"
#include "lab/LabCommon.h"
#include "lab/LabEdk2.h"
#include "lab/LabEvidence.h"
#include "lab/LabTooling.h"
#include "lab/LabVirtualMachine.h"
#include "research/CorpusIndex.h"
#include "research/ResearchGraph.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QSet>
#include <QStringList>

#include <algorithm>
#include <iostream>

namespace fs {
namespace {

constexpr int kOk = 0;
constexpr int kInput = 2;
constexpr int kAnalysis = 3;
constexpr int kExport = 5;
constexpr int kUsage = 64;

void outLine(const QString &text)
{
    std::cout << text.toUtf8().constData();
    if (!text.endsWith(QLatin1Char('\n')))
        std::cout << '\n';
    std::cout.flush();
}

void errorOut(const QString &message, bool json)
{
    if (json) {
        QJsonObject o{{QStringLiteral("ok"), false}, {QStringLiteral("error"), message}};
        std::cerr << QJsonDocument(o).toJson(QJsonDocument::Compact).constData() << '\n';
    } else {
        std::cerr << "Error: " << message.toUtf8().constData() << '\n';
    }
    std::cerr.flush();
}

QString prettyJson(const QJsonObject &o)
{
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Indented));
}

QJsonObject toolObj()
{
    return QJsonObject{{QStringLiteral("name"), QString::fromLatin1(kAppName)},
                       {QStringLiteral("version"), QString::fromLatin1(kAppVersion)},
                       {QStringLiteral("parserVersion"), QString::fromLatin1(kParserVersion)}};
}

struct ParsedLabCli {
    QStringList positional;
    QMap<QString, QStringList> options;
    QSet<QString> flags;
    bool json = false;
    QString last(const QString &name, const QString &def = {}) const
    {
        const QStringList v = options.value(name);
        return v.isEmpty() ? def : v.last();
    }
    QStringList all(const QString &name) const { return options.value(name); }
    bool has(const QString &name) const { return options.contains(name); }
    bool flag(const QString &name) const { return flags.contains(name); }
};

const QSet<QString> &labValueOptions()
{
    static const QSet<QString> s = {
        QStringLiteral("qemu"),
        QStringLiteral("ovmf-dir"),
        QStringLiteral("edk2"),
        QStringLiteral("source"),
        QStringLiteral("iasl"),
        QStringLiteral("workspace"),
        QStringLiteral("dir"),
        QStringLiteral("code"),
        QStringLiteral("vars"),
        QStringLiteral("repository"),
        QStringLiteral("commit"),
        QStringLiteral("kind"),
        QStringLiteral("variant"),
        QStringLiteral("profile"),
        QStringLiteral("toolchain"),
        QStringLiteral("name"),
        QStringLiteral("id"),
        QStringLiteral("application"),
        QStringLiteral("app-variant"),
        QStringLiteral("app-id"),
        QStringLiteral("shell"),
        QStringLiteral("entry-mode"),
        QStringLiteral("machine"),
        QStringLiteral("accel"),
        QStringLiteral("cpu"),
        QStringLiteral("cpus"),
        QStringLiteral("memory-mib"),
        QStringLiteral("timeout-ms"),
        QStringLiteral("expected"),
        QStringLiteral("max-serial-bytes"),
        QStringLiteral("profile-file"),
        QStringLiteral("output"),
        QStringLiteral("format"),
        QStringLiteral("corpus"),
        QStringLiteral("experiment"),
        QStringLiteral("result"),
        QStringLiteral("firmware"),
        QStringLiteral("title"),
        QStringLiteral("note"),
        QStringLiteral("scope"),
        QStringLiteral("unresolved-question"),
        QStringLiteral("trust-firmware"),
        QStringLiteral("trust-reason"),
        QStringLiteral("display"),
        QStringLiteral("jobs"),
        QStringLiteral("build-profile"),
        QStringLiteral("lines"),
        QStringLiteral("label"),
        QStringLiteral("manufacturer"),
        QStringLiteral("family"),
        QStringLiteral("model"),
        QStringLiteral("version-label"),
        QStringLiteral("release-date"),
        QStringLiteral("provenance"),
        QStringLiteral("profile-id"),
    };
    return s;
}

const QSet<QString> &labFlagOptions()
{
    static const QSet<QString> s = {QStringLiteral("json"), QStringLiteral("force"), QStringLiteral("build-shell"), QStringLiteral("no-acpi-iasl"),
                                    QStringLiteral("raw"), QStringLiteral("trust-user-firmware"), QStringLiteral("detect-only"),
                                    QStringLiteral("include-same")};
    return s;
}

bool parseLabArgs(const QStringList &args, ParsedLabCli &out, QString &error)
{
    for (int i = 0; i < args.size(); ++i) {
        const QString &a = args.at(i);
        if (a.startsWith(QStringLiteral("--"))) {
            QString name = a.mid(2);
            QString value;
            bool hasEq = false;
            const qsizetype eq = name.indexOf(QLatin1Char('='));
            if (eq >= 0) {
                value = name.mid(eq + 1);
                name = name.left(eq);
                hasEq = true;
            }
            if (labFlagOptions().contains(name)) {
                if (hasEq) {
                    error = trLab("Option --%1 is a flag and does not take a value.").arg(name);
                    return false;
                }
                out.flags.insert(name);
                continue;
            }
            if (!labValueOptions().contains(name)) {
                error = trLab("Unknown laboratory option '--%1'.").arg(name.left(80));
                return false;
            }
            if (!hasEq) {
                if (i + 1 >= args.size()) {
                    error = trLab("Option --%1 requires a value.").arg(name);
                    return false;
                }
                value = args.at(++i);
            }
            if (value.size() > 4096) {
                error = trLab("Option --%1 value exceeds the 4096-character bound.").arg(name);
                return false;
            }
            out.options[name].append(value);
        } else {
            out.positional.append(a);
        }
    }
    out.json = out.flags.contains(QStringLiteral("json"));
    return true;
}

bool intOpt(const ParsedLabCli &cli, const QString &name, int minV, int maxV, int &out, QString &error)
{
    if (!cli.has(name))
        return true;
    bool ok = false;
    const int v = cli.last(name).toInt(&ok);
    if (!ok || v < minV || v > maxV) {
        error = trLab("Option --%1 must be an integer between %2 and %3.").arg(name).arg(minV).arg(maxV);
        return false;
    }
    out = v;
    return true;
}

bool writeOutput(const QString &path, const QByteArray &bytes, bool force, QString &error)
{
    return labWriteFileAtomic(path, bytes, force, false, &error);
}

QJsonObject labSummaryJson(const LabExperimentResult &r)
{
    return QJsonObject{{QStringLiteral("experimentId"), r.experimentId},
                       {QStringLiteral("ok"), r.ok},
                       {QStringLiteral("state"), r.state},
                       {QStringLiteral("error"), r.error},
                       {QStringLiteral("profileName"), r.profileName},
                       {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
                       {QStringLiteral("markersFound"), QJsonArray::fromStringList(r.markersFound)},
                       {QStringLiteral("markersMissing"), QJsonArray::fromStringList(r.markersMissing)},
                       {QStringLiteral("serialBytes"), static_cast<double>(r.serialBytes)},
                       {QStringLiteral("serialLogPath"), r.serialLogPath},
                       {QStringLiteral("resultPath"), r.manifestPath}};
}

bool resolveWorkspaceArtifact(const QString &workspace, const QString &kind, const QString &variant, const QString &explicitPath,
                              LabBuildArtifact &out, QString *error)
{
    if (!explicitPath.isEmpty()) {
        QString sha;
        qint64 size = 0;
        QString derr;
        if (!labSha256File(explicitPath, 16 * 1024 * 1024, sha, &size, &derr)) {
            if (error)
                *error = derr;
            return false;
        }
        if (!labWorkspaceArtifactTrusted(workspace, explicitPath, sha, kind, &derr)) {
            if (error)
                *error = derr;
            return false;
        }
        out.id = QFileInfo(explicitPath).completeBaseName();
        out.kind = kind;
        out.path = QFileInfo(explicitPath).canonicalFilePath();
        out.sha256 = sha;
        out.size = size;
        out.variant = variant;
        return true;
    }
    return findWorkspaceLabArtifact(workspace, kind, variant, out, error);
}

QJsonObject labResultForOutput(const LabExperimentResult &r)
{
    QJsonObject o = labExperimentResultToJson(r);
    o.insert(QStringLiteral("tool"), toolObj());
    return o;
}

QByteArray resultFileBytes(const LabExperimentResult &r)
{
    return QJsonDocument(labExperimentResultToJson(r)).toJson(QJsonDocument::Indented);
}

bool buildProfileFromOptions(const ParsedLabCli &cli, LabExperimentProfile &p, QString &error)
{
    const QString ws = cli.last(QStringLiteral("workspace"));
    if (ws.isEmpty()) {
        error = trLab("--workspace DIR is required.");
        return false;
    }
    p = LabExperimentProfile{};
    p.id = cli.last(QStringLiteral("id"), cli.last(QStringLiteral("profile-id"), QStringLiteral("lab-profile")));
    p.name = cli.last(QStringLiteral("name"), QStringLiteral("Laboratory experiment"));
    p.description = cli.last(QStringLiteral("scope"), QStringLiteral("Isolated virtual UEFI laboratory experiment"));
    p.firmwareCodePath = cli.last(QStringLiteral("code"), QStringLiteral("/usr/share/OVMF/OVMF_CODE_4M.fd"));
    p.firmwareVarsPath = cli.last(QStringLiteral("vars"), QStringLiteral("/usr/share/OVMF/OVMF_VARS_4M.fd"));
    const QString trustReason = cli.last(QStringLiteral("trust-firmware"), cli.last(QStringLiteral("trust-reason")));
    LabOvmfEntry codeMeta, varsMeta;
    QString err;
    const QString codeCanon = QFileInfo(p.firmwareCodePath).canonicalFilePath();
    if (!validateLabOvmfCodeFile(codeCanon, &codeMeta, &err)) {
        error = err;
        return false;
    }
    const QString varsCanon = QFileInfo(p.firmwareVarsPath).canonicalFilePath();
    if (!validateLabOvmfVarsFile(varsCanon, &varsMeta, &err)) {
        error = err;
        return false;
    }
    p.firmwareCodePath = QFileInfo(codeCanon).absoluteFilePath();
    p.firmwareVarsPath = QFileInfo(varsCanon).absoluteFilePath();
    p.firmwareCodeSha256 = codeMeta.sha256;
    p.firmwareVarsSha256 = varsMeta.sha256;
    auto isSystem = [](const QString &path) {
        const QString canon = QFileInfo(path).canonicalFilePath();
        return canon.startsWith(QStringLiteral("/usr/share/OVMF/")) || canon.startsWith(QStringLiteral("/usr/share/ovmf/")) || canon.startsWith(QStringLiteral("/usr/share/qemu/")) || canon.startsWith(QStringLiteral("/usr/lib/ovmf/"));
    };
    if (isSystem(codeCanon) && isSystem(varsCanon)) {
        p.firmwareTrustClass = QStringLiteral("trusted_system_ovmf");
        p.firmwareProvenance = QStringLiteral("system-installed OVMF discovered in standard distribution paths");
    } else if (!trustReason.isEmpty() || cli.flag(QStringLiteral("trust-user-firmware"))) {
        if (trustReason.isEmpty()) {
            error = trLab("Explicit trust requires a non-empty reason via --trust-firmware REASON.");
            return false;
        }
        p.firmwareTrustClass = QStringLiteral("trusted_user_supplied");
        p.trustReason = trustReason.left(500);
        p.firmwareProvenance = trLab("explicit user-trusted OVMF; reason: %1").arg(trustReason.left(300));
    } else {
        // Could be a local workspace OVMF build; verify manifest provenance.
        if (labWorkspaceArtifactTrusted(ws, codeCanon, codeMeta.sha256, QStringLiteral("ovmf_code"), &err) && labWorkspaceArtifactTrusted(ws, varsCanon, varsMeta.sha256, QStringLiteral("ovmf_vars"), &err)) {
            p.firmwareTrustClass = QStringLiteral("trusted_local_build");
            p.firmwareProvenance = trLab("locally built OVMF artifact backed by workspace build manifest");
        } else {
            error = trLab("OVMF artifacts are not system-installed or backed by a local trusted build manifest; pass --trust-user-firmware REASON for explicit trust.");
            return false;
        }
    }
    const QString appVariant = cli.last(QStringLiteral("app-variant"), cli.last(QStringLiteral("variant"), QStringLiteral("reference")));
    LabBuildArtifact appArt;
    if (!resolveWorkspaceArtifact(ws, QStringLiteral("lab_app"), appVariant, cli.last(QStringLiteral("application")), appArt, &err)) {
        error = err;
        return false;
    }
    p.applicationPath = QFileInfo(appArt.path).absoluteFilePath();
    p.applicationSha256 = appArt.sha256;
    p.applicationId = cli.last(QStringLiteral("app-id"), appArt.id);
    p.entryMode = cli.last(QStringLiteral("entry-mode"), QStringLiteral("direct_efi"));
    if (p.entryMode == QStringLiteral("shell_lab_app")) {
        LabBuildArtifact shellArt;
        if (!resolveWorkspaceArtifact(ws, QStringLiteral("shell"), cli.last(QStringLiteral("variant"), QStringLiteral("reference")),
                                      cli.last(QStringLiteral("shell")), shellArt, &err)) {
            error = err;
            return false;
        }
        p.shellPath = QFileInfo(shellArt.path).absoluteFilePath();
        p.shellSha256 = shellArt.sha256;
    } else if (p.entryMode != QStringLiteral("direct_efi")) {
        error = trLab("Entry mode must be direct_efi or shell_lab_app.");
        return false;
    }
    p.machine = cli.last(QStringLiteral("machine"), QStringLiteral("q35"));
    p.acceleration = cli.last(QStringLiteral("accel"), QStringLiteral("tcg"));
    p.cpuModel = cli.last(QStringLiteral("cpu"), QStringLiteral("qemu64"));
    p.cpuCount = 1;
    if (!intOpt(cli, QStringLiteral("cpus"), 1, 8, p.cpuCount, error))
        return false;
    p.memoryMiB = 256;
    if (!intOpt(cli, QStringLiteral("memory-mib"), 64, 2048, p.memoryMiB, error))
        return false;
    p.timeoutMs = 20000;
    if (!intOpt(cli, QStringLiteral("timeout-ms"), 1000, 600000, p.timeoutMs, error))
        return false;
    p.maxSerialBytes = 4 * 1024 * 1024;
    if (!intOpt(cli, QStringLiteral("max-serial-bytes"), 64 * 1024, 16 * 1024 * 1024, p.maxSerialBytes, error))
        return false;
    p.display = cli.last(QStringLiteral("display"), QStringLiteral("none"));
    const QStringList expected = cli.all(QStringLiteral("expected"));
    if (!expected.isEmpty())
        p.expectedMarkers = expected;
    const QStringList issues = validateLabExperimentProfileFields(p);
    if (!issues.isEmpty()) {
        error = issues.join(QStringLiteral("; "));
        return false;
    }
    return true;
}

int runLabTools(const ParsedLabCli &cli)
{
    const LabQemuCapabilities qemu = discoverLabQemu(cli.last(QStringLiteral("qemu")));
    const LabOvmfCatalog ovmf = discoverLabOvmf(cli.last(QStringLiteral("ovmf-dir")));
    const LabToolchainInfo tc = discoverLabToolchain(cli.last(QStringLiteral("source"), cli.last(QStringLiteral("edk2"))), cli.last(QStringLiteral("iasl")));
    QJsonObject caps{{QStringLiteral("virtualizationIsolationBoundaryNotAbsolute"), true},
                     {QStringLiteral("firmwarePolicy"), QStringLiteral("Only trusted OVMF/system/local-build or explicitly user-trusted open OVMF and owner-authored lab artifacts may execute; proprietary vendor firmware is rejected.")},
                     {QStringLiteral("guestNetworkConnectivity"), false},
                     {QStringLiteral("hostFilesystemSharing"), false},
                     {QStringLiteral("physicalDevicePassthrough"), false},
                     {QStringLiteral("hostEfiVariablesAccess"), false},
                     {QStringLiteral("supportedArchitecture"), QStringLiteral("x86_64")}};
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-tools.v1")},
                    {QStringLiteral("tool"), toolObj()},
                    {QStringLiteral("ok"), qemu.found},
                    {QStringLiteral("qemu"), qemu.toJson()},
                    {QStringLiteral("ovmf"), ovmf.toJson()},
                    {QStringLiteral("toolchain"), tc.toJson()},
                    {QStringLiteral("isolationPolicy"), caps},
                    {QStringLiteral("error"), qemu.found ? QString() : qemu.error}};
    if (cli.json)
        outLine(prettyJson(out));
    else {
        outLine(trLab("QEMU: %1 (%2)").arg(qemu.found ? qemu.version : trLab("not available"), qemu.executable));
        outLine(trLab("OVMF catalog entries: %1; EDK II source valid: %2; mingw UEFI toolchain: %3")
                    .arg(ovmf.entries.size())
                    .arg(tc.edk2Source.valid ? QStringLiteral("yes") : QStringLiteral("no"))
                    .arg(tc.mingwAppToolchainAvailable ? QStringLiteral("yes") : QStringLiteral("no")));
    }
    return qemu.found ? kOk : kAnalysis;
}

int runLabOvmf(const ParsedLabCli &cli)
{
    const QString userCode = cli.last(QStringLiteral("code"));
    const QString userVars = cli.last(QStringLiteral("vars"));
    const QString reason = cli.last(QStringLiteral("trust-firmware"), cli.last(QStringLiteral("trust-reason")));
    const bool trust = (cli.flag(QStringLiteral("trust-user-firmware")) || !reason.isEmpty()) && !reason.isEmpty();
    const LabOvmfCatalog cat = discoverLabOvmf(cli.last(QStringLiteral("ovmf-dir")), userCode, userVars, trust, reason);
    QJsonObject out = cat.toJson();
    out.insert(QStringLiteral("ok"), cat.ok);
    out.insert(QStringLiteral("tool"), toolObj());
    if (cli.json)
        outLine(prettyJson(out));
    else {
        for (const LabOvmfEntry &e : cat.entries)
            outLine(QStringLiteral("%1 | %2 | %3 | trusted=%4 | %5").arg(e.role, e.trustClass, e.sha256.left(16)).arg(e.trusted).arg(e.path));
        for (const QString &w : cat.warnings)
            outLine(QStringLiteral("warning: ") + w);
    }
    return cat.ok ? kOk : kAnalysis;
}

int runLabSource(const ParsedLabCli &cli)
{
    if (cli.positional.isEmpty()) {
        errorOut(trLab("lab source requires 'register' or 'list'."), cli.json);
        return kUsage;
    }
    const QString sub = cli.positional.first();
    const QString ws = cli.last(QStringLiteral("workspace"));
    if (sub == QStringLiteral("register")) {
        if (cli.positional.size() != 2) {
            errorOut(trLab("lab source register requires <edk2SourceDir>."), cli.json);
            return kUsage;
        }
        if (ws.isEmpty()) {
            errorOut(trLab("--workspace DIR is required."), cli.json);
            return kUsage;
        }
        LabEdk2SourceInfo source;
        QString err;
        if (!registerLabEdk2Source(ws, cli.positional.at(1), cli.last(QStringLiteral("repository")), cli.last(QStringLiteral("commit")), &source, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-source.v1")},
                        {QStringLiteral("tool"), toolObj()},
                        {QStringLiteral("ok"), true},
                        {QStringLiteral("source"), labEdk2SourceToJson(source)}};
        if (cli.json)
            outLine(prettyJson(out));
        else
            outLine(trLab("Registered EDK II source %1 at commit %2.").arg(source.path, source.commit.left(16)));
        return kOk;
    }
    if (sub == QStringLiteral("list")) {
        if (ws.isEmpty()) {
            errorOut(trLab("--workspace DIR is required."), cli.json);
            return kUsage;
        }
        const QVector<LabEdk2SourceInfo> list = listLabEdk2Sources(ws);
        QJsonArray arr;
        for (const LabEdk2SourceInfo &s : list)
            arr.append(labEdk2SourceToJson(s));
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-source.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("sources"), arr}};
        if (cli.json)
            outLine(prettyJson(out));
        else {
            for (const LabEdk2SourceInfo &s : list)
                outLine(QStringLiteral("%1 %2 %3").arg(s.commit.left(16), s.repository.left(100), s.path));
        }
        return kOk;
    }
    errorOut(trLab("Unknown lab source subcommand '%1'.").arg(sub.left(40)), cli.json);
    return kUsage;
}

int runLabBuild(const ParsedLabCli &cli)
{
    const QString ws = cli.last(QStringLiteral("workspace"));
    if (ws.isEmpty()) {
        errorOut(trLab("--workspace DIR is required for laboratory builds."), cli.json);
        return kUsage;
    }
    const QString kind = cli.last(QStringLiteral("kind"), QStringLiteral("lab-app"));
    CorpusIndex corpus;
    const QString corpusDir = cli.last(QStringLiteral("corpus"));
    if (!corpusDir.isEmpty()) {
        QString cerr;
        if (!corpus.open(corpusDir, &cerr)) {
            errorOut(cerr, cli.json);
            return kAnalysis;
        }
    }
    LabBuildResult result;
    if (kind == QStringLiteral("lab-app")) {
        const QString variant = cli.last(QStringLiteral("variant"), QStringLiteral("reference"));
        result = buildLabUefiApplications(ws, variant, cliCancellationToken());
    } else if (kind == QStringLiteral("ovmf")) {
        const QString sourcePath = cli.last(QStringLiteral("source"));
        if (sourcePath.isEmpty()) {
            errorOut(trLab("--source EDK2_SOURCE_DIR is required for --kind ovmf."), cli.json);
            return kUsage;
        }
        const LabEdk2SourceInfo source = inspectLabEdk2Source(sourcePath, cliCancellationToken());
        if (!source.valid) {
            errorOut(source.error, cli.json);
            return kInput;
        }
        LabEdk2BuildOptions opts;
        opts.profile = cli.last(QStringLiteral("profile"), QStringLiteral("debug"));
        opts.toolchain = cli.last(QStringLiteral("toolchain"), QStringLiteral("GCCNOLTO"));
        opts.buildShell = cli.flag(QStringLiteral("build-shell"));
        QString ierr;
        if (!intOpt(cli, QStringLiteral("jobs"), 1, 16, opts.jobs, ierr)) {
            errorOut(ierr, cli.json);
            return kUsage;
        }
        result = runLabEdk2OvmfBuild(ws, source, opts, cliCancellationToken());
    } else {
        errorOut(trLab("Unsupported build kind '%1' (use lab-app or ovmf).").arg(kind.left(40)), cli.json);
        return kUsage;
    }
    QJsonObject out = labBuildResultToJson(result);
    out.insert(QStringLiteral("tool"), toolObj());
    if (!corpusDir.isEmpty() && result.ok) {
        QString ierr;
        if (!indexLabBuildInCorpus(corpus, result, &ierr))
            out.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(QStringList{QStringLiteral("Corpus indexing failed: ") + ierr.left(240)}));
        else
            out.insert(QStringLiteral("corpusIndexed"), true);
    }
    if (cli.has(QStringLiteral("output")) && result.ok) {
        const QString path = cli.last(QStringLiteral("output"));
        QString werr;
        if (!writeOutput(path, QJsonDocument(labBuildResultToJson(result)).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("force")), werr)) {
            errorOut(werr, cli.json);
            return kExport;
        }
    }
    if (result.ok) {
        if (cli.json)
            outLine(prettyJson(out));
        else
            outLine(trLab("Build %1 completed: %2 artifact(s), primary %3 SHA-256 %4.").arg(result.buildId).arg(result.artifacts.size()).arg(result.outputPath.left(200), result.outputSha256.left(16)));
        return kOk;
    }
    if (cli.json)
        outLine(prettyJson(out));
    errorOut(result.error.isEmpty() ? trLab("Laboratory build failed.") : result.error, false);
    return result.state == QStringLiteral("cancelled") ? 130 : kAnalysis;
}

int runLabProfile(const ParsedLabCli &cli)
{
    if (cli.positional.isEmpty()) {
        errorOut(trLab("lab profile requires validate|show|clone."), cli.json);
        return kUsage;
    }
    const QString sub = cli.positional.first();
    if (sub == QStringLiteral("validate") || sub == QStringLiteral("show")) {
        if (cli.positional.size() != 2) {
            errorOut(trLab("lab profile %1 requires <profile.json>.").arg(sub), cli.json);
            return kUsage;
        }
        LabExperimentProfile p;
        QString err;
        if (!loadLabExperimentProfileFile(cli.positional.at(1), p, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        const QStringList issues = validateLabExperimentProfileFields(p);
        const bool valid = issues.isEmpty();
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-profile.v1")},
                        {QStringLiteral("tool"), toolObj()},
                        {QStringLiteral("ok"), valid},
                        {QStringLiteral("error"), issues.join(QStringLiteral("; "))},
                        {QStringLiteral("profile"), sub == QStringLiteral("show") ? labExperimentProfileToJson(p) : QJsonObject{}}};
        if (cli.json)
            outLine(prettyJson(out));
        else if (valid)
            outLine(trLab("Profile '%1' is valid and safe for laboratory validation.").arg(p.name));
        else
            errorOut(issues.join(QStringLiteral("; ")), false);
        return valid ? kOk : kAnalysis;
    }
    if (sub == QStringLiteral("clone")) {
        if (cli.positional.size() != 3) {
            errorOut(trLab("lab profile clone requires <sourceProfile.json> <destinationProfile.json>."), cli.json);
            return kUsage;
        }
        LabExperimentProfile p;
        QString err;
        if (!loadLabExperimentProfileFile(cli.positional.at(1), p, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        if (cli.has(QStringLiteral("name")))
            p.name = cli.last(QStringLiteral("name")).left(160);
        if (cli.has(QStringLiteral("id")))
            p.id = cli.last(QStringLiteral("id")).left(96);
        if (!saveLabExperimentProfileFile(cli.positional.at(2), p, cli.flag(QStringLiteral("force")), &err)) {
            errorOut(err, cli.json);
            return kExport;
        }
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-profile.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("output"), QFileInfo(cli.positional.at(2)).absoluteFilePath()}, {QStringLiteral("profile"), labExperimentProfileToJson(p)}};
        if (cli.json)
            outLine(prettyJson(out));
        else
            outLine(trLab("Cloned profile to %1.").arg(QFileInfo(cli.positional.at(2)).absoluteFilePath()));
        return kOk;
    }
    errorOut(trLab("Unknown lab profile subcommand '%1'.").arg(sub.left(40)), cli.json);
    return kUsage;
}

int runLabProfileCreate(const ParsedLabCli &cli)
{
    LabExperimentProfile p;
    QString err;
    if (!buildProfileFromOptions(cli, p, err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    if (!cli.has(QStringLiteral("output"))) {
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-profile.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("profile"), labExperimentProfileToJson(p)}};
        outLine(prettyJson(out));
        return kOk;
    }
    const QString path = cli.last(QStringLiteral("output"));
    if (!saveLabExperimentProfileFile(path, p, cli.flag(QStringLiteral("force")), &err)) {
        errorOut(err, cli.json);
        return kExport;
    }
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-profile.v1")}, {QStringLiteral("tool"), toolObj()}, {QStringLiteral("ok"), true}, {QStringLiteral("output"), QFileInfo(path).absoluteFilePath()}, {QStringLiteral("profile"), labExperimentProfileToJson(p)}};
    if (cli.json)
        outLine(prettyJson(out));
    else
        outLine(trLab("Saved validated laboratory profile to %1.").arg(QFileInfo(path).absoluteFilePath()));
    return kOk;
}

int runLabRun(const ParsedLabCli &cli)
{
    const QString ws = cli.last(QStringLiteral("workspace"));
    if (ws.isEmpty()) {
        errorOut(trLab("--workspace DIR is required for laboratory experiments."), cli.json);
        return kUsage;
    }
    LabExperimentProfile profile;
    QString err;
    if (cli.has(QStringLiteral("profile"))) {
        if (!loadLabExperimentProfileFile(cli.last(QStringLiteral("profile")), profile, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        const QStringList issues = validateLabExperimentProfileFields(profile);
        if (!issues.isEmpty()) {
            errorOut(issues.join(QStringLiteral("; ")), cli.json);
            return kAnalysis;
        }
    } else if (!buildProfileFromOptions(cli, profile, err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    const QString corpusDir = cli.last(QStringLiteral("corpus"));
    CorpusIndex corpus;
    if (!corpusDir.isEmpty()) {
        QString cerr;
        if (!corpus.open(corpusDir, &cerr)) {
            errorOut(cerr, cli.json);
            return kAnalysis;
        }
    }
    LabRunOptions opts;
    opts.workspaceDir = ws;
    opts.qemuExecutable = cli.last(QStringLiteral("qemu"));
    const QString trustReason = cli.last(QStringLiteral("trust-firmware"));
    if (cli.flag(QStringLiteral("trust-user-firmware"))) {
        if (trustReason.trimmed().isEmpty()) {
            errorOut(trLab("--trust-user-firmware requires a non-empty explicit trust reason via --trust-firmware REASON."), cli.json);
            return kUsage;
        }
        opts.allowExplicitUserFirmware = true;
        opts.explicitUserTrustReason = trustReason;
    }
    const LabExperimentResult result = runLabExperiment(profile, opts, cliCancellationToken());
    QJsonObject out = labResultForOutput(result);
    if (!corpusDir.isEmpty()) {
        QString ierr;
        if (indexLabExperimentInCorpus(corpus, result, &ierr))
            out.insert(QStringLiteral("corpusIndexed"), true);
        else {
            out.insert(QStringLiteral("corpusIndexed"), false);
            out.insert(QStringLiteral("corpusIndexError"), ierr.left(300));
        }
    }
    if (cli.has(QStringLiteral("output"))) {
        QString werr;
        if (!writeOutput(cli.last(QStringLiteral("output")), QJsonDocument(labExperimentResultToJson(result)).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("force")), werr)) {
            if (cli.json)
                outLine(prettyJson(out));
            errorOut(werr, cli.json);
            return kExport;
        }
    }
    if (cli.json)
        outLine(prettyJson(out));
    else
        outLine(trLab("Experiment %1 state=%2 ok=%3 markers=%4/%5 duration=%6ms serial=%7 bytes")
                    .arg(result.experimentId, result.state)
                    .arg(result.ok ? QStringLiteral("true") : QStringLiteral("false"))
                    .arg(result.markersFound.size())
                    .arg(result.expectedMarkers.size())
                    .arg(result.durationMs)
                    .arg(result.serialBytes));
    if (result.state == QStringLiteral("cancelled"))
        return 130;
    return result.ok ? kOk : kAnalysis;
}

int runLabExperimentQuery(const ParsedLabCli &cli, const QString &sub)
{
    const QString ws = cli.last(QStringLiteral("workspace"));
    if (sub != QStringLiteral("replay") && ws.isEmpty()) {
        errorOut(trLab("--workspace DIR is required."), cli.json);
        return kUsage;
    }
    if (sub == QStringLiteral("status")) {
        if (cli.has(QStringLiteral("experiment"))) {
            const QString id = cli.last(QStringLiteral("experiment"));
            if (!labPlainToken(id, 160)) {
                errorOut(trLab("Invalid experiment id."), cli.json);
                return kInput;
            }
            const QString dir = QDir(ws).absolutePath() + QStringLiteral("/experiments/") + id;
            LabExperimentResult r;
            QString err;
            if (!loadLabExperimentResultFile(dir + QStringLiteral("/experiment-result.json"), r, &err)) {
                // Active experiment may only have state file.
                QByteArray sb;
                if (!labReadRegularFile(dir + QStringLiteral("/experiment-state.json"), 1024 * 1024, sb, &err)) {
                    errorOut(trLab("Experiment '%1' has no recorded result or state file.").arg(id.left(80)), cli.json);
                    return kInput;
                }
                QJsonObject st;
                if (!labParseJsonObject(sb, 1024 * 1024, st, &err)) {
                    errorOut(err, cli.json);
                    return kAnalysis;
                }
                st.insert(QStringLiteral("ok"), true);
                st.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-status.v1"));
                if (cli.json)
                    outLine(prettyJson(st));
                else
                    outLine(trLab("Experiment %1 state=%2").arg(id, st.value(QStringLiteral("state")).toString()));
                return kOk;
            }
            QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-status.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("summary"), labSummaryJson(r)}, {QStringLiteral("result"), labExperimentResultToJson(r)}};
            if (cli.json)
                outLine(prettyJson(out));
            else
                outLine(trLab("Experiment %1 state=%2 ok=%3").arg(r.experimentId, r.state).arg(r.ok ? QStringLiteral("true") : QStringLiteral("false")));
            return kOk;
        }
        const QVector<LabExperimentResult> list = listLabExperimentResults(ws);
        QJsonArray arr;
        for (const LabExperimentResult &r : list)
            arr.append(labSummaryJson(r));
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-status.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("workspace"), QDir(ws).absolutePath()}, {QStringLiteral("experiments"), arr}, {QStringLiteral("experimentCount"), arr.size()}};
        if (cli.json)
            outLine(prettyJson(out));
        else {
            for (const LabExperimentResult &r : list)
                outLine(QStringLiteral("%1 | %2 | %3").arg(r.experimentId, r.state, r.profileName));
        }
        return kOk;
    }
    if (sub == QStringLiteral("cancel")) {
        const QString id = cli.last(QStringLiteral("experiment"));
        QString err;
        if (!cancelLabExperiment(ws, id, &err)) {
            errorOut(err, cli.json);
            return kAnalysis;
        }
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-cancel.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("experimentId"), id}};
        if (cli.json)
            outLine(prettyJson(out));
        else
            outLine(trLab("Cancelled verified laboratory QEMU process for experiment %1.").arg(id));
        return kOk;
    }
    if (sub == QStringLiteral("recover")) {
        QString err;
        const QJsonObject rec = recoverLabWorkspace(ws, !cli.flag(QStringLiteral("detect-only")), &err);
        QJsonObject out = rec;
        out.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-recover.v1"));
        out.insert(QStringLiteral("ok"), true);
        if (cli.json)
            outLine(prettyJson(out));
        else
            outLine(trLab("Recovery scan checked %1 experiment(s), found %2 live recorded process(es), stopped %3 orphan(s), skipped %4 unrelated process(es).")
                        .arg(out.value(QStringLiteral("checked")).toInt())
                        .arg(out.value(QStringLiteral("orphansFound")).toInt())
                        .arg(out.value(QStringLiteral("stopped")).toInt())
                        .arg(out.value(QStringLiteral("skippedUnrelated")).toInt()));
        return kOk;
    }
    if (sub == QStringLiteral("logs") || sub == QStringLiteral("replay")) {
        QString resultPath;
        if (sub == QStringLiteral("logs")) {
            const QString id = cli.last(QStringLiteral("experiment"));
            if (!labPlainToken(id, 160)) {
                errorOut(trLab("--experiment ID is required for lab logs."), cli.json);
                return kUsage;
            }
            resultPath = QDir(ws).absolutePath() + QStringLiteral("/experiments/") + id + QStringLiteral("/experiment-result.json");
        } else {
            resultPath = cli.last(QStringLiteral("result"));
            if (resultPath.isEmpty() && cli.positional.size() >= 1)
                resultPath = cli.positional.at(0);
            if (resultPath.isEmpty()) {
                errorOut(trLab("lab replay requires <result.json>."), cli.json);
                return kUsage;
            }
        }
        LabExperimentResult r;
        QString err;
        if (!loadLabExperimentResultFile(resultPath, r, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        if (cli.flag(QStringLiteral("raw"))) {
            if (r.serialLogPath.isEmpty()) {
                errorOut(trLab("Experiment result has no recorded serial log path."), cli.json);
                return kAnalysis;
            }
            QByteArray raw;
            if (!labReadRegularFile(r.serialLogPath, 16 * 1024 * 1024, raw, &err)) {
                errorOut(err, cli.json);
                return kInput;
            }
            outLine(QString::fromUtf8(raw.left(2 * 1024 * 1024)));
            return kOk;
        }
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-logs.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("experimentId"), r.experimentId}, {QStringLiteral("state"), r.state}, {QStringLiteral("trace"), labSerialTraceToJson(r.trace)}};
        if (cli.json)
            outLine(prettyJson(out));
        else {
            for (const LabSerialLine &l : r.trace.lines.mid(0, 16000))
                outLine(QStringLiteral("[%1ms %2] %3").arg(l.elapsedMs).arg(l.severity, l.text));
        }
        return kOk;
    }
    errorOut(trLab("Unknown lab %1 subcommand.").arg(sub), cli.json);
    return kUsage;
}

int runLabObserve(const ParsedLabCli &cli, bool correlate)
{
    const QString fw = cli.last(QStringLiteral("firmware"));
    if (fw.isEmpty()) {
        errorOut(trLab("--firmware FILE is required."), cli.json);
        return kUsage;
    }
    LabStaticObserveOptions opts;
    opts.analyzeAcpi = !cli.flag(QStringLiteral("no-acpi-iasl"));
    opts.iaslPath = cli.last(QStringLiteral("iasl"));
    const LabStaticObservations st = collectLabStaticObservations(fw, opts, cliCancellationToken());
    if (!st.ok) {
        errorOut(st.error, cli.json);
        return kAnalysis;
    }
    QJsonObject out = labStaticObservationsToJson(st);
    out.insert(QStringLiteral("tool"), toolObj());
    if (correlate) {
        const QString resPath = cli.last(QStringLiteral("result"));
        if (resPath.isEmpty()) {
            errorOut(trLab("--result FILE is required for static-to-runtime correlation."), cli.json);
            return kUsage;
        }
        LabExperimentResult r;
        QString err;
        if (!loadLabExperimentResultFile(resPath, r, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        const LabRuntimeCorrelation c = correlateLabRuntimeEvidence(st, r, cliCancellationToken());
        out.insert(QStringLiteral("correlation"), c.toJson());
        out.insert(QStringLiteral("ok"), c.ok);
        if (!c.ok)
            out.insert(QStringLiteral("error"), c.error);
    }
    if (cli.json)
        outLine(prettyJson(out));
    else
        outLine(trLab("Static observations: %1 ACPI table header(s), format %2, %3 node(s).").arg(st.acpiTables.size()).arg(st.formatKey).arg(st.nodeCount));
    return kOk;
}

int runLabExport(const ParsedLabCli &cli)
{
    const QString resPath = cli.last(QStringLiteral("result"));
    const QString output = cli.last(QStringLiteral("output"));
    if (resPath.isEmpty() || output.isEmpty()) {
        errorOut(trLab("lab export requires --result FILE --output FILE."), cli.json);
        return kUsage;
    }
    LabExperimentResult r;
    QString err;
    if (!loadLabExperimentResultFile(resPath, r, &err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    const QJsonObject obs = buildHardwareScopeObservationExport(r);
    if (!writeOutput(output, QJsonDocument(obs).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("force")), err)) {
        errorOut(err, cli.json);
        return kExport;
    }
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-export.v1")}, {QStringLiteral("tool"), toolObj()}, {QStringLiteral("ok"), true}, {QStringLiteral("output"), QFileInfo(output).absoluteFilePath()}, {QStringLiteral("format"), QStringLiteral("firmwarescope.lab.hardware-scope-observation.v1")}};
    if (cli.json)
        outLine(prettyJson(out));
    else
        outLine(trLab("Wrote HardwareScope-ready laboratory observation export to %1.").arg(QFileInfo(output).absoluteFilePath()));
    return kOk;
}

int runLabCompare(const ParsedLabCli &cli)
{
    if (cli.positional.size() != 2) {
        errorOut(trLab("lab compare requires <leftResult.json> <rightResult.json>."), cli.json);
        return kUsage;
    }
    LabExperimentResult left, right;
    QString err;
    if (!loadLabExperimentResultFile(cli.positional.at(0), left, &err) || !loadLabExperimentResultFile(cli.positional.at(1), right, &err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    const LabExperimentComparison cmp = compareLabExperiments(left, right);
    QJsonObject out = cmp.toJson();
    out.insert(QStringLiteral("tool"), toolObj());
    if (cli.has(QStringLiteral("output"))) {
        if (!writeOutput(cli.last(QStringLiteral("output")), QJsonDocument(cmp.toJson()).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("force")), err)) {
            errorOut(err, cli.json);
            return kExport;
        }
    }
    if (cli.json)
        outLine(prettyJson(out));
    else {
        outLine(trLab("Experiment comparison: %1 ACPI added, %2 removed, %3 changed; NVRAM +%4/-%5/modified %6.")
                    .arg(cmp.acpiAdded)
                    .arg(cmp.acpiRemoved)
                    .arg(cmp.acpiChanged)
                    .arg(cmp.nvramDiff.added)
                    .arg(cmp.nvramDiff.removed)
                    .arg(cmp.nvramDiff.modified));
        for (const QString &c : cmp.conclusions)
            outLine(c);
    }
    return cmp.ok ? kOk : kAnalysis;
}

int runLabDossier(const ParsedLabCli &cli)
{
    if (cli.positional.isEmpty()) {
        errorOut(trLab("lab dossier requires 'export' or 'inspect'."), cli.json);
        return kUsage;
    }
    const QString sub = cli.positional.first();
    if (sub == QStringLiteral("export")) {
        const QString output = cli.last(QStringLiteral("output"));
        const QStringList resultPaths = cli.all(QStringLiteral("result"));
        if (output.isEmpty() || resultPaths.isEmpty() || resultPaths.size() > 4) {
            errorOut(trLab("lab dossier export requires 1-4 --result FILE values and --output FILE."), cli.json);
            return kUsage;
        }
        LabDossierInput input;
        input.title = cli.last(QStringLiteral("title"));
        input.scope = cli.last(QStringLiteral("scope"));
        input.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
        const QString epoch = qEnvironmentVariable("SOURCE_DATE_EPOCH").trimmed();
        if (!epoch.isEmpty()) {
            bool ok = false;
            const qint64 secs = epoch.toLongLong(&ok);
            if (ok && secs > 0)
                input.createdAt = QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).toString(Qt::ISODate);
        }
        input.notes = cli.all(QStringLiteral("note"));
        input.unresolvedQuestions = cli.all(QStringLiteral("unresolved-question"));
        QString err;
        for (const QString &path : resultPaths) {
            LabExperimentResult r;
            if (!loadLabExperimentResultFile(path, r, &err)) {
                errorOut(err, cli.json);
                return kInput;
            }
            input.experiments.append(r);
        }
        for (const QString &fw : cli.all(QStringLiteral("firmware")).mid(0, 4)) {
            LabStaticObserveOptions opts;
            opts.analyzeAcpi = !cli.flag(QStringLiteral("no-acpi-iasl"));
            opts.iaslPath = cli.last(QStringLiteral("iasl"));
            const LabStaticObservations st = collectLabStaticObservations(fw, opts, cliCancellationToken());
            if (st.ok)
                input.staticObservations.append(st);
            else
                errorOut(st.error, false);
        }
        LabExperimentComparison cmp;
        if (input.experiments.size() >= 2) {
            cmp = compareLabExperiments(input.experiments.at(0), input.experiments.at(1));
            input.comparison = &cmp;
        }
        LabRuntimeCorrelation corr;
        if (!input.staticObservations.isEmpty() && !input.experiments.isEmpty()) {
            corr = correlateLabRuntimeEvidence(input.staticObservations.first(), input.experiments.first(), cliCancellationToken());
            if (corr.ok)
                input.correlation = &corr;
        }
        const QByteArray bytes = exportLabResearchDossier(input, &err);
        if (bytes.isEmpty()) {
            errorOut(err, cli.json);
            return kAnalysis;
        }
        const LabDossierInspection insp = inspectLabResearchDossier(bytes, &err);
        if (!insp.ok) {
            errorOut(trLab("Internal dossier validation failed: %1").arg(err), cli.json);
            return kAnalysis;
        }
        if (!writeOutput(output, bytes, cli.flag(QStringLiteral("force")), err)) {
            errorOut(err, cli.json);
            return kExport;
        }
        QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-dossier.v1")}, {QStringLiteral("tool"), toolObj()}, {QStringLiteral("ok"), true}, {QStringLiteral("output"), QFileInfo(output).absoluteFilePath()}, {QStringLiteral("format"), QStringLiteral("json")}, {QStringLiteral("bytes"), bytes.size()}, {QStringLiteral("inspection"), insp.toJson()}, {QStringLiteral("containsFirmwareBytes"), false}};
        if (cli.json)
            outLine(prettyJson(out));
        else
            outLine(trLab("Wrote validated metadata-only laboratory research dossier to %1 (%2 bytes).").arg(QFileInfo(output).absoluteFilePath()).arg(bytes.size()));
        return kOk;
    }
    if (sub == QStringLiteral("inspect")) {
        const QString path = cli.positional.size() > 1 ? cli.positional.at(1) : cli.last(QStringLiteral("result"));
        QByteArray bytes;
        QString err;
        if (!labReadRegularFile(path, 32 * 1024 * 1024, bytes, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        const LabDossierInspection insp = inspectLabResearchDossier(bytes, &err);
        QJsonObject out = insp.toJson();
        out.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(prettyJson(out));
        else if (insp.ok)
            outLine(trLab("Laboratory dossier validated: %1 experiment(s), %2 evidence entries, %3 observation items.").arg(insp.experimentCount).arg(insp.evidenceCount).arg(insp.observationCount));
        else
            errorOut(insp.error, false);
        return insp.ok ? kOk : kAnalysis;
    }
    errorOut(trLab("Unknown lab dossier subcommand '%1'.").arg(sub.left(40)), cli.json);
    return kUsage;
}

int runLabCorpus(const ParsedLabCli &cli)
{
    if (cli.positional.isEmpty() || cli.positional.at(0) != QStringLiteral("index")) {
        errorOut(trLab("lab corpus index --corpus DIR --result FILE."), cli.json);
        return kUsage;
    }
    const QString corpusDir = cli.last(QStringLiteral("corpus"));
    const QString resultPath = cli.last(QStringLiteral("result"));
    if (corpusDir.isEmpty() || resultPath.isEmpty()) {
        errorOut(trLab("--corpus DIR and --result FILE are required."), cli.json);
        return kUsage;
    }
    CorpusIndex corpus;
    QString err;
    if (!corpus.open(corpusDir, &err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    LabExperimentResult r;
    if (!loadLabExperimentResultFile(resultPath, r, &err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    if (!indexLabExperimentInCorpus(corpus, r, &err)) {
        errorOut(err, cli.json);
        return kAnalysis;
    }
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-corpus.v1")}, {QStringLiteral("ok"), true}, {QStringLiteral("experimentId"), r.experimentId}, {QStringLiteral("corpus"), corpus.rootPath()}};
    if (cli.json)
        outLine(prettyJson(out));
    else
        outLine(trLab("Indexed laboratory experiment metadata into corpus."));
    return kOk;
}

int runLabGraph(const ParsedLabCli &cli)
{
    const QString resultPath = cli.last(QStringLiteral("result"));
    if (resultPath.isEmpty()) {
        errorOut(trLab("lab graph requires --result FILE."), cli.json);
        return kUsage;
    }
    LabExperimentResult r;
    QString err;
    if (!loadLabExperimentResultFile(resultPath, r, &err)) {
        errorOut(err, cli.json);
        return kInput;
    }
    ResearchGraphInputs inputs;
    inputs.experiment = &r;
    ResearchGraphOptions opts;
    opts.maxNodes = 800;
    opts.maxEdges = 1600;
    QString ierr;
    int limit = opts.maxNodes;
    if (!intOpt(cli, QStringLiteral("limit"), 16, 5000, limit, ierr)) {
        errorOut(ierr, cli.json);
        return kUsage;
    }
    opts.maxNodes = limit;
    opts.maxEdges = std::max(64, limit * 2);
    const ResearchGraphResult graph = buildResearchKnowledgeGraph(inputs, opts, cliCancellationToken());
    const QJsonObject graphJson = researchKnowledgeGraphToJson(graph);
    if (cli.has(QStringLiteral("output"))) {
        if (!writeOutput(cli.last(QStringLiteral("output")), QJsonDocument(graphJson).toJson(QJsonDocument::Indented), cli.flag(QStringLiteral("force")), err)) {
            errorOut(err, cli.json);
            return kExport;
        }
    }
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.lab-graph.v1")}, {QStringLiteral("tool"), toolObj()}, {QStringLiteral("ok"), graph.ok}, {QStringLiteral("error"), graph.error}, {QStringLiteral("summary"), graph.summary}, {QStringLiteral("nodeCount"), graph.nodeCount}, {QStringLiteral("edgeCount"), graph.edgeCount}, {QStringLiteral("truncated"), graph.truncated}, {QStringLiteral("graph"), graphJson}};
    if (cli.has(QStringLiteral("output")))
        out.insert(QStringLiteral("output"), QFileInfo(cli.last(QStringLiteral("output"))).absoluteFilePath());
    if (cli.json)
        outLine(prettyJson(out));
    else
        outLine(trLab("Laboratory knowledge graph: %1 node(s), %2 edge(s), truncated=%3.").arg(graph.nodeCount).arg(graph.edgeCount).arg(graph.truncated ? QStringLiteral("true") : QStringLiteral("false")));
    return graph.ok ? kOk : kAnalysis;
}

} // namespace

int runLabCli(const QString &command, const QStringList &args)
{
    Q_UNUSED(command);
    if (args.isEmpty()) {
        errorOut(trLab("lab requires a subcommand (tools|ovmf|toolchain|source|build|build-compare|profile|run|status|cancel|recover|logs|replay|observe|correlate|export|compare|dossier|corpus|graph)."), false);
        return kUsage;
    }
    QStringList rest = args;
    const QString sub = rest.takeFirst();
    ParsedLabCli cli;
    QString perr;
    if (!parseLabArgs(rest, cli, perr)) {
        errorOut(perr, false);
        return kUsage;
    }
    if (sub == QStringLiteral("tools"))
        return runLabTools(cli);
    if (sub == QStringLiteral("ovmf"))
        return runLabOvmf(cli);
    if (sub == QStringLiteral("toolchain")) {
        const LabToolchainInfo tc = discoverLabToolchain(cli.last(QStringLiteral("source")), cli.last(QStringLiteral("iasl")));
        QJsonObject out = tc.toJson();
        out.insert(QStringLiteral("ok"), tc.mingwAppToolchainAvailable || tc.edk2Source.valid);
        out.insert(QStringLiteral("tool"), toolObj());
        if (cli.json)
            outLine(prettyJson(out));
        else {
            for (const LabToolInfo &t : tc.tools)
                outLine(QStringLiteral("%1: %2 %3").arg(t.id, t.available ? QStringLiteral("available") : QStringLiteral("unavailable"), t.version.left(100)));
        }
        return tc.mingwAppToolchainAvailable || tc.edk2Source.valid ? kOk : kAnalysis;
    }
    if (sub == QStringLiteral("source"))
        return runLabSource(cli);
    if (sub == QStringLiteral("build"))
        return runLabBuild(cli);
    if (sub == QStringLiteral("build-compare")) {
        if (cli.positional.size() != 2) {
            errorOut(trLab("lab build-compare requires <leftManifest.json> <rightManifest.json>."), cli.json);
            return kUsage;
        }
        LabBuildResult l, r;
        QString err;
        if (!loadLabBuildManifestFile(cli.positional.at(0), l, &err) || !loadLabBuildManifestFile(cli.positional.at(1), r, &err)) {
            errorOut(err, cli.json);
            return kInput;
        }
        const LabBuildComparison c = compareLabBuildResults(l, r);
        QJsonObject out = c.toJson();
        if (cli.json)
            outLine(prettyJson(out));
        else
            outLine(c.conclusion);
        return c.ok ? kOk : kAnalysis;
    }
    if (sub == QStringLiteral("profile")) {
        if (!cli.positional.isEmpty() && cli.positional.first() == QStringLiteral("create"))
            return runLabProfileCreate(cli);
        return runLabProfile(cli);
    }
    if (sub == QStringLiteral("run"))
        return runLabRun(cli);
    if (sub == QStringLiteral("status") || sub == QStringLiteral("cancel") || sub == QStringLiteral("recover") || sub == QStringLiteral("logs") || sub == QStringLiteral("replay"))
        return runLabExperimentQuery(cli, sub);
    if (sub == QStringLiteral("observe"))
        return runLabObserve(cli, false);
    if (sub == QStringLiteral("correlate"))
        return runLabObserve(cli, true);
    if (sub == QStringLiteral("export"))
        return runLabExport(cli);
    if (sub == QStringLiteral("compare"))
        return runLabCompare(cli);
    if (sub == QStringLiteral("dossier"))
        return runLabDossier(cli);
    if (sub == QStringLiteral("corpus"))
        return runLabCorpus(cli);
    if (sub == QStringLiteral("graph"))
        return runLabGraph(cli);
    errorOut(trLab("Unknown lab subcommand '%1'.").arg(sub.left(40)), false);
    return kUsage;
}

} // namespace fs
