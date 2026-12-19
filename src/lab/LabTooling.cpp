#include "lab/LabTooling.h"

#include "core/FormatDetection.h"
#include "core/ProcessRunner.h"
#include "binary/Binary.h"
#include "core/Version.h"
#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTextStream>
#include <unistd.h>

#include <algorithm>

namespace fs {
namespace {

QString firstLine(const QByteArray &bytes)
{
    const QString text = QString::fromUtf8(bytes).trimmed();
    return text.section(QLatin1Char('\n'), 0, 0).trimmed().left(240);
}

QString toolVersion(const QString &path, const QStringList &args, const CancellationToken &token)
{
    const ChildProcessResult r = runChildProcess(path, args, QString(), {}, token, 5000);
    if (!r.started)
        return {};
    if (!r.normalExit || r.exitCode != 0) {
        const QString err = firstLine(r.stderrBytes);
        return err.isEmpty() ? firstLine(r.stdoutBytes) : err;
    }
    return firstLine(r.stdoutBytes).isEmpty() ? firstLine(r.stderrBytes) : firstLine(r.stdoutBytes);
}

QString systemPackageVersion(const QString &package)
{
    QByteArray bytes;
    if (!labReadRegularFile(QStringLiteral("/var/lib/dpkg/status"), 16 * 1024 * 1024, bytes))
        return {};
    const QStringList lines = QString::fromUtf8(bytes).split(QLatin1Char('\n'));
    QString current;
    for (const QString &line : lines) {
        if (line.startsWith(QStringLiteral("Package: ")))
            current = line.mid(9).trimmed();
        else if (!current.isEmpty() && current == package && line.startsWith(QStringLiteral("Version: ")))
            return line.mid(9).trimmed().left(80);
        else if (line.isEmpty())
            current.clear();
    }
    return {};
}

bool isSystemOvmfPath(const QString &canonical)
{
    static const QStringList roots = {QStringLiteral("/usr/share/OVMF/"), QStringLiteral("/usr/share/ovmf/"),
                                      QStringLiteral("/usr/share/qemu/"), QStringLiteral("/usr/lib/ovmf/")};
    for (const QString &root : roots) {
        if (canonical.startsWith(root))
            return true;
    }
    return false;
}

bool ovmfLooksLikeFirmwareVolume(const QByteArray &bytes)
{
    if (bytes.size() < 512 * 1024 || bytes.size() > 16 * 1024 * 1024)
        return false;
    const qsizetype limit = std::min<qsizetype>(bytes.size() - 4, 4096);
    for (qsizetype i = 0; i <= limit; ++i) {
        if (bytes.at(i) == '_' && bytes.at(i + 1) == 'F' && bytes.at(i + 2) == 'V' && bytes.at(i + 3) == 'H')
            return true;
    }
    return false;
}

QVector<LabToolInfo> buildToolList(const QString &iaslExplicit, const CancellationToken &token)
{
    const struct {
        const char *id;
        const char *name;
        QStringList names;
        QStringList versionArgs;
    } specs[] = {
        {"git", "Git", {QStringLiteral("git")}, {QStringLiteral("--version")}},
        {"gcc", "C compiler", {QStringLiteral("gcc"), QStringLiteral("cc")}, {QStringLiteral("--version")}},
        {"g++", "C++ compiler", {QStringLiteral("g++"), QStringLiteral("c++")}, {QStringLiteral("--version")}},
        {"make", "GNU make", {QStringLiteral("make")}, {QStringLiteral("--version")}},
        {"python3", "Python 3", {QStringLiteral("python3")}, {QStringLiteral("--version")}},
        {"nasm", "NASM assembler", {QStringLiteral("nasm")}, {QStringLiteral("-v")}},
        {"ld", "Linker", {QStringLiteral("ld")}, {QStringLiteral("--version")}},
        {"objcopy", "OBJCOPY", {QStringLiteral("objcopy")}, {QStringLiteral("--version")}},
        {"mingw-gcc", "x86_64 UEFI C compiler", {QStringLiteral("x86_64-w64-mingw32-gcc")}, {QStringLiteral("--version")}},
        {"mingw-ld", "x86_64 UEFI linker", {QStringLiteral("x86_64-w64-mingw32-ld")}, {QStringLiteral("--version")}},
        {"mingw-objcopy", "x86_64 UEFI OBJCOPY", {QStringLiteral("x86_64-w64-mingw32-objcopy")}, {QStringLiteral("--version")}},
        {"qemu", "QEMU x86_64", {QStringLiteral("qemu-system-x86_64")}, {QStringLiteral("--version")}},
        {"qemu-img", "QEMU disk image utility", {QStringLiteral("qemu-img")}, {QStringLiteral("--version")}},
        {"socat", "Socket helper (optional)", {QStringLiteral("socat")}, {QStringLiteral("-V")}},
    };
    QVector<LabToolInfo> out;
    for (const auto &spec : specs) {
        LabToolInfo info;
        info.id = QString::fromLatin1(spec.id);
        info.name = QString::fromLatin1(spec.name);
        for (const QString &name : spec.names) {
            const QString found = QStandardPaths::findExecutable(name);
            if (!found.isEmpty()) {
                info.path = QFileInfo(found).canonicalFilePath();
                break;
            }
        }
        if (!info.path.isEmpty() && QFileInfo(info.path).isExecutable()) {
            info.available = true;
            info.version = toolVersion(info.path, spec.versionArgs, token);
            info.provenance = QStringLiteral("local executable discovered on PATH (no download/install)");
        } else {
            info.path.clear();
            info.error = trLab("Not available");
        }
        out.append(info);
    }
    LabToolInfo iasl;
    iasl.id = QStringLiteral("iasl");
    iasl.name = QStringLiteral("ACPICA iasl");
    const IaslInfo discovered = discoverIasl(iaslExplicit);
    iasl.available = discovered.valid;
    iasl.path = discovered.path;
    iasl.version = discovered.version;
    iasl.provenance = discovered.provenance;
    iasl.error = discovered.valid ? QString() : trLab("Not available");
    out.append(iasl);
    return out;
}

} // namespace

QJsonObject LabQemuCapabilities::toJson() const
{
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.qemu-capabilities.v1")},
        {QStringLiteral("found"), found},
        {QStringLiteral("executable"), executable},
        {QStringLiteral("version"), version},
        {QStringLiteral("accelerators"), QJsonArray::fromStringList(accelerators)},
        {QStringLiteral("machines"), QJsonArray::fromStringList(machines.mid(0, 512))},
        {QStringLiteral("cpus"), QJsonArray::fromStringList(cpus.mid(0, 512))},
        {QStringLiteral("devices"), QJsonArray::fromStringList(devices.mid(0, 1024))},
        {QStringLiteral("qmpSupported"), qmpSupported},
        {QStringLiteral("sandboxSupported"), sandboxSupported},
        {QStringLiteral("sandboxArgument"), sandboxArgument},
        {QStringLiteral("kvmDevicePresent"), kvmDevicePresent},
        {QStringLiteral("softwareEmulationAvailable"), softwareEmulationAvailable},
        {QStringLiteral("error"), error},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(warnings)},
    };
}

LabQemuCapabilities discoverLabQemu(const QString &explicitPath, const CancellationToken &token, int timeoutMs)
{
    LabQemuCapabilities cap;
    QString path = explicitPath.trimmed();
    if (path.isEmpty())
        path = QStandardPaths::findExecutable(QStringLiteral("qemu-system-x86_64"));
    if (path.isEmpty()) {
        cap.error = trLab("qemu-system-x86_64 was not found on PATH. Install QEMU separately or pass its path.");
        return cap;
    }
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isExecutable()) {
        cap.error = trLab("QEMU path is missing or not executable: %1").arg(path.left(240));
        return cap;
    }
    cap.executable = fi.canonicalFilePath().isEmpty() ? fi.absoluteFilePath() : fi.canonicalFilePath();
    if (!QFileInfo(cap.executable).isExecutable()) {
        cap.error = trLab("QEMU executable is not accessible: %1").arg(cap.executable.left(240));
        return cap;
    }
    const auto run = [&](const QStringList &args) {
        return runChildProcess(cap.executable, args, QString(), {}, token, timeoutMs);
    };
    const ChildProcessResult ver = run({QStringLiteral("--version")});
    if (!ver.started || !ver.normalExit || ver.exitCode != 0) {
        cap.error = trLab("Cannot execute QEMU --version: %1").arg(firstLine(ver.error.isEmpty() ? ver.stderrBytes : ver.error.toUtf8()));
        return cap;
    }
    const QString first = firstLine(ver.stdoutBytes);
    const QRegularExpression verRe(QStringLiteral("QEMU emulator version\\s+([^\\s]+)"));
    const QRegularExpressionMatch vm = verRe.match(first);
    cap.version = vm.hasMatch() ? vm.captured(1) : first.left(120);
    if (cap.version.isEmpty()) {
        cap.error = trLab("QEMU version output was empty or unrecognized.");
        return cap;
    }
    cap.found = true;

    const ChildProcessResult accel = run({QStringLiteral("-accel"), QStringLiteral("help")});
    if (accel.normalExit && accel.exitCode == 0) {
        for (const QString &line : QString::fromUtf8(accel.stdoutBytes).split(QLatin1Char('\n'))) {
            const QString t = line.trimmed();
            if (t == QStringLiteral("tcg") || t == QStringLiteral("kvm") || t == QStringLiteral("mshv") || t == QStringLiteral("hvf") || t == QStringLiteral("whpx") || t == QStringLiteral("xen") || t == QStringLiteral("tcg,thread=single"))
                cap.accelerators.append(t);
        }
    }
    cap.softwareEmulationAvailable = cap.accelerators.contains(QStringLiteral("tcg"));
    if (!cap.softwareEmulationAvailable)
        cap.warnings.append(trLab("QEMU did not advertise the tcg software-emulation accelerator; only explicit accelerator profiles will be attempted."));
    cap.kvmDevicePresent = QFileInfo::exists(QStringLiteral("/dev/kvm"));
    if (!cap.kvmDevicePresent && cap.accelerators.contains(QStringLiteral("kvm")))
        cap.warnings.append(trLab("QEMU supports kvm but /dev/kvm is not accessible; laboratory defaults use software emulation (tcg)."));

    const ChildProcessResult machines = run({QStringLiteral("-machine"), QStringLiteral("help")});
    if (machines.normalExit && machines.exitCode == 0) {
        for (const QString &line : QString::fromUtf8(machines.stdoutBytes).split(QLatin1Char('\n'))) {
            const QString t = line.trimmed();
            if (t.isEmpty() || t.startsWith(QStringLiteral("Supported machines")))
                continue;
            const QString name = t.section(QRegularExpression(QStringLiteral("\\s+")), 0, 0);
            if (labPlainToken(name, 64) && !cap.machines.contains(name))
                cap.machines.append(name);
        }
    }
    const ChildProcessResult cpus = run({QStringLiteral("-cpu"), QStringLiteral("help")});
    if (cpus.normalExit && cpus.exitCode == 0) {
        for (const QString &line : QString::fromUtf8(cpus.stdoutBytes).split(QLatin1Char('\n'))) {
            const QString t = line.trimmed();
            if (t.isEmpty() || t.startsWith(QStringLiteral("Available CPUs")))
                continue;
            const QStringList tokens = t.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
            if (tokens.isEmpty())
                continue;
            // QEMU 8.x prints an architecture column ("x86 qemu64 ..."); newer versions list the model directly.
            QString name = tokens.first();
            if ((name == QStringLiteral("x86") || name == QStringLiteral("x86_64")) && tokens.size() >= 2)
                name = tokens.at(1);
            if (labPlainToken(name, 64) && !cap.cpus.contains(name))
                cap.cpus.append(name);
        }
    }
    const ChildProcessResult devices = run({QStringLiteral("-device"), QStringLiteral("help")});
    if (devices.normalExit && devices.exitCode == 0) {
        static const QRegularExpression devRe(QStringLiteral("^name \"([A-Za-z0-9_.-]+)\""));
        for (const QString &line : QString::fromUtf8(devices.stdoutBytes).split(QLatin1Char('\n'))) {
            const QRegularExpressionMatch m = devRe.match(line.trimmed());
            if (m.hasMatch())
                cap.devices.append(m.captured(1));
        }
    }
    const ChildProcessResult help = run({QStringLiteral("-help")});
    const QString helpText = QString::fromUtf8(help.stdoutBytes) + QString::fromUtf8(help.stderrBytes);
    cap.qmpSupported = helpText.contains(QStringLiteral("-qmp ")) || helpText.contains(QStringLiteral("-qmp dev"));
    if (!cap.qmpSupported)
        cap.warnings.append(trLab("QEMU help output did not advertise -qmp; QMP experiments will fail validation."));

    for (const QString &arg : {QStringLiteral("on,obsolete=deny,spawn=deny,resourcecontrol=deny"), QStringLiteral("on,obsolete=deny")}) {
        const ChildProcessResult s = run({QStringLiteral("-sandbox"), arg, QStringLiteral("-version")});
        if (s.normalExit && s.exitCode == 0) {
            cap.sandboxSupported = true;
            cap.sandboxArgument = arg;
            break;
        }
    }
    if (!cap.sandboxSupported)
        cap.warnings.append(trLab("QEMU seccomp sandbox flags were not accepted; the laboratory still uses isolated arguments and directories but cannot add seccomp restrictions."));
    if (!help.normalExit)
        cap.warnings.append(trLab("QEMU -help output was unavailable; QMP capability detection is incomplete."));
    return cap;
}

QJsonObject labOvmfEntryToJson(const LabOvmfEntry &e)
{
    return QJsonObject{
        {QStringLiteral("path"), e.path},
        {QStringLiteral("role"), e.role},
        {QStringLiteral("sha256"), e.sha256},
        {QStringLiteral("size"), static_cast<double>(e.size)},
        {QStringLiteral("trustClass"), e.trustClass},
        {QStringLiteral("trusted"), e.trusted},
        {QStringLiteral("provenance"), e.provenance},
        {QStringLiteral("formatDetail"), e.formatDetail},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(e.limitations)},
    };
}

QJsonObject LabOvmfCatalog::toJson() const
{
    QJsonArray arr;
    for (const LabOvmfEntry &e : entries)
        arr.append(labOvmfEntryToJson(e));
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.ovmf-catalog.v1")},
        {QStringLiteral("ok"), ok},
        {QStringLiteral("entries"), arr},
        {QStringLiteral("warnings"), QJsonArray::fromStringList(warnings)},
    };
}

bool validateLabOvmfCodeFile(const QString &path, LabOvmfEntry *out, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 16 * 1024 * 1024, bytes, error))
        return false;
    if (!ovmfLooksLikeFirmwareVolume(bytes)) {
        if (error)
            *error = trLab("Artifact '%1' does not have the expected OVMF firmware-volume size/marker structure; it is not accepted as trusted OVMF code.").arg(path.left(240));
        return false;
    }
    try {
        const auto source = FileByteSource::open(path);
        const FormatDetection det = detectFormat(*source);
        if (det.kind != FormatKind::FirmwareVolume && det.kind != FormatKind::RawFirmware) {
            if (error)
                *error = trLab("Artifact '%1' has static format '%2', not a standalone firmware volume; capsules/vendor containers are rejected for laboratory execution.").arg(path.left(200), det.id.left(60));
            return false;
        }
    } catch (const std::exception &ex) {
        if (error)
            *error = trLab("Cannot validate firmware container format: %1").arg(QString::fromUtf8(ex.what()).left(200));
        return false;
    }
    LabOvmfEntry e;
    e.path = QFileInfo(path).absoluteFilePath();
    e.role = QStringLiteral("code");
    e.sha256 = labSha256Bytes(bytes);
    e.size = bytes.size();
    e.formatDetail = QStringLiteral("firmware volume with _FVH signature (%1 bytes)").arg(bytes.size());
    if (out)
        *out = e;
    if (error)
        error->clear();
    return true;
}

bool validateLabOvmfVarsFile(const QString &path, LabOvmfEntry *out, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 16 * 1024 * 1024, bytes, error))
        return false;
    if (bytes.size() < 64 * 1024 || bytes.size() > 8 * 1024 * 1024) {
        if (error)
            *error = trLab("Variable-store template '%1' has an unexpected size (%2 bytes).").arg(path.left(240)).arg(bytes.size());
        return false;
    }
    if (!ovmfLooksLikeFirmwareVolume(bytes)) {
        if (error)
            *error = trLab("Variable-store template '%1' does not have a recognized OVMF variable-store structure.").arg(path.left(240));
        return false;
    }
    LabOvmfEntry e;
    e.path = QFileInfo(path).absoluteFilePath();
    e.role = QStringLiteral("vars");
    e.sha256 = labSha256Bytes(bytes);
    e.size = bytes.size();
    e.formatDetail = QStringLiteral("OVMF variable-store template (%1 bytes)").arg(bytes.size());
    if (out)
        *out = e;
    if (error)
        error->clear();
    return true;
}

LabOvmfCatalog discoverLabOvmf(const QString &extraDirectory, const QString &explicitCode, const QString &explicitVars,
                               bool trustExplicitUserFirmware, const QString &trustReason, const CancellationToken &token)
{
    LabOvmfCatalog cat;
    const QString pkgVersion = systemPackageVersion(QStringLiteral("ovmf"));
    QStringList seen;
    const auto addFile = [&](const QString &path, bool trustedSystem, bool explicitUser, const QString &reason) {
        if (path.isEmpty() || token.cancelled())
            return;
        const QFileInfo fi(path);
        if (!fi.exists() || !fi.isFile())
            return;
        const QString abs = fi.absoluteFilePath();
        if (seen.contains(abs))
            return;
        seen.append(abs);
        const QString name = fi.fileName().toLower();
        const bool vars = name.contains(QStringLiteral("vars")) || name.contains(QStringLiteral("nvram"));
        LabOvmfEntry e;
        QString err;
        const bool valid = vars ? validateLabOvmfVarsFile(abs, &e, &err) : validateLabOvmfCodeFile(abs, &e, &err);
        if (!valid) {
            e.path = abs;
            e.role = vars ? QStringLiteral("vars") : QStringLiteral("code");
            e.trustClass = QStringLiteral("unverified");
            e.trusted = false;
            e.limitations.append(err);
            cat.entries.append(e);
            cat.warnings.append(err);
            return;
        }
        const bool systemPath = isSystemOvmfPath(fi.canonicalFilePath());
        if (systemPath && trustedSystem) {
            e.trustClass = QStringLiteral("trusted_system_ovmf");
            e.trusted = true;
            e.provenance = pkgVersion.isEmpty()
                               ? QStringLiteral("system-installed OVMF under standard vendor-independent distro path")
                               : QStringLiteral("system-installed OVMF package ovmf %1").arg(pkgVersion);
        } else if (explicitUser && trustExplicitUserFirmware) {
            e.trustClass = QStringLiteral("trusted_user_supplied");
            e.trusted = true;
            e.provenance = QStringLiteral("explicitly user-trusted OVMF artifact; reason: %1").arg(labClip(reason.isEmpty() ? QStringLiteral("unspecified explicit trust") : reason, 240));
            e.limitations.append(trLab("User-supplied OVMF trust is explicit metadata, not cryptographic provenance verification."));
        } else {
            e.trustClass = QStringLiteral("unverified");
            e.trusted = false;
            e.provenance = QStringLiteral("discovered artifact; trust not established");
            e.limitations.append(trLab("Unverified OVMF artifact cannot be executed unless explicitly trusted or built by the registered laboratory workflow."));
        }
        cat.entries.append(e);
    };
    for (const QString &path : {QStringLiteral("/usr/share/OVMF/OVMF_CODE_4M.fd"), QStringLiteral("/usr/share/OVMF/OVMF_VARS_4M.fd"),
                                QStringLiteral("/usr/share/ovmf/OVMF.fd"), QStringLiteral("/usr/share/qemu/OVMF.fd"),
                                QStringLiteral("/usr/share/OVMF/OVMF_CODE.fd"), QStringLiteral("/usr/share/OVMF/OVMF_VARS.fd")})
        addFile(path, true, false, {});
    if (!extraDirectory.isEmpty()) {
        QDir dir(extraDirectory);
        if (dir.exists()) {
            for (const QString &name : dir.entryList({QStringLiteral("OVMF*.fd"), QStringLiteral("*ovmf*.fd"), QStringLiteral("*.vars")}, QDir::Files | QDir::Readable, QDir::Name))
                addFile(dir.absoluteFilePath(name), false, false, {});
        }
    }
    if (!explicitCode.isEmpty())
        addFile(explicitCode, false, true, trustReason);
    if (!explicitVars.isEmpty())
        addFile(explicitVars, false, true, trustReason);
    cat.ok = true;
    bool haveTrustedCode = false;
    bool haveTrustedVars = false;
    for (const LabOvmfEntry &e : cat.entries) {
        if (e.trusted && e.role == QStringLiteral("code"))
            haveTrustedCode = true;
        if (e.trusted && e.role == QStringLiteral("vars"))
            haveTrustedVars = true;
    }
    if (!haveTrustedCode)
        cat.warnings.append(trLab("No trusted OVMF code image was discovered; register or pass an explicitly trusted OVMF artifact."));
    if (!haveTrustedVars)
        cat.warnings.append(trLab("No trusted OVMF variable-store template was discovered; runtime experiments need an unmodified template copy."));
    return cat;
}

QJsonObject labEdk2SourceToJson(const LabEdk2SourceInfo &s)
{
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.edk2-source.v1")},
        {QStringLiteral("valid"), s.valid},
        {QStringLiteral("path"), s.path},
        {QStringLiteral("repository"), s.repository},
        {QStringLiteral("commit"), s.commit},
        {QStringLiteral("submoduleState"), s.submoduleState},
        {QStringLiteral("dirty"), s.dirty},
        {QStringLiteral("sourceTreeState"), s.sourceTreeState},
        {QStringLiteral("packages"), QJsonArray::fromStringList(s.packages)},
        {QStringLiteral("error"), s.error},
        {QStringLiteral("registeredAt"), s.registeredAt},
    };
}

LabEdk2SourceInfo inspectLabEdk2Source(const QString &path, const CancellationToken &token)
{
    LabEdk2SourceInfo out;
    if (path.isEmpty()) {
        out.error = trLab("EDK II source path is empty.");
        return out;
    }
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isDir()) {
        out.error = trLab("EDK II source path is not an existing directory: %1").arg(path.left(240));
        return out;
    }
    out.path = fi.canonicalFilePath();
    for (const QString &required : {QStringLiteral("MdePkg"), QStringLiteral("OvmfPkg"), QStringLiteral("BaseTools"), QStringLiteral("edksetup.sh")}) {
        if (!QFileInfo::exists(out.path + QLatin1Char('/') + required)) {
            out.error = trLab("EDK II source tree is missing required entry '%1'.").arg(required);
            return out;
        }
    }
    const struct {
        const char *key;
        const char *dir;
    } packageDirs[] = {{"MdePkg", "MdePkg"}, {"MdeModulePkg", "MdeModulePkg"}, {"OvmfPkg", "OvmfPkg"}, {"NetworkPkg", "NetworkPkg"}, {"CryptoPkg", "CryptoPkg"}, {"SecurityPkg", "SecurityPkg"}, {"ShellPkg", "ShellPkg"}, {"BaseTools", "BaseTools"}};
    for (const auto &p : packageDirs) {
        if (QFileInfo::exists(out.path + QLatin1Char('/') + QString::fromLatin1(p.dir)))
            out.packages.append(QString::fromLatin1(p.key));
    }
    const auto git = [&](const QStringList &args, int timeoutMs = 8000) {
        return runChildProcess(QStringLiteral("git"), QStringList{QStringLiteral("-C"), out.path} + args, QString(), {}, token, timeoutMs);
    };
    const ChildProcessResult rev = git({QStringLiteral("rev-parse"), QStringLiteral("HEAD")});
    if (rev.started && rev.normalExit && rev.exitCode == 0) {
        out.commit = firstLine(rev.stdoutBytes);
        out.sourceTreeState = QStringLiteral("git_clean");
        const ChildProcessResult remote = git({QStringLiteral("config"), QStringLiteral("--get"), QStringLiteral("remote.origin.url")});
        if (remote.normalExit && remote.exitCode == 0)
            out.repository = firstLine(remote.stdoutBytes);
        const ChildProcessResult status = git({QStringLiteral("status"), QStringLiteral("--porcelain")}, 10000);
        out.dirty = status.normalExit && status.exitCode == 0 && !status.stdoutBytes.trimmed().isEmpty();
        if (out.dirty)
            out.sourceTreeState = QStringLiteral("git_dirty");
        const ChildProcessResult sub = git({QStringLiteral("submodule"), QStringLiteral("status"), QStringLiteral("--recursive")}, 12000);
        if (sub.normalExit && sub.exitCode == 0)
            out.submoduleState = sub.stdoutBytes.isEmpty() ? QStringLiteral("none") : QStringLiteral("entries_present");
        else
            out.submoduleState = QStringLiteral("unavailable");
    } else {
        out.sourceTreeState = QStringLiteral("non_git_tree");
        out.repository = QStringLiteral("unregistered non-git source tree");
        out.commit = QStringLiteral("unknown");
        out.submoduleState = QStringLiteral("not_applicable");
    }
    out.valid = true;
    out.error.clear();
    return out;
}

QJsonObject labToolToJson(const LabToolInfo &t)
{
    return QJsonObject{
        {QStringLiteral("id"), t.id},
        {QStringLiteral("name"), t.name},
        {QStringLiteral("path"), t.path},
        {QStringLiteral("version"), t.version},
        {QStringLiteral("available"), t.available},
        {QStringLiteral("provenance"), t.provenance},
        {QStringLiteral("error"), t.error},
    };
}

LabToolchainInfo discoverLabToolchain(const QString &edk2SourcePath, const QString &iaslPath, const CancellationToken &token)
{
    LabToolchainInfo info;
    info.tools = buildToolList(iaslPath, token);
    if (!edk2SourcePath.isEmpty()) {
        info.edk2SourcePath = QFileInfo(edk2SourcePath).absoluteFilePath();
        info.edk2Source = inspectLabEdk2Source(edk2SourcePath, token);
    }
    for (const LabToolInfo &t : info.tools) {
        if (t.id == QStringLiteral("mingw-gcc") || t.id == QStringLiteral("mingw-ld"))
            info.mingwAppToolchainAvailable = info.mingwAppToolchainAvailable || t.available;
    }
    info.mingwAppToolchainAvailable = true;
    for (const LabToolInfo &t : info.tools) {
        if ((t.id == QStringLiteral("mingw-gcc") || t.id == QStringLiteral("mingw-ld")) && !t.available)
            info.mingwAppToolchainAvailable = false;
    }
    bool core = true;
    for (const LabToolInfo &t : info.tools) {
        if ((t.id == QStringLiteral("make") || t.id == QStringLiteral("python3") || t.id == QStringLiteral("nasm") || t.id == QStringLiteral("gcc") || t.id == QStringLiteral("g++") || t.id == QStringLiteral("iasl")) && !t.available)
            core = false;
    }
    info.edk2BuildToolchainAvailable = core && info.edk2Source.valid;
    return info;
}

QJsonObject LabToolchainInfo::toJson() const
{
    QJsonArray arr;
    for (const LabToolInfo &t : tools)
        arr.append(labToolToJson(t));
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.toolchain.v1")},
        {QStringLiteral("tools"), arr},
        {QStringLiteral("mingwAppToolchainAvailable"), mingwAppToolchainAvailable},
        {QStringLiteral("edk2BuildToolchainAvailable"), edk2BuildToolchainAvailable},
        {QStringLiteral("edk2Source"), edk2Source.valid ? labEdk2SourceToJson(edk2Source) : QJsonObject{}},
    };
}

bool registerLabEdk2Source(const QString &workspaceDir, const QString &sourcePath, const QString &repository,
                           const QString &commit, LabEdk2SourceInfo *out, QString *error)
{
    if (!labPlainToken(labSafeName(QStringLiteral("check"))) || workspaceDir.isEmpty()) {
        if (error)
            *error = trLab("Laboratory workspace directory is required.");
        return false;
    }
    const QFileInfo wfi(workspaceDir);
    if (wfi.exists() && wfi.isSymLink()) {
        if (error)
            *error = trLab("Laboratory workspace must not be a symbolic link: %1").arg(workspaceDir.left(240));
        return false;
    }
    if (!QDir().mkpath(workspaceDir)) {
        if (error)
            *error = trLab("Cannot create laboratory workspace: %1").arg(workspaceDir.left(240));
        return false;
    }
    LabEdk2SourceInfo info = inspectLabEdk2Source(sourcePath);
    if (!info.valid) {
        if (error)
            *error = info.error;
        return false;
    }
    if (!repository.isEmpty())
        info.repository = labClip(repository, 500);
    if (!commit.isEmpty())
        info.commit = labClip(commit, 120);
    if (info.commit.isEmpty() || info.commit == QStringLiteral("unknown")) {
        if (error)
            *error = trLab("Registered EDK II source must record a concrete source commit or revision.");
        return false;
    }
    info.registeredAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    const QString dir = workspaceDir + QStringLiteral("/sources");
    if (!QDir().mkpath(dir)) {
        if (error)
            *error = trLab("Cannot create laboratory source registry directory.");
        return false;
    }
    const QString file = dir + QLatin1Char('/') + labSha256Bytes((info.path + info.commit).toUtf8()).left(24) + QStringLiteral(".json");
    const QByteArray bytes = QJsonDocument(labEdk2SourceToJson(info)).toJson(QJsonDocument::Indented);
    if (!labWriteFileAtomic(file, bytes, true, false, error))
        return false;
    if (out)
        *out = info;
    return true;
}

QVector<LabEdk2SourceInfo> listLabEdk2Sources(const QString &workspaceDir, QString *error)
{
    QVector<LabEdk2SourceInfo> out;
    const QString dir = workspaceDir + QStringLiteral("/sources");
    QDir d(dir);
    if (!d.exists()) {
        if (error)
            error->clear();
        return out;
    }
    const QStringList files = d.entryList({QStringLiteral("*.json")}, QDir::Files | QDir::Readable, QDir::Name);
    for (const QString &name : files.mid(0, 256)) {
        QByteArray bytes;
        if (!labReadRegularFile(d.absoluteFilePath(name), 256 * 1024, bytes))
            continue;
        QJsonObject o;
        if (!labParseJsonObject(bytes, 256 * 1024, o))
            continue;
        LabEdk2SourceInfo info;
        info.valid = o.value(QStringLiteral("valid")).toBool(false);
        info.path = o.value(QStringLiteral("path")).toString();
        info.repository = o.value(QStringLiteral("repository")).toString();
        info.commit = o.value(QStringLiteral("commit")).toString();
        info.submoduleState = o.value(QStringLiteral("submoduleState")).toString();
        info.dirty = o.value(QStringLiteral("dirty")).toBool(false);
        info.sourceTreeState = o.value(QStringLiteral("sourceTreeState")).toString();
        for (const QJsonValue &v : o.value(QStringLiteral("packages")).toArray())
            info.packages.append(v.toString());
        info.registeredAt = o.value(QStringLiteral("registeredAt")).toString();
        out.append(info);
    }
    if (error)
        error->clear();
    return out;
}

} // namespace fs
