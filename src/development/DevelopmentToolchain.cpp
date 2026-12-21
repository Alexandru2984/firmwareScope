#include "development/DevelopmentToolchain.h"

#include "core/ProcessRunner.h"
#include "development/DevelopmentTypes.h"
#include "lab/LabCommon.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QStandardPaths>

#include <algorithm>

namespace fs {
namespace {

QString firstOutputLine(const QByteArray &bytes)
{
    const QString text = QString::fromUtf8(bytes).trimmed();
    return text.section(QLatin1Char('\n'), 0, 0).trimmed().left(240);
}

QString probeVersion(const QString &path, const QStringList &args, const CancellationToken &token)
{
    const ChildProcessResult r = runChildProcess(path, args, QString(), {}, token, 5000);
    if (!r.started)
        return {};
    if (!r.normalExit || r.exitCode != 0) {
        const QString err = firstOutputLine(r.stderrBytes);
        return err.isEmpty() ? firstOutputLine(r.stdoutBytes) : err;
    }
    return firstOutputLine(r.stdoutBytes).isEmpty() ? firstOutputLine(r.stderrBytes) : firstOutputLine(r.stdoutBytes);
}

QStringList versionArgsForId(const QString &id)
{
    if (id == QStringLiteral("nasm") || id == QStringLiteral("iasl"))
        return {QStringLiteral("-v")};
    if (id == QStringLiteral("socat"))
        return {QStringLiteral("-V")};
    return {QStringLiteral("--version")};
}

QString findToolInDirectory(const QString &directory, const QString &name)
{
    const QFileInfo fi(directory + QLatin1Char('/') + name);
    if (!fi.exists() || !fi.isFile() || !fi.isExecutable())
        return {};
    const QString canonical = fi.canonicalFilePath();
    if (!canonical.isEmpty() && !QFileInfo(canonical).isFile())
        return {};
    return canonical.isEmpty() ? fi.absoluteFilePath() : canonical;
}

QJsonArray toolsArray(const QVector<DevelopmentToolProbe> &tools)
{
    QJsonArray arr;
    for (const DevelopmentToolProbe &t : tools) {
        arr.append(QJsonObject{{QStringLiteral("id"), t.id}, {QStringLiteral("name"), t.name}, {QStringLiteral("path"), t.path}, {QStringLiteral("version"), t.version}, {QStringLiteral("sha256"), t.sha256}, {QStringLiteral("size"), static_cast<double>(t.size)}, {QStringLiteral("available"), t.available}, {QStringLiteral("requiredForLocalUefiBuild"), t.requiredForLocalUefiBuild}, {QStringLiteral("requiredForEdk2Build"), t.requiredForEdk2Build}, {QStringLiteral("architectureSupport"), t.architectureSupport}, {QStringLiteral("compatibilityState"), t.compatibilityState}, {QStringLiteral("provenance"), t.provenance}, {QStringLiteral("error"), t.error}});
    }
    return arr;
}

bool safeIdToken(const QString &value)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z][A-Za-z0-9_.-]{0,63}$"));
    return !value.isEmpty() && value.size() <= 64 && re.match(value).hasMatch();
}

} // namespace

QJsonObject DevelopmentEdk2TreeInspection::toJson() const
{
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.edk2-tree.v1")},
                       {QStringLiteral("valid"), valid},
                       {QStringLiteral("path"), path.left(500)},
                       {QStringLiteral("repository"), repository.left(500)},
                       {QStringLiteral("commit"), commit.left(80)},
                       {QStringLiteral("dirty"), dirty},
                       {QStringLiteral("sourceTreeState"), sourceTreeState},
                       {QStringLiteral("packages"), QJsonArray::fromStringList(packages.mid(0, 128))},
                       {QStringLiteral("hasOvmfPkg"), hasOvmfPkg},
                       {QStringLiteral("baseToolsBuilt"), baseToolsBuilt},
                       {QStringLiteral("wrapperPath"), wrapperPath.left(500)},
                       {QStringLiteral("wrapperSha256"), wrapperSha256.left(64)},
                       {QStringLiteral("genFvPath"), genFvPath.left(500)},
                       {QStringLiteral("genFvPresent"), genFvPresent},
                       {QStringLiteral("error"), error.left(600)}};
}

QJsonObject DevelopmentToolchainInspection::toJson() const
{
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.toolchain-inspection.v1")},
                       {QStringLiteral("ok"), ok},
                       {QStringLiteral("error"), error.left(600)},
                       {QStringLiteral("explicitDirectory"), explicitDirectory.left(500)},
                       {QStringLiteral("tools"), toolsArray(tools)},
                       {QStringLiteral("edk2Source"), edk2Source.toJson()},
                       {QStringLiteral("localUefiBuildReady"), localUefiBuildReady},
                       {QStringLiteral("edk2BuildReady"), edk2BuildReady},
                       {QStringLiteral("missingForLocalUefiBuild"), QJsonArray::fromStringList(missingForLocalUefiBuild)},
                       {QStringLiteral("missingForEdk2Build"), QJsonArray::fromStringList(missingForEdk2Build)},
                       {QStringLiteral("compatibilityState"), compatibilityState},
                       {QStringLiteral("warnings"), QJsonArray::fromStringList(warnings)},
                       {QStringLiteral("trustBoundary"), trDev("Only explicitly registered local toolchain paths are trusted for controlled builds. Discovery never installs tools, modifies PATH/Java alternatives or executes project scripts.")}};
}

DevelopmentEdk2TreeInspection inspectDevelopmentEdk2Tree(const QString &path, const CancellationToken &token)
{
    DevelopmentEdk2TreeInspection out;
    out.sourceTreeState = QStringLiteral("invalid");
    if (path.trimmed().isEmpty()) {
        out.error = trDev("EDK II source path is empty.");
        return out;
    }
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isDir() || fi.isSymLink()) {
        out.error = trDev("EDK II source path is missing, not a regular directory or is a symbolic link.");
        return out;
    }
    out.path = fi.canonicalFilePath().isEmpty() ? fi.absoluteFilePath() : fi.canonicalFilePath();
    for (const QString &required : {QStringLiteral("MdePkg"), QStringLiteral("BaseTools"), QStringLiteral("edksetup.sh")}) {
        if (!QFileInfo::exists(out.path + QLatin1Char('/') + required)) {
            out.error = trDev("EDK II source tree is missing required entry '%1'.").arg(required);
            return out;
        }
    }
    const QFileInfoList packageDirs = QDir(out.path).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QFileInfo &p : packageDirs) {
        if (p.isSymLink() || !p.isDir())
            continue;
        if (p.fileName().endsWith(QStringLiteral("Pkg"))) {
            if (out.packages.size() < 128)
                out.packages.append(p.fileName().left(96));
            if (p.fileName() == QStringLiteral("OvmfPkg"))
                out.hasOvmfPkg = true;
        }
    }
    if (QFileInfo::exists(out.path + QStringLiteral("/OvmfPkg")))
        out.hasOvmfPkg = true;
    const QString wrapperRel = QStringLiteral("BaseTools/BinWrappers/PosixLike/build");
    const QFileInfo wfi(out.path + QLatin1Char('/') + wrapperRel);
    if (wfi.exists() && wfi.isFile() && !wfi.isSymLink() && wfi.isExecutable()) {
        out.wrapperPath = wfi.canonicalFilePath().isEmpty() ? wfi.absoluteFilePath() : wfi.canonicalFilePath();
        QString sha;
        if (labSha256File(out.wrapperPath, 64LL * 1024 * 1024, sha, nullptr))
            out.wrapperSha256 = sha;
    }
    const QString genFvRel = QStringLiteral("BaseTools/Source/C/bin/GenFv");
    const QFileInfo gfi(out.path + QLatin1Char('/') + genFvRel);
    if (gfi.exists() && gfi.isFile() && !gfi.isSymLink()) {
        out.genFvPath = gfi.canonicalFilePath().isEmpty() ? gfi.absoluteFilePath() : gfi.canonicalFilePath();
        out.genFvPresent = true;
    }
    out.baseToolsBuilt = !out.wrapperPath.isEmpty() && out.genFvPresent;
    const auto git = [&](const QStringList &args, int timeoutMs = 8000) {
        return runChildProcess(QStringLiteral("git"), QStringList{QStringLiteral("-C"), out.path} + args, QString(), {}, token, timeoutMs);
    };
    const ChildProcessResult rev = git({QStringLiteral("rev-parse"), QStringLiteral("HEAD")});
    if (rev.started && rev.normalExit && rev.exitCode == 0 && !firstOutputLine(rev.stdoutBytes).isEmpty()) {
        out.commit = firstOutputLine(rev.stdoutBytes).left(80);
        out.sourceTreeState = QStringLiteral("git_clean");
        const ChildProcessResult remote = git({QStringLiteral("config"), QStringLiteral("--get"), QStringLiteral("remote.origin.url")});
        if (remote.normalExit && remote.exitCode == 0)
            out.repository = firstOutputLine(remote.stdoutBytes);
        const ChildProcessResult status = git({QStringLiteral("status"), QStringLiteral("--porcelain")}, 10000);
        out.dirty = status.normalExit && status.exitCode == 0 && !status.stdoutBytes.trimmed().isEmpty();
        if (out.dirty)
            out.sourceTreeState = QStringLiteral("git_dirty");
    } else {
        out.sourceTreeState = QStringLiteral("non_git_tree");
        out.repository = QStringLiteral("unregistered non-git source tree");
        out.commit = QStringLiteral("unknown");
    }
    out.valid = true;
    out.error.clear();
    return out;
}

DevelopmentToolchainInspection inspectDevelopmentToolchains(const QString &explicitDirectory, const QString &edk2SourcePath,
                                                            const CancellationToken &token)
{
    DevelopmentToolchainInspection out;
    QString dir;
    if (!explicitDirectory.trimmed().isEmpty()) {
        const QFileInfo di(explicitDirectory);
        if (!di.exists() || !di.isDir() || di.isSymLink()) {
            out.error = trDev("Explicit toolchain directory is missing, not a regular directory or is a symbolic link.");
            out.compatibilityState = QStringLiteral("unavailable");
            return out;
        }
        dir = di.canonicalFilePath().isEmpty() ? di.absoluteFilePath() : di.canonicalFilePath();
        out.explicitDirectory = dir;
    }
    struct Spec {
        const char *id;
        const char *name;
        const char *exe;
        const char *arch;
        bool reqLocal;
        bool reqEdk2;
    };
    const Spec specs[] = {
        {"git", "Git", "git", "host", false, false},
        {"gcc", "C compiler", "gcc", "x86_64 host compiler", false, true},
        {"g++", "C++ compiler", "g++", "x86_64 host compiler", false, true},
        {"make", "GNU make", "make", "host build orchestration", false, true},
        {"python3", "Python 3", "python3", "host build tooling", false, true},
        {"nasm", "NASM assembler", "nasm", "x86/x86_64 assembler", false, true},
        {"iasl", "ACPICA iasl", "iasl", "host ACPI compiler", false, true},
        {"ld", "Linker", "ld", "host linker", false, false},
        {"objcopy", "OBJCOPY", "objcopy", "host object tools", false, false},
        {"mingw-gcc", "x86_64 UEFI C compiler", "x86_64-w64-mingw32-gcc", "X64 PE/COFF freestanding", true, false},
        {"mingw-ld", "x86_64 UEFI linker", "x86_64-w64-mingw32-ld", "X64 PE/COFF freestanding", true, false},
        {"mingw-objcopy", "x86_64 UEFI OBJCOPY", "x86_64-w64-mingw32-objcopy", "X64 PE/COFF", false, false},
        {"qemu", "QEMU x86_64", "qemu-system-x86_64", "x86_64 virtual machine", false, false},
        {"qemu-img", "QEMU disk image utility", "qemu-img", "host", false, false},
    };
    for (const Spec &spec : specs) {
        token.throwIfCancelled();
        DevelopmentToolProbe t;
        t.id = QString::fromLatin1(spec.id);
        t.name = QString::fromLatin1(spec.name);
        t.architectureSupport = QString::fromLatin1(spec.arch);
        t.requiredForLocalUefiBuild = spec.reqLocal;
        t.requiredForEdk2Build = spec.reqEdk2;
        QString found;
        if (!dir.isEmpty()) {
            found = findToolInDirectory(dir, QString::fromLatin1(spec.exe));
            t.provenance = trDev("explicit local directory %1 (no download/install/configuration change)").arg(dir.left(220));
        } else {
            const QString onPath = QStandardPaths::findExecutable(QString::fromLatin1(spec.exe));
            if (!onPath.isEmpty()) {
                const QFileInfo pfi(onPath);
                if (pfi.exists() && pfi.isFile() && pfi.isExecutable())
                    found = pfi.canonicalFilePath().isEmpty() ? pfi.absoluteFilePath() : pfi.canonicalFilePath();
            }
            t.provenance = trDev("PATH discovery (explicitly register paths before controlled builds)");
        }
        if (!found.isEmpty()) {
            t.path = found;
            t.available = true;
            t.version = probeVersion(found, versionArgsForId(t.id), token);
            QString sha;
            qint64 size = 0;
            if (labSha256File(found, 256LL * 1024 * 1024, sha, &size))
                t.sha256 = sha;
            t.size = size;
            t.compatibilityState = QStringLiteral("available");
        } else {
            t.compatibilityState = QStringLiteral("unavailable");
            t.error = trDev("Not available");
        }
        out.tools.append(t);
    }
    if (!edk2SourcePath.trimmed().isEmpty())
        out.edk2Source = inspectDevelopmentEdk2Tree(edk2SourcePath, token);
    auto toolAvailable = [&](const QString &id) {
        for (const DevelopmentToolProbe &t : out.tools) {
            if (t.id == id && t.available)
                return true;
        }
        return false;
    };
    for (const DevelopmentToolProbe &t : out.tools) {
        if (t.requiredForLocalUefiBuild && !t.available)
            out.missingForLocalUefiBuild.append(t.id);
        if (t.requiredForEdk2Build && !t.available)
            out.missingForEdk2Build.append(t.id);
    }
    out.localUefiBuildReady = out.missingForLocalUefiBuild.isEmpty() && toolAvailable(QStringLiteral("mingw-gcc")) && toolAvailable(QStringLiteral("mingw-ld"));
    if (!out.localUefiBuildReady && out.missingForLocalUefiBuild.isEmpty())
        out.missingForLocalUefiBuild.append(QStringLiteral("mingw-gcc/mingw-ld"));
    bool edk2Core = out.missingForEdk2Build.isEmpty();
    if (!out.edk2Source.valid)
        out.missingForEdk2Build.append(QStringLiteral("edk2Source"));
    if (out.edk2Source.valid && !out.edk2Source.baseToolsBuilt)
        out.missingForEdk2Build.append(QStringLiteral("BaseToolsBuilt"));
    if (edk2Core && out.edk2Source.valid && out.edk2Source.baseToolsBuilt)
        out.edk2BuildReady = true;
    if (out.localUefiBuildReady || out.edk2BuildReady)
        out.compatibilityState = QStringLiteral("available");
    else if (std::any_of(out.tools.cbegin(), out.tools.cend(), [](const DevelopmentToolProbe &t) { return t.available; }) || out.edk2Source.valid)
        out.compatibilityState = QStringLiteral("incompatible");
    else
        out.compatibilityState = QStringLiteral("unavailable");
    if (!out.edk2Source.valid && !edk2SourcePath.trimmed().isEmpty())
        out.warnings.append(out.edk2Source.error);
    out.ok = true;
    out.error.clear();
    return out;
}

QJsonObject lookupDevelopmentToolchainJson(const DevelopmentToolchainRecord &record)
{
    const QJsonDocument doc = QJsonDocument::fromJson(record.toolsJson.toUtf8());
    return doc.isObject() ? doc.object() : QJsonObject{};
}

bool registerDevelopmentToolchain(DevelopmentStore &store, const DevelopmentToolchainRegisterOptions &options,
                                  DevelopmentToolchainRecord *out, QString *error, const CancellationToken &token)
{
    if (!store.isOpen() || store.isReadOnly()) {
        if (error)
            *error = trDev("Development store must be open writable to register a toolchain.");
        return false;
    }
    if (!safeIdToken(options.id.trimmed()) || options.name.trimmed().isEmpty() || options.name.size() > 200) {
        if (error)
            *error = trDev("Toolchain registration requires a safe identifier and a name.");
        return false;
    }
    const DevelopmentToolchainInspection inspection = inspectDevelopmentToolchains(options.explicitDirectory, options.edk2SourcePath, token);
    if (!inspection.ok) {
        if (error)
            *error = inspection.error;
        return false;
    }
    const bool anyTool = std::any_of(inspection.tools.cbegin(), inspection.tools.cend(), [](const DevelopmentToolProbe &t) { return t.available; });
    if (!anyTool && !inspection.edk2Source.valid) {
        if (error)
            *error = trDev("No local development tools were found at the configured locations; nothing was registered.");
        return false;
    }
    DevelopmentToolchainRecord rec;
    rec.id = options.id.trimmed();
    rec.name = options.name.trimmed();
    rec.kind = QStringLiteral("trusted_local_development_toolchain");
    rec.sourceRoot = inspection.explicitDirectory.isEmpty() ? inspection.edk2Source.path : inspection.explicitDirectory;
    rec.toolsJson = QString::fromUtf8(QJsonDocument(inspection.toJson()).toJson(QJsonDocument::Compact));
    rec.registeredAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    rec.validatedAt = rec.registeredAt;
    const QJsonObject initialValidation{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.toolchain-validation.v1")},
        {QStringLiteral("status"), inspection.compatibilityState == QStringLiteral("available") ? QStringLiteral("valid") : inspection.compatibilityState},
        {QStringLiteral("backend"), QString()},
        {QStringLiteral("readyLocalUefi"), inspection.localUefiBuildReady},
        {QStringLiteral("readyEdk2"), inspection.edk2BuildReady},
        {QStringLiteral("issues"), QJsonArray::fromStringList(inspection.missingForLocalUefiBuild + inspection.missingForEdk2Build)},
        {QStringLiteral("checkedAt"), rec.validatedAt},
    };
    rec.validationJson = QString::fromUtf8(QJsonDocument(initialValidation).toJson(QJsonDocument::Compact));
    if (!store.upsertToolchain(rec, error))
        return false;
    if (out)
        *out = rec;
    if (error)
        error->clear();
    return true;
}

QJsonObject validateDevelopmentToolchain(const DevelopmentToolchainRecord &record, const QString &backend, QString *error,
                                         const CancellationToken &token)
{
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.toolchain-validation.v1")},
                    {QStringLiteral("status"), QStringLiteral("incompatible")},
                    {QStringLiteral("backend"), backend.left(80)},
                    {QStringLiteral("readyLocalUefi"), false},
                    {QStringLiteral("readyEdk2"), false},
                    {QStringLiteral("backendReady"), false},
                    {QStringLiteral("issues"), QJsonArray{}},
                    {QStringLiteral("modifiedTools"), QJsonArray{}},
                    {QStringLiteral("toolChecks"), QJsonArray{}},
                    {QStringLiteral("checkedAt"), now},
                    {QStringLiteral("limitation"), trDev("Toolchain validation checks recorded local executable path, SHA-256 and version output plus registered EDK II source path state only. It does not prove provenance or absence of host modifications beyond these observations.")}};
    const QJsonObject tools = lookupDevelopmentToolchainJson(record);
    if (tools.isEmpty() || !tools.value(QStringLiteral("tools")).isArray()) {
        if (error)
            *error = trDev("Toolchain registration does not contain a valid inspection record.");
        out.insert(QStringLiteral("status"), QStringLiteral("unavailable"));
        return out;
    }
    QJsonArray issues;
    QJsonArray modified;
    QJsonArray checks;
    bool anyModified = false;
    const bool wantLocal = backend.isEmpty() || backend == QStringLiteral("trusted_local_freestanding_uefi");
    const bool wantEdk2 = backend.isEmpty() || backend == QStringLiteral("registered_edk2_tree");
    const QSet<QString> localRequiredIds{QStringLiteral("mingw-gcc"), QStringLiteral("mingw-ld")};
    const QSet<QString> edk2RequiredIds{QStringLiteral("gcc"), QStringLiteral("g++"), QStringLiteral("make"),
                                        QStringLiteral("python3"), QStringLiteral("nasm"), QStringLiteral("iasl")};
    bool readyLocal = wantLocal && tools.value(QStringLiteral("localUefiBuildReady")).toBool(false);
    bool readyEdk2 = wantEdk2 && tools.value(QStringLiteral("edk2BuildReady")).toBool(false);
    QSet<QString> presentIds;
    auto markRequiredFailure = [&](const QString &id) {
        if (wantLocal && localRequiredIds.contains(id))
            readyLocal = false;
        if (wantEdk2 && edk2RequiredIds.contains(id))
            readyEdk2 = false;
    };
    for (const QJsonValue &v : tools.value(QStringLiteral("tools")).toArray()) {
        token.throwIfCancelled();
        const QJsonObject t = v.toObject();
        const QString id = t.value(QStringLiteral("id")).toString();
        presentIds.insert(id);
        const QString path = t.value(QStringLiteral("path")).toString();
        const bool wasAvailable = t.value(QStringLiteral("available")).toBool(false);
        const bool requiredLocal = wantLocal && localRequiredIds.contains(id);
        const bool requiredEdk2 = wantEdk2 && edk2RequiredIds.contains(id);
        const bool required = requiredLocal || requiredEdk2;
        QJsonObject check{{QStringLiteral("id"), id}, {QStringLiteral("required"), required}, {QStringLiteral("path"), path.left(400)}, {QStringLiteral("state"), QStringLiteral("available")}, {QStringLiteral("version"), t.value(QStringLiteral("version")).toString()}};
        if (!wasAvailable || path.isEmpty()) {
            check.insert(QStringLiteral("state"), QStringLiteral("unavailable"));
            if (required) {
                issues.append(trDev("Required tool '%1' was unavailable at registration.").arg(id));
                markRequiredFailure(id);
            }
            checks.append(check);
            continue;
        }
        const QFileInfo fi(path);
        if (!fi.exists() || !fi.isFile() || fi.isSymLink() || !fi.isExecutable()) {
            check.insert(QStringLiteral("state"), QStringLiteral("unavailable"));
            if (required) {
                issues.append(trDev("Required tool '%1' is missing at '%2'.").arg(id, path.left(200)));
                markRequiredFailure(id);
            }
            checks.append(check);
            continue;
        }
        QString sha;
        qint64 size = 0;
        if (!labSha256File(path, 256LL * 1024 * 1024, sha, &size)) {
            check.insert(QStringLiteral("state"), QStringLiteral("unavailable"));
            if (required) {
                issues.append(trDev("Required tool '%1' cannot be hashed.").arg(id));
                markRequiredFailure(id);
            }
            checks.append(check);
            continue;
        }
        const QString storedSha = t.value(QStringLiteral("sha256")).toString();
        if (!storedSha.isEmpty() && storedSha.compare(sha, Qt::CaseInsensitive) != 0) {
            check.insert(QStringLiteral("state"), QStringLiteral("modified"));
            check.insert(QStringLiteral("currentSha256"), sha);
            modified.append(id);
            anyModified = true;
            if (required)
                issues.append(trDev("Required tool '%1' executable SHA-256 changed since registration.").arg(id));
        }
        const QString currentVersion = probeVersion(path, versionArgsForId(id), token);
        check.insert(QStringLiteral("currentVersion"), currentVersion.left(240));
        if (!currentVersion.isEmpty() && !t.value(QStringLiteral("version")).toString().isEmpty() &&
            currentVersion != t.value(QStringLiteral("version")).toString()) {
            if (check.value(QStringLiteral("state")).toString() == QStringLiteral("available"))
                check.insert(QStringLiteral("state"), QStringLiteral("modified"));
            if (!modified.contains(id))
                modified.append(id);
            anyModified = true;
            if (required)
                issues.append(trDev("Required tool '%1' version output changed since registration.").arg(id));
        }
        checks.append(check);
    }
    if (wantLocal) {
        for (const QString &req : localRequiredIds) {
            if (!presentIds.contains(req)) {
                readyLocal = false;
                issues.append(trDev("Required tool '%1' was not present in the registration.").arg(req));
            }
        }
    }
    if (wantEdk2) {
        for (const QString &req : edk2RequiredIds) {
            if (!presentIds.contains(req)) {
                readyEdk2 = false;
                issues.append(trDev("Required tool '%1' was not present in the registration.").arg(req));
            }
        }
        const QJsonObject storedSource = tools.value(QStringLiteral("edk2Source")).toObject();
        const QString sourcePath = storedSource.value(QStringLiteral("path")).toString();
        if (!storedSource.value(QStringLiteral("valid")).toBool(false) || sourcePath.isEmpty()) {
            readyEdk2 = false;
            issues.append(trDev("Registered EDK II source tree is missing or invalid."));
        } else {
            const DevelopmentEdk2TreeInspection current = inspectDevelopmentEdk2Tree(sourcePath, token);
            if (!current.valid) {
                readyEdk2 = false;
                issues.append(trDev("Registered EDK II source tree is no longer valid: %1").arg(current.error.left(200)));
            } else if (current.commit != storedSource.value(QStringLiteral("commit")).toString() ||
                       current.sourceTreeState != storedSource.value(QStringLiteral("sourceTreeState")).toString() ||
                       current.wrapperSha256 != storedSource.value(QStringLiteral("wrapperSha256")).toString()) {
                readyEdk2 = false;
                anyModified = true;
                if (!modified.contains(QStringLiteral("edk2Source")))
                    modified.append(QStringLiteral("edk2Source"));
                issues.append(trDev("Registered EDK II source commit/state or BaseTools wrapper changed since registration."));
            } else if (!current.baseToolsBuilt || current.wrapperPath.isEmpty()) {
                readyEdk2 = false;
                issues.append(trDev("Registered EDK II BaseTools are not built or wrapper is unavailable."));
            }
        }
    }
    if (anyModified) {
        readyLocal = false;
        readyEdk2 = false;
    }
    const bool backendReady = backend == QStringLiteral("trusted_local_freestanding_uefi")
                                  ? readyLocal
                                  : (backend == QStringLiteral("registered_edk2_tree") ? readyEdk2 : (readyLocal || readyEdk2));
    QString status;
    if (anyModified)
        status = QStringLiteral("modified");
    else if (!backendReady)
        status = tools.value(QStringLiteral("tools")).toArray().isEmpty() ? QStringLiteral("unavailable") : QStringLiteral("incompatible");
    else
        status = QStringLiteral("valid");
    out.insert(QStringLiteral("status"), status);
    out.insert(QStringLiteral("readyLocalUefi"), readyLocal);
    out.insert(QStringLiteral("readyEdk2"), readyEdk2);
    out.insert(QStringLiteral("backendReady"), backendReady);
    out.insert(QStringLiteral("issues"), issues);
    out.insert(QStringLiteral("modifiedTools"), modified);
    out.insert(QStringLiteral("toolChecks"), checks);
    if (error)
        error->clear();
    return out;
}

bool validateAndRefreshDevelopmentToolchain(DevelopmentStore &store, const QString &id, const QString &backend,
                                            QJsonObject *validationOut, QString *error, const CancellationToken &token)
{
    DevelopmentToolchainRecord rec;
    if (!store.toolchain(id, rec, error))
        return false;
    const QJsonObject validation = validateDevelopmentToolchain(rec, backend, error, token);
    if (validationOut)
        *validationOut = validation;
    if (!store.isReadOnly()) {
        rec.validationJson = QString::fromUtf8(QJsonDocument(validation).toJson(QJsonDocument::Compact));
        rec.validatedAt = validation.value(QStringLiteral("checkedAt")).toString();
        QString updateErr;
        store.upsertToolchain(rec, &updateErr);
    }
    if (error)
        error->clear();
    return true;
}

} // namespace fs
