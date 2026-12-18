#include "tools/ToolManager.h"

#include "core/Hash.h"
#include "ghidra/Ghidra.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>

#include <algorithm>

namespace fs {
namespace {

QString trTool(const char *text)
{
    return QCoreApplication::translate("ToolManager", text);
}

bool isSafeRelativePath(const QString &path)
{
    if (path.isEmpty() || path.size() > 512 || path.startsWith(QLatin1Char('/')) || path.contains(QLatin1Char('\\')))
        return false;
    const QStringList parts = path.split(QLatin1Char('/'));
    if (parts.isEmpty())
        return false;
    for (const QString &part : parts) {
        if (part.isEmpty() || part == QStringLiteral(".") || part == QStringLiteral(".."))
            return false;
    }
    return true;
}

bool readBoundedRegularFile(const QString &path, qint64 maxBytes, QByteArray &out, QString *error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trTool("Managed tool path is missing, not a regular file or is a symlink: %1").arg(path);
        return false;
    }
    if (fi.size() < 0 || fi.size() > maxBytes) {
        if (error)
            *error = trTool("Managed tool metadata exceeds the %1-byte bound: %2").arg(maxBytes).arg(path);
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = f.errorString();
        return false;
    }
    out = f.read(maxBytes + 1);
    if (out.size() > maxBytes) {
        if (error)
            *error = trTool("Managed tool metadata exceeded the %1-byte bound while reading.").arg(maxBytes);
        return false;
    }
    return true;
}

QJsonObject recordToJson(const ManagedToolRecord &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("id"), r.id);
    o.insert(QStringLiteral("name"), r.name);
    o.insert(QStringLiteral("relativePath"), r.relativePath);
    o.insert(QStringLiteral("version"), r.version);
    o.insert(QStringLiteral("status"), r.status);
    o.insert(QStringLiteral("statusDetail"), r.statusDetail);
    o.insert(QStringLiteral("provenance"), r.provenance);
    o.insert(QStringLiteral("source"), r.source);
    o.insert(QStringLiteral("archiveSha256"), r.archiveSha256);
    o.insert(QStringLiteral("manifestSha256"), r.manifestSha256);
    o.insert(QStringLiteral("installedAt"), r.installedAt);
    o.insert(QStringLiteral("recordedFiles"), QJsonArray::fromStringList(r.recordedFiles));
    return o;
}

bool loadRegistry(const QString &registryPath, QVector<ManagedToolRecord> &records, QString *error)
{
    records.clear();
    const QFileInfo fi(registryPath);
    if (!fi.exists() && !fi.isSymLink())
        return true;
    if (fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trTool("Managed tool registry is a symlink or not a regular file: %1").arg(registryPath);
        return false;
    }
    QByteArray bytes;
    QString readErr;
    if (!readBoundedRegularFile(registryPath, 1024 * 1024, bytes, &readErr)) {
        if (error)
            *error = readErr;
        return false;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = trTool("Managed tool registry is not valid JSON: %1").arg(pe.errorString());
        return false;
    }
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.tool-registry.v1")) {
        if (error)
            *error = trTool("Unsupported managed tool registry schema.");
        return false;
    }
    const QJsonArray entries = root.value(QStringLiteral("entries")).toArray();
    int count = 0;
    for (const QJsonValue &v : entries) {
        if (++count > 64)
            break;
        const QJsonObject e = v.toObject();
        ManagedToolRecord r;
        r.id = e.value(QStringLiteral("id")).toString().left(64);
        r.name = e.value(QStringLiteral("name")).toString().left(128);
        r.relativePath = e.value(QStringLiteral("relativePath")).toString().left(256);
        if (!isSafeRelativePath(r.relativePath) || r.id.isEmpty())
            continue;
        r.version = e.value(QStringLiteral("version")).toString().left(128);
        r.status = QStringLiteral("missing");
        r.statusDetail = e.value(QStringLiteral("statusDetail")).toString().left(512);
        r.provenance = e.value(QStringLiteral("provenance")).toString().left(512);
        r.source = e.value(QStringLiteral("source")).toString().left(256);
        r.archiveSha256 = e.value(QStringLiteral("archiveSha256")).toString().left(64);
        r.manifestSha256 = e.value(QStringLiteral("manifestSha256")).toString().left(64);
        r.installedAt = e.value(QStringLiteral("installedAt")).toString().left(64);
        for (const QJsonValue &f : e.value(QStringLiteral("recordedFiles")).toArray())
            r.recordedFiles.append(f.toString().left(512));
        records.push_back(std::move(r));
    }
    return true;
}

bool writeRegistry(const QString &managedRoot, const QString &registryPath, const QVector<ManagedToolRecord> &records,
                   QString *error)
{
    const QFileInfo rootInfo(managedRoot);
    if (!rootInfo.exists() || rootInfo.isSymLink() || !rootInfo.isDir()) {
        if (error)
            *error = trTool("Managed tools root is not a safe application-owned directory: %1").arg(managedRoot);
        return false;
    }
    QJsonArray entries;
    for (const ManagedToolRecord &r : records) {
        if (r.status == QStringLiteral("unmanaged"))
            continue;
        entries.append(recordToJson(r));
    }
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.tool-registry.v1"));
    root.insert(QStringLiteral("managedRoot"), managedRoot);
    root.insert(QStringLiteral("entries"), entries);
    const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    const QFileInfo existing(registryPath);
    if (existing.exists() && !existing.isSymLink() && existing.isFile() && existing.size() <= 1024 * 1024) {
        QFile old(registryPath);
        if (old.open(QIODevice::ReadOnly) && old.readAll() == bytes)
            return true;
    }
    QSaveFile sf(registryPath);
    if (!sf.open(QIODevice::WriteOnly) || sf.write(bytes) != bytes.size() || !sf.commit()) {
        if (error)
            *error = trTool("Cannot write the managed tool registry atomically.");
        return false;
    }
    QFile::setPermissions(registryPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return true;
}

} // namespace

QString defaultManagedToolsRoot()
{
    const QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (appData.trimmed().isEmpty())
        return {};
    return QDir(appData).absoluteFilePath(QStringLiteral("tools"));
}

bool hashManagedToolFile(const QString &root, const QString &relativePath, QString *sha256Out, qint64 *sizeOut,
                         QString *error)
{
    if (sha256Out)
        sha256Out->clear();
    if (sizeOut)
        *sizeOut = 0;
    if (!isSafeRelativePath(relativePath)) {
        if (error)
            *error = trTool("Managed tool recorded file path is unsafe.");
        return false;
    }
    const QFileInfo rootInfo(root);
    if (!rootInfo.exists() || rootInfo.isSymLink() || !rootInfo.isDir()) {
        if (error)
            *error = trTool("Managed tool root is not a safe directory.");
        return false;
    }
    const QString rootCanonical = rootInfo.canonicalFilePath();
    const QString candidate = QDir(root).absoluteFilePath(relativePath);
    const QFileInfo fi(candidate);
    if (!fi.exists()) {
        if (error)
            *error = trTool("Recorded managed tool file is missing: %1").arg(relativePath);
        return false;
    }
    if (fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trTool("Recorded managed tool file is a symlink or not a regular file: %1").arg(relativePath);
        return false;
    }
    const QString canonical = fi.canonicalFilePath();
    if (rootCanonical.isEmpty() || canonical.isEmpty() ||
        !canonical.startsWith(rootCanonical + QLatin1Char('/'))) {
        if (error)
            *error = trTool("Recorded managed tool file escapes its installation root: %1").arg(relativePath);
        return false;
    }
    if (fi.size() < 0 || fi.size() > 16 * 1024 * 1024) {
        if (error)
            *error = trTool("Recorded managed tool file exceeds the 16 MiB verification bound: %1").arg(relativePath);
        return false;
    }
    QFile f(candidate);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = f.errorString();
        return false;
    }
    const QByteArray bytes = f.read(16 * 1024 * 1024 + 1);
    if (bytes.size() > 16 * 1024 * 1024) {
        if (error)
            *error = trTool("Recorded managed tool file exceeded the verification bound while reading.");
        return false;
    }
    if (sha256Out)
        *sha256Out = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
    if (sizeOut)
        *sizeOut = bytes.size();
    return true;
}

ManagedToolScan scanManagedTools(const QString &managedRoot, bool updateRegistry)
{
    ManagedToolScan scan;
    scan.managedRoot = managedRoot.trimmed().isEmpty() ? defaultManagedToolsRoot() : QDir(managedRoot).absolutePath();
    if (scan.managedRoot.isEmpty()) {
        scan.error = trTool("No application data location is available for managed tools.");
        scan.registryOk = false;
        return scan;
    }
    scan.registryPath = QDir(scan.managedRoot).absoluteFilePath(QStringLiteral("registry.json"));
    const QFileInfo rootInfo(scan.managedRoot);
    if (!rootInfo.exists() && !rootInfo.isSymLink()) {
        scan.registryOk = true;
        return scan;
    }
    if (rootInfo.isSymLink() || !rootInfo.isDir()) {
        scan.error = trTool("Managed tools root is a symlink or not a directory: %1").arg(scan.managedRoot);
        scan.registryOk = false;
        return scan;
    }

    QVector<ManagedToolRecord> previous;
    QString registryError;
    if (!loadRegistry(scan.registryPath, previous, &registryError)) {
        scan.registryOk = false;
        scan.error = registryError;
    }

    const QFileInfoList dirs = QDir(scan.managedRoot).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden, QDir::Name);
    int scanned = 0;
    for (const QFileInfo &di : dirs) {
        if (++scanned > 64)
            break;
        if (di.isSymLink() || !di.isDir())
            continue;
        const QString relativeDir = di.fileName();
        if (!isSafeRelativePath(relativeDir))
            continue;
        const QString installPath = di.absoluteFilePath();
        const QString markerPath = QDir(installPath).absoluteFilePath(QStringLiteral(".firmwarescope-tool.json"));
        const QFileInfo markerInfo(markerPath);
        if (!markerInfo.exists() && !markerInfo.isSymLink()) {
            ManagedToolRecord unmanaged;
            unmanaged.id = relativeDir;
            unmanaged.name = relativeDir;
            unmanaged.relativePath = relativeDir;
            unmanaged.installPath = installPath;
            unmanaged.status = QStringLiteral("unmanaged");
            unmanaged.statusDetail = trTool("Directory has no FirmwareScope tool manifest; it is reported as unmanaged and left untouched.");
            scan.tools.push_back(std::move(unmanaged));
            continue;
        }
        ManagedToolRecord r;
        r.relativePath = relativeDir;
        r.installPath = installPath;
        QByteArray markerBytes;
        QString markerErr;
        if (!readBoundedRegularFile(markerPath, 64 * 1024, markerBytes, &markerErr)) {
            r.id = relativeDir;
            r.name = relativeDir;
            r.status = QStringLiteral("modified");
            r.statusDetail = markerErr;
            scan.tools.push_back(std::move(r));
            continue;
        }
        r.manifestSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(markerBytes.constData()),
                                           static_cast<size_t>(markerBytes.size())));
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(markerBytes, &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject() ||
            doc.object().value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.tool-manifest.v1")) {
            r.id = relativeDir;
            r.name = relativeDir;
            r.status = QStringLiteral("modified");
            r.statusDetail = trTool("Managed tool manifest is invalid or uses an unsupported schema.");
            scan.tools.push_back(std::move(r));
            continue;
        }
        const QJsonObject marker = doc.object();
        r.id = marker.value(QStringLiteral("id")).toString().trimmed().left(64);
        r.name = marker.value(QStringLiteral("name")).toString().trimmed().left(128);
        if (r.id.isEmpty())
            r.id = relativeDir;
        if (r.name.isEmpty())
            r.name = r.id;
        r.version = marker.value(QStringLiteral("version")).toString().trimmed().left(128);
        r.provenance = marker.value(QStringLiteral("provenance")).toString().trimmed().left(512);
        r.source = marker.value(QStringLiteral("source")).toString().trimmed().left(256);
        r.archiveSha256 = marker.value(QStringLiteral("archiveSha256")).toString().trimmed().left(64);
        r.installedAt = marker.value(QStringLiteral("installedAt")).toString().trimmed().left(64);
        static const QRegularExpression idRe(QStringLiteral("^[a-z0-9][a-z0-9._-]{0,63}$"));
        if (!idRe.match(r.id).hasMatch()) {
            r.status = QStringLiteral("modified");
            r.statusDetail = trTool("Managed tool manifest identifier is invalid.");
            scan.tools.push_back(std::move(r));
            continue;
        }
        bool filesOk = true;
        QString firstFailure;
        const QJsonArray files = marker.value(QStringLiteral("files")).toArray();
        if (files.isEmpty() || files.size() > 64) {
            filesOk = false;
            firstFailure = trTool("Managed tool manifest has no valid recorded file checksums.");
        }
        int fileCount = 0;
        for (const QJsonValue &fv : files) {
            if (++fileCount > 64)
                break;
            const QJsonObject fo = fv.toObject();
            const QString rel = fo.value(QStringLiteral("path")).toString();
            const QString expected = fo.value(QStringLiteral("sha256")).toString().trimmed().toLower();
            r.recordedFiles.append(rel.left(256));
            if (!filesOk)
                continue;
            if (!isSafeRelativePath(rel) || expected.size() != 64) {
                filesOk = false;
                firstFailure = trTool("Managed tool manifest contains an unsafe or invalid file checksum entry.");
                break;
            }
            QString actual;
            QString hashErr;
            if (!hashManagedToolFile(installPath, rel, &actual, nullptr, &hashErr)) {
                filesOk = false;
                firstFailure = hashErr;
                break;
            }
            if (actual.compare(expected, Qt::CaseInsensitive) != 0) {
                filesOk = false;
                firstFailure = trTool("Recorded managed tool file checksum mismatch: %1").arg(rel);
                break;
            }
        }
        if (!filesOk) {
            r.status = QStringLiteral("modified");
            r.statusDetail = firstFailure;
            scan.tools.push_back(std::move(r));
            continue;
        }
        // Manifest files match. Confirm optional tool compatibility through existing discovery.
        if (r.id == QStringLiteral("ghidra")) {
            const GhidraInstallationInfo install = discoverGhidra(installPath);
            if (!install.valid) {
                r.status = QStringLiteral("incompatible");
                r.statusDetail = install.error.left(512);
            } else if (!r.version.isEmpty() && install.ghidraVersion != r.version) {
                r.status = QStringLiteral("incompatible");
                r.statusDetail = trTool("Manifest version %1 does not match discovered Ghidra version %2.")
                                     .arg(r.version, install.ghidraVersion)
                                     .left(512);
            } else {
                r.version = install.ghidraVersion;
                r.status = QStringLiteral("ok");
                r.statusDetail = trTool("Verified managed Ghidra installation with matching recorded checksums.");
            }
        } else {
            r.status = QStringLiteral("ok");
            r.statusDetail = trTool("Verified recorded checksums for managed tool '%1'.").arg(r.id);
        }
        scan.tools.push_back(std::move(r));
    }

    // Preserve registry entries whose directories disappeared so missing installs stay explicit.
    for (const ManagedToolRecord &prev : previous) {
        const bool present = std::any_of(scan.tools.cbegin(), scan.tools.cend(), [&](const ManagedToolRecord &r) {
            return r.relativePath == prev.relativePath;
        });
        if (present)
            continue;
        ManagedToolRecord missing = prev;
        missing.installPath = QDir(scan.managedRoot).absoluteFilePath(prev.relativePath);
        missing.status = QStringLiteral("missing");
        missing.statusDetail = trTool("Recorded managed tool directory is missing (moved or deleted); it was not recreated.");
        scan.tools.push_back(std::move(missing));
    }

    if (updateRegistry && scan.registryOk) {
        QString writeErr;
        if (!writeRegistry(scan.managedRoot, scan.registryPath, scan.tools, &writeErr)) {
            scan.registryOk = false;
            scan.error = writeErr;
        } else {
            scan.registryWritten = true;
        }
    }
    return scan;
}

QVariantMap managedToolToVariant(const ManagedToolRecord &record)
{
    QVariantMap m;
    m.insert(QStringLiteral("id"), record.id);
    m.insert(QStringLiteral("name"), record.name);
    m.insert(QStringLiteral("relativePath"), record.relativePath);
    m.insert(QStringLiteral("installPath"), record.installPath);
    m.insert(QStringLiteral("version"), record.version);
    m.insert(QStringLiteral("status"), record.status);
    m.insert(QStringLiteral("statusDetail"), record.statusDetail);
    m.insert(QStringLiteral("provenance"), record.provenance);
    m.insert(QStringLiteral("source"), record.source);
    m.insert(QStringLiteral("archiveSha256"), record.archiveSha256);
    m.insert(QStringLiteral("manifestSha256"), record.manifestSha256);
    m.insert(QStringLiteral("installedAt"), record.installedAt);
    m.insert(QStringLiteral("recordedFiles"), record.recordedFiles);
    return m;
}

QVariantList ManagedToolScan::toVariantList() const
{
    QVariantList out;
    for (const ManagedToolRecord &record : tools)
        out.append(managedToolToVariant(record));
    return out;
}

} // namespace fs
