#include "lab/LabEdk2.h"

#include "core/ProcessRunner.h"
#include "lab/LabCommon.h"
#include "lab/LabVirtualMachine.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QProcess>
#include <QStandardPaths>
#include <QUuid>

#include <algorithm>

namespace fs {
namespace {

QString buildNow()
{
    const QString epoch = qEnvironmentVariable("SOURCE_DATE_EPOCH").trimmed();
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.toLongLong(&ok);
        if (ok && secs > 0)
            return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

void putLe16(QByteArray &b, qsizetype off, quint16 v)
{
    b[off] = static_cast<char>(v & 0xff);
    b[off + 1] = static_cast<char>((v >> 8) & 0xff);
}

void putLe32(QByteArray &b, qsizetype off, quint32 v)
{
    b[off] = static_cast<char>(v & 0xff);
    b[off + 1] = static_cast<char>((v >> 8) & 0xff);
    b[off + 2] = static_cast<char>((v >> 16) & 0xff);
    b[off + 3] = static_cast<char>((v >> 24) & 0xff);
}

QByteArray fatShortName(const QString &name, bool &ok)
{
    ok = false;
    const QString upper = name.toUpper();
    QString base = upper;
    QString ext;
    const qsizetype dot = upper.lastIndexOf(QLatin1Char('.'));
    if (dot >= 0) {
        base = upper.left(dot);
        ext = upper.mid(dot + 1);
    }
    if (base.isEmpty() || base.size() > 8 || ext.size() > 3)
        return {};
    for (const QString &part : {base, ext}) {
        for (const QChar c : part) {
            const ushort u = c.unicode();
            const bool allowed = (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '_' || u == '-' || u == '~';
            if (!allowed)
                return {};
        }
    }
    QByteArray out(11, ' ');
    for (qsizetype i = 0; i < base.size(); ++i)
        out[i] = static_cast<char>(base.at(i).unicode());
    for (qsizetype i = 0; i < ext.size(); ++i)
        out[8 + i] = static_cast<char>(ext.at(i).unicode());
    ok = true;
    return out;
}

struct FatFileSpec {
    QString path; // uppercase relative path without leading slash
    QByteArray bytes;
};

struct FatDirectory {
    QString path;
    QString parentPath;
    QString shortName8;
    QString shortExt3;
    quint16 cluster = 0;
    QVector<FatFileSpec> files;
    QStringList childDirs;
};

bool buildFat16(const QVector<FatFileSpec> &inputFiles, QByteArray &out, QString &error)
{
    out.clear();
    if (inputFiles.isEmpty()) {
        error = trLab("FAT ESP image requires at least one file.");
        return false;
    }
    QMap<QString, FatDirectory> dirs;
    FatDirectory root;
    root.path = QString();
    root.parentPath = QString();
    dirs.insert(QString(), root);
    std::function<bool(const QString &, QString &)> ensureDir = [&](const QString &path, QString &err) -> bool {
        if (path.isEmpty())
            return true;
        if (dirs.contains(path))
            return true;
        const qsizetype slash = path.lastIndexOf(QLatin1Char('/'));
        const QString parent = slash < 0 ? QString() : path.left(slash);
        const QString leaf = slash < 0 ? path : path.mid(slash + 1);
        if (!ensureDir(parent, err))
            return false;
        bool ok = false;
        const QByteArray shortName = fatShortName(leaf, ok);
        if (!ok || leaf.contains(QLatin1Char('.'))) {
            err = trLab("FAT directory name '%1' is not a supported 8.3 name.").arg(leaf.left(80));
            return false;
        }
        FatDirectory d;
        d.path = path;
        d.parentPath = parent;
        d.shortName8 = leaf.toUpper();
        dirs.insert(path, d);
        dirs[parent].childDirs.append(path);
        return true;
    };
    for (const FatFileSpec &f : inputFiles) {
        const QString rel = f.path.toUpper();
        const qsizetype slash = rel.lastIndexOf(QLatin1Char('/'));
        const QString dirPath = slash < 0 ? QString() : rel.left(slash);
        const QString fileName = slash < 0 ? rel : rel.mid(slash + 1);
        if (f.bytes.isEmpty() || f.bytes.size() > 32 * 1024 * 1024) {
            error = trLab("FAT file '%1' is empty or exceeds 32 MiB.").arg(rel.left(120));
            return false;
        }
        bool ok = false;
        const QByteArray shortName = fatShortName(fileName, ok);
        if (!ok) {
            error = trLab("FAT file name '%1' is not a supported 8.3 name.").arg(fileName.left(80));
            return false;
        }
        QString err;
        if (!ensureDir(dirPath, err)) {
            error = err;
            return false;
        }
        FatFileSpec spec;
        spec.path = rel;
        spec.bytes = f.bytes;
        dirs[dirPath].files.append(spec);
    }
    constexpr int bytesPerSector = 512;
    constexpr int sectorsPerCluster = 4;
    constexpr int clusterBytes = bytesPerSector * sectorsPerCluster;
    constexpr int rootEntries = 512;
    constexpr int rootSectors = rootEntries * 32 / bytesPerSector;
    constexpr int reservedSectors = 1;
    constexpr int fatCount = 2;
    int clustersNeeded = 0;
    for (auto it = dirs.constBegin(); it != dirs.constEnd(); ++it) {
        if (!it.key().isEmpty())
            clustersNeeded++;
        for (const FatFileSpec &f : it.value().files)
            clustersNeeded += (f.bytes.size() + clusterBytes - 1) / clusterBytes;
    }
    int totalClusters = std::max(4085, clustersNeeded + 8);
    if (totalClusters > 65524) {
        error = trLab("FAT ESP content exceeds FAT16 cluster limits.");
        return false;
    }
    const int fatSectors = static_cast<int>(((static_cast<qint64>(totalClusters) + 2) * 2 + bytesPerSector - 1) / bytesPerSector);
    const int dataStartSector = reservedSectors + fatCount * fatSectors + rootSectors;
    const int totalSectors = dataStartSector + totalClusters * sectorsPerCluster;
    if (totalSectors > 65535) {
        error = trLab("FAT ESP image exceeds 16-bit sector-count representation.");
        return false;
    }
    QByteArray image(static_cast<qsizetype>(totalSectors) * bytesPerSector, '\0');
    // Boot sector / BPB.
    image[0] = static_cast<char>(0xEB);
    image[1] = 0x3C;
    image[2] = 0x90;
    image.replace(3, 8, QByteArrayLiteral("FSLAB   "));
    putLe16(image, 11, bytesPerSector);
    image[13] = sectorsPerCluster;
    putLe16(image, 14, reservedSectors);
    image[16] = fatCount;
    putLe16(image, 17, rootEntries);
    putLe16(image, 19, totalSectors < 65536 ? static_cast<quint16>(totalSectors) : 0);
    image[21] = static_cast<char>(0xF8);
    putLe16(image, 22, static_cast<quint16>(fatSectors));
    putLe16(image, 24, 63);
    putLe16(image, 26, 255);
    putLe32(image, 28, 0);
    putLe32(image, 32, 0);
    image[36] = static_cast<char>(0x80);
    image[38] = 0x29;
    putLe32(image, 39, 0x46534C42); // fixed volume id "FSLB"
    image.replace(43, 11, QByteArrayLiteral("FSLABESP   "));
    image.replace(54, 8, QByteArrayLiteral("FAT16   "));
    image[510] = 0x55;
    image[511] = static_cast<char>(0xAA);

    QByteArray fat(static_cast<qsizetype>(fatSectors) * bytesPerSector, '\0');
    const auto fatSet = [&](int cluster, quint16 value) {
        putLe16(fat, static_cast<qsizetype>(cluster) * 2, value);
    };
    fatSet(0, 0xFFF8);
    fatSet(1, 0xFFFF);

    const qsizetype fatStart = static_cast<qsizetype>(reservedSectors) * bytesPerSector;
    const qsizetype rootStart = fatStart + static_cast<qsizetype>(fatCount) * fatSectors * bytesPerSector;
    const qsizetype dataStart = rootStart + static_cast<qsizetype>(rootSectors) * bytesPerSector;
    quint16 nextCluster = 2;
    const auto clusterOffset = [&](quint16 cluster) {
        return dataStart + static_cast<qsizetype>(cluster - 2) * clusterBytes;
    };
    const auto writeDirEntry = [&](QByteArray &block, qsizetype &pos, const QByteArray &shortName, quint8 attr, quint16 cluster, quint32 size) {
        if (pos + 32 > block.size())
            return false;
        block.replace(pos, 11, shortName);
        block[pos + 11] = static_cast<char>(attr);
        putLe16(block, pos + 16, 0x0021); // 1980-01-01 fixed date
        putLe16(block, pos + 18, 0x0021);
        putLe16(block, pos + 20, 0);
        putLe16(block, pos + 22, 0);
        putLe16(block, pos + 24, 0);
        putLe16(block, pos + 26, cluster);
        putLe32(block, pos + 28, size);
        pos += 32;
        return true;
    };
    // Allocate clusters for subdirectories first.
    for (auto it = dirs.begin(); it != dirs.end(); ++it) {
        if (it.key().isEmpty())
            continue;
        it.value().cluster = nextCluster++;
        fatSet(it.value().cluster, 0xFFFF);
    }
    QByteArray rootBlock(static_cast<qsizetype>(rootSectors) * bytesPerSector, '\0');
    qsizetype rootPos = 0;
    bool ok = writeDirEntry(rootBlock, rootPos, QByteArrayLiteral("FSLABESP   "), 0x08, 0, 0);
    // Mark volume label entry attributes and zero cluster.
    rootBlock[rootPos - 32 + 12] = 0;
    for (const QString &child : dirs.value(QString()).childDirs) {
        const FatDirectory &d = dirs[child];
        QByteArray shortName(11, ' ');
        for (qsizetype i = 0; i < d.shortName8.size() && i < 8; ++i)
            shortName[i] = static_cast<char>(d.shortName8.at(i).unicode());
        ok = ok && writeDirEntry(rootBlock, rootPos, shortName, 0x10, d.cluster, 0);
    }
    for (const FatFileSpec &f : dirs[QString()].files) {
        const qsizetype slash = f.path.lastIndexOf(QLatin1Char('/'));
        const QString name = slash < 0 ? f.path : f.path.mid(slash + 1);
        bool nameOk = false;
        const QByteArray shortName = fatShortName(name, nameOk);
        int need = (f.bytes.size() + clusterBytes - 1) / clusterBytes;
        quint16 first = 0;
        int remaining = f.bytes.size();
        qsizetype src = 0;
        while (need-- > 0) {
            const quint16 c = nextCluster++;
            if (!first)
                first = c;
            fatSet(c, need > 0 ? static_cast<quint16>(nextCluster) : static_cast<quint16>(0xFFFF));
            const int chunk = std::min(remaining, clusterBytes);
            image.replace(clusterOffset(c), chunk, f.bytes.mid(src, chunk));
            remaining -= chunk;
            src += chunk;
        }
        ok = ok && nameOk && writeDirEntry(rootBlock, rootPos, shortName, 0x20, first, static_cast<quint32>(f.bytes.size()));
    }
    if (!ok) {
        error = trLab("Root directory entry overflow while building FAT ESP image.");
        return false;
    }
    image.replace(rootStart, rootBlock.size(), rootBlock);
    for (auto dit = dirs.constBegin(); dit != dirs.constEnd(); ++dit) {
        if (dit.key().isEmpty())
            continue;
        const FatDirectory &d = dit.value();
        QByteArray block(clusterBytes, '\0');
        qsizetype pos = 0;
        QByteArray dot(11, ' ');
        dot[0] = '.';
        QByteArray dotdot(11, ' ');
        dotdot[0] = '.';
        dotdot[1] = '.';
        ok = ok && writeDirEntry(block, pos, dot, 0x10, d.cluster, 0);
        const quint16 parentCluster = d.parentPath.isEmpty() ? 0 : dirs[d.parentPath].cluster;
        ok = ok && writeDirEntry(block, pos, dotdot, 0x10, parentCluster, 0);
        for (const QString &grand : d.childDirs) {
            const FatDirectory &gd = dirs[grand];
            bool nameOk = false;
            const QByteArray name = fatShortName(gd.shortName8, nameOk);
            ok = ok && nameOk && writeDirEntry(block, pos, name, 0x10, gd.cluster, 0);
        }
        for (const FatFileSpec &f : d.files) {
            const qsizetype slash = f.path.lastIndexOf(QLatin1Char('/'));
            const QString name = slash < 0 ? f.path : f.path.mid(slash + 1);
            bool nameOk = false;
            const QByteArray shortName = fatShortName(name, nameOk);
            int need = (f.bytes.size() + clusterBytes - 1) / clusterBytes;
            quint16 first = 0;
            int remaining = f.bytes.size();
            qsizetype src = 0;
            while (need-- > 0) {
                const quint16 c = nextCluster++;
                if (!first)
                    first = c;
                fatSet(c, need > 0 ? static_cast<quint16>(nextCluster) : static_cast<quint16>(0xFFFF));
                const int chunk = std::min(remaining, clusterBytes);
                image.replace(clusterOffset(c), chunk, f.bytes.mid(src, chunk));
                remaining -= chunk;
                src += chunk;
            }
            ok = ok && nameOk && writeDirEntry(block, pos, shortName, 0x20, first, static_cast<quint32>(f.bytes.size()));
        }
        if (!ok) {
            error = trLab("Directory entry overflow while building FAT ESP image.");
            return false;
        }
        image.replace(clusterOffset(d.cluster), block.size(), block);
    }
    for (int f = 0; f < fatCount; ++f)
        image.replace(fatStart + static_cast<qsizetype>(f) * fatSectors * bytesPerSector, fat.size(), fat);
    if (nextCluster > totalClusters + 2) {
        error = trLab("FAT ESP cluster allocation exceeded computed geometry.");
        return false;
    }
    out = image;
    error.clear();
    return true;
}

QByteArray resourceBytes(const QString &path, QString *error)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = trLab("Cannot read bundled laboratory resource '%1'.").arg(path.left(200));
        return {};
    }
    return f.read(512 * 1024);
}

QJsonObject artifactToJson(const LabBuildArtifact &a)
{
    return QJsonObject{{QStringLiteral("id"), a.id},
                       {QStringLiteral("kind"), a.kind},
                       {QStringLiteral("path"), a.path},
                       {QStringLiteral("sha256"), a.sha256},
                       {QStringLiteral("size"), static_cast<double>(a.size)},
                       {QStringLiteral("provenance"), a.provenance},
                       {QStringLiteral("variant"), a.variant},
                       {QStringLiteral("metadata"), a.metadata}};
}

QJsonObject buildManifestJson(const LabBuildResult &r)
{
    QJsonArray arts;
    for (const LabBuildArtifact &a : r.artifacts)
        arts.append(artifactToJson(a));
    return QJsonObject{
        {QStringLiteral("schema"), r.schema},
        {QStringLiteral("ok"), r.ok},
        {QStringLiteral("buildId"), r.buildId},
        {QStringLiteral("kind"), r.kind},
        {QStringLiteral("variant"), r.variant},
        {QStringLiteral("profile"), r.profile},
        {QStringLiteral("state"), r.state},
        {QStringLiteral("error"), r.error},
        {QStringLiteral("workspaceDir"), r.workspaceDir},
        {QStringLiteral("buildDir"), r.buildDir},
        {QStringLiteral("logPath"), r.logPath},
        {QStringLiteral("startedAt"), r.startedAt},
        {QStringLiteral("finishedAt"), r.finishedAt},
        {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
        {QStringLiteral("repository"), r.repository},
        {QStringLiteral("sourceCommit"), r.sourceCommit},
        {QStringLiteral("sourceTreeState"), r.sourceTreeState},
        {QStringLiteral("sourceDirty"), r.sourceDirty},
        {QStringLiteral("sourceDigest"), r.sourceDigest},
        {QStringLiteral("toolchain"), r.toolchainDescription},
        {QStringLiteral("instrumentation"), r.instrumentationDescription},
        {QStringLiteral("artifacts"), arts},
        {QStringLiteral("warnings"), [&]() {
             QJsonArray a;
             for (const QString &w : r.warnings)
                 a.append(w);
             return a;
         }()},
        {QStringLiteral("limitations"), [&]() {
             QJsonArray a;
             for (const QString &l : r.limitations)
                 a.append(l);
             return a;
         }()},
    };
}

bool parseArtifactManifest(const QByteArray &bytes, const QString &manifestPath, LabBuildResult &out, QString *error)
{
    QJsonObject o;
    if (!labParseJsonObject(bytes, 4 * 1024 * 1024, o, error))
        return false;
    if (o.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.lab.build-manifest.v1")) {
        if (error)
            *error = trLab("Artifact manifest schema is unsupported: %1").arg(manifestPath.left(200));
        return false;
    }
    out = LabBuildResult{};
    out.schema = o.value(QStringLiteral("schema")).toString();
    out.buildId = o.value(QStringLiteral("buildId")).toString();
    out.kind = o.value(QStringLiteral("kind")).toString();
    out.variant = o.value(QStringLiteral("variant")).toString();
    out.profile = o.value(QStringLiteral("profile")).toString();
    out.state = o.value(QStringLiteral("state")).toString();
    out.error = o.value(QStringLiteral("error")).toString();
    out.workspaceDir = o.value(QStringLiteral("workspaceDir")).toString();
    out.buildDir = o.value(QStringLiteral("buildDir")).toString();
    out.manifestPath = manifestPath;
    out.logPath = o.value(QStringLiteral("logPath")).toString();
    out.startedAt = o.value(QStringLiteral("startedAt")).toString();
    out.finishedAt = o.value(QStringLiteral("finishedAt")).toString();
    out.durationMs = static_cast<qint64>(o.value(QStringLiteral("durationMs")).toDouble(0));
    out.repository = o.value(QStringLiteral("repository")).toString();
    out.sourceCommit = o.value(QStringLiteral("sourceCommit")).toString();
    out.sourceTreeState = o.value(QStringLiteral("sourceTreeState")).toString();
    out.sourceDirty = o.value(QStringLiteral("sourceDirty")).toBool(false);
    out.sourceDigest = o.value(QStringLiteral("sourceDigest")).toString();
    out.toolchainDescription = o.value(QStringLiteral("toolchain")).toString();
    out.instrumentationDescription = o.value(QStringLiteral("instrumentation")).toString();
    for (const QJsonValue &v : o.value(QStringLiteral("artifacts")).toArray()) {
        const QJsonObject a = v.toObject();
        LabBuildArtifact art;
        art.id = a.value(QStringLiteral("id")).toString();
        art.kind = a.value(QStringLiteral("kind")).toString();
        art.path = a.value(QStringLiteral("path")).toString();
        art.sha256 = a.value(QStringLiteral("sha256")).toString();
        art.size = static_cast<qint64>(a.value(QStringLiteral("size")).toDouble(0));
        art.provenance = a.value(QStringLiteral("provenance")).toString();
        art.variant = a.value(QStringLiteral("variant")).toString();
        art.metadata = a.value(QStringLiteral("metadata")).toObject();
        out.artifacts.append(art);
        if (art.kind == QStringLiteral("lab_app") && art.variant == out.variant && out.outputPath.isEmpty()) {
            out.outputPath = art.path;
            out.outputSha256 = art.sha256;
        }
    }
    for (const QJsonValue &v : o.value(QStringLiteral("warnings")).toArray())
        out.warnings.append(v.toString());
    for (const QJsonValue &v : o.value(QStringLiteral("limitations")).toArray())
        out.limitations.append(v.toString());
    out.ok = out.state == QStringLiteral("completed");
    return true;
}

bool scanBuildManifests(const QString &workspaceDir, const std::function<bool(const LabBuildResult &)> &visit, QString *error)
{
    const QString buildsDir = workspaceDir + QStringLiteral("/builds");
    QDir dir(buildsDir);
    if (!dir.exists()) {
        if (error)
            *error = trLab("No laboratory build manifests exist in this workspace.");
        return false;
    }
    const QStringList dirs = dir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    int scanned = 0;
    for (const QString &sub : dirs.mid(0, 128)) {
        const QString file = dir.absoluteFilePath(sub + QStringLiteral("/artifact-manifest.json"));
        QByteArray bytes;
        if (!labReadRegularFile(file, 4 * 1024 * 1024, bytes))
            continue;
        LabBuildResult manifest;
        QString perr;
        if (!parseArtifactManifest(bytes, file, manifest, &perr))
            continue;
        scanned++;
        if (visit(manifest))
            return true;
    }
    if (error)
        *error = trLab("No matching trusted laboratory build manifest entry was found (%1 manifest(s) scanned).").arg(scanned);
    return false;
}

} // namespace

bool buildLabEspImage(const QByteArray &applicationBytes, const QString &applicationId, const QByteArray &shellBytes,
                      const QString &shellScenario, QByteArray *outImage, QString *error)
{
    if (!outImage) {
        if (error)
            *error = trLab("FAT ESP output pointer is null.");
        return false;
    }
    if (applicationBytes.size() < 512 || applicationBytes.size() > 16 * 1024 * 1024) {
        if (error)
            *error = trLab("Laboratory application image is empty or outside the 16 MiB bound.");
        return false;
    }
    QVector<FatFileSpec> files;
    if (shellBytes.isEmpty()) {
        files.append({QStringLiteral("EFI/BOOT/BOOTX64.EFI"), applicationBytes});
    } else {
        if (shellBytes.size() > 16 * 1024 * 1024) {
            if (error)
                *error = trLab("Shell image exceeds the 16 MiB bound.");
            return false;
        }
        files.append({QStringLiteral("EFI/BOOT/BOOTX64.EFI"), shellBytes});
        files.append({QStringLiteral("EFI/LAB/LABAPP.EFI"), applicationBytes});
        files.append({QStringLiteral("STARTUP.NSH"), QByteArrayLiteral("fs0:\\EFI\\LAB\\LABAPP.EFI\r\n")});
        (void)shellScenario;
    }
    (void)applicationId;
    QString err;
    if (!buildFat16(files, *outImage, err)) {
        if (error)
            *error = err;
        return false;
    }
    if (error)
        error->clear();
    return true;
}

QJsonObject labBuildResultToJson(const LabBuildResult &r)
{
    QJsonObject o = buildManifestJson(r);
    o.insert(QStringLiteral("manifestPath"), r.manifestPath);
    o.insert(QStringLiteral("outputPath"), r.outputPath);
    o.insert(QStringLiteral("outputSha256"), r.outputSha256);
    o.insert(QStringLiteral("logExcerpt"), r.logExcerpt.left(8000));
    return o;
}

LabBuildResult buildLabUefiApplications(const QString &workspaceDir, const QString &variant, const CancellationToken &token,
                                        const std::function<void(const QString &, qint64)> &progress)
{
    LabBuildResult r;
    const qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    r.startedAt = buildNow();
    r.kind = QStringLiteral("lab_app");
    r.variant = (variant == QStringLiteral("instrumented")) ? QStringLiteral("instrumented") : QStringLiteral("reference");
    r.state = QStringLiteral("failed");
    const QString ws = QDir(workspaceDir).absolutePath();
    if (workspaceDir.trimmed().isEmpty() || QFileInfo(ws).isSymLink() || !QDir().mkpath(ws + QStringLiteral("/builds"))) {
        r.error = trLab("Cannot prepare laboratory build workspace.");
        r.finishedAt = buildNow();
        return r;
    }
    r.workspaceDir = ws;
    r.buildId = QStringLiteral("build-%1-%2").arg(QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")), QUuid::createUuid().toString(QUuid::Id128).left(8));
    r.buildDir = ws + QStringLiteral("/builds/") + r.buildId;
    if (!QDir().mkpath(r.buildDir + QStringLiteral("/src/instrumentation")) || !QDir().mkpath(r.buildDir + QStringLiteral("/artifacts"))) {
        r.error = trLab("Cannot create build directory.");
        r.finishedAt = buildNow();
        return r;
    }
    r.logPath = r.buildDir + QStringLiteral("/build.log");
    r.manifestPath = r.buildDir + QStringLiteral("/artifact-manifest.json");
    QString log;
    const auto appendLog = [&](const QString &line) {
        if (log.size() < 2 * 1024 * 1024) {
            log += line;
            if (!log.endsWith(QLatin1Char('\n')))
                log += QLatin1Char('\n');
        }
    };
    const auto finishFail = [&](const QString &message) {
        r.ok = false;
        r.state = token.cancelled() ? QStringLiteral("cancelled") : QStringLiteral("failed");
        r.error = message.left(600);
        r.finishedAt = buildNow();
        r.durationMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        r.logExcerpt = log.left(8000);
        labWriteFileAtomic(r.logPath, log.toUtf8(), true, false, nullptr);
        r.manifest = buildManifestJson(r);
        labWriteFileAtomic(r.manifestPath, QJsonDocument(r.manifest).toJson(QJsonDocument::Indented), true, false, nullptr);
        return r;
    };
    if (token.cancelled())
        return finishFail(trLab("Laboratory build was cancelled before starting."));
    const LabToolchainInfo tc = discoverLabToolchain({}, {}, token);
    QString gccPath, ldPath;
    QString gccVersion, ldVersion;
    for (const LabToolInfo &t : tc.tools) {
        if (t.id == QStringLiteral("mingw-gcc") && t.available) {
            gccPath = t.path;
            gccVersion = t.version;
        }
        if (t.id == QStringLiteral("mingw-ld") && t.available) {
            ldPath = t.path;
            ldVersion = t.version;
        }
    }
    if (gccPath.isEmpty() || ldPath.isEmpty())
        return finishFail(trLab("x86_64-w64-mingw32-gcc and x86_64-w64-mingw32-ld are required to build owner-authored UEFI laboratory applications."));
    struct SourceFile {
        const char *resource;
        const char *relative;
    };
    const SourceFile sources[] = {{":/lab/uefi/efi_min.h", "efi_min.h"},
                                  {":/lab/uefi/lab_observer.c", "lab_observer.c"},
                                  {":/lab/uefi/lab_hello.c", "lab_hello.c"},
                                  {":/lab/uefi/instrumentation/phase_markers.h", "instrumentation/phase_markers.h"}};
    QCryptographicHash digest(QCryptographicHash::Sha256);
    for (const SourceFile &s : sources) {
        QString rerr;
        const QByteArray bytes = resourceBytes(QString::fromLatin1(s.resource), &rerr);
        if (bytes.isEmpty())
            return finishFail(rerr);
        const QString dest = r.buildDir + QStringLiteral("/src/") + QString::fromLatin1(s.relative);
        if (!labWriteFileAtomic(dest, bytes, true, false, nullptr))
            return finishFail(trLab("Cannot stage laboratory source '%1'.").arg(QString::fromLatin1(s.relative)));
        digest.addData(QByteArray(s.relative));
        digest.addData(bytes);
    }
    r.sourceDigest = QString::fromLatin1(digest.result().toHex());
    r.repository = QStringLiteral("FirmwareScope bundled lab/uefi sources (owner-authored)");
    r.sourceCommit = r.sourceDigest.left(16);
    r.sourceTreeState = QStringLiteral("bundled_source_snapshot");
    r.toolchainDescription = QStringLiteral("%1 (%2); %3 (%4)").arg(gccPath, gccVersion, ldPath, ldVersion);
    if (progress)
        progress(trLab("Staged owner-authored laboratory sources; compiling with bounded subprocesses."), 10);
    const QString srcDir = r.buildDir + QStringLiteral("/src");
    const auto compileAndLink = [&](const QString &sourceFile, const QString &outName, const QStringList &extraDefines, const QString &label) -> bool {
        const QString objPath = r.buildDir + QStringLiteral("/artifacts/") + outName + QStringLiteral(".o");
        const QString outPath = r.buildDir + QStringLiteral("/artifacts/") + outName + QStringLiteral(".efi");
        QStringList ccArgs{QStringLiteral("-ffreestanding"), QStringLiteral("-fno-stack-protector"), QStringLiteral("-fno-stack-check"),
                           QStringLiteral("-fshort-wchar"), QStringLiteral("-mno-red-zone"), QStringLiteral("-O2"), QStringLiteral("-Wall"),
                           QStringLiteral("-Wextra"), QStringLiteral("-Werror"), QStringLiteral("-fno-builtin"), QStringLiteral("-I"), srcDir,
                           QStringLiteral("-I"), srcDir + QStringLiteral("/instrumentation")};
        ccArgs += extraDefines;
        ccArgs << QStringLiteral("-c") << (srcDir + QLatin1Char('/') + sourceFile) << QStringLiteral("-o") << objPath;
        const ChildProcessResult cc = runChildProcess(gccPath, ccArgs, r.buildDir, {}, token, 60000);
        appendLog(trLab("[%1] compile %2: started=%3 exit=%4").arg(label, sourceFile).arg(cc.started).arg(cc.exitCode));
        appendLog(QString::fromUtf8(cc.stdoutBytes) + QString::fromUtf8(cc.stderrBytes));
        if (!cc.started || cc.cancelled || cc.timedOut || !cc.normalExit || cc.exitCode != 0)
            return false;
        const QStringList ldArgs{QStringLiteral("-subsystem"), QStringLiteral("10"), QStringLiteral("-e"), QStringLiteral("efi_main"),
                                 QStringLiteral("-nostdlib"), QStringLiteral("--no-insert-timestamp"), objPath, QStringLiteral("-o"), outPath};
        ChildProcessResult ld = runChildProcess(ldPath, ldArgs, r.buildDir, {}, token, 30000);
        if (ld.started && !ld.normalExit) {
            // Older binutils may not recognize --no-insert-timestamp; retry without forcing it and
            // record the result honestly (reproducibility is measured, not assumed).
            appendLog(trLab("[%1] linker option fallback without deterministic timestamp flag.").arg(label));
            const QStringList ldFallback{QStringLiteral("-subsystem"), QStringLiteral("10"), QStringLiteral("-e"), QStringLiteral("efi_main"),
                                         QStringLiteral("-nostdlib"), objPath, QStringLiteral("-o"), outPath};
            ld = runChildProcess(ldPath, ldFallback, r.buildDir, {}, token, 30000);
        }
        appendLog(trLab("[%1] link %2: started=%3 exit=%4").arg(label, outName).arg(ld.started).arg(ld.exitCode));
        appendLog(QString::fromUtf8(ld.stdoutBytes) + QString::fromUtf8(ld.stderrBytes));
        if (!ld.started || ld.cancelled || ld.timedOut || !ld.normalExit || ld.exitCode != 0)
            return false;
        QString verr, sha;
        if (!validateLabApplicationImageFile(outPath, &verr, &sha, nullptr)) {
            appendLog(trLab("[%1] validation failed: %2").arg(label, verr.left(300)));
            return false;
        }
        QByteArray built;
        if (!labReadRegularFile(outPath, 16 * 1024 * 1024, built))
            return false;
        LabBuildArtifact art;
        art.id = sourceFile.contains(QStringLiteral("observer")) ? QStringLiteral("lab-observer-") + r.variant : QStringLiteral("lab-hello-reference");
        art.kind = QStringLiteral("lab_app");
        art.path = outPath;
        art.sha256 = sha;
        art.size = built.size();
        art.variant = sourceFile.contains(QStringLiteral("observer")) ? r.variant : QStringLiteral("reference");
        art.provenance = trLab("Built from bundled owner-authored FirmwareScope lab/uefi sources; source digest %1.").arg(r.sourceDigest.left(16));
        art.metadata = QJsonObject{{QStringLiteral("sourceDigest"), r.sourceDigest}, {QStringLiteral("variant"), art.variant}, {QStringLiteral("instrumented"), r.variant == QStringLiteral("instrumented")}, {QStringLiteral("sourceFile"), sourceFile}};
        r.artifacts.append(art);
        if (art.id.startsWith(QStringLiteral("lab-observer"))) {
            r.outputPath = outPath;
            r.outputSha256 = sha;
        }
        return true;
    };
    QStringList observerDefines;
    if (r.variant == QStringLiteral("instrumented"))
        observerDefines << QStringLiteral("-DLAB_INSTRUMENTED=1");
    r.instrumentationDescription = r.variant == QStringLiteral("instrumented")
                                       ? QStringLiteral("Instrumented owner-authored lab application variant: compiled with LAB_INSTRUMENTED=1, adding harmlessly separated FSLAB:PHASE markers from instrumentation/phase_markers.h.")
                                       : QStringLiteral("Reference owner-authored lab application variant without instrumentation phase markers.");
    if (!compileAndLink(QStringLiteral("lab_observer.c"), QStringLiteral("lab_observer_") + r.variant, observerDefines, QStringLiteral("observer")))
        return finishFail(trLab("Failed to compile/link owner-authored UEFI observer application. See build log."));
    if (!compileAndLink(QStringLiteral("lab_hello.c"), QStringLiteral("lab_hello"), {}, QStringLiteral("hello")))
        return finishFail(trLab("Failed to compile/link owner-authored hello UEFI application. See build log."));
    r.ok = true;
    r.state = QStringLiteral("completed");
    r.error.clear();
    r.finishedAt = buildNow();
    r.durationMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    r.limitations = {
        trLab("Owner-authored UEFI applications are built with the freestanding MinGW-w64 PE/COFF toolchain; they are not full EDK II package builds."),
        trLab("Built lab applications are trusted only as controlled laboratory fixtures and are never executed on physical hardware by FirmwareScope."),
    };
    r.logExcerpt = log.left(8000);
    labWriteFileAtomic(r.logPath, log.toUtf8(), true, false, nullptr);
    r.manifest = buildManifestJson(r);
    if (!labWriteFileAtomic(r.manifestPath, QJsonDocument(r.manifest).toJson(QJsonDocument::Indented), false, false, nullptr))
        return finishFail(trLab("Cannot publish build manifest without overwriting an existing manifest."));
    if (progress)
        progress(trLab("Owner-authored laboratory applications built successfully."), 100);
    return r;
}

LabBuildResult runLabEdk2OvmfBuild(const QString &workspaceDir, const LabEdk2SourceInfo &source, const LabEdk2BuildOptions &options,
                                   const CancellationToken &token, const std::function<void(const QString &, qint64)> &progress)
{
    LabBuildResult r;
    const qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    r.startedAt = buildNow();
    r.kind = QStringLiteral("ovmf_edk2");
    r.variant = QStringLiteral("reference");
    r.profile = options.profile.toLower() == QStringLiteral("release") ? QStringLiteral("release") : QStringLiteral("debug");
    r.state = QStringLiteral("failed");
    const QString ws = QDir(workspaceDir).absolutePath();
    r.workspaceDir = ws;
    LabEdk2SourceInfo effective = source;
    if (effective.commit.isEmpty() || effective.commit == QStringLiteral("unknown")) {
        const QString canonical = QFileInfo(effective.path).canonicalFilePath();
        for (const LabEdk2SourceInfo &registered : listLabEdk2Sources(ws)) {
            if (registered.valid && !canonical.isEmpty() && QFileInfo(registered.path).canonicalFilePath() == canonical && !registered.commit.isEmpty() && registered.commit != QStringLiteral("unknown")) {
                effective = registered;
                effective.path = source.path;
                break;
            }
        }
    }
    r.repository = effective.repository;
    r.sourceCommit = effective.commit;
    r.sourceTreeState = effective.sourceTreeState;
    r.sourceDirty = effective.dirty;
    r.buildId = QStringLiteral("edk2-%1-%2").arg(QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")), QUuid::createUuid().toString(QUuid::Id128).left(8));
    r.buildDir = ws + QStringLiteral("/builds/") + r.buildId;
    r.logPath = r.buildDir + QStringLiteral("/build.log");
    r.manifestPath = r.buildDir + QStringLiteral("/artifact-manifest.json");
    const auto finishFail = [&](const QString &message) {
        r.ok = false;
        r.state = token.cancelled() ? QStringLiteral("cancelled") : QStringLiteral("failed");
        r.error = message.left(600);
        r.finishedAt = buildNow();
        r.durationMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        if (QDir().mkpath(r.buildDir)) {
            r.manifest = buildManifestJson(r);
            labWriteFileAtomic(r.manifestPath, QJsonDocument(r.manifest).toJson(QJsonDocument::Indented), true, false, nullptr);
        }
        return r;
    };
    if (!source.valid || source.path.isEmpty())
        return finishFail(source.error.isEmpty() ? trLab("Registered EDK II source tree is invalid.") : source.error);
    if (!effective.dirty && effective.sourceTreeState == QStringLiteral("invalid"))
        return finishFail(trLab("EDK II source tree state is invalid."));
    if (!QDir().mkpath(r.buildDir))
        return finishFail(trLab("Cannot create EDK II build workspace directory."));
    const LabToolchainInfo tc = discoverLabToolchain(source.path, {}, token);
    if (!tc.edk2BuildToolchainAvailable)
        return finishFail(trLab("EDK II build toolchain is incomplete (requires gcc, g++, make, python3, nasm, iasl and a valid registered source tree)."));
    const LabToolInfo *iasl = nullptr;
    for (const LabToolInfo &t : tc.tools) {
        if (t.id == QStringLiteral("iasl") && t.available)
            iasl = &t;
    }
    const QString wrapper = source.path + QStringLiteral("/BaseTools/BinWrappers/PosixLike/build");
    if (!QFileInfo::exists(wrapper) || !QFileInfo::exists(source.path + QStringLiteral("/BaseTools/Source/C/bin/GenFv")))
        return finishFail(trLab("EDK II BaseTools are not built in the registered source tree. Build BaseTools in that authorized tree first; FirmwareScope does not modify unrelated sources or download toolchains."));
    if (!labPlainToken(options.architecture, 16) || !labPlainToken(options.toolchain, 32))
        return finishFail(trLab("EDK II architecture/toolchain tokens are invalid."));
    const QString buildTarget = r.profile == QStringLiteral("release") ? QStringLiteral("RELEASE") : QStringLiteral("DEBUG");
    QStringList args{wrapper, QStringLiteral("-a"), QStringLiteral("X64"), QStringLiteral("-t"), options.toolchain,
                     QStringLiteral("-b"), buildTarget, QStringLiteral("-p"), QStringLiteral("OvmfPkg/OvmfPkgX64.dsc"),
                     QStringLiteral("-n"), QString::number(std::clamp(options.jobs, 1, 16))};
    if (!options.includeNetwork) {
        args << QStringLiteral("-D") << QStringLiteral("NETWORK_ENABLE=FALSE") << QStringLiteral("-D") << QStringLiteral("NETWORK_TLS_ENABLE=FALSE")
             << QStringLiteral("-D") << QStringLiteral("NETWORK_HTTP_BOOT_ENABLE=FALSE") << QStringLiteral("-D") << QStringLiteral("NETWORK_IP6_ENABLE=FALSE")
             << QStringLiteral("-D") << QStringLiteral("NETWORK_PXE_BOOT_ENABLE=FALSE") << QStringLiteral("-D") << QStringLiteral("NETWORK_ISCSI_ENABLE=FALSE");
    }
    if (options.buildShell)
        args << QStringLiteral("-D") << QStringLiteral("BUILD_SHELL=TRUE");
    QHash<QString, QString> env;
    QStringList pathParts{source.path + QStringLiteral("/BaseTools/BinWrappers/PosixLike"), source.path + QStringLiteral("/BaseTools/Source/C/bin")};
    auto addToolDir = [&](const QString &toolPath) {
        if (!toolPath.isEmpty()) {
            const QString dir = QFileInfo(toolPath).absolutePath();
            if (!dir.isEmpty() && !pathParts.contains(dir))
                pathParts.append(dir);
        }
    };
    for (const LabToolInfo &t : tc.tools) {
        if (t.available)
            addToolDir(t.path);
    }
    if (iasl)
        addToolDir(iasl->path);
    pathParts << QStringLiteral("/usr/bin") << QStringLiteral("/bin");
    const QString toolsPath = pathParts.join(QLatin1Char(':'));
    env.insert(QStringLiteral("WORKSPACE"), QDir(source.path).absolutePath());
    env.insert(QStringLiteral("PACKAGES_PATH"), QDir(source.path).absolutePath());
    env.insert(QStringLiteral("EDK_TOOLS_PATH"), QDir(source.path).absolutePath() + QStringLiteral("/BaseTools"));
    env.insert(QStringLiteral("CONF_PATH"), QDir(source.path).absolutePath() + QStringLiteral("/Conf"));
    env.insert(QStringLiteral("PYTHON_COMMAND"), QStringLiteral("python3"));
    env.insert(QStringLiteral("GCCNOLTO_BIN"), QString());
    env.insert(QStringLiteral("PATH"), toolsPath);
    env.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    if (progress)
        progress(trLab("Starting bounded EDK II OVMF build in registered source tree."), 5);
    const ChildProcessResult build = runChildProcess(QStringLiteral("/bin/bash"), args, source.path, env, token, std::clamp(options.timeoutMs, 10000, 3600000), {});
    QByteArray log = build.stdoutBytes + build.stderrBytes;
    if (log.size() > 8 * 1024 * 1024)
        log = log.right(8 * 1024 * 1024);
    labWriteFileAtomic(r.logPath, log, true, false, nullptr);
    r.logExcerpt = QString::fromUtf8(log.right(8000));
    if (build.cancelled || token.cancelled())
        return finishFail(trLab("EDK II OVMF build was cancelled."));
    if (build.timedOut)
        return finishFail(trLab("EDK II OVMF build timed out."));
    if (!build.started || !build.normalExit || build.exitCode != 0)
        return finishFail(trLab("EDK II OVMF build failed with exit code %1. See build log.").arg(build.exitCode));
    const QString fvDir = source.path + QStringLiteral("/Build/OvmfX64/") + buildTarget + QLatin1Char('_') + options.toolchain + QStringLiteral("/FV");
    struct Candidate {
        const char *file;
        const char *kind;
    };
    const Candidate candidates[] = {{"OVMF_CODE.fd", "ovmf_code"}, {"OVMF_VARS.fd", "ovmf_vars"}, {"OVMF_CODE_4M.fd", "ovmf_code"}, {"OVMF_VARS_4M.fd", "ovmf_vars"}};
    int tookCode = 0, tookVars = 0;
    for (const Candidate &c : candidates) {
        const QString srcFile = fvDir + QLatin1Char('/') + QString::fromLatin1(c.file);
        if (!QFileInfo::exists(srcFile))
            continue;
        if (QString::fromLatin1(c.kind) == QStringLiteral("ovmf_code") && tookCode)
            continue;
        if (QString::fromLatin1(c.kind) == QStringLiteral("ovmf_vars") && tookVars)
            continue;
        QString err, sha;
        qint64 size = 0;
        if (!labSha256File(srcFile, 16 * 1024 * 1024, sha, &size, &err))
            return finishFail(err);
        QByteArray bytes;
        if (!labReadRegularFile(srcFile, 16 * 1024 * 1024, bytes, &err))
            return finishFail(err);
        const QString dest = r.buildDir + QStringLiteral("/artifacts/") + QString::fromLatin1(c.file);
        if (!QDir().mkpath(r.buildDir + QStringLiteral("/artifacts")) || !labWriteFileAtomic(dest, bytes, false, false, &err))
            return finishFail(err);
        LabBuildArtifact art;
        art.id = QString::fromLatin1(c.file);
        art.kind = QString::fromLatin1(c.kind);
        art.path = dest;
        art.sha256 = sha;
        art.size = size;
        art.variant = r.variant;
        art.provenance = trLab("Built from registered EDK II source commit %1 (%2 %3) with %4; copied into workspace build artifacts.").arg(effective.commit.left(16), buildTarget, options.toolchain, QStringLiteral("OvmfPkgX64.dsc"));
        r.artifacts.append(art);
        if (art.kind == QStringLiteral("ovmf_code")) {
            tookCode = 1;
            r.outputPath = dest;
            r.outputSha256 = sha;
        } else if (art.kind == QStringLiteral("ovmf_vars")) {
            tookVars = 1;
        }
    }
    if (!tookCode || !tookVars)
        return finishFail(trLab("EDK II build completed but expected OVMF_CODE.fd/OVMF_VARS.fd artifacts were not found under Build/OvmfX64."));
    // Search for a built UEFI Shell binary as an optional shell artifact.
    const QString shellCandidates[] = {
        source.path + QStringLiteral("/Build/OvmfX64/") + buildTarget + QLatin1Char('_') + options.toolchain + QStringLiteral("/X64/Shell.efi"),
        source.path + QStringLiteral("/Build/OvmfX64/") + buildTarget + QLatin1Char('_') + options.toolchain + QStringLiteral("/FV/Shell.efi"),
        source.path + QStringLiteral("/Build/OvmfX64/") + buildTarget + QLatin1Char('_') + options.toolchain + QStringLiteral("/X64/UefiShell.efi")};
    for (const QString &shellSrc : shellCandidates) {
        QByteArray shellBytes;
        if (!QFileInfo::exists(shellSrc) || !labReadRegularFile(shellSrc, 16 * 1024 * 1024, shellBytes))
            continue;
        const QString dest = r.buildDir + QStringLiteral("/artifacts/Shell.efi");
        QString err;
        if (!labWriteFileAtomic(dest, shellBytes, true, false, &err))
            continue;
        LabBuildArtifact art;
        art.id = QStringLiteral("Shell.efi");
        art.kind = QStringLiteral("shell");
        art.path = dest;
        art.sha256 = labSha256Bytes(shellBytes);
        art.size = shellBytes.size();
        art.variant = r.variant;
        art.provenance = trLab("UEFI Shell built from registered EDK II source commit %1 during OVMF build.").arg(effective.commit.left(16));
        r.artifacts.append(art);
        break;
    }
    r.toolchainDescription = QStringLiteral("%1; build target %2; source commit %3; command args: %4").arg(options.toolchain, buildTarget, effective.commit.left(16), args.join(QLatin1Char(' ')));
    r.sourceDigest = effective.commit;
    r.instrumentationDescription = QStringLiteral("Reference EDK II OVMF build; no source modifications applied by FirmwareScope.");
    r.ok = true;
    r.state = QStringLiteral("completed");
    r.error.clear();
    r.finishedAt = buildNow();
    r.durationMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    if (effective.dirty)
        r.warnings.append(trLab("EDK II source tree had pre-existing local modifications; build outputs are tied to the recorded commit plus dirty-tree caveat."));
    r.limitations = {
        trLab("Build outputs come from a locally registered EDK II tree; FirmwareScope records source commit, configuration, tool versions and artifact hashes but does not certify upstream provenance."),
        trLab("Reproducibility is measured by comparing repeated build manifests; identical hashes are never assumed."),
    };
    r.manifest = buildManifestJson(r);
    if (!labWriteFileAtomic(r.manifestPath, QJsonDocument(r.manifest).toJson(QJsonDocument::Indented), false, false, nullptr))
        return finishFail(trLab("Cannot publish EDK II build manifest."));
    if (progress)
        progress(trLab("EDK II OVMF build completed and artifacts were copied to the laboratory workspace."), 100);
    return r;
}

bool labWorkspaceArtifactTrusted(const QString &workspaceDir, const QString &artifactPath, const QString &sha256,
                                 const QString &expectedKind, QString *error)
{
    if (workspaceDir.isEmpty() || artifactPath.isEmpty() || sha256.size() != 64) {
        if (error)
            *error = trLab("Workspace trust check requires workspace, artifact path and SHA-256.");
        return false;
    }
    const QString canonical = QFileInfo(artifactPath).canonicalFilePath();
    if (canonical.isEmpty() || !labPathInside(workspaceDir, canonical)) {
        if (error)
            *error = trLab("Artifact is outside the laboratory workspace build directory and cannot be trusted by workspace manifest.");
        return false;
    }
    const bool found = scanBuildManifests(workspaceDir, [&](const LabBuildResult &manifest) {
        if (!manifest.ok || manifest.schema != QStringLiteral("firmwarescope.lab.build-manifest.v1"))
            return false;
        for (const LabBuildArtifact &a : manifest.artifacts) {
            if (a.kind != expectedKind || a.sha256 != sha256)
                continue;
            const QString ac = QFileInfo(a.path).canonicalFilePath();
            if (ac == canonical) {
                if (error)
                    error->clear();
                return true;
            }
        }
        return false; }, error);
    return found;
}

bool findWorkspaceLabArtifact(const QString &workspaceDir, const QString &kind, const QString &variant, LabBuildArtifact &artifact,
                              QString *error)
{
    bool found = false;
    bool bestObserver = false;
    QString bestStamp;
    scanBuildManifests(workspaceDir, [&](const LabBuildResult &manifest) {
        if (!manifest.ok)
            return false;
        const QString stamp = manifest.finishedAt + manifest.buildId;
        for (const LabBuildArtifact &a : manifest.artifacts) {
            if (a.kind != kind || a.variant != variant)
                continue;
            const bool observer = a.id.startsWith(QStringLiteral("lab-observer"));
            if (!found || (observer && !bestObserver) || (observer == bestObserver && stamp > bestStamp)) {
                artifact = a;
                bestStamp = stamp;
                bestObserver = observer;
                found = true;
            }
        }
        return false; }, nullptr);
    if (found) {
        if (error)
            error->clear();
        return true;
    }
    if (error)
        *error = trLab("No workspace build artifact of kind '%1' and variant '%2' was found.").arg(kind, variant);
    return false;
}

bool loadLabBuildManifestFile(const QString &path, LabBuildResult &result, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 4 * 1024 * 1024, bytes, error))
        return false;
    return parseArtifactManifest(bytes, path, result, error);
}

LabBuildComparison compareLabBuildResults(const LabBuildResult &left, const LabBuildResult &right)
{
    LabBuildComparison c;
    c.leftBuildId = left.buildId;
    c.rightBuildId = right.buildId;
    c.limitation = trLab("Build comparison checks recorded source/toolchain metadata and artifact SHA-256 values only. Equal builds under equivalent conditions are reproducible observations, not a guarantee for other hosts or configurations.");
    if (!left.ok || !right.ok) {
        c.ok = false;
        c.error = trLab("Both build manifests must be valid/completed before comparison.");
        return c;
    }
    c.sourceSame = QString::number(left.sourceDigest == right.sourceDigest && left.sourceCommit == right.sourceCommit);
    c.toolchainSame = QString::number(left.toolchainDescription == right.toolchainDescription);
    c.profileSame = QString::number(left.variant == right.variant && left.profile == right.profile);
    if (left.sourceDigest != right.sourceDigest || left.sourceCommit != right.sourceCommit)
        c.differences.append(trLab("Source revision/digest differs."));
    if (left.toolchainDescription != right.toolchainDescription)
        c.differences.append(trLab("Toolchain description differs."));
    if (left.variant != right.variant || left.profile != right.profile)
        c.differences.append(trLab("Build variant/profile differs."));
    QHash<QString, LabBuildArtifact> lm, rm;
    for (const LabBuildArtifact &a : left.artifacts) {
        if (a.kind == QStringLiteral("lab_app") || a.kind == QStringLiteral("ovmf_code") || a.kind == QStringLiteral("ovmf_vars") || a.kind == QStringLiteral("shell"))
            lm.insert(a.id, a);
    }
    for (const LabBuildArtifact &a : right.artifacts) {
        if (a.kind == QStringLiteral("lab_app") || a.kind == QStringLiteral("ovmf_code") || a.kind == QStringLiteral("ovmf_vars") || a.kind == QStringLiteral("shell"))
            rm.insert(a.id, a);
    }
    for (auto it = lm.constBegin(); it != lm.constEnd(); ++it) {
        const auto rit = rm.constFind(it.key());
        if (rit == rm.constEnd())
            c.artifactsDifferent.append(it.key() + QStringLiteral(" (missing on right)"));
        else if (rit.value().sha256 == it.value().sha256)
            c.artifactsSame.append(it.key());
        else
            c.artifactsDifferent.append(it.key());
    }
    for (auto it = rm.constBegin(); it != rm.constEnd(); ++it) {
        if (!lm.contains(it.key()))
            c.artifactsDifferent.append(it.key() + QStringLiteral(" (missing on left)"));
    }
    c.artifactsSame.sort();
    c.artifactsDifferent.sort();
    c.allArtifactHashesEqual = c.artifactsDifferent.isEmpty() && !c.artifactsSame.isEmpty();
    if (c.allArtifactHashesEqual && c.sourceSame == QStringLiteral("1") && c.toolchainSame == QStringLiteral("1") && c.profileSame == QStringLiteral("1"))
        c.conclusion = trLab("Measured byte-identical artifacts across equivalent recorded conditions.");
    else if (c.allArtifactHashesEqual)
        c.conclusion = trLab("Artifact hashes are identical but recorded source/toolchain/profile metadata differs; inspect metadata differences before claiming reproducibility.");
    else
        c.conclusion = trLab("Artifact hashes differ or artifact sets differ; recorded differences are listed above and further investigation is required.");
    c.ok = true;
    return c;
}

QJsonObject LabBuildComparison::toJson() const
{
    QJsonArray same, diff, diffs;
    for (const QString &s : artifactsSame)
        same.append(s);
    for (const QString &s : artifactsDifferent)
        diff.append(s);
    for (const QString &s : differences)
        diffs.append(s);
    return QJsonObject{{QStringLiteral("schema"), schema},
                       {QStringLiteral("ok"), ok},
                       {QStringLiteral("error"), error},
                       {QStringLiteral("leftBuildId"), leftBuildId},
                       {QStringLiteral("rightBuildId"), rightBuildId},
                       {QStringLiteral("sourceSame"), sourceSame == QStringLiteral("1")},
                       {QStringLiteral("toolchainSame"), toolchainSame == QStringLiteral("1")},
                       {QStringLiteral("profileSame"), profileSame == QStringLiteral("1")},
                       {QStringLiteral("allArtifactHashesEqual"), allArtifactHashesEqual},
                       {QStringLiteral("artifactsSame"), same},
                       {QStringLiteral("artifactsDifferent"), diff},
                       {QStringLiteral("differences"), diffs},
                       {QStringLiteral("conclusion"), conclusion},
                       {QStringLiteral("limitation"), limitation}};
}

} // namespace fs
