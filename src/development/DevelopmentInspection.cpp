#include "development/DevelopmentInspection.h"

#include "development/Edk2Descriptors.h"
#include "lab/LabCommon.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QSet>
#include <QStringDecoder>

#include <algorithm>
#include <functional>

namespace fs {
namespace {

const QString kObserved = QStringLiteral("observed");
const QString kMissing = QStringLiteral("missing");
const QString kAmbiguous = QStringLiteral("ambiguous");

QString normalizedRel(const QString &value)
{
    return QDir::cleanPath(value.trimmed()).replace(QLatin1Char('\\'), QLatin1Char('/'));
}

bool strictUtf8(const QByteArray &bytes, bool rejectNul = true)
{
    const auto *p = reinterpret_cast<const unsigned char *>(bytes.constData());
    const qsizetype n = bytes.size();
    qsizetype i = 0;
    while (i < n) {
        const unsigned char c = p[i];
        if (c == 0 && rejectNul)
            return false;
        if (c < 0x80) {
            ++i;
            continue;
        }
        int extra = 0;
        quint32 cp = 0;
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = c & 0x1F;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = c & 0x07;
        } else {
            return false;
        }
        if (i + extra >= n)
            return false;
        for (int k = 1; k <= extra; ++k) {
            const unsigned char cc = p[i + k];
            if ((cc & 0xC0) != 0x80)
                return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
            (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF)
            return false;
        i += extra + 1;
    }
    return true;
}

bool safeRelative(const QString &relative)
{
    if (relative.isEmpty() || relative.size() > 400 || relative.contains(QLatin1Char('\0')))
        return false;
    if (relative.startsWith(QLatin1Char('/')) || relative.contains(QStringLiteral("../")) || relative == QStringLiteral(".."))
        return false;
    const QStringList parts = relative.split(QLatin1Char('/'));
    for (const QString &part : parts) {
        if (part.isEmpty() || part == QStringLiteral("..") || part == QStringLiteral("."))
            return false;
    }
    return true;
}

bool hasInternalStoreComponent(const QString &relative)
{
    const QStringList parts = relative.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    for (const QString &part : parts) {
        if (part == QStringLiteral(".firmwareScope") || part == QStringLiteral(".fsv") || part == QStringLiteral(".v"))
            return true;
    }
    return false;
}

/// Returns true when the path is unsafe, escapes root or contains a symbolic-link component.
bool pathRejected(const QString &root, const QString &relative, QString &absoluteOut)
{
    absoluteOut.clear();
    if (!safeRelative(relative))
        return true;
    const QString rootCanon = QDir(root).canonicalPath();
    if (rootCanon.isEmpty())
        return true;
    QString current = rootCanon;
    for (const QString &part : relative.split(QLatin1Char('/'), Qt::SkipEmptyParts)) {
        const QFileInfo fi(current + QLatin1Char('/') + part);
        if (fi.isSymLink())
            return true;
        current = QDir::cleanPath(current + QLatin1Char('/') + part);
    }
    if (!labPathInside(rootCanon, current))
        return true;
    absoluteOut = current;
    return false;
}

QString fileKindForPath(const QString &relative)
{
    const QString lower = relative.toLower();
    if (lower.endsWith(QStringLiteral(".inf")))
        return QStringLiteral("inf");
    if (lower.endsWith(QStringLiteral(".dec")))
        return QStringLiteral("dec");
    if (lower.endsWith(QStringLiteral(".dsc")))
        return QStringLiteral("dsc");
    if (lower.endsWith(QStringLiteral(".fdf")))
        return QStringLiteral("fdf");
    if (lower.endsWith(QStringLiteral(".c")))
        return QStringLiteral("source");
    if (lower.endsWith(QStringLiteral(".h")) || lower.endsWith(QStringLiteral(".inc")) || lower.endsWith(QStringLiteral(".hpp")))
        return QStringLiteral("header");
    if (lower.endsWith(QStringLiteral(".md")))
        return QStringLiteral("documentation");
    if (lower.endsWith(QStringLiteral(".json")))
        return (lower == QStringLiteral("project-manifest.json") || lower.endsWith(QStringLiteral("/project-manifest.json")))
                   ? QStringLiteral("manifest")
                   : QStringLiteral("metadata");
    if (lower.endsWith(QStringLiteral(".txt")) || lower.endsWith(QStringLiteral(".nsh")) || lower.endsWith(QStringLiteral(".map")))
        return QStringLiteral("documentation");
    return QStringLiteral("other");
}

bool isIndexedTextFile(const QString &relative)
{
    const QString lower = relative.toLower();
    static const QStringList suffixes = {QStringLiteral(".c"), QStringLiteral(".h"), QStringLiteral(".hpp"), QStringLiteral(".inc"),
                                         QStringLiteral(".inf"), QStringLiteral(".dec"), QStringLiteral(".dsc"), QStringLiteral(".fdf"),
                                         QStringLiteral(".md"), QStringLiteral(".txt"), QStringLiteral(".json"), QStringLiteral(".nsh"),
                                         QStringLiteral(".map")};
    for (const QString &s : suffixes) {
        if (lower.endsWith(s))
            return true;
    }
    return relative == QStringLiteral("project-manifest.json") || relative.endsWith(QStringLiteral("/project-manifest.json"));
}

QString relativizePath(const QString &root, const QString &path)
{
    if (path.isEmpty())
        return {};
    const QString rootAbs = QDir(root).absolutePath();
    const QString rootCanon = QDir(root).canonicalPath();
    const QString abs = QFileInfo(path).isAbsolute() ? QDir::cleanPath(path) : QDir::cleanPath(rootAbs + QLatin1Char('/') + path);
    for (const QString &base : {rootCanon, rootAbs}) {
        if (base.isEmpty())
            continue;
        if (abs == base)
            return QStringLiteral(".");
        if (abs.startsWith(base + QLatin1Char('/')))
            return abs.mid(base.size() + 1);
    }
    return path.left(300);
}

DescriptorDiagnostic diagnosticFromJson(const QJsonObject &d)
{
    DescriptorDiagnostic out;
    out.severity = d.value(QStringLiteral("severity")).toString().left(16);
    out.code = d.value(QStringLiteral("code")).toString().left(80);
    out.message = d.value(QStringLiteral("message")).toString().left(900);
    out.category = d.value(QStringLiteral("category")).toString().left(40);
    const QJsonObject loc = d.value(QStringLiteral("location")).toObject();
    out.location.path = loc.value(QStringLiteral("path")).toString().left(300);
    out.location.line = loc.value(QStringLiteral("line")).toInt();
    out.location.text = loc.value(QStringLiteral("text")).toString().left(240);
    return out;
}

QJsonObject normalizedDescriptor(const QJsonObject &raw, const QString &relative, const QString &root, QVector<DescriptorDiagnostic> &aggregate)
{
    QJsonObject object = raw;
    object.insert(QStringLiteral("path"), relative.left(400));
    QJsonArray diags;
    for (const QJsonValue &v : object.value(QStringLiteral("diagnostics")).toArray()) {
        QJsonObject d = v.toObject();
        QJsonObject loc = d.value(QStringLiteral("location")).toObject();
        loc.insert(QStringLiteral("path"), relativizePath(root, loc.value(QStringLiteral("path")).toString()));
        d.insert(QStringLiteral("location"), loc);
        diags.append(d);
        if (aggregate.size() < 1024)
            aggregate.append(diagnosticFromJson(d));
    }
    object.insert(QStringLiteral("diagnostics"), diags);
    return object;
}

QString nodeId(const QString &kind, const QString &name)
{
    return kind + QLatin1Char(':') + name.toLower().left(200);
}

struct GraphBuilder {
    DevelopmentSourceInspection &inspection;

    void addNode(const QString &id, const QString &kind, const QString &name, const QString &path, const QString &state, const QString &location = {})
    {
        for (DevelopmentDependencyNode &n : inspection.nodes) {
            if (n.id == id) {
                if (state == kAmbiguous)
                    n.state = state;
                return;
            }
        }
        if (inspection.nodes.size() >= 4096)
            return;
        inspection.nodes.append({id.left(300), kind, name.left(240), path.left(300), state, location.left(30)});
    }

    void addEdge(const QString &from, const QString &to, const QString &relation, const QString &state,
                 const QString &path, int line, const QString &text, const QString &note = {})
    {
        if (inspection.edges.size() >= 8192)
            return;
        DocumentLocation loc;
        loc.path = relativizePath(inspection.workspaceRoot, path).left(300);
        loc.line = line;
        loc.text = text.left(200);
        inspection.edges.append({from.left(300), to.left(300), relation.left(64), state.left(32), loc, note.left(300)});
    }

    void diag(const QString &severity, const QString &code, const QString &message, const QString &path, int line, const QString &raw = {})
    {
        if (inspection.diagnostics.size() >= 1024)
            return;
        DescriptorDiagnostic d;
        d.severity = severity;
        d.code = code;
        d.message = message.left(900);
        d.location.path = relativizePath(inspection.workspaceRoot, path).left(300);
        d.location.line = line;
        d.location.text = raw.left(240);
        d.category = QStringLiteral("workspace");
        inspection.diagnostics.append(d);
    }
};

} // namespace

QJsonObject developmentSourceInspectionToJson(const DevelopmentSourceInspection &i)
{
    QJsonArray files, nodes, edges, diags;
    for (const DevelopmentFileEntry &f : i.files)
        files.append(QJsonObject{{QStringLiteral("path"), f.path}, {QStringLiteral("name"), f.name}, {QStringLiteral("kind"), f.kind}, {QStringLiteral("size"), static_cast<double>(f.size)}, {QStringLiteral("sha256"), f.sha256}});
    for (const DevelopmentDependencyNode &n : i.nodes)
        nodes.append(QJsonObject{{QStringLiteral("id"), n.id}, {QStringLiteral("kind"), n.kind}, {QStringLiteral("name"), n.name}, {QStringLiteral("path"), n.path}, {QStringLiteral("state"), n.state}, {QStringLiteral("location"), n.location}});
    for (const DevelopmentDependencyEdge &e : i.edges)
        edges.append(QJsonObject{{QStringLiteral("from"), e.from}, {QStringLiteral("to"), e.to}, {QStringLiteral("relation"), e.relation}, {QStringLiteral("state"), e.state}, {QStringLiteral("location"), documentLocationToJson(e.location)}, {QStringLiteral("note"), e.note}});
    for (const DescriptorDiagnostic &d : i.diagnostics.mid(0, 1024))
        diags.append(descriptorDiagnosticToJson(d));
    return QJsonObject{
        {QStringLiteral("schema"), i.schema},
        {QStringLiteral("ok"), i.ok},
        {QStringLiteral("error"), i.error.left(600)},
        {QStringLiteral("workspaceRoot"), i.workspaceRoot.left(500)},
        {QStringLiteral("manifestPath"), i.manifestPath.left(400)},
        {QStringLiteral("projectManifestPresent"), i.projectManifestPresent},
        {QStringLiteral("projectManifestValid"), i.projectManifestValid},
        {QStringLiteral("projectId"), i.projectId.left(96)},
        {QStringLiteral("projectName"), i.projectName.left(200)},
        {QStringLiteral("trustClass"), i.trustClass.left(80)},
        {QStringLiteral("trustDescription"), developmentTrustClassDescription(i.trustClass)},
        {QStringLiteral("buildAuthorized"), i.buildAuthorized},
        {QStringLiteral("revisionLabel"), i.revisionLabel.left(120)},
        {QStringLiteral("architecture"), i.architecture.left(40)},
        {QStringLiteral("sourceDigest"), i.sourceDigest},
        {QStringLiteral("counts"), QJsonObject{{QStringLiteral("files"), i.fileCount}, {QStringLiteral("packages"), i.packageCount}, {QStringLiteral("modules"), i.moduleCount}, {QStringLiteral("platforms"), i.platformCount}, {QStringLiteral("flashDefinitions"), i.flashDefinitionCount}, {QStringLiteral("sourceFiles"), i.sourceFileCount}, {QStringLiteral("nodes"), static_cast<int>(i.nodes.size())}, {QStringLiteral("edges"), static_cast<int>(i.edges.size())}}},
        {QStringLiteral("files"), files},
        {QStringLiteral("descriptors"), i.descriptors},
        {QStringLiteral("dependencyGraph"), QJsonObject{{QStringLiteral("nodes"), nodes}, {QStringLiteral("edges"), edges}}},
        {QStringLiteral("diagnostics"), diags},
        {QStringLiteral("manifest"), i.manifest},
        {QStringLiteral("truncated"), i.truncated},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(i.limitations)},
        {QStringLiteral("parsedMetadataOnly"), true},
    };
}

DevelopmentSourceInspection inspectDevelopmentSourceTree(const QString &workspaceRoot, const CancellationToken &token,
                                                         int maxFiles, qint64 maxFileBytes)
{
    DevelopmentSourceInspection out;
    out.workspaceRoot = workspaceRoot.left(500);
    out.limitations = {trDev("Source-tree inspection parses bounded descriptor declarations and declared references only. It does not evaluate EDK II macros, conditionals, expressions, build options, PCD databases, library resolution or build behavior; missing references are not proven absent from external packages.")};
    if (workspaceRoot.trimmed().isEmpty()) {
        out.error = trDev("Development workspace path is empty.");
        return out;
    }
    const QFileInfo rootInfo(workspaceRoot);
    if (!rootInfo.exists() || !rootInfo.isDir() || rootInfo.isSymLink()) {
        out.error = trDev("Development workspace must be an existing regular directory (symlinks are rejected).");
        return out;
    }
    const QString root = QDir(workspaceRoot).canonicalPath();
    if (root.isEmpty()) {
        out.error = trDev("Development workspace path cannot be resolved.");
        return out;
    }
    out.workspaceRoot = root;
    const int fileCap = std::clamp(maxFiles, 1, 10000);
    const qint64 byteCap = std::clamp<qint64>(maxFileBytes, 1024, 32LL * 1024 * 1024);
    QCryptographicHash treeDigest(QCryptographicHash::Sha256);
    int symlinkSkipped = 0;
    bool emittedCountBound = false;

    std::function<void(const QString &, int)> walk = [&](const QString &relativeDir, int depth) {
        token.throwIfCancelled();
        if (depth > 12) {
            out.truncated = true;
            return;
        }
        const QString absDir = relativeDir.isEmpty() ? root : root + QLatin1Char('/') + relativeDir;
        const QFileInfoList entries = QDir(absDir).entryInfoList(QDir::Dirs | QDir::Files | QDir::NoDotAndDotDot, QDir::Name | QDir::IgnoreCase);
        for (const QFileInfo &fi : entries) {
            token.throwIfCancelled();
            if (out.files.size() >= fileCap) {
                out.truncated = true;
                if (!emittedCountBound) {
                    emittedCountBound = true;
                    DescriptorDiagnostic d;
                    d.severity = QStringLiteral("warning");
                    d.code = QStringLiteral("file_count_bound");
                    d.message = trDev("Source tree exceeds the %1-file inspection bound; remaining entries were ignored.").arg(fileCap);
                    d.location.path = relativizePath(root, absDir);
                    if (out.diagnostics.size() < 1024)
                        out.diagnostics.append(d);
                }
                return;
            }
            const QString name = fi.fileName();
            const QString rel = relativeDir.isEmpty() ? name : relativeDir + QLatin1Char('/') + name;
            if (fi.isSymLink()) {
                if (symlinkSkipped < 16) {
                    ++symlinkSkipped;
                    DescriptorDiagnostic d;
                    d.severity = QStringLiteral("warning");
                    d.code = QStringLiteral("symlink_skipped");
                    d.message = trDev("Symbolic link '%1' was not followed during source-tree inspection.").arg(rel.left(200));
                    d.location.path = rel.left(300);
                    if (out.diagnostics.size() < 1024)
                        out.diagnostics.append(d);
                }
                continue;
            }
            if (!fi.isDir() && !fi.isFile())
                continue;
            if (fi.isDir()) {
                if (name == QStringLiteral(".firmwareScope") || name == QStringLiteral(".git") || name == QStringLiteral("Build") ||
                    name == QStringLiteral("build") || name == QStringLiteral(".cache") || name == QStringLiteral("__pycache__") ||
                    name == QStringLiteral("node_modules") || name == QStringLiteral(".svn") || name == QStringLiteral(".hg") ||
                    name.startsWith(QLatin1Char('.')))
                    continue;
                walk(rel, depth + 1);
                if (out.files.size() >= fileCap)
                    return;
                continue;
            }
            if (!isIndexedTextFile(rel))
                continue;
            if (fi.size() < 0 || fi.size() > byteCap) {
                DescriptorDiagnostic d;
                d.severity = QStringLiteral("warning");
                d.code = QStringLiteral("file_too_large");
                d.message = trDev("File '%1' exceeds the %2-byte inspection bound and was not indexed.").arg(rel.left(200)).arg(byteCap);
                d.location.path = rel.left(300);
                if (out.diagnostics.size() < 1024)
                    out.diagnostics.append(d);
                out.truncated = true;
                continue;
            }
            QByteArray bytes;
            if (!labReadRegularFile(fi.absoluteFilePath(), byteCap, bytes)) {
                DescriptorDiagnostic d;
                d.severity = QStringLiteral("warning");
                d.code = QStringLiteral("read_failed");
                d.message = trDev("File '%1' could not be read as a bounded regular non-symlink file.").arg(rel.left(200));
                d.location.path = rel.left(300);
                if (out.diagnostics.size() < 1024)
                    out.diagnostics.append(d);
                continue;
            }
            DevelopmentFileEntry entry;
            entry.path = rel;
            entry.name = name;
            entry.kind = fileKindForPath(rel);
            entry.size = bytes.size();
            entry.sha256 = labSha256Bytes(bytes);
            out.files.append(entry);
            treeDigest.addData(rel.toUtf8());
            treeDigest.addData(QByteArray(1, '\0'));
            treeDigest.addData(entry.sha256.toLatin1());
            if (entry.kind == QStringLiteral("source") || entry.kind == QStringLiteral("header")) {
                ++out.sourceFileCount;
                bool invalidEncoding = bytes.contains('\0');
                if (!invalidEncoding) {
                    QStringDecoder decoder(QStringConverter::Utf8);
                    (void)decoder.decode(bytes);
                    invalidEncoding = decoder.hasError();
                }
                if (invalidEncoding) {
                    DescriptorDiagnostic d;
                    d.severity = QStringLiteral("warning");
                    d.code = QStringLiteral("invalid_source_encoding");
                    d.message = trDev("Source file '%1' is not valid UTF-8 text; it is indexed as metadata only and cannot be loaded into the text editor.").arg(rel.left(200));
                    d.location.path = rel.left(300);
                    if (out.diagnostics.size() < 1024)
                        out.diagnostics.append(d);
                }
            }
        }
    };
    walk(QString(), 0);
    out.fileCount = out.files.size();
    out.sourceDigest = QString::fromLatin1(treeDigest.result().toHex());

    const QString manifestRel = QStringLiteral("project-manifest.json");
    for (const DevelopmentFileEntry &f : out.files) {
        if (f.path != manifestRel)
            continue;
        out.manifestPath = root + QLatin1Char('/') + manifestRel;
        out.projectManifestPresent = true;
        DevelopmentProjectManifest manifest;
        QString merr;
        if (loadDevelopmentProjectManifestFile(out.manifestPath, manifest, &merr)) {
            out.projectManifestValid = true;
            out.projectId = manifest.projectId;
            out.projectName = manifest.projectName;
            out.trustClass = manifest.trustClass;
            out.buildAuthorized = manifest.buildAuthorized;
            out.revisionLabel = manifest.revisionLabel;
            out.architecture = manifest.architecture;
            out.manifest = developmentProjectManifestToJson(manifest);
        } else {
            DescriptorDiagnostic d;
            d.severity = QStringLiteral("error");
            d.code = QStringLiteral("invalid_project_manifest");
            d.message = merr.left(600);
            d.location.path = manifestRel;
            d.category = QStringLiteral("workspace");
            out.diagnostics.append(d);
        }
    }
    if (out.projectId.isEmpty())
        out.projectId = QFileInfo(root).fileName().left(96);
    if (out.projectName.isEmpty())
        out.projectName = out.projectId;
    if (out.trustClass.isEmpty())
        out.trustClass = QString::fromLatin1(kTrustReadOnlyImported);
    if (out.architecture.isEmpty())
        out.architecture = QStringLiteral("X64");

    GraphBuilder graph{out};
    const QString workspaceNode = QStringLiteral("workspace:") + out.projectId.toLower();
    graph.addNode(workspaceNode, QStringLiteral("workspace"), out.projectName, QStringLiteral("."), kObserved);

    for (const DevelopmentFileEntry &f : out.files) {
        token.throwIfCancelled();
        if (f.kind != QStringLiteral("inf") && f.kind != QStringLiteral("dec") && f.kind != QStringLiteral("dsc") && f.kind != QStringLiteral("fdf"))
            continue;
        const QString abs = root + QLatin1Char('/') + f.path;
        QJsonObject parsed;
        if (f.kind == QStringLiteral("inf"))
            parsed = edk2InfToJson(parseEdk2InfFile(abs, token));
        else if (f.kind == QStringLiteral("dec"))
            parsed = edk2DecToJson(parseEdk2DecFile(abs, token));
        else if (f.kind == QStringLiteral("dsc"))
            parsed = edk2DscToJson(parseEdk2DscFile(abs, token));
        else
            parsed = edk2FdfToJson(parseEdk2FdfFile(abs, token));
        out.descriptors.insert(f.path, normalizedDescriptor(parsed, f.path, root, out.diagnostics));
    }

    QMap<QString, QString> packagePathToNode;
    QMap<QString, QString> packageNodeToPath;
    QMap<QString, QString> modulePathToNode;
    QMap<QString, QString> moduleNodeToPath;
    QMap<QString, QString> platformNodeToPath;
    QMap<QString, QString> libraryOrigin;
    QStringList fdfPaths;
    for (const DevelopmentFileEntry &f : out.files) {
        if (f.kind == QStringLiteral("fdf"))
            fdfPaths.append(f.path);
    }

    QStringList orderedDescriptorPaths;
    for (auto it = out.descriptors.constBegin(); it != out.descriptors.constEnd(); ++it)
        orderedDescriptorPaths.append(it.key());
    std::sort(orderedDescriptorPaths.begin(), orderedDescriptorPaths.end(), [&](const QString &a, const QString &b) {
        auto rank = [&](const QString &path) {
            const QString k = out.descriptors.value(path).toObject().value(QStringLiteral("kind")).toString();
            if (k == QStringLiteral("dec"))
                return 0;
            if (k == QStringLiteral("inf"))
                return 1;
            if (k == QStringLiteral("dsc"))
                return 2;
            return 3;
        };
        const int ra = rank(a), rb = rank(b);
        return ra != rb ? ra < rb : a < b;
    });
    for (const QString &rel : orderedDescriptorPaths) {
        const QJsonObject j = out.descriptors.value(rel).toObject();
        const QString kind = j.value(QStringLiteral("kind")).toString();
        if (!j.value(QStringLiteral("ok")).toBool(false))
            continue;
        if (kind == QStringLiteral("dec")) {
            QString pkgName = j.value(QStringLiteral("packageName")).toString().trimmed();
            if (pkgName.isEmpty())
                pkgName = QFileInfo(rel).completeBaseName();
            const QString id = nodeId(QStringLiteral("package"), pkgName);
            if (packageNodeToPath.contains(id)) {
                graph.addNode(id, QStringLiteral("package"), pkgName, rel, kAmbiguous, rel);
                graph.diag(QStringLiteral("warning"), QStringLiteral("duplicate_package_name"),
                           trDev("Multiple DEC packages declare package name '%1' (%2 and %3).").arg(pkgName.left(120), packageNodeToPath.value(id).left(160), rel.left(160)), rel, 0);
            } else {
                graph.addNode(id, QStringLiteral("package"), pkgName, rel, kObserved, rel);
                packageNodeToPath.insert(id, rel);
                packagePathToNode.insert(rel, id);
                ++out.packageCount;
            }
            graph.addEdge(workspaceNode, id, QStringLiteral("declares_package"), kObserved, rel, 0, j.value(QStringLiteral("packageGuid")).toString().left(120));
            for (const QJsonValue &lv : j.value(QStringLiteral("libraryClasses")).toArray()) {
                const QJsonObject l = lv.toObject();
                const QString name = l.value(QStringLiteral("name")).toString().trimmed();
                if (name.isEmpty())
                    continue;
                const QString lid = nodeId(QStringLiteral("library_class"), name);
                if (libraryOrigin.contains(lid) && libraryOrigin.value(lid) != pkgName) {
                    graph.addNode(lid, QStringLiteral("library_class"), name, l.value(QStringLiteral("value")).toString(), kAmbiguous, rel);
                } else {
                    libraryOrigin.insert(lid, pkgName);
                    graph.addNode(lid, QStringLiteral("library_class"), name, l.value(QStringLiteral("value")).toString(), kObserved, rel);
                }
                graph.addEdge(id, lid, QStringLiteral("declares_library_class"), kObserved, rel, l.value(QStringLiteral("line")).toInt(), name);
            }
            for (const QJsonValue &iv : j.value(QStringLiteral("includes")).toArray()) {
                const QJsonObject inc = iv.toObject();
                const QString includeRel = normalizedRel(inc.value(QStringLiteral("name")).toString());
                QString incAbs;
                const bool rejected = pathRejected(root, includeRel, incAbs);
                const bool exists = !rejected && QFileInfo(incAbs).exists() && QFileInfo(incAbs).isDir();
                const QString target = nodeId(QStringLiteral("workspace"), includeRel.isEmpty() ? QStringLiteral("include") : includeRel);
                graph.addNode(target, QStringLiteral("workspace"), includeRel, includeRel, exists ? kObserved : QStringLiteral("missing_reference"), rel);
                graph.addEdge(id, target, QStringLiteral("declares_include_path"), exists ? kObserved : kMissing, rel, inc.value(QStringLiteral("line")).toInt(), includeRel);
                if (rejected)
                    graph.diag(QStringLiteral("warning"), QStringLiteral("unsafe_reference"),
                               trDev("DEC include path '%1' is unsafe or escapes the workspace.").arg(includeRel.left(200)), rel, inc.value(QStringLiteral("line")).toInt());
            }
        } else if (kind == QStringLiteral("inf")) {
            QString modName = j.value(QStringLiteral("baseName")).toString().trimmed();
            if (modName.isEmpty())
                modName = QFileInfo(rel).completeBaseName();
            const QString id = nodeId(QStringLiteral("module"), modName);
            if (moduleNodeToPath.contains(id)) {
                graph.addNode(id, QStringLiteral("module"), modName, rel, kAmbiguous, rel);
                graph.diag(QStringLiteral("warning"), QStringLiteral("duplicate_module_name"),
                           trDev("Multiple INF modules declare BASE_NAME '%1' (%2 and %3).").arg(modName.left(120), moduleNodeToPath.value(id).left(160), rel.left(160)), rel, 0);
            } else {
                graph.addNode(id, QStringLiteral("module"), modName, rel, kObserved, rel);
                moduleNodeToPath.insert(id, rel);
                ++out.moduleCount;
            }
            modulePathToNode.insert(rel, id);
            graph.addEdge(workspaceNode, id, QStringLiteral("declares_module"), kObserved, rel, 0, j.value(QStringLiteral("moduleType")).toString().left(80));
            const QString infDir = QFileInfo(rel).path() == QStringLiteral(".") ? QString() : QFileInfo(rel).path();
            QSet<QString> seenSources;
            for (const QJsonValue &sv : j.value(QStringLiteral("sources")).toArray()) {
                const QJsonObject s = sv.toObject();
                const QString declPath = normalizedRel(s.value(QStringLiteral("path")).toString());
                const QString srcRel = normalizedRel(infDir.isEmpty() ? declPath : infDir + QLatin1Char('/') + declPath);
                QString srcAbs;
                const bool rejected = pathRejected(root, srcRel, srcAbs);
                const bool exists = !rejected && QFileInfo(srcAbs).exists() && QFileInfo(srcAbs).isFile() && !QFileInfo(srcAbs).isSymLink();
                const QString target = QStringLiteral("source_file:") + (rejected ? declPath.toLower() : srcRel.toLower());
                graph.addNode(target, QStringLiteral("source_file"), rejected ? declPath : srcRel, rejected ? declPath : srcRel,
                              exists ? kObserved : QStringLiteral("missing_reference"), rel);
                const QString arch = s.value(QStringLiteral("architecture")).toString();
                const QString key = target + QLatin1Char('|') + arch;
                if (seenSources.contains(key))
                    graph.diag(QStringLiteral("warning"), QStringLiteral("duplicate_declaration"),
                               trDev("Module '%1' declares source '%2' more than once.").arg(modName.left(100), declPath.left(160)), rel, s.value(QStringLiteral("line")).toInt());
                seenSources.insert(key);
                graph.addEdge(id, target, QStringLiteral("declares_source"), exists ? kObserved : kMissing, rel,
                              s.value(QStringLiteral("line")).toInt(), s.value(QStringLiteral("raw")).toString(), arch.isEmpty() ? QString() : QStringLiteral("arch=") + arch);
                if (!exists)
                    graph.diag(rejected ? QStringLiteral("error") : QStringLiteral("warning"), QStringLiteral("missing_source"),
                               trDev("Declared source '%1' of module '%2' is missing or unsafe.").arg(srcRel.left(180), modName.left(100)), rel, s.value(QStringLiteral("line")).toInt());
            }
            QSet<QString> seenPackages;
            for (const QJsonValue &rv : j.value(QStringLiteral("packages")).toArray()) {
                const QJsonObject r = rv.toObject();
                const QString name = r.value(QStringLiteral("name")).toString().trimmed();
                if (name.isEmpty())
                    continue;
                const int line = r.value(QStringLiteral("line")).toInt();
                const QString arch = r.value(QStringLiteral("architecture")).toString();
                const QString pkgRel = normalizedRel(name);
                if (seenPackages.contains(pkgRel.toLower() + QLatin1Char('|') + arch))
                    graph.diag(QStringLiteral("warning"), QStringLiteral("duplicate_declaration"),
                               trDev("Module '%1' repeats package reference '%2'.").arg(modName.left(100), name.left(160)), rel, line);
                seenPackages.insert(pkgRel.toLower() + QLatin1Char('|') + arch);
                const QString target = packagePathToNode.value(pkgRel);
                const bool found = !target.isEmpty();
                const QString targetId = found ? target : QStringLiteral("missing:package:") + pkgRel.toLower();
                graph.addNode(targetId, QStringLiteral("package"), found ? QFileInfo(pkgRel).completeBaseName() : pkgRel, pkgRel,
                              found ? kObserved : QStringLiteral("missing_reference"), rel);
                graph.addEdge(id, targetId, QStringLiteral("uses_package"), found ? kObserved : kMissing, rel, line, name,
                              arch.isEmpty() ? QString() : QStringLiteral("arch=") + arch);
                if (!found)
                    graph.diag(QStringLiteral("info"), QStringLiteral("unresolved_reference"),
                               trDev("Module '%1' package reference '%2' is not declared in the inspected workspace tree.").arg(modName.left(100), name.left(180)), rel, line);
            }
            QSet<QString> seenLibs;
            for (const QJsonValue &rv : j.value(QStringLiteral("libraryClasses")).toArray()) {
                const QJsonObject r = rv.toObject();
                const QString name = r.value(QStringLiteral("name")).toString().trimmed();
                if (name.isEmpty())
                    continue;
                const int line = r.value(QStringLiteral("line")).toInt();
                const QString arch = r.value(QStringLiteral("architecture")).toString();
                if (seenLibs.contains(name.toLower() + QLatin1Char('|') + arch))
                    graph.diag(QStringLiteral("warning"), QStringLiteral("duplicate_declaration"),
                               trDev("Module '%1' repeats library class reference '%2'.").arg(modName.left(100), name.left(160)), rel, line);
                seenLibs.insert(name.toLower() + QLatin1Char('|') + arch);
                const QString lid = nodeId(QStringLiteral("library_class"), name);
                const bool found = libraryOrigin.contains(lid);
                const QString targetId = found ? lid : QStringLiteral("missing:library_class:") + name.toLower();
                graph.addNode(targetId, QStringLiteral("library_class"), name, name, found ? kObserved : QStringLiteral("missing_reference"), rel);
                graph.addEdge(id, targetId, QStringLiteral("uses_library_class"), found ? kObserved : kMissing, rel, line, name,
                              arch.isEmpty() ? QString() : QStringLiteral("arch=") + arch);
                if (!found)
                    graph.diag(QStringLiteral("info"), QStringLiteral("unresolved_reference"),
                               trDev("Module '%1' library class reference '%2' is not declared in the inspected workspace tree.").arg(modName.left(100), name.left(180)), rel, line);
            }
        } else if (kind == QStringLiteral("dsc")) {
            QString platName = j.value(QStringLiteral("platformName")).toString().trimmed();
            if (platName.isEmpty())
                platName = QFileInfo(rel).completeBaseName();
            const QString id = nodeId(QStringLiteral("platform"), platName);
            const bool duplicate = platformNodeToPath.contains(id);
            if (duplicate) {
                graph.addNode(id, QStringLiteral("platform"), platName, rel, kAmbiguous, rel);
                graph.diag(QStringLiteral("warning"), QStringLiteral("duplicate_platform_name"),
                           trDev("Multiple DSC platforms declare PLATFORM_NAME '%1'.").arg(platName.left(120)), rel, 0);
            } else {
                graph.addNode(id, QStringLiteral("platform"), platName, rel, kObserved, rel);
                platformNodeToPath.insert(id, rel);
                ++out.platformCount;
            }
            graph.addEdge(workspaceNode, id, QStringLiteral("declares_platform"), duplicate ? kAmbiguous : kObserved, rel, 0, platName);
            QSet<QString> seenComponents;
            for (const QJsonValue &cv : j.value(QStringLiteral("components")).toArray()) {
                const QJsonObject c = cv.toObject();
                const QString cRel = normalizedRel(c.value(QStringLiteral("path")).toString());
                const QString arch = c.value(QStringLiteral("architecture")).toString();
                if (seenComponents.contains(cRel.toLower() + QLatin1Char('|') + arch))
                    graph.diag(QStringLiteral("warning"), QStringLiteral("duplicate_declaration"),
                               trDev("Platform '%1' repeats component '%2'.").arg(platName.left(100), cRel.left(160)), rel, c.value(QStringLiteral("line")).toInt());
                seenComponents.insert(cRel.toLower() + QLatin1Char('|') + arch);
                const QString targetId = modulePathToNode.value(cRel);
                const bool found = !targetId.isEmpty();
                const QString target = found ? targetId : QStringLiteral("missing:component:") + cRel.toLower();
                graph.addNode(target, QStringLiteral("module"), found ? QFileInfo(cRel).completeBaseName() : cRel, cRel,
                              found ? kObserved : QStringLiteral("missing_reference"), rel);
                graph.addEdge(id, target, QStringLiteral("references_component"), found ? kObserved : kMissing, rel,
                              c.value(QStringLiteral("line")).toInt(), cRel, arch.isEmpty() ? QString() : QStringLiteral("arch=") + arch);
                if (!found)
                    graph.diag(QStringLiteral("warning"), QStringLiteral("missing_component"),
                               trDev("Platform component '%1' is not present in the inspected workspace.").arg(cRel.left(200)), rel, c.value(QStringLiteral("line")).toInt());
            }
            for (const QJsonValue &lv : j.value(QStringLiteral("libraryClasses")).toArray()) {
                const QJsonObject l = lv.toObject();
                const QString name = l.value(QStringLiteral("name")).toString().trimmed();
                if (name.isEmpty())
                    continue;
                const QString lid = nodeId(QStringLiteral("library_class"), name);
                const bool found = libraryOrigin.contains(lid);
                const QString targetId = found ? lid : QStringLiteral("missing:library_class:") + name.toLower();
                graph.addNode(targetId, QStringLiteral("library_class"), name, l.value(QStringLiteral("value")).toString(),
                              found ? kObserved : QStringLiteral("missing_reference"), rel);
                graph.addEdge(id, targetId, QStringLiteral("configures_library_class"), found ? kObserved : kMissing, rel,
                              l.value(QStringLiteral("line")).toInt(), name);
            }
            const QString flashRel = normalizedRel(j.value(QStringLiteral("flashDefinition")).toString());
            if (!flashRel.isEmpty()) {
                const bool exists = fdfPaths.contains(flashRel);
                const QString targetId = QStringLiteral("flash_definition:") + flashRel.toLower();
                graph.addNode(targetId, QStringLiteral("flash_definition"), flashRel, flashRel,
                              exists ? kObserved : QStringLiteral("missing_reference"), rel);
                graph.addEdge(id, targetId, QStringLiteral("references_flash_definition"), exists ? kObserved : kMissing, rel, 0, flashRel);
                if (!exists)
                    graph.diag(QStringLiteral("info"), QStringLiteral("unresolved_reference"),
                               trDev("Platform flash definition '%1' is not present in the inspected workspace.").arg(flashRel.left(200)), rel, 0);
            }
        } else if (kind == QStringLiteral("fdf")) {
            const QString fdfId = QStringLiteral("flash_definition:") + rel.toLower();
            graph.addNode(fdfId, QStringLiteral("flash_definition"), rel, rel, kObserved, rel);
            for (const QJsonValue &cv : j.value(QStringLiteral("components")).toArray()) {
                const QJsonObject c = cv.toObject();
                const QString path = normalizedRel(c.value(QStringLiteral("path")).toString());
                if (!path.toLower().endsWith(QStringLiteral(".inf")))
                    continue;
                const QString targetId = modulePathToNode.value(path);
                const bool found = !targetId.isEmpty();
                const QString target = found ? targetId : QStringLiteral("missing:component:") + path.toLower();
                graph.addNode(target, QStringLiteral("module"), found ? QFileInfo(path).completeBaseName() : path, path,
                              found ? kObserved : QStringLiteral("missing_reference"), rel);
                graph.addEdge(fdfId, target, QStringLiteral("references_component"), found ? kObserved : kMissing, rel,
                              c.value(QStringLiteral("line")).toInt(), path);
                if (!found)
                    graph.diag(QStringLiteral("info"), QStringLiteral("unresolved_reference"),
                               trDev("FDF references module '%1' which is not declared in the inspected workspace.").arg(path.left(200)), rel, c.value(QStringLiteral("line")).toInt());
            }
        }
    }
    out.flashDefinitionCount = static_cast<int>(fdfPaths.size());
    out.ok = true;
    out.error.clear();
    return out;
}

DevelopmentFileRead readDevelopmentSourceFile(const QString &workspaceRoot, const QString &relativePath, qint64 maxBytes)
{
    DevelopmentFileRead out;
    out.path = relativePath.left(400);
    if (workspaceRoot.trimmed().isEmpty()) {
        out.error = trDev("Development workspace path is empty.");
        return out;
    }
    const QFileInfo rootInfo(workspaceRoot);
    if (!rootInfo.exists() || !rootInfo.isDir() || rootInfo.isSymLink()) {
        out.error = trDev("Development workspace is missing or not a regular directory.");
        return out;
    }
    const QString root = QDir(workspaceRoot).canonicalPath();
    const QString rel = normalizedRel(relativePath);
    if (hasInternalStoreComponent(rel)) {
        out.error = trDev("Internal development store files cannot be opened in the source editor.");
        return out;
    }
    QString abs;
    if (pathRejected(root, rel, abs)) {
        out.error = trDev("Source path is unsafe, escapes the workspace or contains a symbolic link.");
        return out;
    }
    const QFileInfo fi(abs);
    if (!fi.exists() || !fi.isFile() || fi.isSymLink()) {
        out.error = trDev("Source file does not exist or is not a regular non-symlink file.");
        return out;
    }
    const qint64 cap = std::clamp<qint64>(maxBytes, 1024, 4LL * 1024 * 1024);
    if (fi.size() < 0 || fi.size() > cap) {
        out.error = trDev("Source file exceeds the %1-byte editor bound.").arg(cap);
        return out;
    }
    QByteArray bytes;
    QString err;
    if (!labReadRegularFile(abs, cap, bytes, &err)) {
        out.error = err;
        return out;
    }
    if (!strictUtf8(bytes)) {
        out.error = trDev("Source file is not valid UTF-8 text or contains binary NUL bytes; invalid encoding is not silently replaced.");
        return out;
    }
    const QString text = QString::fromUtf8(bytes);
    out.ok = true;
    out.text = text;
    out.sha256 = labSha256Bytes(bytes);
    out.size = bytes.size();
    out.mtimeMs = fi.lastModified().toMSecsSinceEpoch();
    out.readOnly = !fi.isWritable();
    return out;
}

DevelopmentFileWriteResult writeDevelopmentSourceFile(const QString &workspaceRoot, const QString &relativePath,
                                                      const QByteArray &bytes,
                                                      const DevelopmentFileWriteOptions &options,
                                                      const CancellationToken &token)
{
    DevelopmentFileWriteResult out;
    out.path = relativePath.left(400);
    token.throwIfCancelled();
    if (workspaceRoot.trimmed().isEmpty()) {
        out.error = trDev("Development workspace path is empty.");
        return out;
    }
    const QFileInfo rootInfo(workspaceRoot);
    if (!rootInfo.exists() || !rootInfo.isDir() || rootInfo.isSymLink() || !rootInfo.isWritable()) {
        out.error = trDev("Development workspace is missing, read-only or not a regular directory.");
        return out;
    }
    const QString root = QDir(workspaceRoot).canonicalPath();
    const QString rel = normalizedRel(relativePath);
    if (hasInternalStoreComponent(rel)) {
        out.error = trDev("Writes inside the internal .firmwareScope or validation workspace store are refused.");
        return out;
    }
    QString abs;
    if (pathRejected(root, rel, abs)) {
        out.error = trDev("Source path is unsafe, escapes the workspace or contains a symbolic link.");
        return out;
    }
    if (bytes.size() > 2 * 1024 * 1024) {
        out.error = trDev("Source content exceeds the 2 MiB editor write bound.");
        return out;
    }
    if (!strictUtf8(bytes)) {
        out.error = trDev("Source content is not valid UTF-8 or contains binary NUL bytes and is refused.");
        return out;
    }
    const QFileInfo fi(abs);
    const QString parent = QFileInfo(abs).absolutePath();
    const QFileInfo parentInfo(parent);
    const QString parentRel = relativizePath(root, parent);
    QString parentCheckAbs;
    const bool parentRejected = parent == root ? false : pathRejected(root, parentRel, parentCheckAbs);
    if (!parentInfo.exists() || !parentInfo.isDir() || parentInfo.isSymLink() || !parentInfo.isWritable() || parentRejected) {
        out.error = trDev("Destination directory is missing, read-only, outside the workspace or symbolic.");
        return out;
    }
    if (options.requireProjectMember) {
        const DevelopmentSourceInspection inspection = inspectDevelopmentSourceTree(root, token, 2048, 1024 * 1024);
        bool member = false;
        for (const DevelopmentFileEntry &f : inspection.files)
            member = member || f.path == rel;
        if (!member && !options.create) {
            out.error = trDev("Refusing to overwrite a path that is not an inspected project text file.");
            return out;
        }
    }
    if (options.create) {
        if (fi.exists() || fi.isSymLink()) {
            out.error = trDev("New source file already exists; no-clobber policy refused creation.");
            return out;
        }
    } else {
        if (!fi.exists() || !fi.isFile() || fi.isSymLink()) {
            out.error = trDev("Source file does not exist or is not a regular non-symlink file.");
            return out;
        }
        if (!fi.isWritable()) {
            out.error = trDev("Source file is read-only; change refused.");
            return out;
        }
        if (!options.expectedSha256.isEmpty()) {
            QString currentSha;
            QString herr;
            if (!labSha256File(abs, 4 * 1024 * 1024, currentSha, nullptr, &herr)) {
                out.error = herr;
                return out;
            }
            if (currentSha.compare(options.expectedSha256.trimmed(), Qt::CaseInsensitive) != 0) {
                out.externalModification = true;
                out.error = trDev("Source file changed externally since it was loaded; reload before saving.");
                return out;
            }
        }
    }
    QString werr;
    if (!labWriteFileAtomic(abs, bytes, !options.create, false, &werr)) {
        out.error = werr;
        return out;
    }
    out.ok = true;
    out.created = options.create;
    out.sha256 = labSha256Bytes(bytes);
    out.size = bytes.size();
    return out;
}

DevelopmentSearchResult searchDevelopmentSourceFiles(const QString &workspaceRoot, const QString &query, int maxResults,
                                                     const CancellationToken &token)
{
    DevelopmentSearchResult out;
    out.query = query.trimmed().left(200);
    if (workspaceRoot.trimmed().isEmpty()) {
        out.error = trDev("Development workspace path is empty.");
        return out;
    }
    if (out.query.isEmpty()) {
        out.error = trDev("Search query is empty.");
        return out;
    }
    const QFileInfo rootInfo(workspaceRoot);
    if (!rootInfo.exists() || !rootInfo.isDir() || rootInfo.isSymLink()) {
        out.error = trDev("Development workspace is missing or not a regular directory.");
        return out;
    }
    const QString root = QDir(workspaceRoot).canonicalPath();
    const int limit = std::clamp(maxResults, 1, 1000);
    const DevelopmentSourceInspection inspection = inspectDevelopmentSourceTree(root, token, 2048, 1024 * 1024);
    if (!inspection.ok) {
        out.error = inspection.error;
        return out;
    }
    QSet<QString> textKinds = {QStringLiteral("source"), QStringLiteral("header"), QStringLiteral("inf"), QStringLiteral("dec"),
                               QStringLiteral("dsc"), QStringLiteral("fdf"), QStringLiteral("documentation"), QStringLiteral("manifest"), QStringLiteral("metadata")};
    for (const DevelopmentFileEntry &f : inspection.files) {
        token.throwIfCancelled();
        if (!textKinds.contains(f.kind))
            continue;
        ++out.scannedFiles;
        const DevelopmentFileRead fr = readDevelopmentSourceFile(root, f.path, 1024 * 1024);
        if (!fr.ok)
            continue;
        const QStringList lines = fr.text.split(QLatin1Char('\n'));
        for (int i = 0; i < lines.size(); ++i) {
            const int col = lines.at(i).indexOf(out.query, 0, Qt::CaseInsensitive);
            if (col < 0)
                continue;
            out.hits.append({f.path, i + 1, col + 1, lines.at(i).trimmed().left(240)});
            if (out.hits.size() >= limit) {
                out.truncated = true;
                out.ok = true;
                return out;
            }
        }
        if (out.scannedFiles >= 512) {
            out.truncated = true;
            break;
        }
    }
    out.ok = true;
    return out;
}

} // namespace fs
