#include "research/FilesystemEvolution.h"

#include "comparison/ExecutableCompare.h"
#include "core/Version.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QMap>
#include <QSet>

#include <algorithm>
#include <limits>
#include <vector>

namespace fs {
namespace {

QString trFsEvo(const char *text)
{
    return QCoreApplication::translate("FilesystemEvolution", text);
}

QString cleanPath(const EmbeddedNode &node)
{
    if (!node.path.trimmed().isEmpty())
        return node.path.trimmed().left(600);
    return node.name.trimmed().left(600);
}

QString directoryOf(const QString &path)
{
    const int slash = path.lastIndexOf(QLatin1Char('/'));
    return slash > 0 ? path.left(slash) : QStringLiteral("/");
}

QString baseNameOf(const QString &path)
{
    const int slash = path.lastIndexOf(QLatin1Char('/'));
    return slash >= 0 ? path.mid(slash + 1) : path;
}

QString sha256HexLocal(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

bool readNodeBytesLimited(const EmbeddedNode &node, uint64_t maxBytes, const CancellationToken &token, QByteArray &out)
{
    if (!node.content || !node.content->read)
        return false;
    const uint64_t size = node.content->size;
    if (size > maxBytes || size > static_cast<uint64_t>(std::numeric_limits<qsizetype>::max()))
        return false;
    out.clear();
    if (size == 0)
        return true;
    out.reserve(static_cast<qsizetype>(size));
    uint64_t pos = 0;
    while (pos < size) {
        token.throwIfCancelled();
        const uint64_t take = std::min<uint64_t>(256 * 1024, size - pos);
        QString err;
        const QByteArray chunk = node.content->read(pos, take, &err, token);
        if (!err.isEmpty() || static_cast<uint64_t>(chunk.size()) != take)
            return false;
        out.append(chunk);
        pos += take;
    }
    return true;
}

bool hashNodeContent(const EmbeddedNode &node, uint64_t maxBytes, const CancellationToken &token, QString &shaOut)
{
    if (!node.content || !node.content->read)
        return false;
    const uint64_t size = node.content->size;
    if (size > maxBytes)
        return false;
    QCryptographicHash h(QCryptographicHash::Sha256);
    uint64_t pos = 0;
    while (pos < size) {
        token.throwIfCancelled();
        const uint64_t take = std::min<uint64_t>(256 * 1024, size - pos);
        QString err;
        const QByteArray chunk = node.content->read(pos, take, &err, token);
        if (!err.isEmpty() || static_cast<uint64_t>(chunk.size()) != take)
            return false;
        h.addData(chunk);
        pos += take;
    }
    shaOut = QString::fromLatin1(h.result().toHex());
    return true;
}

bool validSha(const QString &s)
{
    return s.size() == 64;
}

struct Entry {
    QString path;
    QString sha256;
    uint64_t size = 0;
    EmbeddedNodeKind kind = EmbeddedNodeKind::File;
    QString fileType;
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t inode = 0;
    uint32_t nlink = 0;
    QString linkTarget;
    bool executable = false;
    const EmbeddedNode *node = nullptr;
};

QString categoryFor(const Entry &e)
{
    if (e.kind == EmbeddedNodeKind::Symlink)
        return QStringLiteral("symlink");
    if (e.kind == EmbeddedNodeKind::Hardlink)
        return QStringLiteral("hardlink");
    const QString ft = e.fileType.toLower();
    const QString base = baseNameOf(e.path).toLower();
    if (ft.contains(QStringLiteral("elf")) || ft.contains(QStringLiteral("pe")) || ft.contains(QStringLiteral("executable")) ||
        base.endsWith(QStringLiteral(".elf")) || base.endsWith(QStringLiteral(".exe")) || e.executable) {
        if (base.contains(QStringLiteral(".so")) || ft.contains(QStringLiteral("library")) || ft.contains(QStringLiteral("shared")))
            return QStringLiteral("library");
        return QStringLiteral("executable");
    }
    if (base.endsWith(QStringLiteral(".ko")) || ft.contains(QStringLiteral("kernel-module")) || ft.contains(QStringLiteral("kernel_module")))
        return QStringLiteral("kernel_module");
    if (base.contains(QStringLiteral(".so")) || ft.contains(QStringLiteral("library")))
        return QStringLiteral("library");
    if (ft.contains(QStringLiteral("script")) || base.endsWith(QStringLiteral(".sh")))
        return QStringLiteral("script");
    if (ft.contains(QStringLiteral("web")) || base.endsWith(QStringLiteral(".html")) || base.endsWith(QStringLiteral(".js")) || base.endsWith(QStringLiteral(".css")))
        return QStringLiteral("web");
    if (ft.contains(QStringLiteral("config")) || base.endsWith(QStringLiteral(".conf")) || base.endsWith(QStringLiteral(".cnf")) ||
        base.endsWith(QStringLiteral(".ini")) || base.endsWith(QStringLiteral(".json")) || base.endsWith(QStringLiteral(".xml")) ||
        base.startsWith(QStringLiteral("os-release")) || base.contains(QStringLiteral("package")))
        return QStringLiteral("config");
    return QStringLiteral("file");
}

QString modeText(uint32_t mode)
{
    return QStringLiteral("0%1").arg(mode & 07777u, 4, 8, QLatin1Char('0'));
}

void addEvidence(FsEntryChange &c, int maxEvidence, const QString &text)
{
    if (c.evidence.size() < maxEvidence && !text.isEmpty())
        c.evidence.append(text.left(500));
}

QStringList computeTextDiff(const QByteArray &oldBytes, const QByteArray &newBytes, bool &truncated, int maxLines,
                            int maxDiffBytes, const CancellationToken &token)
{
    QStringList diff;
    truncated = false;
    if (oldBytes.size() > maxDiffBytes || newBytes.size() > maxDiffBytes ||
        oldBytes.left(4096).contains('\0') || newBytes.left(4096).contains('\0')) {
        truncated = true;
        diff.append(trFsEvo("[bounded text difference unavailable: file exceeds text bound or contains binary bytes]"));
        return diff;
    }
    QString oldText = QString::fromUtf8(oldBytes);
    QString newText = QString::fromUtf8(newBytes);
    oldText.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    newText.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    QStringList a = oldText.split(QLatin1Char('\n'), Qt::KeepEmptyParts);
    QStringList b = newText.split(QLatin1Char('\n'), Qt::KeepEmptyParts);
    const int lineCap = std::max(50, maxLines * 2);
    if (a.size() > lineCap || b.size() > lineCap) {
        truncated = true;
        diff.append(trFsEvo("[bounded text difference truncated: %1 lines old, %2 lines new]").arg(a.size()).arg(b.size()));
        const int keep = std::min(lineCap, std::max(20, maxLines / 2));
        a = a.mid(0, keep);
        b = b.mid(0, keep);
    }
    const qint64 cells = static_cast<qint64>(a.size()) * static_cast<qint64>(b.size());
    if (cells > 400000) {
        truncated = true;
        diff.append(trFsEvo("[text files too large for line-level LCS within bound: %1 x %2 lines]").arg(a.size()).arg(b.size()));
        diff.append(trFsEvo("Old content SHA-256 differs from new content SHA-256; full byte comparison available through binary comparison."));
        return diff;
    }
    const int n = static_cast<int>(a.size());
    const int m = static_cast<int>(b.size());
    std::vector<int> dp(static_cast<size_t>((n + 1) * (m + 1)), 0);
    auto at = [&](int i, int j) -> int & { return dp[static_cast<size_t>(i) * static_cast<size_t>(m + 1) + static_cast<size_t>(j)]; };
    for (int i = n - 1; i >= 0; --i) {
        for (int j = m - 1; j >= 0; --j) {
            token.throwIfCancelled();
            if (a[i] == b[j])
                at(i, j) = at(i + 1, j + 1) + 1;
            else
                at(i, j) = std::max(at(i + 1, j), at(i, j + 1));
        }
    }
    int i = 0;
    int j = 0;
    bool clipped = false;
    auto pushLine = [&](const QString &line) {
        if (diff.size() >= maxLines) {
            clipped = true;
            return;
        }
        diff.append(line.left(320));
    };
    while (i < n && j < m) {
        if (a[i] == b[j]) {
            pushLine(QStringLiteral("  ") + a[i]);
            ++i;
            ++j;
        } else if (at(i + 1, j) >= at(i, j + 1)) {
            pushLine(QStringLiteral("- ") + a[i]);
            ++i;
        } else {
            pushLine(QStringLiteral("+ ") + b[j]);
            ++j;
        }
    }
    while (i < n)
        pushLine(QStringLiteral("- ") + a[i++]);
    while (j < m)
        pushLine(QStringLiteral("+ ") + b[j++]);
    if (clipped) {
        truncated = true;
        if (diff.size() >= maxLines)
            diff[maxLines - 1] = trFsEvo("[text difference output truncated at %1 lines]").arg(maxLines);
    }
    return diff;
}

void compareExecutableEntries(const Entry &oldE, const Entry &newE, const FilesystemEvolutionOptions &options,
                              const CancellationToken &token, FsEntryChange &change)
{
    if (!options.compareExecutables || !oldE.node || !newE.node)
        return;
    const uint64_t maxBytes = static_cast<uint64_t>(std::max(1024, options.maxExecutableCompareBytes));
    QByteArray oldBytes;
    QByteArray newBytes;
    if (!readNodeBytesLimited(*oldE.node, maxBytes, token, oldBytes) ||
        !readNodeBytesLimited(*newE.node, maxBytes, token, newBytes)) {
        addEvidence(change, options.maxEvidence, trFsEvo("Executable metadata comparison skipped: payload exceeds bound or is unreadable."));
        return;
    }
    const ExecutableComparisonResult cmp = compareExecutablePayloads(
        Bytes(reinterpret_cast<const uint8_t *>(oldBytes.constData()), static_cast<size_t>(oldBytes.size())),
        Bytes(reinterpret_cast<const uint8_t *>(newBytes.constData()), static_cast<size_t>(newBytes.size())), token);
    if (!cmp.ok) {
        addEvidence(change, options.maxEvidence, trFsEvo("Executable comparison unsupported: %1").arg(cmp.summary.left(300)));
        return;
    }
    change.executableClassification = executableChangeClassKey(cmp.classification);
    addEvidence(change, options.maxEvidence, trFsEvo("Executable classification: %1 (%2).").arg(executableChangeClassKey(cmp.classification), cmp.summary.left(300)));
    if (cmp.classification != ExecutableChangeClass::Identical && cmp.classification != ExecutableChangeClass::Unsupported) {
        if (cmp.classification == ExecutableChangeClass::MetadataOnly || cmp.classification == ExecutableChangeClass::SymbolTableOnly ||
            cmp.classification == ExecutableChangeClass::ImportsExportsChanged)
            change.executableMetadataChanged = true;
        else
            change.executableMetadataChanged = true;
    }
    const QSet<QString> oldNeeded(cmp.oldExecutable.needed.cbegin(), cmp.oldExecutable.needed.cend());
    const QSet<QString> newNeeded(cmp.newExecutable.needed.cbegin(), cmp.newExecutable.needed.cend());
    QStringList added;
    QStringList removed;
    for (const QString &lib : newNeeded) {
        if (!oldNeeded.contains(lib))
            added.append(lib);
    }
    for (const QString &lib : oldNeeded) {
        if (!newNeeded.contains(lib))
            removed.append(lib);
    }
    added.sort();
    removed.sort();
    if (!added.isEmpty() || !removed.isEmpty()) {
        change.libraryDependencyChanged = true;
        for (const QString &lib : added.mid(0, 12))
            change.libraryChanges.append(QStringLiteral("+ %1").arg(lib.left(160)));
        for (const QString &lib : removed.mid(0, 12))
            change.libraryChanges.append(QStringLiteral("- %1").arg(lib.left(160)));
        addEvidence(change, options.maxEvidence, trFsEvo("Library dependency metadata changed: %1 added, %2 removed.").arg(added.size()).arg(removed.size()));
    }
    if (cmp.oldExecutable.importedSymbols != cmp.newExecutable.importedSymbols || cmp.oldExecutable.exportedSymbols != cmp.newExecutable.exportedSymbols)
        addEvidence(change, options.maxEvidence, trFsEvo("Imported/exported symbol sets differ between executable versions."));
    if (cmp.oldExecutable.buildId != cmp.newExecutable.buildId && !cmp.oldExecutable.buildId.isEmpty())
        addEvidence(change, options.maxEvidence, trFsEvo("Build identifier metadata changed."));
}

QJsonObject changeToJson(const FsEntryChange &c)
{
    QJsonObject o;
    o.insert(QStringLiteral("change"), c.change);
    o.insert(QStringLiteral("category"), c.category);
    o.insert(QStringLiteral("oldPath"), c.oldPath);
    o.insert(QStringLiteral("newPath"), c.newPath);
    o.insert(QStringLiteral("oldSha256"), c.oldSha256);
    o.insert(QStringLiteral("newSha256"), c.newSha256);
    o.insert(QStringLiteral("oldSize"), static_cast<double>(c.oldSize));
    o.insert(QStringLiteral("newSize"), static_cast<double>(c.newSize));
    o.insert(QStringLiteral("oldMode"), c.oldMode);
    o.insert(QStringLiteral("newMode"), c.newMode);
    o.insert(QStringLiteral("oldUid"), static_cast<int>(c.oldUid));
    o.insert(QStringLiteral("newUid"), static_cast<int>(c.newUid));
    o.insert(QStringLiteral("oldGid"), static_cast<int>(c.oldGid));
    o.insert(QStringLiteral("newGid"), static_cast<int>(c.newGid));
    o.insert(QStringLiteral("oldLinkTarget"), c.oldLinkTarget);
    o.insert(QStringLiteral("newLinkTarget"), c.newLinkTarget);
    o.insert(QStringLiteral("pathChanged"), c.pathChanged);
    o.insert(QStringLiteral("contentChanged"), c.contentChanged);
    o.insert(QStringLiteral("metadataOnly"), c.metadataOnly);
    o.insert(QStringLiteral("modeChanged"), c.modeChanged);
    o.insert(QStringLiteral("ownershipChanged"), c.ownershipChanged);
    o.insert(QStringLiteral("linkTargetChanged"), c.linkTargetChanged);
    o.insert(QStringLiteral("hardlinkRelationshipChanged"), c.hardlinkRelationshipChanged);
    o.insert(QStringLiteral("executableMetadataChanged"), c.executableMetadataChanged);
    o.insert(QStringLiteral("libraryDependencyChanged"), c.libraryDependencyChanged);
    o.insert(QStringLiteral("configChanged"), c.configChanged);
    o.insert(QStringLiteral("onlyPathOrMetadataChange"), c.onlyPathOrMetadataChange);
    o.insert(QStringLiteral("executableClassification"), c.executableClassification);
    o.insert(QStringLiteral("libraryChanges"), QJsonArray::fromStringList(c.libraryChanges));
    o.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(c.evidence));
    o.insert(QStringLiteral("textDiff"), QJsonArray::fromStringList(c.textDiff));
    o.insert(QStringLiteral("textDiffTruncated"), c.textDiffTruncated);
    o.insert(QStringLiteral("limitation"), c.limitation);
    return o;
}

} // namespace

FilesystemEvolutionResult compareEmbeddedFilesystems(const EmbeddedImageResult &oldImage, const EmbeddedImageResult &newImage,
                                                     const FilesystemEvolutionOptions &options, const CancellationToken &token,
                                                     const EmbeddedAnalysisResult *oldAnalysis, const EmbeddedAnalysisResult *newAnalysis)
{
    FilesystemEvolutionResult result;
    if (!oldImage.ok || !newImage.ok) {
        result.error = trFsEvo("Both embedded images must be parsed successfully before filesystem comparison.");
        return result;
    }
    result.oldLabel = oldImage.formatKey;
    result.newLabel = newImage.formatKey;
    result.limitation = trFsEvo("Filesystem comparison is static and metadata/content-hash based. Rename/move inference uses identical content hashes only; path collisions and repackaging can make rename/move origin ambiguous. No scripts, commands or extracted executables are executed.");
    auto buildEntries = [&](const EmbeddedImageResult &image, QMap<QString, Entry> &map, QStringList &warnings, bool &truncated) {
        int checked = 0;
        for (const EmbeddedNode &node : image.nodes) {
            token.throwIfCancelled();
            if (node.kind != EmbeddedNodeKind::File && node.kind != EmbeddedNodeKind::Kernel &&
                node.kind != EmbeddedNodeKind::Symlink && node.kind != EmbeddedNodeKind::Hardlink)
                continue;
            if (++checked > options.maxEntries) {
                truncated = true;
                warnings.append(trFsEvo("Filesystem comparison entry bound (%1) reached; remaining entries were skipped.").arg(options.maxEntries));
                break;
            }
            const QString path = cleanPath(node);
            if (path.isEmpty())
                continue;
            Entry e;
            e.path = path;
            e.kind = node.kind;
            e.fileType = node.fileType;
            e.mode = node.mode;
            e.uid = node.uid;
            e.gid = node.gid;
            e.inode = node.inode;
            e.nlink = node.nlink;
            e.linkTarget = node.linkTarget.left(1024);
            e.executable = node.executable || (node.mode & 0111u) != 0;
            e.node = &node;
            e.size = node.content ? node.content->size : node.size;
            if (validSha(node.sha256)) {
                e.sha256 = node.sha256;
            } else if (node.kind == EmbeddedNodeKind::Symlink) {
                e.sha256 = sha256HexLocal(QByteArrayLiteral("symlink:") + node.linkTarget.toUtf8());
            } else if (node.content) {
                if (!hashNodeContent(node, 64ULL * 1024 * 1024, token, e.sha256)) {
                    warnings.append(trFsEvo("Content could not be hashed within bound for '%1'; comparison relies on metadata.").arg(path.left(160)));
                    e.sha256.clear();
                }
            }
            if (map.contains(path)) {
                warnings.append(trFsEvo("Duplicate filesystem path '%1'; keeping first occurrence.").arg(path.left(160)));
                continue;
            }
            map.insert(path, e);
        }
    };
    QMap<QString, Entry> oldEntries;
    QMap<QString, Entry> newEntries;
    buildEntries(oldImage, oldEntries, result.warnings, result.truncated);
    buildEntries(newImage, newEntries, result.warnings, result.truncated);
    result.oldFileCount = oldEntries.size();
    result.newFileCount = newEntries.size();

    QSet<QString> oldUsed;
    QSet<QString> newUsed;
    auto makeMetadataFlags = [](const Entry &a, const Entry &b, FsEntryChange &c) {
        c.modeChanged = a.mode != b.mode;
        c.ownershipChanged = a.uid != b.uid || a.gid != b.gid;
        c.linkTargetChanged = (a.kind == EmbeddedNodeKind::Symlink || b.kind == EmbeddedNodeKind::Symlink) && a.linkTarget != b.linkTarget;
        c.hardlinkRelationshipChanged = (a.kind == EmbeddedNodeKind::Hardlink || b.kind == EmbeddedNodeKind::Hardlink) &&
                                        (a.kind != b.kind || a.linkTarget != b.linkTarget || a.nlink != b.nlink);
        if (a.kind != b.kind)
            c.hardlinkRelationshipChanged = true;
    };
    auto compareCommon = [&](const Entry &a, const Entry &b, FsEntryChange &c, const QString &category) {
        c.category = category;
        makeMetadataFlags(a, b, c);
        const bool hashesKnown = !a.sha256.isEmpty() && !b.sha256.isEmpty();
        c.contentChanged = hashesKnown ? a.sha256 != b.sha256 : false;
        if (!hashesKnown)
            addEvidence(c, options.maxEvidence, trFsEvo("Content hash unavailable for one or both entries; content modification cannot be established."));
        c.metadataOnly = !c.contentChanged && (c.modeChanged || c.ownershipChanged || c.linkTargetChanged || c.hardlinkRelationshipChanged);
        c.onlyPathOrMetadataChange = !c.contentChanged;
        if (c.modeChanged)
            addEvidence(c, options.maxEvidence, trFsEvo("Permissions changed: %1 -> %2.").arg(a.mode != b.mode ? QStringLiteral("0%1").arg(a.mode & 07777u, 4, 8, QLatin1Char('0')) : QStringLiteral("?"), b.mode != a.mode ? QStringLiteral("0%1").arg(b.mode & 07777u, 4, 8, QLatin1Char('0')) : QStringLiteral("?")));
        if (c.ownershipChanged)
            addEvidence(c, options.maxEvidence, trFsEvo("Ownership metadata changed: %1:%2 -> %3:%4.").arg(a.uid).arg(a.gid).arg(b.uid).arg(b.gid));
        if (c.linkTargetChanged)
            addEvidence(c, options.maxEvidence, trFsEvo("Symbolic link target changed: '%1' -> '%2'.").arg(a.linkTarget.left(160), b.linkTarget.left(160)));
        if (c.hardlinkRelationshipChanged)
            addEvidence(c, options.maxEvidence, trFsEvo("Hard-link relationship metadata changed (kind/target/link count)."));
        if (c.contentChanged) {
            addEvidence(c, options.maxEvidence, trFsEvo("Content SHA-256 changed: %1 -> %2.").arg(a.sha256.left(16), b.sha256.left(16)));
            if (category == QStringLiteral("config") || category == QStringLiteral("script") || category == QStringLiteral("web"))
                c.configChanged = true;
        }
    };
    auto maybeTextDiff = [&](const Entry &a, const Entry &b, FsEntryChange &c) {
        if (!options.includeTextDiffs || !c.contentChanged || !a.node || !b.node)
            return;
        if (c.category != QStringLiteral("config") && c.category != QStringLiteral("script") && c.category != QStringLiteral("web") &&
            c.category != QStringLiteral("file"))
            return;
        QByteArray ob;
        QByteArray nb;
        token.throwIfCancelled();
        if (!readNodeBytesLimited(*a.node, static_cast<uint64_t>(options.maxTextDiffBytes), token, ob) ||
            !readNodeBytesLimited(*b.node, static_cast<uint64_t>(options.maxTextDiffBytes), token, nb)) {
            c.textDiffTruncated = true;
            c.evidence.append(trFsEvo("Text side-by-side difference skipped: file exceeds bounded text comparison size or is unreadable."));
            return;
        }
        c.textDiff = computeTextDiff(ob, nb, c.textDiffTruncated, options.maxDiffLines, options.maxTextDiffBytes, token);
        addEvidence(c, options.maxEvidence, trFsEvo("Bounded text line difference generated (%1 line(s)%2).").arg(c.textDiff.size()).arg(c.textDiffTruncated ? trFsEvo(", truncated") : QString()));
    };

    // 1. Same-path comparisons.
    for (auto it = oldEntries.constBegin(); it != oldEntries.constEnd(); ++it) {
        token.throwIfCancelled();
        const QString &path = it.key();
        if (!newEntries.contains(path))
            continue;
        oldUsed.insert(path);
        newUsed.insert(path);
        const Entry &a = it.value();
        const Entry &b = newEntries.value(path);
        FsEntryChange c;
        c.oldPath = path;
        c.newPath = path;
        c.oldSha256 = a.sha256;
        c.newSha256 = b.sha256;
        c.oldSize = a.size;
        c.newSize = b.size;
        c.oldMode = modeText(a.mode);
        c.newMode = modeText(b.mode);
        c.oldUid = a.uid;
        c.newUid = b.uid;
        c.oldGid = a.gid;
        c.newGid = b.gid;
        c.oldLinkTarget = a.linkTarget;
        c.newLinkTarget = b.linkTarget;
        const QString category = categoryFor(b);
        compareCommon(a, b, c, category);
        const bool typeChanged = (a.kind == EmbeddedNodeKind::Symlink) != (b.kind == EmbeddedNodeKind::Symlink);
        if (typeChanged)
            c.hardlinkRelationshipChanged = true;
        if (c.contentChanged || typeChanged) {
            c.change = QStringLiteral("modified_content");
            if (category == QStringLiteral("executable") || category == QStringLiteral("library") || category == QStringLiteral("kernel_module"))
                compareExecutableEntries(a, b, options, token, c);
            maybeTextDiff(a, b, c);
            c.limitation = trFsEvo("Content modification is established by differing SHA-256 values; semantic impact is not inferred.");
        } else if (c.metadataOnly) {
            c.change = QStringLiteral("metadata_only");
            c.limitation = trFsEvo("Only filesystem metadata changed; content hash is identical.");
        } else {
            c.change = QStringLiteral("unchanged");
        }
        result.entries.append(c);
    }
    // 2. Content-match renamed/moved entries.
    QMap<QString, QVector<QString>> newBySha;
    for (auto it = newEntries.constBegin(); it != newEntries.constEnd(); ++it) {
        if (!newUsed.contains(it.key()) && !it.value().sha256.isEmpty())
            newBySha[it.value().sha256].append(it.key());
    }
    for (auto it = oldEntries.constBegin(); it != oldEntries.constEnd(); ++it) {
        token.throwIfCancelled();
        if (oldUsed.contains(it.key()))
            continue;
        const Entry &a = it.value();
        if (a.sha256.isEmpty() || !newBySha.contains(a.sha256))
            continue;
        const QVector<QString> &cands = newBySha[a.sha256];
        QString chosen;
        for (const QString &cand : cands) {
            if (newUsed.contains(cand))
                continue;
            if (baseNameOf(cand) == baseNameOf(a.path)) {
                chosen = cand;
                break;
            }
            if (chosen.isEmpty())
                chosen = cand;
        }
        if (chosen.isEmpty())
            continue;
        oldUsed.insert(it.key());
        newUsed.insert(chosen);
        const Entry &b = newEntries.value(chosen);
        FsEntryChange c;
        c.oldPath = it.key();
        c.newPath = chosen;
        c.oldSha256 = a.sha256;
        c.newSha256 = b.sha256;
        c.oldSize = a.size;
        c.newSize = b.size;
        c.oldMode = modeText(a.mode);
        c.newMode = modeText(b.mode);
        c.oldUid = a.uid;
        c.newUid = b.uid;
        c.oldGid = a.gid;
        c.newGid = b.gid;
        c.oldLinkTarget = a.linkTarget;
        c.newLinkTarget = b.linkTarget;
        c.pathChanged = true;
        const bool sameDirectory = directoryOf(c.oldPath) == directoryOf(c.newPath);
        c.change = sameDirectory ? QStringLiteral("renamed") : QStringLiteral("moved");
        c.category = categoryFor(b);
        makeMetadataFlags(a, b, c);
        c.contentChanged = false;
        c.metadataOnly = c.modeChanged || c.ownershipChanged || c.linkTargetChanged || c.hardlinkRelationshipChanged;
        c.onlyPathOrMetadataChange = true;
        addEvidence(c, options.maxEvidence, trFsEvo("Identical content SHA-256 (%1) at a different path; %2 inferred from preserved content.").arg(a.sha256.left(16), sameDirectory ? trFsEvo("rename") : trFsEvo("move")));
        if (c.modeChanged)
            addEvidence(c, options.maxEvidence, trFsEvo("Permissions also differ between renamed/moved entries."));
        c.limitation = trFsEvo("Rename/move classification is inferred from identical content hashes and path differences only; repackaging can produce equivalent observations without an actual filesystem rename operation.");
        result.entries.append(c);
    }
    // 3. Remaining removed/added entries.
    for (auto it = oldEntries.constBegin(); it != oldEntries.constEnd(); ++it) {
        if (oldUsed.contains(it.key()))
            continue;
        const Entry &a = it.value();
        FsEntryChange c;
        c.change = QStringLiteral("removed");
        c.category = categoryFor(a);
        c.oldPath = it.key();
        c.oldSha256 = a.sha256;
        c.oldSize = a.size;
        c.oldMode = modeText(a.mode);
        c.oldUid = a.uid;
        c.oldGid = a.gid;
        c.oldLinkTarget = a.linkTarget;
        addEvidence(c, options.maxEvidence, trFsEvo("Entry is present only in the old filesystem tree."));
        c.limitation = trFsEvo("Absence in the new tree is an observation over the parsed/bounded entries; it does not prove upstream removal.");
        result.entries.append(c);
    }
    for (auto it = newEntries.constBegin(); it != newEntries.constEnd(); ++it) {
        if (newUsed.contains(it.key()))
            continue;
        const Entry &b = it.value();
        FsEntryChange c;
        c.change = QStringLiteral("added");
        c.category = categoryFor(b);
        c.newPath = it.key();
        c.newSha256 = b.sha256;
        c.newSize = b.size;
        c.newMode = modeText(b.mode);
        c.newUid = b.uid;
        c.newGid = b.gid;
        c.newLinkTarget = b.linkTarget;
        addEvidence(c, options.maxEvidence, trFsEvo("Entry is present only in the new filesystem tree."));
        c.limitation = trFsEvo("Presence only in the new tree is an observation over the parsed/bounded entries; it does not prove upstream addition.");
        result.entries.append(c);
    }
    std::sort(result.entries.begin(), result.entries.end(), [](const FsEntryChange &x, const FsEntryChange &y) {
        const QString kx = x.newPath.isEmpty() ? x.oldPath : x.newPath;
        const QString ky = y.newPath.isEmpty() ? y.oldPath : y.newPath;
        if (kx != ky)
            return kx < ky;
        return x.change < y.change;
    });
    // Counts and directory summaries.
    QMap<QString, FsDirectorySummary> dirs;
    for (const FsEntryChange &c : result.entries) {
        const QString dir = directoryOf(c.newPath.isEmpty() ? c.oldPath : c.newPath);
        FsDirectorySummary &ds = dirs[dir];
        ds.directory = dir;
        if (c.change == QStringLiteral("added"))
            ++result.added, ++ds.added;
        else if (c.change == QStringLiteral("removed"))
            ++result.removed, ++ds.removed;
        else if (c.change == QStringLiteral("modified_content"))
            ++result.modified, ++ds.modified;
        else if (c.change == QStringLiteral("renamed"))
            ++result.renamed, ++ds.renamed;
        else if (c.change == QStringLiteral("moved"))
            ++result.moved, ++ds.moved;
        else if (c.change == QStringLiteral("metadata_only"))
            ++result.metadataOnly, ++ds.metadataOnly;
        else
            ++result.unchanged, ++ds.unchanged;
        if (c.contentChanged)
            ++result.contentChangedCount;
    }
    result.directories = QVector<FsDirectorySummary>(dirs.cbegin(), dirs.cend());
    if (result.directories.size() > 3000) {
        result.directories.resize(3000);
        result.warnings.append(trFsEvo("Directory summary list truncated to 3000 directories."));
    }
    result.layoutOnlyRepackaging = result.contentChangedCount == 0 && (result.renamed + result.moved + result.metadataOnly + result.added + result.removed > 0);
    // Optional package inventory comparison.
    if (oldAnalysis && newAnalysis) {
        auto packageMap = [](const EmbeddedAnalysisResult &an) {
            QMap<QString, QStringList> m;
            for (const EmbeddedPackageRecord &p : an.packages) {
                if (p.name.trimmed().isEmpty())
                    continue;
                const QString version = p.version.trimmed();
                if (!m[p.name.trimmed()].contains(version))
                    m[p.name.trimmed()].append(version);
            }
            return m;
        };
        const QMap<QString, QStringList> om = packageMap(*oldAnalysis);
        const QMap<QString, QStringList> nm = packageMap(*newAnalysis);
        for (auto it = om.constBegin(); it != om.constEnd(); ++it) {
            const QString oldVersions = it.value().join(QStringLiteral(","));
            if (!nm.contains(it.key())) {
                result.removedPackages.append(QStringLiteral("%1 %2").arg(it.key(), oldVersions).trimmed());
            } else {
                const QString newVersions = nm.value(it.key()).join(QStringLiteral(","));
                if (oldVersions != newVersions)
                    result.changedPackages.append(QStringLiteral("%1 %2 -> %3").arg(it.key(), oldVersions, newVersions).trimmed());
            }
        }
        for (auto it = nm.constBegin(); it != nm.constEnd(); ++it) {
            if (!om.contains(it.key()))
                result.addedPackages.append(QStringLiteral("%1 %2").arg(it.key(), it.value().join(QStringLiteral(","))).trimmed());
        }
        result.addedPackages.sort();
        result.removedPackages.sort();
        result.changedPackages.sort();
    }
    result.ok = true;
    result.summary = trFsEvo("Filesystem comparison: %1 added, %2 removed, %3 modified, %4 renamed, %5 moved, %6 metadata-only, %7 unchanged; %8 content change(s)%9.")
                         .arg(result.added)
                         .arg(result.removed)
                         .arg(result.modified)
                         .arg(result.renamed)
                         .arg(result.moved)
                         .arg(result.metadataOnly)
                         .arg(result.unchanged)
                         .arg(result.contentChangedCount)
                         .arg(result.layoutOnlyRepackaging ? trFsEvo("; no content modification detected (layout/metadata/repackaging-only difference)") : QString());
    return result;
}

QJsonObject filesystemEvolutionToJson(const FilesystemEvolutionResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.filesystem-evolution.v1"));
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("toolVersion"), QString::fromLatin1(kAppVersion));
    o.insert(QStringLiteral("oldFormat"), r.oldLabel);
    o.insert(QStringLiteral("newFormat"), r.newLabel);
    o.insert(QStringLiteral("oldFileCount"), r.oldFileCount);
    o.insert(QStringLiteral("newFileCount"), r.newFileCount);
    o.insert(QStringLiteral("added"), r.added);
    o.insert(QStringLiteral("removed"), r.removed);
    o.insert(QStringLiteral("modified"), r.modified);
    o.insert(QStringLiteral("renamed"), r.renamed);
    o.insert(QStringLiteral("moved"), r.moved);
    o.insert(QStringLiteral("metadataOnly"), r.metadataOnly);
    o.insert(QStringLiteral("unchanged"), r.unchanged);
    o.insert(QStringLiteral("contentChangedCount"), r.contentChangedCount);
    o.insert(QStringLiteral("layoutOnlyRepackaging"), r.layoutOnlyRepackaging);
    o.insert(QStringLiteral("truncated"), r.truncated);
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    o.insert(QStringLiteral("addedPackages"), QJsonArray::fromStringList(r.addedPackages));
    o.insert(QStringLiteral("removedPackages"), QJsonArray::fromStringList(r.removedPackages));
    o.insert(QStringLiteral("changedPackages"), QJsonArray::fromStringList(r.changedPackages));
    QJsonArray entries;
    for (const FsEntryChange &c : r.entries)
        entries.append(changeToJson(c));
    o.insert(QStringLiteral("entries"), entries);
    QJsonArray dirs;
    for (const FsDirectorySummary &d : r.directories) {
        dirs.append(QJsonObject{
            {QStringLiteral("directory"), d.directory},
            {QStringLiteral("added"), d.added},
            {QStringLiteral("removed"), d.removed},
            {QStringLiteral("modified"), d.modified},
            {QStringLiteral("renamed"), d.renamed},
            {QStringLiteral("moved"), d.moved},
            {QStringLiteral("metadataOnly"), d.metadataOnly},
            {QStringLiteral("unchanged"), d.unchanged},
        });
    }
    o.insert(QStringLiteral("directories"), dirs);
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

} // namespace fs
