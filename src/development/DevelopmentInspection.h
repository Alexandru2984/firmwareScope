#pragma once

#include "core/Cancellation.h"
#include "development/DevelopmentTypes.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct DevelopmentFileEntry {
    QString path; // workspace-relative POSIX path
    QString name;
    QString kind; // source | header | inf | dec | dsc | fdf | documentation | manifest | metadata | other
    qint64 size = 0;
    QString sha256;
};

struct DevelopmentDependencyNode {
    QString id;
    QString kind; // workspace | package | module | platform | library_class | source_file | flash_definition
    QString name;
    QString path;
    QString state; // observed | missing_reference | ambiguous
    QString location;
};

struct DevelopmentDependencyEdge {
    QString from;
    QString to;
    QString relation;
    QString state; // observed | missing | ambiguous | conditional_unresolved
    DocumentLocation location;
    QString note;
};

struct DevelopmentSourceInspection {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kDevelopmentSourceInspectionSchema);
    QString workspaceRoot;
    QString manifestPath;
    bool projectManifestPresent = false;
    bool projectManifestValid = false;
    QString projectId;
    QString projectName;
    QString trustClass;
    bool buildAuthorized = false;
    QString revisionLabel;
    QString architecture;
    QString sourceDigest;
    int fileCount = 0;
    int packageCount = 0;
    int moduleCount = 0;
    int platformCount = 0;
    int flashDefinitionCount = 0;
    int sourceFileCount = 0;
    bool truncated = false;
    QVector<DevelopmentFileEntry> files;
    QVector<DevelopmentDependencyNode> nodes;
    QVector<DevelopmentDependencyEdge> edges;
    QVector<DescriptorDiagnostic> diagnostics;
    QJsonObject descriptors; // relative path -> parsed descriptor JSON
    QJsonObject manifest;
    QStringList limitations;
};

[[nodiscard]] QJsonObject developmentSourceInspectionToJson(const DevelopmentSourceInspection &inspection);

/// Bounded, read-only inspection of an explicitly supplied source/project directory. Never follows
/// symlinks outside the root, never writes, never executes build scripts or evaluated expressions.
[[nodiscard]] DevelopmentSourceInspection inspectDevelopmentSourceTree(const QString &workspaceRoot,
                                                                       const CancellationToken &token = {},
                                                                       int maxFiles = 2048,
                                                                       qint64 maxFileBytes = 1024 * 1024);

/// Path and text file helpers for the native editor. They enforce traversal/symlink rejection,
/// UTF-8 validity, size bounds and optional external-modification detection. Writes are atomic and
/// never allowed inside the internal .firmwareScope store directory.
struct DevelopmentFileRead {
    bool ok = false;
    QString error;
    QString path;
    QString text;
    QString sha256;
    qint64 size = 0;
    qint64 mtimeMs = 0;
    bool readOnly = true;
};

[[nodiscard]] DevelopmentFileRead readDevelopmentSourceFile(const QString &workspaceRoot, const QString &relativePath,
                                                            qint64 maxBytes = 2 * 1024 * 1024);

struct DevelopmentFileWriteOptions {
    bool create = false;
    QString expectedSha256; // when non-empty, file must currently match this digest
    bool requireProjectMember = false;
};

struct DevelopmentFileWriteResult {
    bool ok = false;
    QString error;
    QString path;
    QString sha256;
    qint64 size = 0;
    bool created = false;
    bool externalModification = false;
};

[[nodiscard]] DevelopmentFileWriteResult writeDevelopmentSourceFile(const QString &workspaceRoot, const QString &relativePath,
                                                                    const QByteArray &bytes,
                                                                    const DevelopmentFileWriteOptions &options = {},
                                                                    const CancellationToken &token = {});

struct DevelopmentSearchHit {
    QString path;
    int line = 0;
    int column = 0;
    QString excerpt;
};

struct DevelopmentSearchResult {
    bool ok = false;
    QString error;
    QString query;
    int scannedFiles = 0;
    bool truncated = false;
    QVector<DevelopmentSearchHit> hits;
};

[[nodiscard]] DevelopmentSearchResult searchDevelopmentSourceFiles(const QString &workspaceRoot, const QString &query,
                                                                   int maxResults = 200,
                                                                   const CancellationToken &token = {});

} // namespace fs
