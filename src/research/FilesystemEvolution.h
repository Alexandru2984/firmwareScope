#pragma once

#include "core/Cancellation.h"
#include "formats/EmbeddedFirmware.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct FilesystemEvolutionOptions {
    int maxEntries = 30000;
    int maxTextDiffBytes = 128 * 1024;
    int maxDiffLines = 400;
    int maxExecutableCompareBytes = 8 * 1024 * 1024;
    int maxTextFileBytes = 512 * 1024;
    bool includeTextDiffs = true;
    bool compareExecutables = true;
    int maxEvidence = 32;
};

struct FsEntryChange {
    QString change; // added | removed | modified_content | metadata_only | renamed | moved | unchanged
    QString category; // file | executable | library | kernel_module | config | script | symlink | hardlink | web
    QString oldPath;
    QString newPath;
    QString oldSha256;
    QString newSha256;
    uint64_t oldSize = 0;
    uint64_t newSize = 0;
    QString oldMode;
    QString newMode;
    uint32_t oldUid = 0;
    uint32_t newUid = 0;
    uint32_t oldGid = 0;
    uint32_t newGid = 0;
    QString oldLinkTarget;
    QString newLinkTarget;
    bool pathChanged = false;
    bool contentChanged = false;
    bool metadataOnly = false;
    bool modeChanged = false;
    bool ownershipChanged = false;
    bool linkTargetChanged = false;
    bool hardlinkRelationshipChanged = false;
    bool executableMetadataChanged = false;
    bool libraryDependencyChanged = false;
    bool configChanged = false;
    bool onlyPathOrMetadataChange = false;
    QString executableClassification;
    QStringList libraryChanges;
    QStringList evidence;
    QStringList textDiff;
    bool textDiffTruncated = false;
    QString limitation;
};

struct FsDirectorySummary {
    QString directory;
    int added = 0;
    int removed = 0;
    int modified = 0;
    int renamed = 0;
    int moved = 0;
    int metadataOnly = 0;
    int unchanged = 0;
};

struct FilesystemEvolutionResult {
    bool ok = false;
    QString error;
    QString oldLabel;
    QString newLabel;
    int oldFileCount = 0;
    int newFileCount = 0;
    int added = 0;
    int removed = 0;
    int modified = 0;
    int renamed = 0;
    int moved = 0;
    int metadataOnly = 0;
    int unchanged = 0;
    int contentChangedCount = 0;
    bool layoutOnlyRepackaging = false;
    bool truncated = false;
    QStringList warnings;
    QStringList addedPackages;
    QStringList removedPackages;
    QStringList changedPackages;
    QVector<FsEntryChange> entries;
    QVector<FsDirectorySummary> directories;
    QString summary;
    QString limitation;
};

/// Compare two parsed embedded filesystem trees by path and content hash. Renames/moves are inferred
/// only from identical content hashes; layout/repackaging changes are distinguished from content
/// modifications. Text differences are bounded and never executed/interpreted.
[[nodiscard]] FilesystemEvolutionResult compareEmbeddedFilesystems(const EmbeddedImageResult &oldImage,
                                                                   const EmbeddedImageResult &newImage,
                                                                   const FilesystemEvolutionOptions &options = {},
                                                                   const CancellationToken &token = {},
                                                                   const EmbeddedAnalysisResult *oldAnalysis = nullptr,
                                                                   const EmbeddedAnalysisResult *newAnalysis = nullptr);
[[nodiscard]] QJsonObject filesystemEvolutionToJson(const FilesystemEvolutionResult &result);

} // namespace fs
