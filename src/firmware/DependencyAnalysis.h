#pragma once

#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"

#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct DependencyModule {
    QString guid;
    QString name;
    QString fileTypeKey;
    QString moduleRole; // sec | pei | dxe | smm | mm | other evidence-derived bucket
    uint32_t fileType = 0;
    uint64_t physicalOffset = 0;
    uint64_t logicalOffset = 0;
    bool derived = false;
    bool hasDepex = false;
    bool depexValid = false;
    bool depexComplete = false;
    bool depexTruncated = false;
    int depexSectionCount = 0;
    QStringList depexExpressions; // bounded human-readable token reconstruction
    QStringList referencedGuids;
    QStringList beforeGuids;
    QStringList afterGuids;
    QStringList resolvedDependencyGuids;
    QStringList unresolvedReferenceGuids;
    QStringList warnings;
};

struct BootStageProjection {
    QString key; // sec | pei | dxe | smm | mm | other
    QString label;
    QString evidence;
    QString limitation;
    QStringList moduleGuids;
    QStringList moduleNames;
};

struct DependencyCycle {
    QStringList moduleGuids;
    QStringList moduleNames;
    QString note;
};

struct FirmwareDependencyResult {
    bool ok = false;
    QString error;
    QString summary;
    QString methodology = QStringLiteral("firmwarescope.uefi-dependency.v1");
    bool truncated = false;
    QStringList warnings;
    QVector<DependencyModule> modules;
    QVector<BootStageProjection> stages;
    QVector<DependencyCycle> cycles;
    QHash<QString, QStringList> edges; // module GUID -> resolved dependency module GUIDs
    int moduleCount = 0;
    int depexModuleCount = 0;
    int validDepexCount = 0;
    int completeDepexCount = 0;
    int resolvedDependencyEdges = 0;
    int unresolvedReferenceCount = 0;
    int cycleCount = 0;
    QString limitation;
};

/// Reconstruct static UEFI module dependency expressions and a file-type-derived boot-stage
/// projection from a parsed firmware tree. Dependency expressions are parsed, never evaluated or
/// executed. Stage buckets and references do not prove runtime dispatch order, loading or security.
[[nodiscard]] FirmwareDependencyResult analyzeFirmwareDependencies(const FirmwareImage &image,
                                                                   const CancellationToken &token = {},
                                                                   const ProgressFn &progress = {});

[[nodiscard]] QJsonObject dependencyAnalysisToJson(const FirmwareDependencyResult &result);

} // namespace fs
