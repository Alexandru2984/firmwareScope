#pragma once

#include "component/ComponentInventory.h"
#include "core/Cancellation.h"
#include "formats/EmbeddedFirmware.h"
#include "intelligence/BinaryIntelligence.h"
#include "intelligence/IntelligenceTypes.h"
#include "intelligence/SecurityAnalysis.h"

#include <QString>
#include <QStringList>

#include <memory>

namespace fs {

struct FirmwareIngestionResult {
    bool ok = false;
    bool cancelled = false;
    bool partial = false;
    QString error;
    QString sourcePath;
    QString analysisTimestamp;
    FirmwareAnalysisSnapshot snapshot;
    EmbeddedImageResult embedded;
    EmbeddedAnalysisResult embeddedAnalysis;
    ComponentInventoryResult componentInventory;
    SecurityAuditResult security;
};

/// Unified read-only ingestion and static intelligence pipeline over an immutable byte source.
/// Performs format detection, entropy, recursive embedded inspection, UEFI structural inspection
/// (when detected), component inventory, binary/hardening inspection, optional offline advisory
/// correlation and security rule evaluation. Never executes, extracts to disk or boots content.
[[nodiscard]] FirmwareIngestionResult ingestFirmwareSource(const std::shared_ptr<const ByteSource> &source,
                                                           const QString &sourcePath, const QString &imageName,
                                                           const QString &sha256, const FirmwareScanConfig &config,
                                                           const SecurityAuditOptions &securityOptions,
                                                           const SecurityRulePack &customRulePack,
                                                           const CancellationToken &token,
                                                           const ProgressFn &progress = {});

} // namespace fs
