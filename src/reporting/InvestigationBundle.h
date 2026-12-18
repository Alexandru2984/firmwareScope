#pragma once

#include "analysis/Analysis.h"
#include "component/ComponentInventory.h"
#include "core/Cancellation.h"
#include "firmware/DependencyAnalysis.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedFirmware.h"
#include "security/CryptoVerification.h"
#include "security/SecurityInventory.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace fs {

struct InvestigationBundleInputs {
    QString imageLabel;
    QString imagePath;
    QString imageSha256;
    uint64_t imageSize = 0;
    QString formatKey;
    QString formatLabel;
    QString timestamp; // empty = SOURCE_DATE_EPOCH or current UTC
    const FirmwareImage *firmware = nullptr;
    const SecurityInventoryResult *security = nullptr;
    const ComponentInventoryResult *components = nullptr;
    const EmbeddedImageResult *embedded = nullptr;
    const EmbeddedAnalysisResult *embeddedAnalysis = nullptr;
    const ComponentInventoryResult *embeddedComponents = nullptr;
    const CryptoImageVerificationResult *crypto = nullptr;
    const FirmwareDependencyResult *dependencies = nullptr;
    const std::vector<Finding> *findings = nullptr;
    QStringList notes;
    QStringList bookmarks;
    int maxEmbeddedNodes = 2500;
};

/// Self-contained metadata/evidence bundle for an investigation. Firmware bytes and extracted
/// file contents are never embedded; only hashes, bounded summaries, evidence links and static
/// analysis metadata are serialized. All bundle inputs are treated as untrusted on import.
[[nodiscard]] QJsonObject buildInvestigationBundle(const InvestigationBundleInputs &inputs,
                                                   const CancellationToken &token = {},
                                                   const ProgressFn &progress = {});
[[nodiscard]] QByteArray serializeInvestigationBundle(const QJsonObject &bundle);

struct InvestigationBundleInspection {
    bool ok = false;
    QString error;
    QString schema;
    QString sourceLabel;
    QString sourceSha256;
    uint64_t sourceSize = 0;
    QString formatKey;
    QString formatLabel;
    QString exportedAt;
    bool hasSecurity = false;
    bool hasComponents = false;
    bool hasEmbedded = false;
    bool hasEmbeddedAnalysis = false;
    bool hasCryptoVerification = false;
    bool hasDependencies = false;
    bool truncated = false;
    int evidenceCount = 0;
    int componentCount = 0;
    int findingCount = 0;
    int warningCount = 0;
    QStringList warnings;
    QJsonObject sectionSummary;
};

/// Parse/validate a bounded bundle payload without extracting or executing any embedded content.
[[nodiscard]] InvestigationBundleInspection inspectInvestigationBundle(const QByteArray &bytes,
                                                                       QString *error = nullptr);
/// Bounded no-symlink read of an investigation bundle file (max 32 MiB).
[[nodiscard]] InvestigationBundleInspection readInvestigationBundleFile(const QString &path,
                                                                        const QString &sourcePath = {});
[[nodiscard]] QJsonObject investigationBundleInspectionToJson(const InvestigationBundleInspection &inspection);
/// Atomic no-clobber (unless overwrite=true) bundle writer; never follows symlinks.
[[nodiscard]] bool writeInvestigationBundleFile(const QString &path, const QByteArray &bytes, bool overwrite,
                                                QString *error = nullptr);

} // namespace fs
