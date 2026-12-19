#pragma once

#include "core/Cancellation.h"
#include "forensics/ForensicsTypes.h"
#include "lab/LabTypes.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <atomic>
#include <functional>

namespace fs {

struct LabCampaignVariant {
    QString label;
    QString appVariant = QStringLiteral("reference"); // reference | instrumented (resolved from trusted workspace build manifest)
    QString machine = QStringLiteral("q35");
    QString acceleration = QStringLiteral("tcg");
    QString cpuModel = QStringLiteral("qemu64");
    int cpuCount = 1;
    int memoryMiB = 256;
    int repeats = 1;
    int timeoutMs = 20000;
    bool sandbox = true;
    QString entryMode; // empty = inherit base profile; direct_efi | shell_lab_app
    QJsonObject metadata;
};

struct LabCampaignManifest {
    QString schema = QString::fromLatin1(kCampaignSchema);
    int formatVersion = 1;
    QString id;
    QString name;
    QString description;
    QString createdAt;
    LabExperimentProfile baseProfile;
    QVector<LabCampaignVariant> variants;
    int maxConcurrency = 1;
    int memoryBudgetMiB = 1024;
    qint64 timeoutBudgetMs = 600000;
    qint64 diskBudgetBytes = 256LL * 1024 * 1024;
    bool useCache = true;
    bool forceRerun = false;
    QJsonObject metadata;
};

struct LabCampaignItemResult {
    int index = 0;
    QString itemId;
    QString variantLabel;
    int repeatIndex = 0;
    QString profileId;
    QString experimentId;
    QString state; // queued | running | completed | failed | timed_out | cancelled | interrupted | skipped
    QString error;
    bool cached = false;
    bool executed = false;
    QString executionMode; // executed | cached | not_executed
    QString resultFile; // workspace-relative safe path
    QString resultSha256;
    QString cacheKey;
    QString firmwareCodeSha256;
    QString firmwareVarsSha256;
    QString applicationSha256;
    QString applicationId;
    QString entryMode;
    QString qemuVersion;
    QString startedAt;
    QString finishedAt;
    qint64 durationMs = 0;
    qint64 preparationMs = 0;
    qint64 qemuStartupMs = 0;
    qint64 timeToFirstMarkerMs = 0;
    qint64 serialBytes = 0;
    bool serialTruncated = false;
    bool processCleanedUp = false;
    QStringList markersFound;
    QStringList markersMissing;
    QStringList phases;
    QStringList acpiSignatures;
    QStringList smbiosStructureTypes;
    QStringList qmpEventNames;
    int memoryDescriptorCount = 0;
    int memoryOverlapCount = 0;
    int memoryMalformedCount = 0;
    int nvramAdded = 0;
    int nvramRemoved = 0;
    int nvramModified = 0;
    int nvramUnchanged = 0;
    QStringList warnings;
    QJsonObject cacheProvenance;
    QJsonObject effectiveConfiguration;
};

struct LabCampaignResult {
    QString schema = QString::fromLatin1(kCampaignResultSchema);
    bool ok = false;
    QString error;
    QString campaignId;
    QString manifestSha256;
    QString state; // planned | queued | running | completed | completed_with_failures | failed | cancelled | interrupted
    QString startedAt;
    QString finishedAt;
    qint64 durationMs = 0;
    QString qemuVersion;
    QString qemuExecutableSha256;
    int maxConcurrency = 1;
    int totalExperiments = 0;
    int completedExperiments = 0;
    int failedExperiments = 0;
    int cachedExperiments = 0;
    int cancelledExperiments = 0;
    QJsonObject resourceEstimate;
    QVector<LabCampaignItemResult> items;
    QJsonObject regressionMatrix;
    QStringList warnings;
    QStringList limitations;
};

struct LabCampaignControl {
    std::atomic<bool> pauseRequested{false};
    std::atomic<bool> resumeRequested{false};
    std::atomic<bool> stopRequested{false};
};

struct LabCampaignRunOptions {
    QString workspaceDir;
    QString campaignDir; // optional; if set, campaign-result.json is updated atomically after each item
    QString qemuExecutable;
    bool allowExplicitUserFirmware = false;
    QString explicitUserTrustReason;
    bool forceRerun = false;
    bool dryRun = false;
    bool writeResultFile = true;
    int maxConcurrencyOverride = 0;
    int minFreeDiskBytes = 16 * 1024 * 1024;
    LabCampaignControl *control = nullptr;
};

using LabCampaignProgressFn = std::function<void(const LabCampaignResult &, int completed, int total, const QString &message)>;

[[nodiscard]] QJsonObject labCampaignVariantToJson(const LabCampaignVariant &v);
[[nodiscard]] LabCampaignVariant labCampaignVariantFromJson(const QJsonObject &o);
[[nodiscard]] QJsonObject labCampaignManifestToJson(const LabCampaignManifest &m);
[[nodiscard]] LabCampaignManifest labCampaignManifestFromJson(const QJsonObject &o, QString *error = nullptr);
[[nodiscard]] bool validateLabCampaignManifest(const LabCampaignManifest &m, QString *error = nullptr);
[[nodiscard]] QJsonObject estimateLabCampaignResources(const LabCampaignManifest &m, QString *error = nullptr);
[[nodiscard]] QJsonObject labCampaignItemToJson(const LabCampaignItemResult &item);
[[nodiscard]] LabCampaignItemResult labCampaignItemFromJson(const QJsonObject &o);
[[nodiscard]] QJsonObject labCampaignResultToJson(const LabCampaignResult &r);
[[nodiscard]] LabCampaignResult labCampaignResultFromJson(const QJsonObject &o, QString *error = nullptr);

[[nodiscard]] bool saveLabCampaignManifestFile(const QString &path, const LabCampaignManifest &m, bool overwrite, QString *error = nullptr);
[[nodiscard]] bool loadLabCampaignManifestFile(const QString &path, LabCampaignManifest &m, QString *error = nullptr);
[[nodiscard]] bool saveLabCampaignResultFile(const QString &path, const LabCampaignResult &r, bool overwrite, QString *error = nullptr);
[[nodiscard]] bool loadLabCampaignResultFile(const QString &path, LabCampaignResult &r, QString *error = nullptr);

/// Validate and persist a new campaign under workspace/campaigns/<id>/. Refuses existing paths and
/// unsafe/symlink workspace or campaign directories.
[[nodiscard]] bool createLabCampaignWorkspace(const QString &workspaceDir, const LabCampaignManifest &manifest,
                                              QString *manifestPathOut = nullptr, QString *resultPathOut = nullptr,
                                              QString *error = nullptr);
[[nodiscard]] QString campaignManifestSha256(const LabCampaignManifest &manifest);

/// Canonical cache key over all execution/observation inputs that materially affect a result.
[[nodiscard]] QString labExperimentCacheKey(const LabExperimentProfile &profile, const QString &qemuVersion,
                                            const QString &qemuExecutableSha256, QString *error = nullptr);
[[nodiscard]] bool writeLabExperimentCacheEntry(const QString &workspace, const QString &key, const LabExperimentResult &result,
                                                const LabCampaignItemResult &summary, const QString &qemuVersion,
                                                const QString &qemuExecutableSha256, QString *error = nullptr);
[[nodiscard]] bool readLabExperimentCacheEntry(const QString &workspace, const QString &key, LabCampaignItemResult &summaryOut,
                                               QString &resultRelPath, QJsonObject &cacheProvenance, QString *error = nullptr);

/// Run (or plan with dryRun) a bounded campaign. Results are written atomically after every experiment.
[[nodiscard]] LabCampaignResult runLabCampaign(const LabCampaignManifest &manifest, const LabCampaignRunOptions &options,
                                               const CancellationToken &token = {},
                                               const LabCampaignProgressFn &progress = {});

/// Reconcile an interrupted campaign after abnormal termination by marking previously running/queued
/// items interrupted without killing unrelated host processes.
[[nodiscard]] QJsonObject reconcileInterruptedCampaign(const QString &campaignDir, QString *error = nullptr);

/// Conservative regression matrix over recorded campaign items. Separates configuration differences,
/// semantic marker/phase/observation differences, nondeterministic timing/serial differences, failed
/// experiments and cache reuse. Never claims a firmware bug from a changed virtual observation.
[[nodiscard]] QJsonObject analyzeLabCampaignRegression(const LabCampaignManifest &manifest, const LabCampaignResult &result);
[[nodiscard]] QJsonObject compareLabCampaignResults(const LabCampaignResult &left, const LabCampaignResult &right);

} // namespace fs
