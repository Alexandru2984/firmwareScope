#pragma once

#include "component/ComponentInventory.h"
#include "core/Cancellation.h"
#include "formats/EmbeddedFirmware.h"
#include "intelligence/IntelligenceTypes.h"
#include "intelligence/UefiIntelligence.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct SecurityCustomRule {
    QString id;
    QString title;
    QString category;
    QString severity;
    QString confidence;
    QString pattern;
    QString explanation;
    QString remediation;
    QStringList limitations;
    QStringList appliesTo; // config | startup_script | web_asset | text_file
};

struct SecurityRulePack {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.intel.rule-pack.v1");
    QString id;
    QString version;
    QString sha256;
    QStringList limitations;
    QStringList warnings;
    QVector<SecurityCustomRule> rules;
};

struct SecurityAuditOptions {
    int maxFindings = kMaxIntelligenceFindings;
    int maxTextFileBytes = 512 * 1024;
    int maxTextScanBytes = 16 * 1024 * 1024;
    int maxMatchesPerRule = 64;
    int maxAdvisoryFindings = 128;
    bool includeHeuristics = true;
    QStringList enabledRules;
    QStringList disabledRules;
};

struct SecurityAuditInput {
    QString imageName;
    QString imageSha256;
    const EmbeddedImageResult *embedded = nullptr;
    const EmbeddedAnalysisResult *embeddedAnalysis = nullptr;
    const ComponentInventoryResult *components = nullptr;
    const QVector<FirmwareBinaryRecord> *binaries = nullptr;
    const QVector<FirmwareCertificateRecord> *certificates = nullptr;
    const QVector<FirmwareInventoryEntry> *inventory = nullptr;
    const UefiIntelligence *uefi = nullptr;
};

struct SecurityAuditResult {
    bool ok = false;
    QString error;
    QVector<FirmwareRuleInfo> rules;
    QVector<FirmwareFinding> findings;
    QVector<FirmwareAdvisoryRecord> advisories;
    QString rulesetDigest;
    QString rulesetVersion;
    QStringList enabledRuleIds;
    QStringList warnings;
    QStringList limitations;
};

/// Parser for explicit offline custom rule packs. Pure and bounded; patterns are validated and
/// compiled but never executed. No rule pack is loaded implicitly.
[[nodiscard]] SecurityRulePack parseSecurityRulePackJson(const QByteArray &json, const QString &sha256 = {});

/// Load a local rule pack file with a strict size bound (1 MiB) and regular-file/no-symlink checks.
[[nodiscard]] SecurityRulePack loadSecurityRulePackFile(const QString &path, const CancellationToken &token = {},
                                                        QString *error = nullptr);

/// Built-in static security rule metadata (English descriptions; localized rule titles are provided
/// by the analysis messages and report).
[[nodiscard]] QVector<FirmwareRuleInfo> builtinIntelligenceSecurityRules();

/// Apply an explicitly supplied offline advisory dataset (schema firmwarescope.advisory-db.v1) to an
/// already identified component inventory. Never invents advisories, versions, CVEs or exploitability.
[[nodiscard]] bool applyOfflineAdvisoriesToInventory(ComponentInventoryResult &inventory, const QString &advisoryDbPath,
                                                     int maxAdvisories, const CancellationToken &token,
                                                     QString *error = nullptr);

/// Deterministic offline static security audit over embedded/analysis/binary/component evidence.
[[nodiscard]] SecurityAuditResult runFirmwareSecurityAudit(const SecurityAuditInput &input,
                                                           const SecurityAuditOptions &options,
                                                           const SecurityRulePack &customPack,
                                                           const CancellationToken &token,
                                                           const ProgressFn &progress = {});

} // namespace fs
