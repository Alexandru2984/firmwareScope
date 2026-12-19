#pragma once

#include "forensics/EvidenceIntegrity.h"
#include "forensics/ForensicsTypes.h"
#include "research/CorpusIndex.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr int kCaseBundleFormatVersion = 2;

struct CaseBundleExportOptions {
    QString title;
    QString bundleId;
    QString exportedAt;
    QString exportedBy;
    bool includeObservedDocuments = true;
    bool applyRedaction = false;
    RedactionPolicy redactionPolicy;
    QString signingPrivateKeyPem;
    QString signerId;
    QString signedAt;
    QJsonArray platformComparisons;
    QJsonObject changeImpact;
    QJsonArray experimentComparisons;
    QStringList extraLimitations;
};

struct CaseBundleVerificationOptions {
    QStringList trustedPublicKeySha256;
    QStringList knownPublicKeySha256;
    bool requireSignature = false;
    bool requireTrustedSigner = false;
};

struct CaseBundleVerification {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.case-bundle-verification.v1");
    QString bundleSchema;
    int bundleFormatVersion = 0;
    QString bundleId;
    QString caseId;
    QString title;
    QString exportedAt;
    QString bundleSha256;
    QString manifestSha256;
    bool metadataOnly = false;
    bool containsFirmwareBytes = false;
    bool redacted = false;
    EvidenceVerification verification;
    int sectionCount = 0;
    QStringList sectionKeys;
    int evidenceCount = 0;
    int hypothesisCount = 0;
    int findingCount = 0;
    int observationCount = 0;
    int experimentCount = 0;
    int campaignCount = 0;
    QJsonObject reportSummary;
    QJsonObject redactionSummary;
    QJsonArray warnings;
    QJsonArray limitations;
};

struct CaseReportOptions {
    QString title;
    QString generatedAt;
    QJsonArray platformComparisons;
    QJsonObject changeImpact;
    QJsonArray experimentComparisons;
    QStringList extraLimitations;
};

struct CaseReportResult {
    bool ok = false;
    QString error;
    QString title;
    QJsonObject report;
    QString markdown;
    QByteArray html;
};

// Deterministic portable report rendered from case data, evidence, hypotheses/findings and
// optional platform comparisons/change impact/experiment comparisons. HTML escapes untrusted text.
[[nodiscard]] QJsonObject buildCaseReportJson(const QJsonObject &caseContent, const QString &title = {},
                                              const QString &generatedAt = {});
[[nodiscard]] QString renderCaseReportMarkdown(const QJsonObject &caseContent);
[[nodiscard]] QByteArray renderCaseReportHtml(const QJsonObject &caseContent);
[[nodiscard]] CaseReportResult generateCaseReport(CorpusIndex &corpus, const QString &caseId, const CaseReportOptions &options = {});

// Full case view (case, evidence, hypotheses, findings, links, timeline, observations and bundle verification history).
[[nodiscard]] QJsonObject buildCaseFullJson(CorpusIndex &corpus, const QString &caseId, QString *error = nullptr);

// Portable metadata-only case bundle export with manifest digest, optional Ed25519 signature and
// deterministic redaction applied before digest/signature generation.
[[nodiscard]] bool exportCaseBundle(CorpusIndex &corpus, const QString &caseId, const CaseBundleExportOptions &options,
                                    QByteArray &bundleBytes, CaseBundleVerification &outVerification, QString *error = nullptr);

// Bounded read-only inspection/verification; never writes files, never executes content and never
// materializes bundle sections onto the filesystem.
[[nodiscard]] CaseBundleVerification verifyCaseBundleBytes(const QByteArray &bundleBytes,
                                                           const CaseBundleVerificationOptions &options = {},
                                                           QString *error = nullptr);
[[nodiscard]] bool loadCaseBundleFile(const QString &path, QByteArray &bytes, QString *error = nullptr);
[[nodiscard]] bool saveCaseBundleFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error = nullptr);
[[nodiscard]] QJsonObject caseBundleVerificationToJson(const CaseBundleVerification &verification);

// Imports a verified case bundle into a corpus transactionally. Refuses failed integrity,
// duplicate case ids, untrusted/unknown signer when required and unsafe logical references.
[[nodiscard]] bool importCaseBundle(CorpusIndex &corpus, const QByteArray &bundleBytes, const CaseBundleVerificationOptions &options = {},
                                    QJsonObject *importedOut = nullptr, QString *error = nullptr);

[[nodiscard]] QJsonObject buildCaseEvidenceTimeline(CorpusIndex &corpus, const QString &caseId, QString *error = nullptr);

} // namespace fs
