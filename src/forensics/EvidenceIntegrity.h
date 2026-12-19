#pragma once

#include "core/Cancellation.h"
#include "forensics/ForensicsTypes.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct EvidenceManifestEntry {
    QString id;
    QString kind; // firmware_artifact_reference | observation_summary | experiment_result | campaign_summary | report_section | case_metadata | attachment_reference
    QString domain;
    QString logicalPath;
    QString mediaType;
    QString sha256;
    qint64 bytes = 0;
    QJsonObject metadata;
};

struct EvidenceManifest {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.evidence.manifest.v1");
    QString manifestId;
    QString subject;
    QString createdAt;
    QVector<EvidenceManifestEntry> entries;
    QJsonObject metadata;
    QString manifestSha256;
};

struct EvidenceItemInput {
    QString id;
    QString kind;
    QString domain;
    QString logicalPath;
    QString mediaType;
    QByteArray bytes;
    QJsonObject metadata;
};

struct EvidenceSignature {
    QString schema = QStringLiteral("firmwarescope.evidence.signature.v1");
    QString algorithm; // ed25519
    QString signerId;
    QString publicKeyPem;
    QString publicKeySha256;
    QString signatureBase64;
    QString signedManifestSha256;
    QString signedAt;
};

struct EvidenceSigningKeyPair {
    bool ok = false;
    QString error;
    QString privateKeyPem;
    QString publicKeyPem;
    QString publicKeySha256;
};

struct EvidenceVerification {
    bool ok = false; // structural verification completed (not a trust or factual-correctness verdict)
    QString error;
    QString schema = QStringLiteral("firmwarescope.evidence.verification.v1");
    QString manifestId;
    QString manifestSha256;
    QString integrityStatus; // verified | failed | unsupported
    QString signatureStatus; // absent | valid | invalid | unsupported
    QString signerStatus; // absent | unknown | known_untrusted | trusted | unsupported
    bool integrityVerified = false;
    bool integrityFailed = false;
    bool signaturePresent = false;
    bool signatureValid = false;
    bool signatureInvalid = false;
    bool signerKnown = false;
    bool signerTrusted = false;
    bool verificationUnsupported = false;
    int verifiedEntries = 0;
    int failedEntries = 0;
    int missingEntries = 0;
    QStringList errors;
    QStringList warnings;
    QStringList verifiedEntryIds;
    QStringList failedEntryIds;
    QStringList missingEntryIds;
    QJsonObject details;
};

// Canonical manifest generation and parsing.
[[nodiscard]] QByteArray evidenceManifestCanonicalBytes(const EvidenceManifest &manifest, QString *error = nullptr);
[[nodiscard]] QString qualitySha256Hex(const QByteArray &bytes);
[[nodiscard]] EvidenceManifest buildEvidenceManifest(const QVector<EvidenceItemInput> &items, const QString &subject,
                                                     const QString &manifestId = {}, const QString &createdAt = {},
                                                     const QJsonObject &metadata = {}, QString *error = nullptr);
[[nodiscard]] QJsonObject evidenceManifestToJson(const EvidenceManifest &manifest);
[[nodiscard]] EvidenceManifest evidenceManifestFromJson(const QByteArray &bytes, QString *error = nullptr);
[[nodiscard]] EvidenceManifest evidenceManifestFromObject(const QJsonObject &object, QString *error = nullptr);
[[nodiscard]] QByteArray evidenceManifestToBytes(const EvidenceManifest &manifest);
[[nodiscard]] bool loadEvidenceManifestFile(const QString &path, EvidenceManifest &out, QString *error = nullptr);
[[nodiscard]] bool safeLogicalEvidencePath(const QString &logicalPath);

// Manifest integrity verification against explicit content. Never executes or writes content.
[[nodiscard]] EvidenceVerification verifyEvidenceManifest(const EvidenceManifest &manifest,
                                                          const QHash<QString, QByteArray> &contents);

// Optional Ed25519 signatures using OpenSSL EVP only. Trust is explicit: a cryptographically valid
// signature with an unknown signer is reported as valid + signer unknown, never automatically trusted.
[[nodiscard]] EvidenceSigningKeyPair generateEphemeralTestKeyPair(QString *error = nullptr);
[[nodiscard]] QString evidencePublicKeySha256(const QString &publicKeyPem);
[[nodiscard]] QByteArray signEvidenceManifest(const EvidenceManifest &manifest, const QString &privateKeyPem,
                                              const QString &signerId, const QString &signedAt = {}, QString *error = nullptr);
[[nodiscard]] EvidenceSignature evidenceSignatureFromBytes(const QByteArray &bytes, QString *error = nullptr);
[[nodiscard]] QByteArray evidenceSignatureToBytes(const EvidenceSignature &signature);
[[nodiscard]] QJsonObject verifyEvidenceManifestSignature(const EvidenceManifest &manifest, const QByteArray &signatureBytes,
                                                          const QStringList &trustedPublicKeySha256 = {},
                                                          const QStringList &knownPublicKeySha256 = {},
                                                          EvidenceVerification *existing = nullptr, QString *error = nullptr);
[[nodiscard]] QJsonObject evidenceVerificationToJson(const EvidenceVerification &verification);
[[nodiscard]] QString evidenceTrustStatusSummary(const EvidenceVerification &verification);

// Deterministic redaction. Redaction is applied before manifest digest/signature generation.
struct RedactedField {
    QString path;
    QString category;
    QString action;
};

struct RedactionPreview {
    QVector<RedactedField> fields;
    QJsonObject summary; // deterministic category counts/policy, no original values
};

[[nodiscard]] RedactionPreview previewRedaction(const QJsonObject &document, const RedactionPolicy &policy);
[[nodiscard]] RedactionResult applyRedaction(const QJsonObject &document, const RedactionPolicy &policy);
[[nodiscard]] QJsonObject redactionPolicyToJson(const RedactionPolicy &policy);
[[nodiscard]] QJsonObject redactionPreviewToJson(const RedactionPreview &preview);

} // namespace fs
