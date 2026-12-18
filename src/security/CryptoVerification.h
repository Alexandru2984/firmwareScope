#pragma once

#include "core/Cancellation.h"
#include "executables/Executable.h"
#include "security/SecurityInventory.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

/// Eight explicit evidence states used by offline cryptographic verification. Parsed metadata,
/// successful signature arithmetic, trust-anchor chain validation, failures and unsupported
/// methods are kept separate. None of these states implies runtime activation or Secure Boot state.
enum class CryptoEvidenceState {
    NotPresent,
    Malformed,
    MetadataOnly,
    SignatureValidUntrusted,
    SignatureValidTrusted,
    SignatureInvalid,
    ChainOrTrustInvalid,
    Unsupported,
};

inline constexpr int kCryptoEvidenceStateCount = 8;

[[nodiscard]] QString cryptoEvidenceStateKey(CryptoEvidenceState state);
[[nodiscard]] QString cryptoEvidenceStateLabel(CryptoEvidenceState state);
[[nodiscard]] bool cryptoStateIsTrusted(CryptoEvidenceState state) noexcept;

struct TrustAnchorLoadResult {
    bool ok = false;
    QByteArray error;
    QVector<QByteArray> derCertificates;
    QStringList sources;
    QStringList warnings;
};

/// Load explicit trust anchors from bounded PEM or DER regular files (never the system CA store).
[[nodiscard]] TrustAnchorLoadResult loadTrustAnchors(const QStringList &paths, const CancellationToken &token = {});

struct CryptoVerifyOptions {
    /// Explicit trust anchor certificates (PEM or DER). Empty means "no trusted anchor supplied".
    QStringList trustAnchorPaths;
    /// Optional detached content for detached PKCS#7 signatures.
    QByteArray detachedContent;
    bool checkValidityPeriod = true;
    int maxCertificates = 64;
    int maxPkcs7Bytes = 16 * 1024 * 1024;
};

struct CertificateVerificationResult {
    CryptoEvidenceState state = CryptoEvidenceState::NotPresent;
    QString subject;
    QString issuer;
    QString serialHex;
    QString notBefore;
    QString notAfter;
    QString sha256;
    bool parsed = false;
    bool selfIssued = false;
    bool signatureValid = false;
    bool chainTrusted = false;
    bool validityChecked = false;
    bool validityOk = false;
    QStringList errors;
    QStringList warnings;
};

struct Pkcs7VerificationResult {
    CryptoEvidenceState state = CryptoEvidenceState::NotPresent;
    bool parsed = false;
    bool signatureValid = false;
    bool chainTrusted = false;
    bool detachedContentUsed = false;
    bool attachedContentPresent = false;
    int signerCount = 0;
    int embeddedCertificateCount = 0;
    QVector<CertificateVerificationResult> signerCertificates;
    QVector<CertificateVerificationResult> embeddedCertificates;
    QStringList errors;
    QStringList warnings;
};

/// Verify a single DER or PEM X.509 certificate's signature and optional chain to explicit anchors.
[[nodiscard]] CertificateVerificationResult verifyCertificate(const QByteArray &certificate,
                                                              const CryptoVerifyOptions &options = {},
                                                              const CancellationToken &token = {});

/// Parse and verify a DER or PEM PKCS#7 SignedData object (attached or with explicit detached content).
[[nodiscard]] Pkcs7VerificationResult verifyPkcs7(const QByteArray &pkcs7, const CryptoVerifyOptions &options = {},
                                                  const CancellationToken &token = {});

struct PeSignatureVerificationResult {
    CryptoEvidenceState state = CryptoEvidenceState::MetadataOnly;
    bool certificateTablePresent = false;
    bool winCertificateParsed = false;
    bool authenticodeContentBoundaryKnown = false;
    bool authenticodeDigestVerified = false;
    QString detail;
    Pkcs7VerificationResult pkcs7;
    QStringList errors;
    QStringList warnings;
};

/// Inspect an optional PE/COFF WIN_CERTIFICATE certificate table and verify embedded PKCS#7 metadata.
/// Authenticode SPC indirect-digest verification is not claimed unless explicitly performed.
[[nodiscard]] PeSignatureVerificationResult verifyPeSignatureMetadata(const ExecutableInfo &info, const QByteArray &peBytes,
                                                                      const CryptoVerifyOptions &options = {},
                                                                      const CancellationToken &token = {});

struct CryptoCertificateReport {
    QString source;
    QString provenance;
    ushort offset = 0;
    CertificateVerificationResult verification;
};

struct CryptoImageVerificationResult {
    bool ok = false;
    QString error;
    QString summary;
    bool truncated = false;
    QStringList warnings;
    QVector<CryptoCertificateReport> certificates;
    QHash<QString, int> stateCounts;
    int verifiedTrustedCount = 0;
    int verifiedUntrustedCount = 0;
    int invalidCount = 0;
    int unsupportedOrMalformedCount = 0;
};

/// Verify certificate DER evidence already parsed by the security inventory (and optional extra DER
/// blobs) against explicit trust anchors only. Never infers Secure Boot/TPM/runtime activation.
[[nodiscard]] CryptoImageVerificationResult verifyImageCertificates(const SecurityInventoryResult &security,
                                                                    const QVector<QByteArray> &extraDer = {},
                                                                    const CryptoVerifyOptions &options = {},
                                                                    const CancellationToken &token = {});

[[nodiscard]] QJsonObject certificateVerificationToJson(const CertificateVerificationResult &result);
[[nodiscard]] QJsonObject pkcs7VerificationToJson(const Pkcs7VerificationResult &result);
[[nodiscard]] QJsonObject peSignatureVerificationToJson(const PeSignatureVerificationResult &result);
[[nodiscard]] QJsonObject cryptoImageVerificationToJson(const CryptoImageVerificationResult &result);

} // namespace fs
