#pragma once

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>
#include <vector>

namespace fs {

struct X509CertificateInfo {
    bool parsed = false;
    QString error;
    QString sha256;
    uint64_t offset = 0; // relative to the scanned node payload
    uint64_t sourceOffset = 0; // offset in the owning snapshot/decoded source
    QString provenance;
    QString subject;
    QString issuer;
    QString serialHex;
    QString notBefore;
    QString notAfter;
    QString signatureAlgorithm;
    QString publicKeyAlgorithm;
    QStringList commonNames;
    uint32_t derLength = 0;
    bool truncated = false;
    bool cryptographicallyVerified = false; // never set by offline structural inspection
    bool trustEstablished = false;
    QByteArray der; // bounded DER bytes for optional separate cryptographic verification
};

struct EfiSignatureListInfo {
    QString signatureTypeGuid;
    QString typeLabel;
    uint32_t listSize = 0;
    uint32_t headerSize = 0;
    uint32_t signatureSize = 0;
    int signatureCount = 0;
    uint64_t offset = 0;
    uint64_t sourceOffset = 0;
    QString provenance;
    QStringList ownerGuids;
    QVector<X509CertificateInfo> certificates;
    QStringList warnings;
};

struct SecurityInventoryItem {
    QString id;
    QString category; // signature_list, certificate, secure_boot_reference, tpm_reference, firmware_update, rollback, executable_signature, security_module, acpi_reference
    QString label;
    QString detail;
    QString parseState; // detected | parsed | parsed_with_warnings | unavailable
    QString confidence; // confirmed_structural | parsed_metadata | heuristic | reference_only
    QString fileGuid;
    QString fileName;
    QString provenance;
    uint64_t offset = 0; // relative to node payload / table / executable
    uint64_t sourceOffset = 0;
    uint64_t length = 0;
    bool derived = false;
    bool signatureCryptographicallyVerified = false;
    bool trustEstablished = false;
    bool runtimeConfigurationVerified = false;
    QStringList fields;
};

struct SecurityInventoryResult {
    bool ok = false;
    QString error;
    QString summary;
    QStringList warnings;
    QVector<SecurityInventoryItem> items;
    QVector<EfiSignatureListInfo> signatureLists;
    QVector<X509CertificateInfo> certificates;
    int detectedStructures = 0;
    int parsedStructures = 0;
    int signatureListCount = 0;
    int certificateCount = 0;
    int parsedCertificateCount = 0;
    int secureBootReferenceCount = 0;
    int tpmReferenceCount = 0;
    int firmwareUpdateReferenceCount = 0;
    int rollbackReferenceCount = 0;
    int executableSignatureMetadataCount = 0;
    int securityModuleCount = 0;
    int acpiReferenceCount = 0;
    int cryptographicallyVerifiedCount = 0; // always 0 (no cryptographic verification)
    int trustEstablishedCount = 0; // always 0 (no trust chain established)
    int runtimeConfigurationVerifiedCount = 0; // always 0 (cannot inspect physical runtime state)
};

/// Parse one distinguished DER X.509 certificate without verifying its signature or trust chain.
[[nodiscard]] X509CertificateInfo parseX509Certificate(const QByteArray &der, uint64_t offset = 0,
                                                       uint64_t sourceOffset = 0, const QString &provenance = {});

/// Read-only UEFI security inventory. Inspects parsed firmware payloads, EFI_SIGNATURE_LIST structures,
/// X.509 metadata, executable certificate-table references, ACPI TPM tables/AML security references,
/// capsule/FMP metadata and bounded references. Never verifies signatures/trust or infers that a
/// protection is enabled at runtime.
[[nodiscard]] SecurityInventoryResult buildSecurityInventory(const FirmwareImage &image, const AcpiScanResult &acpi,
                                                             const std::vector<ExecutableInfo> *executables = nullptr,
                                                             const AmlAnalysisResult *aml = nullptr,
                                                             const CancellationToken &token = {},
                                                             const ProgressFn &progress = {});

[[nodiscard]] QJsonObject securityInventoryToJson(const SecurityInventoryResult &result, const QString &imageName,
                                                  const QString &imageSha256);

} // namespace fs
