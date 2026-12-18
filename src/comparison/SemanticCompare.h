#pragma once

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "comparison/Compare.h"
#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"
#include "firmware/StructureScanner.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct SemanticComponentEntry {
    QString componentId;
    QString layer; // firmware_volume | ffs_file | section | compressed_section | executable | acpi_table | acpi_object | amd_directory | dependency_expression | other
    QString nodeType;
    QString name;
    QString guid;
    QString changeClass; // added | removed | moved_unchanged | recompressed_equivalent | metadata_only | modified | structural_change | potential_functional_change
    QString confidence; // confirmed | probable | uncertain
    bool potentialFunctionalChange = false;
    bool requiresFurtherInvestigation = false;
    bool recompressedEquivalent = false;
    bool metadataOnly = false;
    bool movedUnchanged = false;
    uint64_t oldOffset = kInvalidOffset;
    uint64_t newOffset = kInvalidOffset;
    uint64_t oldSize = 0;
    uint64_t newSize = 0;
    QString oldHash;
    QString newHash;
    QString oldStableKey;
    QString newStableKey;
    QString details;
    int depth = 0;
};

struct AcpiTableComparison {
    QString signature;
    QString oemTableId;
    QString oldOemId;
    QString newOemId;
    int oldIndex = -1;
    int newIndex = -1;
    QString change; // added | removed | unchanged | metadata_only | modified_header | modified_payload | modified_header_and_payload
    QString oldPayloadHash;
    QString newPayloadHash;
    uint32_t oldLength = 0;
    uint32_t newLength = 0;
    bool oldChecksumValid = false;
    bool newChecksumValid = false;
    uint8_t oldRevision = 0;
    uint8_t newRevision = 0;
    QString oldBackend;
    QString newBackend;
    QStringList oldMethods;
    QStringList newMethods;
    QStringList methodsAdded;
    QStringList methodsRemoved;
    QStringList oldDevices;
    QStringList newDevices;
    QStringList oldPowerObjects;
    QStringList newPowerObjects;
    QStringList powerAdded;
    QStringList powerRemoved;
    QString details;
};

struct SemanticComparisonResult {
    bool ok = false;
    QString error;
    QString methodology = QStringLiteral("firmwarescope.semantic-comparison.v1");
    bool truncated = false;
    QStringList warnings;
    QVector<SemanticComponentEntry> entries;
    QVector<AcpiTableComparison> acpiTables;
    QHash<QString, int> countsByClass;
    QHash<QString, int> countsByLayer;
    int structuralEntriesClassified = 0;
    int added = 0;
    int removed = 0;
    int movedUnchanged = 0;
    int recompressedEquivalent = 0;
    int metadataOnly = 0;
    int structuralChanges = 0;
    int potentialFunctionalChanges = 0;
    int unchangedKnown = 0;
    int acpiTablesAdded = 0;
    int acpiTablesRemoved = 0;
    int acpiTablesModified = 0;
    int acpiTablesUnchanged = 0;
    int acpiMethodsAdded = 0;
    int acpiMethodsRemoved = 0;
    int executableMetadataChanges = 0;
    int executableImportExportChanges = 0;
    int depexChanges = 0;
    int amdDirectoryChanges = 0;
    QString summary;
};

struct SemanticComparisonInputs {
    const FirmwareImage *oldImage = nullptr;
    const FirmwareImage *newImage = nullptr;
    const StructuralCompareResult *structural = nullptr;
    const AcpiScanResult *oldAcpi = nullptr;
    const AcpiScanResult *newAcpi = nullptr;
    const AmlAnalysisResult *oldAml = nullptr;
    const AmlAnalysisResult *newAml = nullptr;
    const StructureScanResult *oldStructures = nullptr;
    const StructureScanResult *newStructures = nullptr;
    int maxEntries = 30000;
    int maxExecutablesPerImage = 1024;
    int maxAcpiTablesPerImage = 512;
};

/// Hierarchical semantic comparison over structural entries, executable metadata/imports/exports,
/// dependency expressions, AMD directories and ACPI/AML tables/methods. Matching metadata, hashes
/// or similar structure never proves behavioral equivalence; potential functional changes are
/// flagged for further investigation rather than asserted as vulnerabilities.
[[nodiscard]] SemanticComparisonResult compareSemantic(const SemanticComparisonInputs &inputs,
                                                       const CancellationToken &token = {},
                                                       const ProgressFn &progress = {});

[[nodiscard]] QJsonObject semanticComponentEntryToJson(const SemanticComponentEntry &entry);
[[nodiscard]] QJsonObject acpiTableComparisonToJson(const AcpiTableComparison &table);
[[nodiscard]] QJsonObject semanticComparisonToJson(const SemanticComparisonResult &result);
/// Deterministic self-contained HTML report for semantic comparison (escaped, no scripts).
[[nodiscard]] QByteArray renderSemanticComparisonHtml(const SemanticComparisonResult &result, const QString &oldLabel,
                                                      const QString &newLabel);

} // namespace fs
