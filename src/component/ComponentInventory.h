#pragma once

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "analysis/Analysis.h"
#include "core/Cancellation.h"
#include "core/Version.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedFirmware.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <vector>

namespace fs {

struct EmbeddedResearchResult;

struct ComponentEvidence {
    QString kind; // string | executable_import | executable_export | module_name | acpi | aml | reference |
        // embedded_package | embedded_elf_import | embedded_elf_export | embedded_elf_needed | embedded_file_path | embedded_config_text
    QString detail;
    uint64_t offset = 0; // string/image offset when known
    QString provenance;
    QString matchedPattern;
    QString evidenceId; // stable evidence link id when available
    int nodeIndex = -1; // parsed node/embedded node index for navigation when known
    QString path; // filesystem or firmware path when available
    QString confidence; // confirmed | probable | heuristic
};

struct AdvisoryMatch {
    QString advisoryId;
    QString componentId;
    QString componentName;
    QString matchedVersion;
    QString matchState; // potential | confirmed_version_match
    QString summary;
    QString source;
    QString applicabilityNote;
};

struct ComponentFinding {
    QString id;
    QString name;
    QString vendor;
    QString componentType; // firmware_framework | bootloader | driver | library | cryptographic_component | vendor_bios | reference | unknown
    QString version; // only when supported by matched explicit evidence; empty means unknown
    QString versionConfidence; // confirmed | probable | unknown
    QString identificationState; // confirmed_present | probable_identification | referenced_only | unknown
    QString confidence; // confirmed | probable | reference_only | heuristic
    QStringList evidence;
    QStringList observedLicenseNotices; // raw observed strings only; no legal/license conclusion
    QString source; // builtin-reference | user-reference | heuristic-unmatched
    QVector<ComponentEvidence> evidenceDetails;
    QStringList advisoryIds;
    QStringList evidenceIds;
    QStringList sourcePaths;
    QStringList conflicts;
    QString provenanceSummary;
    bool conflictDetected = false;
};

struct ComponentInventoryResult {
    bool ok = false;
    QString error;
    QString summary;
    QStringList warnings;
    QString referenceDbVersion;
    QString userReferenceDbPath;
    QString advisoryDbPath;
    int loadedUserEntries = 0;
    int loadedAdvisoryEntries = 0;
    QVector<ComponentFinding> components;
    QVector<AdvisoryMatch> advisories;
    int confirmedCount = 0;
    int probableCount = 0;
    int referencedCount = 0;
    int unknownCount = 0;
    int unknownVersionCount = 0;
    int advisoryPotentialCount = 0;
    int advisoryConfirmedVersionCount = 0;
};

struct ComponentInventoryOptions {
    QString userReferenceDbPath; // optional offline firmwarescope.component-reference.v1 JSON
    QString advisoryDbPath; // optional offline firmwarescope.advisory-db.v1 JSON
    QString stringsOverride; // reserved
    int maxComponents = 256;
    int maxAdvisories = 256;
};

struct SbomOptions {
    QString timestamp; // empty = SOURCE_DATE_EPOCH or current UTC
    QString toolVersion = QString::fromLatin1(kAppVersion);
    bool includeReferences = true;
    bool includeUnknown = true;
};

/// Analyze bounded firmware evidence for third-party components and optional offline advisories.
/// Never invents versions/vendors/CVEs/license conclusions; string-only identification remains
/// probable unless corroborated by executable symbol markers.
[[nodiscard]] ComponentInventoryResult analyzeComponents(const FirmwareImage &image, const AcpiScanResult *acpi = nullptr,
                                                         const std::vector<ExecutableInfo> *executables = nullptr,
                                                         const AmlAnalysisResult *aml = nullptr, const StringScanResult *strings = nullptr,
                                                         const ComponentInventoryOptions &options = {},
                                                         const CancellationToken &token = {}, const ProgressFn &progress = {});

struct EmbeddedComponentOptions {
    QString userReferenceDbPath;
    int maxComponents = 256;
    int maxEvidencePerComponent = 12;
};

/// Identify third-party component evidence from embedded Linux analysis results (package manifests,
/// ELF imports/exports/needed libraries, file paths, configuration text). Evidence links preserve
/// node references and paths; versions are only taken from explicit package/manifest records and
/// conflicting explicit versions are reported rather than resolved. No vulnerability or license
/// conclusion is drawn.
[[nodiscard]] ComponentInventoryResult analyzeEmbeddedComponents(const EmbeddedAnalysisResult &analysis,
                                                                 const EmbeddedComponentOptions &options = {},
                                                                 const CancellationToken &token = {},
                                                                 const ProgressFn &progress = {},
                                                                 const EmbeddedResearchResult *research = nullptr);

struct ComponentVersionDelta {
    QString componentId;
    QString name;
    QString change; // added | removed | version_changed | identification_changed | advisory_changed | conflict | unchanged
    QString oldVersion;
    QString newVersion;
    QString oldIdentificationState;
    QString newIdentificationState;
    QString oldConfidence;
    QString newConfidence;
    QStringList details;
};

struct ComponentInventoryDiff {
    bool ok = false;
    QString error;
    QString summary;
    QString oldSummary;
    QString newSummary;
    int added = 0;
    int removed = 0;
    int versionChanged = 0;
    int identificationChanged = 0;
    int advisoryChanged = 0;
    int conflictCount = 0;
    int unchanged = 0;
    QVector<ComponentVersionDelta> entries;
};

/// Compare two component inventories by stable component id. Version/state changes are reported as
/// observed metadata changes only; they do not assert vulnerability introduction or removal.
[[nodiscard]] ComponentInventoryDiff compareComponentInventories(const ComponentInventoryResult &oldInventory,
                                                                 const ComponentInventoryResult &newInventory,
                                                                 const CancellationToken &token = {});
[[nodiscard]] QJsonObject componentInventoryDiffToJson(const ComponentInventoryDiff &diff);

[[nodiscard]] QJsonObject componentInventoryToJson(const ComponentInventoryResult &result, const QString &imageName,
                                                   const QString &imageSha256);
[[nodiscard]] QJsonObject componentInventorySummaryJson(const ComponentInventoryResult &result);

[[nodiscard]] QByteArray exportSpdxSbom(const ComponentInventoryResult &result, const QString &imageName,
                                        const QString &imageSha256, const SbomOptions &options = {});
[[nodiscard]] QByteArray exportCycloneDxSbom(const ComponentInventoryResult &result, const QString &imageName,
                                             const QString &imageSha256, const SbomOptions &options = {});
[[nodiscard]] bool validateSpdxSbom(const QByteArray &json, QString *error = nullptr);
[[nodiscard]] bool validateCycloneDxSbom(const QByteArray &json, QString *error = nullptr);

} // namespace fs
