#pragma once

#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct UpdateModuleChange {
    QString change; // added | removed | changed
    QString name;
    QString guid;
    QString fileType;
    uint64_t oldSize = 0;
    uint64_t newSize = 0;
    QString oldVersion; // text of the FFS version section, empty when the module has none
    QString newVersion;
    int copies = 1; // equal entries in several volumes, such as recovery and update slots
};

struct UpdateMicrocodeChange {
    QString change; // added | removed | newer | older
    uint32_t processorSignature = 0;
    uint32_t platformMask = 0;
    uint32_t oldRevision = 0; // zero when absent
    uint32_t newRevision = 0;
    QString oldDate; // ISO date, empty when absent or malformed
    QString newDate;
};

struct UpdateProtectionChange {
    QString change; // lost | gained
    QString kind; // nx-compatible | write-xor-execute | certificate-table | microcode | descriptor-write | me-write
    QString subject;
    QString guid;
    QString detail;
};

/// What a firmware update changes, condensed for a reader who has both images: modules, declared
/// module versions, processor microcode and static protections.
struct UpdateSummary {
    bool ok = false;
    QString error;
    bool truncated = false;
    uint64_t unchangedModules = 0; // modules whose copies all stayed the same
    QVector<UpdateProtectionChange> protections; // losses first
    QVector<UpdateMicrocodeChange> microcode;
    QVector<UpdateModuleChange> modules; // removed, added, changed
    QStringList limitations;

    [[nodiscard]] int moduleCount(const QString &change) const;
    [[nodiscard]] int protectionCount(const QString &change) const;
    /// One translated sentence with the main counts.
    [[nodiscard]] QString headline() const;
};

/// Compare two parsed images. Modules are paired by GUID and file type across the whole image and
/// compared by their decoded sections, so moving or recompressing a module is not a change.
[[nodiscard]] UpdateSummary summarizeUpdate(const FirmwareImage &oldImage, const FirmwareImage &newImage,
                                            const CancellationToken &token = {});

[[nodiscard]] QString updateModuleChangeLabel(const QString &change);
/// Name with a multiplier when the image holds several copies.
[[nodiscard]] QString updateModuleName(const UpdateModuleChange &change);
[[nodiscard]] QString updateSizeText(const UpdateModuleChange &change);
[[nodiscard]] QString updateVersionText(const UpdateModuleChange &change);
[[nodiscard]] QString updateMicrocodeLabel(const QString &change);
[[nodiscard]] QString updateMicrocodeText(const UpdateMicrocodeChange &change);
[[nodiscard]] QString updateProtectionLabel(const UpdateProtectionChange &change);
[[nodiscard]] QJsonObject updateSummaryToJson(const UpdateSummary &summary);

} // namespace fs
