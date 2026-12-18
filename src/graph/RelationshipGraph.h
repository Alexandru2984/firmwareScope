#pragma once

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "component/ComponentInventory.h"
#include "comparison/Compare.h"
#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "security/SecurityInventory.h"

#include <QHash>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVariantMap>

namespace fs {

struct FirmwareDependencyResult;

struct RelationshipGraphInputs {
    const FirmwareImage *image = nullptr;
    const FirmwareImage *otherImage = nullptr;
    const StructuralCompareResult *comparison = nullptr;
    const AcpiScanResult *acpi = nullptr;
    const AmlAnalysisResult *aml = nullptr;
    const SecurityInventoryResult *security = nullptr;
    const ComponentInventoryResult *components = nullptr;
    const std::vector<GhidraAnalysisResult> *ghidra = nullptr;
    const FirmwareDependencyResult *dependencies = nullptr;
    /// Keyed by relationship tree node id, stable key or id string -> annotation lines.
    QHash<QString, QStringList> annotations;
    QString imageLabel;
    QString imageSha256;
    QString otherImageLabel;
    QString otherImageSha256;
    int maxNodes = 480;
    int maxEdges = 1000;
    int maxChildrenPerExpansion = 48;
};

/// Stable relationship graph node id for a parsed tree node (empty for a root image node).
[[nodiscard]] QString relationshipNodeId(const FirmwareNode *node, const QString &parentKey = {});

/// Build a bounded, progressively expandable relationship graph from parsed firmware evidence.
/// Structural containment is marked confirmed; tool interpretations, heuristic observations and
/// cross-revision comparison relationships carry explicit confidence/confirmed flags.
[[nodiscard]] QVariantMap buildRelationshipGraph(const RelationshipGraphInputs &inputs, const QSet<QString> &expandedIds,
                                                 const CancellationToken &token = {});

} // namespace fs
