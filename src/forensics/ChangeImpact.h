#pragma once

#include "lab/LabTypes.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct ChangeImpactRow {
    QString id;
    QString label;
    QString domain;
    QString changeClass;
    QString confidence;
    QString source; // static_semantic_comparison | acpi_table_comparison | embedded_delta | component_delta | experiment_comparison | supplied_summary
    bool confirmedStructuralChange = false;
    bool potentialFunctionalRelevance = false;
    bool requiresInvestigation = false;
    QString detail;
    QString oldHash;
    QString newHash;
    QStringList evidenceRefs;
};

struct ChangeImpactDomain {
    QString domain;
    QString title;
    QString summary;
    QString limitation;
    int structuralChangeCount = 0;
    int potentialRelevanceCount = 0;
    int rowCount = 0;
    QStringList evidenceRefs;
    QVector<ChangeImpactRow> rows;
};

struct FirmwareChangeImpact {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.change-impact.v1");
    QString oldLabel;
    QString newLabel;
    int totalRows = 0;
    bool truncated = false;
    QVector<ChangeImpactDomain> domains;
    QJsonObject summary;
    QStringList evidenceRefs;
    QStringList warnings;
    QStringList limitations;
};

/// Build an evidence-linked change-impact projection from existing semantic comparison JSON
/// (firmwarescope.semantic-comparison.v1) and optional embedded/component/experiment summaries.
/// Structural classes and potential functional relevance are separated explicitly; no behavioral,
/// vulnerability, performance or vendor-intent conclusion is inferred.
[[nodiscard]] FirmwareChangeImpact buildFirmwareChangeImpact(const QJsonObject &semanticComparisonJson,
                                                             const QString &oldLabel = {}, const QString &newLabel = {},
                                                             const QJsonArray &embeddedDelta = {},
                                                             const QJsonArray &componentDelta = {},
                                                             const QJsonArray &experimentComparisons = {},
                                                             const QStringList &seedEvidenceRefs = {});
[[nodiscard]] QJsonObject firmwareChangeImpactToJson(const FirmwareChangeImpact &impact);
[[nodiscard]] QStringList changeImpactDomainNames();

} // namespace fs
