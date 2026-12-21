#pragma once

#include "core/Cancellation.h"
#include "intelligence/IntelligenceTypes.h"
#include "intelligence/UefiIntelligence.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct ForensicAnnotation; // defined in FirmwareForensics.h

struct IntelligenceGraphNode {
    QString id;
    QString kind; // firmware | firmware-volume | uefi-module | section | executable | file | dependency-guid | component | certificate | finding | evidence | vendor-structure | annotation
    QString label;
    QString subtitle;
    QString confidence;
    bool confirmed = true;
    QString provenance;
    QString refType;
    QString refId;
    QString path;
    int artifactIndex = -1;
    uint64_t offset = 0;
    double x = 0;
    double y = 0;
    double w = 252;
    double h = 64;
    QJsonObject metadata;

    QJsonObject toJson() const;
    static IntelligenceGraphNode fromJson(const QJsonObject &o);
};

struct IntelligenceGraphEdge {
    QString from;
    QString to;
    QString kind;
    QString label;
    QString confidence;
    bool confirmed = true;
    QString provenance;

    QJsonObject toJson() const;
    static IntelligenceGraphEdge fromJson(const QJsonObject &o);
};

struct IntelligenceGraph {
    QString schema = QStringLiteral("firmwarescope.intelligence.graph.v1");
    QString sourceSnapshotDigest;
    QString sourceImageSha256;
    QVector<IntelligenceGraphNode> nodes;
    QVector<IntelligenceGraphEdge> edges;
    bool truncated = false;
    QStringList warnings;
    QStringList limitations;

    [[nodiscard]] QJsonObject toJson() const;
    static IntelligenceGraph fromJson(const QJsonObject &o);
    [[nodiscard]] QString analyticalDigest() const;
};

struct IntelligenceGraphOptions {
    int maxNodes = 420;
    int maxEdges = 1400;
    int maxSectionsPerModule = 5;
    int maxEvidencePerFinding = 2;
    int maxComponents = 120;
    int maxFindings = 160;
    int maxAnnotations = 160;
    int maxCertificates = 64;
    int maxVendorStructures = 40;
};

/// Build a bounded deterministic relationship graph from immutable analysis snapshot evidence and
/// mutable analyst annotations. Structural containment/reference edges are confirmed declarations;
/// tool/analyst interpretations remain distinct (confirmed=false). Never claims runtime behavior,
/// compromise or trust.
[[nodiscard]] IntelligenceGraph buildIntelligenceGraph(const FirmwareAnalysisSnapshot &snapshot,
                                                       const QVector<ForensicAnnotation> &annotations = {},
                                                       const IntelligenceGraphOptions &options = {},
                                                       const CancellationToken &token = {});

/// Deterministic search/filter projection used by CLI/UI/tests.
[[nodiscard]] IntelligenceGraph filterIntelligenceGraph(const IntelligenceGraph &graph, const QString &search,
                                                        const QString &kind = {}, bool showInferred = true,
                                                        int maxNodes = 420);

/// DOT export (escaped labels, deterministic node/edge ordering).
[[nodiscard]] QString renderIntelligenceGraphDot(const IntelligenceGraph &graph);

} // namespace fs
