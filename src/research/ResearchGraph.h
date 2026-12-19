#pragma once

#include "core/Cancellation.h"
#include "research/ComponentLineage.h"
#include "research/CorpusIndex.h"
#include "research/ResearchDossier.h"
#include "research/SourceProvenance.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct LabExperimentResult;

struct ResearchGraphNode {
    QString id;
    QString type; // firmware | firmware_revision | device_model | container | filesystem | executable | function |
        // component | source_reference | certificate | acpi_object | finding | analysis_artifact | artifact |
        // lab_experiment | lab_application | lab_marker | lab_acpi_observation | lab_smbios_observation | lab_nvram_change |
        // lab_memory_region | lab_qmp_event | lab_firmware | hardware_platform_observation | hardware_observation | virtual_laboratory_observation | telemetry_window_observation | incident_summary | benchmark_summary | external_metadata_observation | platform_observation | investigation_case | evidence_reference | hypothesis | finding | experiment_campaign
    QString label;
    QString firmwareSha;
    QString artifactSha;
    QString componentId;
    QString provenance;
    QString evidenceClass; // authoritative_structural | observed_metadata | tool_output | heuristic | user_defined | reference
    QJsonObject metadata;
};

struct ResearchGraphEdge {
    QString id;
    QString source;
    QString target;
    QString type; // contains | derived_from | replaced_by | exact_content_match | candidate_similarity | references |
        // depends_on | observed_in | associated_with_source_metadata | supported_by_evidence | exports | imports |
        // represents_revision | associated_with_device_model | has_analysis_artifact | observed_together |
        // executed_in | observed_at_runtime | instrumentation_event | runtime_acpi_observation |
        // runtime_smbios_observation | runtime_nvram_change | runtime_memory_observation | qmp_lifecycle_event |
        // host_measurement_of | static_firmware_runtime_correlation | references_firmware_metadata | records_virtual_experiment | case_references_firmware | contains_evidence_reference | references_recorded_artifact | contains_hypothesis | contains_finding | evaluates_hypothesis | supported_by_evidence | contradicted_by_evidence | contextual_evidence_link | contains_experiment | campaign_firmware_metadata
    QString provenance;
    QString evidenceClass; // authoritative_structural | observed_metadata | tool_output | heuristic | user_defined | reference
    bool authoritative = false;
    bool userDefined = false;
    bool heuristic = false;
    QJsonObject metadata;
};

struct ResearchGraphOptions {
    int maxNodes = 1200;
    int maxEdges = 2500;
    int maxArtifactsPerFirmware = 120;
    int maxExecutablesPerFirmware = 40;
    int maxFilesPerFirmware = 60;
    int maxComponentsPerFirmware = 80;
    int maxPackagesPerFirmware = 40;
    int maxFunctionsPerExecutable = 6;
    int maxAnalysisArtifactsPerFirmware = 8;
    int maxNeighborhoodDepth = 2;
    int maxNeighborhoodNodes = 200;
    int maxNeighborhoodEdges = 400;
    QString focusNodeId;
    int focusDepth = 1;
};

struct ResearchGraphInputs {
    const CorpusIndex *corpus = nullptr;
    const SourceProvenanceResult *sourceProvenance = nullptr;
    const ComponentLineageResult *lineage = nullptr;
    const QVector<DossierFinding> *findings = nullptr;
    const QVector<DossierEvidenceRef> *evidence = nullptr;
    const LabExperimentResult *experiment = nullptr;
};

struct ResearchGraphResult {
    bool ok = false;
    QString error;
    QString summary;
    QString focusNodeId;
    int totalKnownFirmwares = 0;
    int nodeCount = 0;
    int edgeCount = 0;
    int authoritativeEdges = 0;
    int heuristicEdges = 0;
    int userDefinedEdges = 0;
    int observedMetadataEdges = 0;
    int toolOutputEdges = 0;
    bool truncated = false;
    QStringList warnings;
    QVector<ResearchGraphNode> nodes;
    QVector<ResearchGraphEdge> edges;
    QString limitation;
};

struct ResearchGraphQuery {
    QString startNodeId; // empty = filtered node set
    QString nodeType;
    QString text;
    QString edgeType;
    int depth = 1;
    int maxNodes = 200;
    int maxEdges = 400;
    bool includeHeuristic = true;
    bool includeUserDefined = true;
    bool onlyAuthoritative = false;
};

[[nodiscard]] ResearchGraphResult buildResearchKnowledgeGraph(const ResearchGraphInputs &inputs,
                                                              const ResearchGraphOptions &options = {},
                                                              const CancellationToken &token = {});
[[nodiscard]] ResearchGraphResult queryResearchKnowledgeGraph(const ResearchGraphResult &graph,
                                                              const ResearchGraphQuery &query,
                                                              const CancellationToken &token = {});
[[nodiscard]] QJsonObject researchKnowledgeGraphToJson(const ResearchGraphResult &graph);

} // namespace fs
