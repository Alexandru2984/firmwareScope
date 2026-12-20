#pragma once

#include "core/Cancellation.h"
#include "research/CorpusIndex.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kDependencyResearchSchema = "firmwarescope.dependency-research.v1";
inline constexpr const char *kDependencyResearchMethodology = "firmwarescope.static-dependency-resolution.v1";

struct DependencyNode {
    QString id; // artifact:<sha256> | package:<manager>:<name>
    QString kind; // executable_artifact | package
    QString label;
    QString firmwareSha;
    QString artifactSha;
    QString path;
    QString soname;
    QString interpreter;
    QStringList rpath;
    QStringList runpath;
    QString version;
    QString manager;
    bool libraryCandidate = false;
    QStringList declaredDependencies;
};

enum class DependencyEdgeState {
    DeclaredResolvedUnique,
    DeclaredAmbiguousCandidates,
    DeclaredMissingFromScope,
    DeclaredUnsupportedSyntax,
    DeclaredOnlyRuntimeUnknown,
};

[[nodiscard]] QString dependencyEdgeStateKey(DependencyEdgeState state);
[[nodiscard]] QString dependencyEdgeStateLabel(DependencyEdgeState state);

struct DependencyDeclarationEdge {
    QString id;
    QString fromNodeId;
    QString toNodeId; // empty when unresolved or ambiguous; see candidateNodeIds
    QString fromFirmwareSha;
    QString declarationKind; // elf_needed | pe_import_library | opkg_depends | dpkg_depends | apk_depends | other_package_depends
    QString targetName; // declared soname/library/package name
    QString targetNameNormalized;
    DependencyEdgeState state = DependencyEdgeState::DeclaredMissingFromScope;
    QString stateKey;
    QStringList candidateNodeIds; // bounded deterministic candidates for ambiguous states
    QStringList candidateArtifactShas;
    QString resolutionBasis; // metadata evidence summary
    QString provenance;
    QString limitation;
};

struct DependencyResearchCycle {
    QStringList nodeIds;
    QString explanation;
};

struct DependencyResearchOptions {
    int maxDeclarations = 20000;
    int maxCandidatesPerDeclaration = 32;
    int maxEdges = 40000;
    int maxNodes = 10000;
    int maxCycleDepth = 128;
    bool includePackages = true;
    bool includeUndeclaredRuntimeLibraries = false; // runtime loader resolution is not inferred
};

struct DependencyResearchResult {
    bool ok = false;
    QString error;
    QString schema = QString::fromLatin1(kDependencyResearchSchema);
    QString methodology = QString::fromLatin1(kDependencyResearchMethodology);
    QString firmwareSha;
    QString firmwareLabel;
    QString summary;
    int nodeCount = 0;
    int executableNodeCount = 0;
    int packageNodeCount = 0;
    int declarationCount = 0;
    int resolvedCount = 0;
    int ambiguousCount = 0;
    int missingCount = 0;
    int unsupportedCount = 0;
    int cycleCount = 0;
    bool truncated = false;
    QStringList truncationReasons;
    QVector<DependencyNode> nodes;
    QVector<DependencyDeclarationEdge> edges;
    QVector<DependencyResearchCycle> cycles;
    QStringList warnings;
    QString limitation;
};

/// Analyze declared dependencies within one explicitly selected firmware scope. Resolution only
/// matches declared names against artifacts/packages indexed in that same firmware; rpath/runpath
/// are reported as metadata but never treated as proof of runtime loader selection. No loader,
/// dynamic linker, package manager or executable is invoked.
[[nodiscard]] DependencyResearchResult analyzeCorpusDependencies(const CorpusIndex &corpus, const QString &firmwareSha,
                                                                 const DependencyResearchOptions &options = {},
                                                                 const CancellationToken &token = {});

struct DependencyImpactProjection {
    bool ok = false;
    QString error;
    QString targetNodeId;
    int depthReached = 0;
    int affectedNodeCount = 0;
    bool truncated = false;
    QStringList affectedNodeIds; // reverse declared dependents (nodes that declare a dependency on target)
    QVector<DependencyDeclarationEdge> supportingEdges;
    QString explanation;
    QString limitation;
};

/// Bounded reverse dependency traversal over declared edges (who declares a dependency on target).
/// This is structural impact exploration only, not runtime code reachability or vulnerability proof.
[[nodiscard]] DependencyImpactProjection projectDependencyImpact(const DependencyResearchResult &result,
                                                                 const QString &targetNodeId, int maxDepth = 3,
                                                                 int maxNodes = 200);

[[nodiscard]] QJsonObject dependencyNodeToJson(const DependencyNode &node);
[[nodiscard]] QJsonObject dependencyEdgeToJson(const DependencyDeclarationEdge &edge);
[[nodiscard]] QJsonObject dependencyResearchToJson(const DependencyResearchResult &result);
/// Bounded deterministic layout map for the native dependency graph view. Includes resolved
/// nodes and explicit placeholder nodes for missing/ambiguous/unsupported declarations. Truncation
/// is reported; graph geometry is a presentation layout, not a semantic ordering.
[[nodiscard]] QJsonObject dependencyGraphLayoutToJson(const DependencyResearchResult &result, int maxNodes = 160,
                                                      int maxEdges = 240);
[[nodiscard]] QJsonObject dependencyImpactToJson(const DependencyImpactProjection &projection);
[[nodiscard]] QByteArray renderDependencyResearchMarkdown(const DependencyResearchResult &result);
[[nodiscard]] QByteArray renderDependencyImpactMarkdown(const DependencyImpactProjection &projection);

} // namespace fs
