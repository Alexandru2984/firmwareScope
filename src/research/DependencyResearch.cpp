#include "research/DependencyResearch.h"

#include "research/BinaryResearch.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QRegularExpression>
#include <QSet>

#include <functional>
#include <algorithm>

namespace fs {
namespace {

QString trDep(const char *text)
{
    return QCoreApplication::translate("DependencyResearch", text);
}

QString basenameOf(const QString &path)
{
    const qsizetype slash = path.lastIndexOf(QLatin1Char('/'));
    return slash >= 0 ? path.mid(slash + 1) : path;
}

QString normalizedLibraryKey(const QString &raw)
{
    QString s = raw.trimmed();
    if (s.startsWith(QStringLiteral("lib:")))
        s = s.mid(4).trimmed();
    const qsizetype bang = s.indexOf(QLatin1Char('!'));
    if (bang > 0)
        s = s.left(bang);
    s = basenameOf(s);
    return s.trimmed().toLower().left(200);
}

QStringList sortedUnique(QStringList list, int maxItems)
{
    QStringList out;
    QSet<QString> seen;
    for (const QString &raw : list) {
        if (out.size() >= maxItems)
            break;
        const QString s = raw.trimmed().left(240);
        if (s.isEmpty() || seen.contains(s))
            continue;
        seen.insert(s);
        out.append(s);
    }
    out.sort();
    return out;
}

bool isExecutableArtifactKind(const QString &kind)
{
    return kind.startsWith(QStringLiteral("executable.")) || kind == QStringLiteral("embedded.executable") ||
           kind == QStringLiteral("executable");
}

QString packageNodeId(const QString &manager, const QString &name)
{
    return QStringLiteral("package:") + manager.trimmed().toLower().left(40) + QLatin1Char(':') + name.trimmed().left(200);
}

QStringList parseDependsTerms(const QString &depends)
{
    QStringList terms;
    const QString text = depends.trimmed();
    if (text.isEmpty())
        return terms;
    static const QRegularExpression splitRe(QStringLiteral("[,;]"));
    for (const QString &raw : text.split(splitRe, Qt::SkipEmptyParts)) {
        QString term = raw.simplified();
        if (term.isEmpty())
            continue;
        if (term.size() > 300)
            term = term.left(300);
        if (!terms.contains(term) && terms.size() < 512)
            terms.append(term);
    }
    return terms;
}

QString declarationKindForPackageManager(const QString &manager)
{
    const QString m = manager.trimmed().toLower();
    if (m == QStringLiteral("opkg"))
        return QStringLiteral("opkg_depends");
    if (m == QStringLiteral("dpkg"))
        return QStringLiteral("dpkg_depends");
    if (m == QStringLiteral("apk"))
        return QStringLiteral("apk_depends");
    return QStringLiteral("other_package_depends");
}

QString provenanceForArtifact(const CorpusArtifactRecord &artifact, const BinaryFeatureRecord &feature)
{
    QStringList parts;
    parts << trDep("Static executable metadata from indexed artifact %1 (%2 bytes)").arg(artifact.sha256.left(16)).arg(artifact.size);
    parts << trDep("format=%1 architecture=%2 bits=%3 endianness=%4").arg(feature.formatKey, feature.architecture).arg(feature.bits).arg(feature.endianness);
    if (!artifact.path.isEmpty())
        parts << trDep("path=%1").arg(artifact.path.left(300));
    if (!feature.soname.isEmpty())
        parts << trDep("soname=%1").arg(feature.soname.left(160));
    if (!feature.interpreter.isEmpty())
        parts << trDep("interpreter=%1").arg(feature.interpreter.left(200));
    if (!feature.rpath.isEmpty())
        parts << trDep("rpath=[%1]").arg(feature.rpath.join(QLatin1Char(':')).left(300));
    if (!feature.runpath.isEmpty())
        parts << trDep("runpath=[%1]").arg(feature.runpath.join(QLatin1Char(':')).left(300));
    return parts.join(QStringLiteral("; ")).left(1400);
}

} // namespace

QString dependencyEdgeStateKey(DependencyEdgeState state)
{
    switch (state) {
    case DependencyEdgeState::DeclaredResolvedUnique: return QStringLiteral("declared_resolved_unique_candidate");
    case DependencyEdgeState::DeclaredAmbiguousCandidates: return QStringLiteral("declared_ambiguous_multiple_candidates");
    case DependencyEdgeState::DeclaredMissingFromScope: return QStringLiteral("declared_missing_from_inspected_scope");
    case DependencyEdgeState::DeclaredUnsupportedSyntax: return QStringLiteral("declared_unsupported_syntax");
    case DependencyEdgeState::DeclaredOnlyRuntimeUnknown: return QStringLiteral("declared_runtime_resolution_unknown");
    }
    return QStringLiteral("declared_runtime_resolution_unknown");
}

QString dependencyEdgeStateLabel(DependencyEdgeState state)
{
    switch (state) {
    case DependencyEdgeState::DeclaredResolvedUnique: return trDep("Declared dependency; one matching candidate in inspected scope");
    case DependencyEdgeState::DeclaredAmbiguousCandidates: return trDep("Declared dependency; multiple candidate artifacts in inspected scope");
    case DependencyEdgeState::DeclaredMissingFromScope: return trDep("Declared dependency; no matching candidate in inspected scope");
    case DependencyEdgeState::DeclaredUnsupportedSyntax: return trDep("Declaration syntax not resolved by this static model");
    case DependencyEdgeState::DeclaredOnlyRuntimeUnknown: return trDep("Declaration observed; runtime resolution unknown");
    }
    return trDep("Declaration observed; runtime resolution unknown");
}

DependencyResearchResult analyzeCorpusDependencies(const CorpusIndex &corpus, const QString &firmwareSha,
                                                   const DependencyResearchOptions &options, const CancellationToken &token)
{
    token.throwIfCancelled();
    DependencyResearchResult r;
    r.firmwareSha = firmwareSha.trimmed().toLower();
    r.limitation = trDep("Static dependency declarations and name-based candidate resolution only. Candidate matches in inspected firmware metadata do not prove runtime loader selection, symbol binding, package activation, reachability, vulnerability impact or security. rpath/runpath are reported as recorded metadata and were not evaluated as a dynamic-linker search. Support/package code and runtime loaders are never executed.");
    if (!corpus.isOpen()) {
        r.error = trDep("Corpus is not open.");
        return r;
    }
    const auto fw = corpus.firmware(r.firmwareSha);
    if (!fw) {
        r.error = trDep("Firmware SHA-256 is not registered in this corpus: %1").arg(r.firmwareSha.left(16));
        return r;
    }
    r.firmwareLabel = fw->label.left(200);
    const int maxNodes = std::clamp(options.maxNodes, 1, 100000);
    const int maxEdges = std::clamp(options.maxEdges, 1, 200000);
    const int maxDeclarations = std::clamp(options.maxDeclarations, 1, 100000);
    const int maxCandidates = std::clamp(options.maxCandidatesPerDeclaration, 1, 128);

    const QVector<CorpusArtifactRecord> artifacts = corpus.artifactsForFirmware(r.firmwareSha, 50000);
    QHash<QString, CorpusArtifactRecord> artifactBySha;
    for (const CorpusArtifactRecord &a : artifacts) {
        if (!isExecutableArtifactKind(a.kind))
            continue;
        if (!artifactBySha.contains(a.sha256))
            artifactBySha.insert(a.sha256, a);
    }
    QHash<QString, BinaryFeatureRecord> featureBySha;
    for (const CorpusBinaryFeatureRecord &stored : corpus.binaryFeaturesForFirmware(r.firmwareSha)) {
        QJsonParseError pe;
        const QJsonDocument doc = QJsonDocument::fromJson(stored.featureJson.toUtf8(), &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject())
            continue;
        BinaryFeatureRecord f = binaryFeaturesFromJson(doc.object());
        if (f.ok)
            featureBySha.insert(f.artifactSha, f);
    }
    for (auto it = artifactBySha.constBegin(); it != artifactBySha.constEnd(); ++it) {
        if (!featureBySha.contains(it.key())) {
            const BinaryFeatureRecord f = extractBinaryFeaturesFromArtifact(it.value(), token);
            if (f.ok)
                featureBySha.insert(it.key(), f);
        }
    }

    QHash<QString, DependencyNode> nodes;
    auto addNode = [&](const DependencyNode &node) -> bool {
        if (nodes.contains(node.id))
            return true;
        if (nodes.size() >= maxNodes) {
            r.truncated = true;
            if (r.truncationReasons.size() < 8)
                r.truncationReasons.append(trDep("Node bound (%1) reached; remaining dependency nodes were omitted.").arg(maxNodes));
            return false;
        }
        nodes.insert(node.id, node);
        return true;
    };
    // Executable artifacts are nodes; all indexed artifacts can match a library declaration by
    // soname or basename, distinguished in resolution evidence.
    QStringList artifactShas = artifactBySha.keys();
    artifactShas.sort();
    QHash<QString, QStringList> libraryCandidates; // normalized name -> node ids
    for (const QString &sha : artifactShas) {
        token.throwIfCancelled();
        const CorpusArtifactRecord &a = artifactBySha[sha];
        const BinaryFeatureRecord f = featureBySha.value(sha);
        DependencyNode node;
        node.id = QStringLiteral("artifact:") + sha;
        node.kind = QStringLiteral("executable_artifact");
        node.label = (a.name.isEmpty() ? basenameOf(a.path) : a.name).left(200);
        if (node.label.isEmpty())
            node.label = sha.left(16);
        node.firmwareSha = r.firmwareSha;
        node.artifactSha = sha;
        node.path = a.path.left(1000);
        node.soname = f.soname.left(160);
        node.interpreter = f.interpreter.left(256);
        node.rpath = f.rpath.mid(0, 16);
        node.runpath = f.runpath.mid(0, 16);
        node.libraryCandidate = f.ok && (f.formatKey.startsWith(QStringLiteral("elf")) || f.formatKey.startsWith(QStringLiteral("pe")) ||
                                         f.formatKey == QStringLiteral("te"));
        if (!addNode(node))
            break;
        QStringList names;
        if (!f.soname.trimmed().isEmpty())
            names.append(f.soname);
        if (!basenameOf(a.path).isEmpty())
            names.append(basenameOf(a.path));
        if (!a.name.trimmed().isEmpty())
            names.append(a.name);
        for (const QString &n : names) {
            const QString key = normalizedLibraryKey(n);
            if (key.isEmpty())
                continue;
            QStringList &cands = libraryCandidates[key];
            if (!cands.contains(node.id) && cands.size() < maxCandidates)
                cands.append(node.id);
        }
    }

    auto appendEdge = [&](DependencyDeclarationEdge edge) -> bool {
        if (static_cast<int>(r.edges.size()) >= maxEdges) {
            r.truncated = true;
            if (r.truncationReasons.size() < 8)
                r.truncationReasons.append(trDep("Dependency declaration edge bound (%1) reached; remaining edges were omitted.").arg(maxEdges));
            return false;
        }
        edge.id = QStringLiteral("dep:%1").arg(r.edges.size() + 1);
        edge.stateKey = dependencyEdgeStateKey(edge.state);
        r.edges.append(edge);
        return true;
    };

    // 1. Executable declared dependencies.
    for (const QString &sha : artifactShas) {
        token.throwIfCancelled();
        if (r.truncated && static_cast<int>(r.edges.size()) >= maxEdges)
            break;
        const CorpusArtifactRecord &artifact = artifactBySha[sha];
        const BinaryFeatureRecord f = featureBySha.value(sha);
        if (!f.ok)
            continue;
        QStringList declaredNames;
        QString declarationKind;
        if (f.formatKey.startsWith(QStringLiteral("elf"))) {
            declarationKind = QStringLiteral("elf_needed");
            declaredNames = f.needed;
        } else if (f.formatKey.startsWith(QStringLiteral("pe")) || f.formatKey == QStringLiteral("te")) {
            declarationKind = QStringLiteral("pe_import_library");
            declaredNames = f.dependencyLibraries;
        } else if (!f.dependencyLibraries.isEmpty()) {
            declarationKind = QStringLiteral("declared_library_metadata");
            declaredNames = f.dependencyLibraries;
        }
        declaredNames = sortedUnique(declaredNames, 256);
        if (declaredNames.isEmpty())
            continue;
        DependencyNode &fromNode = nodes[QStringLiteral("artifact:") + sha];
        for (const QString &declared : declaredNames) {
            if (r.declarationCount >= maxDeclarations) {
                r.truncated = true;
                if (r.truncationReasons.size() < 8)
                    r.truncationReasons.append(trDep("Declaration bound (%1) reached; remaining declared dependencies were omitted.").arg(maxDeclarations));
                break;
            }
            ++r.declarationCount;
            if (fromNode.declaredDependencies.size() < 512 && !fromNode.declaredDependencies.contains(declared))
                fromNode.declaredDependencies.append(declared);
            const QString key = normalizedLibraryKey(declared);
            QStringList candidateIds = libraryCandidates.value(key);
            const QString selfId = QStringLiteral("artifact:") + sha;
            candidateIds.removeAll(selfId);
            // Also match path-like declarations by basename and exact soname-level names.
            if (candidateIds.isEmpty() && key.contains(QLatin1Char('/')))
                candidateIds = libraryCandidates.value(basenameOf(key).toLower());
            candidateIds = sortedUnique(candidateIds, maxCandidates);
            DependencyDeclarationEdge e;
            e.fromNodeId = selfId;
            e.fromFirmwareSha = r.firmwareSha;
            e.declarationKind = declarationKind;
            e.targetName = declared.left(240);
            e.targetNameNormalized = key;
            e.resolutionBasis = declarationKind == QStringLiteral("elf_needed")
                                    ? trDep("ELF DT_NEEDED declaration; candidates matched by exact declared soname/basename in indexed artifact metadata (case-insensitive lookup).")
                                : declarationKind == QStringLiteral("pe_import_library")
                                    ? trDep("PE/TE imported library declaration; candidates matched by library basename in indexed artifact metadata (case-insensitive).")
                                    : trDep("Declared library reference in executable metadata; candidates matched by declared name.");
            e.provenance = provenanceForArtifact(artifact, f).left(1400);
            e.limitation = trDep("Resolution is limited to indexed artifacts in this firmware scope; system libraries, external modules, dynamic loader search rules, rpath/runpath behavior and actual loaded bytes are not established. Candidate name equality is not runtime loading evidence.");
            if (candidateIds.size() == 1) {
                e.state = DependencyEdgeState::DeclaredResolvedUnique;
                e.toNodeId = candidateIds.first();
                e.candidateNodeIds = candidateIds;
                const QString candidateSha = e.toNodeId.mid(QStringLiteral("artifact:").size());
                e.candidateArtifactShas = QStringList{candidateSha};
                ++r.resolvedCount;
            } else if (candidateIds.size() > 1) {
                e.state = DependencyEdgeState::DeclaredAmbiguousCandidates;
                e.candidateNodeIds = candidateIds;
                for (const QString &id : candidateIds) {
                    if (id.startsWith(QStringLiteral("artifact:")))
                        e.candidateArtifactShas.append(id.mid(QStringLiteral("artifact:").size()));
                }
                ++r.ambiguousCount;
            } else {
                e.state = DependencyEdgeState::DeclaredMissingFromScope;
                ++r.missingCount;
            }
            if (!appendEdge(e))
                break;
        }
    }

    // 2. Package-level declared dependencies (opkg/dpkg/apk-style metadata where present).
    if (options.includePackages) {
        struct PackageAggregate {
            QString manager;
            QString name;
            QStringList versions;
            QStringList depends;
            QStringList sourcePaths;
        };
        QMap<QString, PackageAggregate> packages;
        for (const CorpusPackageRecord &p : corpus.packagesForFirmware(r.firmwareSha)) {
            if (p.name.trimmed().isEmpty() || p.status.contains(QStringLiteral("not-installed"), Qt::CaseInsensitive) ||
                p.status.contains(QStringLiteral("deinstall"), Qt::CaseInsensitive))
                continue;
            const QString manager = p.manager.trimmed().toLower().isEmpty() ? QStringLiteral("unknown") : p.manager.trimmed().toLower();
            const QString key = manager + QLatin1Char('\x1f') + p.name.trimmed().toLower();
            PackageAggregate &a = packages[key];
            a.manager = manager;
            a.name = p.name.trimmed().left(200);
            if (!p.version.trimmed().isEmpty() && a.versions.size() < 16 && !a.versions.contains(p.version.trimmed()))
                a.versions.append(p.version.trimmed());
            if (!p.depends.trimmed().isEmpty() && a.depends.size() < 32 && !a.depends.contains(p.depends.trimmed()))
                a.depends.append(p.depends.trimmed());
            if (!p.sourcePath.trimmed().isEmpty() && a.sourcePaths.size() < 8 && !a.sourcePaths.contains(p.sourcePath.trimmed()))
                a.sourcePaths.append(p.sourcePath.trimmed());
        }
        QHash<QString, QString> packageNodeByKey;
        for (auto it = packages.constBegin(); it != packages.constEnd(); ++it) {
            token.throwIfCancelled();
            const PackageAggregate &a = it.value();
            DependencyNode n;
            n.id = packageNodeId(a.manager, a.name);
            n.kind = QStringLiteral("package");
            n.label = a.name + (a.versions.isEmpty() ? QString() : QStringLiteral(" ") + a.versions.join(QStringLiteral(",")));
            n.firmwareSha = r.firmwareSha;
            n.manager = a.manager;
            n.version = a.versions.join(QStringLiteral(",")).left(200);
            n.libraryCandidate = false;
            if (!addNode(n))
                break;
            packageNodeByKey.insert(it.key(), n.id);
            n = nodes[n.id];
            for (const QString &d : a.depends) {
                if (d.size() > 8 && !n.declaredDependencies.contains(d.left(240)))
                    n.declaredDependencies.append(d.left(240));
                nodes[n.id].declaredDependencies = n.declaredDependencies.mid(0, 512);
            }
        }
        for (auto it = packages.constBegin(); it != packages.constEnd(); ++it) {
            token.throwIfCancelled();
            const PackageAggregate &a = it.value();
            const QString fromId = packageNodeByKey.value(it.key());
            if (fromId.isEmpty())
                continue;
            for (const QString &depends : a.depends) {
                const QStringList terms = parseDependsTerms(depends);
                for (const QString &term : terms) {
                    if (r.declarationCount >= maxDeclarations) {
                        r.truncated = true;
                        if (r.truncationReasons.size() < 8)
                            r.truncationReasons.append(trDep("Declaration bound (%1) reached; remaining package dependencies were omitted.").arg(maxDeclarations));
                        break;
                    }
                    ++r.declarationCount;
                    DependencyDeclarationEdge e;
                    e.fromNodeId = fromId;
                    e.fromFirmwareSha = r.firmwareSha;
                    e.declarationKind = declarationKindForPackageManager(a.manager);
                    e.targetName = term.left(240);
                    e.provenance = trDep("Package metadata field 'Depends' for %1 package '%2' version '%3' from %4.").arg(a.manager, a.name.left(120), a.versions.join(QStringLiteral(",")).left(100), a.sourcePaths.join(QStringLiteral(", ")).left(300)).left(1400);
                    e.limitation = trDep("Only presence of a matching package name in the same indexed firmware metadata is checked. Version constraints and alternatives are not evaluated, installed file presence is not proven and package activation/runtime dependency resolution is unknown.");
                    if (term.contains(QLatin1Char('|'))) {
                        e.state = DependencyEdgeState::DeclaredUnsupportedSyntax;
                        e.targetNameNormalized = term.toLower().left(200);
                        e.resolutionBasis = trDep("Alternative dependency expression (|) is declared but not resolved by this model.");
                        ++r.unsupportedCount;
                        if (!appendEdge(e))
                            break;
                        continue;
                    }
                    QString name = term;
                    QString constraintNote;
                    const qsizetype paren = name.indexOf(QLatin1Char('('));
                    if (paren >= 0) {
                        constraintNote = trDep(" Version constraint '%1' was recorded but not evaluated.").arg(name.mid(paren).trimmed().left(80));
                        name = name.left(paren);
                    }
                    const qsizetype bracket = name.indexOf(QLatin1Char('['));
                    if (bracket >= 0) {
                        constraintNote += trDep(" Architecture constraint '%1' was recorded but not evaluated.").arg(name.mid(bracket).trimmed().left(60));
                        name = name.left(bracket);
                    }
                    name = name.trimmed();
                    if (name.isEmpty()) {
                        e.state = DependencyEdgeState::DeclaredUnsupportedSyntax;
                        e.resolutionBasis = trDep("Dependency term could not be parsed as a package name.");
                        ++r.unsupportedCount;
                        if (!appendEdge(e))
                            break;
                        continue;
                    }
                    const QString targetKey = a.manager + QLatin1Char('\x1f') + name.toLower();
                    const QString targetId = packageNodeByKey.value(targetKey);
                    e.targetName = term.left(240);
                    e.targetNameNormalized = name.toLower().left(200);
                    e.resolutionBasis = trDep("Package manifest Depends declaration matched against package names indexed in the same firmware scope (case-insensitive).") + constraintNote;
                    if (targetId.isEmpty()) {
                        e.state = DependencyEdgeState::DeclaredMissingFromScope;
                        ++r.missingCount;
                    } else {
                        e.state = DependencyEdgeState::DeclaredResolvedUnique;
                        e.toNodeId = targetId;
                        e.candidateNodeIds = QStringList{targetId};
                        ++r.resolvedCount;
                    }
                    if (!appendEdge(e))
                        break;
                }
                if (r.truncated && static_cast<int>(r.edges.size()) >= maxEdges)
                    break;
            }
        }
    }

    r.nodes = nodes.values().toVector();
    std::sort(r.nodes.begin(), r.nodes.end(), [](const DependencyNode &a, const DependencyNode &b) { return a.id < b.id; });
    r.nodeCount = static_cast<int>(r.nodes.size());
    for (const DependencyNode &n : r.nodes) {
        if (n.kind == QStringLiteral("package"))
            ++r.packageNodeCount;
        else
            ++r.executableNodeCount;
    }
    std::sort(r.edges.begin(), r.edges.end(), [](const DependencyDeclarationEdge &a, const DependencyDeclarationEdge &b) {
        const QString k = a.fromNodeId + QLatin1Char('|') + a.declarationKind + QLatin1Char('|') + a.targetName;
        const QString kb = b.fromNodeId + QLatin1Char('|') + b.declarationKind + QLatin1Char('|') + b.targetName;
        return k == kb ? a.id < b.id : k < kb;
    });
    for (int i = 0; i < r.edges.size(); ++i)
        r.edges[i].id = QStringLiteral("dep:%1").arg(i + 1);

    // Cycles over uniquely resolved declared edges only (structural metadata graph, not runtime).
    QHash<QString, QStringList> adjacency;
    for (const DependencyDeclarationEdge &e : r.edges) {
        if (e.state == DependencyEdgeState::DeclaredResolvedUnique && !e.toNodeId.isEmpty())
            adjacency[e.fromNodeId].append(e.toNodeId);
    }
    for (auto it = adjacency.begin(); it != adjacency.end(); ++it)
        it.value() = sortedUnique(it.value(), 512);
    QHash<QString, int> color;
    QStringList stack;
    QSet<QString> seenCycles;
    const int maxCycles = 128;
    const int maxDepth = std::clamp(options.maxCycleDepth, 2, 512);
    std::function<void(const QString &)> dfs = [&](const QString &node) {
        if (r.cycles.size() >= maxCycles)
            return;
        color[node] = 1;
        stack.append(node);
        for (const QString &next : adjacency.value(node)) {
            token.throwIfCancelled();
            if (r.cycles.size() >= maxCycles)
                break;
            if (color.value(next) == 0) {
                if (stack.size() < maxDepth)
                    dfs(next);
            } else if (color.value(next) == 1) {
                const int pos = stack.indexOf(next);
                if (pos < 0)
                    continue;
                QStringList cycle = stack.mid(pos);
                if (cycle.size() < 2 || cycle.size() > static_cast<qsizetype>(maxDepth))
                    continue;
                // Canonical rotation for deterministic deduplication.
                int minIdx = 0;
                for (int i = 1; i < cycle.size(); ++i) {
                    if (cycle[i] < cycle[minIdx])
                        minIdx = i;
                }
                QStringList canonical;
                for (int i = 0; i < cycle.size(); ++i)
                    canonical.append(cycle[(minIdx + i) % cycle.size()]);
                const QString key = canonical.join(QStringLiteral(" -> "));
                if (!seenCycles.contains(key)) {
                    seenCycles.insert(key);
                    DependencyResearchCycle c;
                    c.nodeIds = canonical;
                    c.explanation = trDep("Cycle in declared, uniquely name-resolved dependency relationships within inspected metadata. This does not establish runtime call/load cycles or behavior.");
                    r.cycles.append(c);
                }
            }
        }
        stack.removeLast();
        color[node] = 2;
    };
    QStringList nodeIds = nodes.keys();
    nodeIds.sort();
    for (const QString &id : nodeIds) {
        if (color.value(id) == 0)
            dfs(id);
        if (r.cycles.size() >= maxCycles) {
            if (maxCycles > 0) {
                r.truncated = true;
                if (r.truncationReasons.size() < 8)
                    r.truncationReasons.append(trDep("Cycle report bound reached; additional declared cycles may exist."));
            }
            break;
        }
    }
    r.cycleCount = static_cast<int>(r.cycles.size());
    if (r.truncated)
        r.warnings.append(trDep("Dependency research was bounded/truncated; see truncation reasons."));
    r.summary = trDep("Static dependency research for firmware %1: %2 node(s) (%3 executable artifact(s), %4 package(s)), %5 declared dependency observation(s): %6 uniquely resolved, %7 ambiguous, %8 missing from inspected scope, %9 unsupported syntax; %10 declared cycle(s).")
                    .arg(r.firmwareSha.left(16))
                    .arg(r.nodeCount)
                    .arg(r.executableNodeCount)
                    .arg(r.packageNodeCount)
                    .arg(r.declarationCount)
                    .arg(r.resolvedCount)
                    .arg(r.ambiguousCount)
                    .arg(r.missingCount)
                    .arg(r.unsupportedCount)
                    .arg(r.cycleCount);
    r.ok = true;
    return r;
}

DependencyImpactProjection projectDependencyImpact(const DependencyResearchResult &result, const QString &targetNodeId,
                                                   int maxDepth, int maxNodes)
{
    DependencyImpactProjection out;
    out.targetNodeId = targetNodeId.trimmed();
    out.limitation = trDep("Reverse declared dependency traversal only. Affected node IDs are components that declare a resolved dependency on the target (directly or transitively through declared edges); this is not runtime reachability, execution, firmware loading, vulnerability propagation or security impact.");
    if (!result.ok) {
        out.error = result.error.isEmpty() ? trDep("Dependency research result is not available.") : result.error;
        return out;
    }
    if (targetNodeId.trimmed().isEmpty()) {
        out.error = trDep("Impact projection requires a target node id.");
        return out;
    }
    bool targetExists = false;
    for (const DependencyNode &n : result.nodes) {
        if (n.id == targetNodeId) {
            targetExists = true;
            break;
        }
    }
    if (!targetExists) {
        out.error = trDep("Target node id is not present in the dependency graph: %1").arg(targetNodeId.left(160));
        return out;
    }
    const int depthLimit = std::clamp(maxDepth, 1, 12);
    const int nodeLimit = std::clamp(maxNodes, 1, 5000);
    QHash<QString, QStringList> reverse;
    for (const DependencyDeclarationEdge &e : result.edges) {
        if (e.state != DependencyEdgeState::DeclaredResolvedUnique || e.toNodeId.isEmpty())
            continue;
        if (reverse[e.toNodeId].size() < 1024 && !reverse[e.toNodeId].contains(e.fromNodeId))
            reverse[e.toNodeId].append(e.fromNodeId);
    }
    QHash<QString, int> distance;
    distance.insert(targetNodeId, 0);
    QStringList frontier{targetNodeId};
    QSet<QString> affectedSet;
    for (int depth = 1; depth <= depthLimit && !frontier.isEmpty(); ++depth) {
        QStringList next;
        for (const QString &node : frontier) {
            QStringList parents = reverse.value(node);
            parents.sort();
            for (const QString &p : parents) {
                if (distance.contains(p))
                    continue;
                if (out.affectedNodeCount >= nodeLimit) {
                    out.truncated = true;
                    break;
                }
                distance.insert(p, depth);
                affectedSet.insert(p);
                next.append(p);
                out.affectedNodeCount = static_cast<int>(affectedSet.size());
                out.depthReached = std::max(out.depthReached, depth);
            }
            if (out.truncated)
                break;
        }
        if (out.truncated)
            break;
        frontier = next;
    }
    for (const DependencyDeclarationEdge &e : result.edges) {
        if (e.state == DependencyEdgeState::DeclaredResolvedUnique && !e.toNodeId.isEmpty() && affectedSet.contains(e.fromNodeId))
            out.supportingEdges.append(e);
    }
    out.affectedNodeIds = affectedSet.values();
    out.affectedNodeIds.sort();
    out.explanation = trDep("Bounded reverse declared dependency projection for %1 reached %2 affected node(s) to depth %3%4. This is structural metadata evidence, not runtime execution or vulnerability impact.").arg(targetNodeId.left(160)).arg(out.affectedNodeCount).arg(out.depthReached).arg(out.truncated ? trDep(" (truncated by configured bound)") : QString());
    out.ok = true;
    return out;
}

QJsonObject dependencyNodeToJson(const DependencyNode &n)
{
    return QJsonObject{{QStringLiteral("id"), n.id},
                       {QStringLiteral("kind"), n.kind},
                       {QStringLiteral("label"), n.label},
                       {QStringLiteral("firmwareSha"), n.firmwareSha},
                       {QStringLiteral("artifactSha"), n.artifactSha},
                       {QStringLiteral("path"), n.path},
                       {QStringLiteral("soname"), n.soname},
                       {QStringLiteral("interpreter"), n.interpreter},
                       {QStringLiteral("rpath"), QJsonArray::fromStringList(n.rpath)},
                       {QStringLiteral("runpath"), QJsonArray::fromStringList(n.runpath)},
                       {QStringLiteral("version"), n.version},
                       {QStringLiteral("manager"), n.manager},
                       {QStringLiteral("libraryCandidate"), n.libraryCandidate},
                       {QStringLiteral("declaredDependencies"), QJsonArray::fromStringList(n.declaredDependencies.mid(0, 128))}};
}

QJsonObject dependencyEdgeToJson(const DependencyDeclarationEdge &e)
{
    return QJsonObject{{QStringLiteral("id"), e.id},
                       {QStringLiteral("fromNodeId"), e.fromNodeId},
                       {QStringLiteral("toNodeId"), e.toNodeId},
                       {QStringLiteral("fromFirmwareSha"), e.fromFirmwareSha},
                       {QStringLiteral("declarationKind"), e.declarationKind},
                       {QStringLiteral("targetName"), e.targetName},
                       {QStringLiteral("targetNameNormalized"), e.targetNameNormalized},
                       {QStringLiteral("state"), e.stateKey},
                       {QStringLiteral("stateLabel"), dependencyEdgeStateLabel(e.state)},
                       {QStringLiteral("candidateNodeIds"), QJsonArray::fromStringList(e.candidateNodeIds)},
                       {QStringLiteral("candidateArtifactShas"), QJsonArray::fromStringList(e.candidateArtifactShas)},
                       {QStringLiteral("resolutionBasis"), e.resolutionBasis},
                       {QStringLiteral("provenance"), e.provenance},
                       {QStringLiteral("limitation"), e.limitation}};
}

QJsonObject dependencyResearchToJson(const DependencyResearchResult &r)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), r.schema);
    o.insert(QStringLiteral("methodology"), r.methodology);
    o.insert(QStringLiteral("ok"), r.ok);
    o.insert(QStringLiteral("error"), r.error);
    o.insert(QStringLiteral("firmwareSha"), r.firmwareSha);
    o.insert(QStringLiteral("firmwareLabel"), r.firmwareLabel);
    o.insert(QStringLiteral("summary"), r.summary);
    o.insert(QStringLiteral("nodeCount"), r.nodeCount);
    o.insert(QStringLiteral("executableNodeCount"), r.executableNodeCount);
    o.insert(QStringLiteral("packageNodeCount"), r.packageNodeCount);
    o.insert(QStringLiteral("declarationCount"), r.declarationCount);
    o.insert(QStringLiteral("resolvedCount"), r.resolvedCount);
    o.insert(QStringLiteral("ambiguousCount"), r.ambiguousCount);
    o.insert(QStringLiteral("missingCount"), r.missingCount);
    o.insert(QStringLiteral("unsupportedCount"), r.unsupportedCount);
    o.insert(QStringLiteral("cycleCount"), r.cycleCount);
    o.insert(QStringLiteral("truncated"), r.truncated);
    o.insert(QStringLiteral("truncationReasons"), QJsonArray::fromStringList(r.truncationReasons));
    QJsonArray nodes;
    for (const DependencyNode &n : r.nodes)
        nodes.append(dependencyNodeToJson(n));
    o.insert(QStringLiteral("nodes"), nodes);
    QJsonArray edges;
    for (const DependencyDeclarationEdge &e : r.edges)
        edges.append(dependencyEdgeToJson(e));
    o.insert(QStringLiteral("edges"), edges);
    QJsonArray cycles;
    for (const DependencyResearchCycle &c : r.cycles) {
        cycles.append(QJsonObject{{QStringLiteral("nodeIds"), QJsonArray::fromStringList(c.nodeIds)},
                                  {QStringLiteral("explanation"), c.explanation}});
    }
    o.insert(QStringLiteral("cycles"), cycles);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings));
    o.insert(QStringLiteral("limitation"), r.limitation);
    return o;
}

QJsonObject dependencyGraphLayoutToJson(const DependencyResearchResult &result, int maxNodes, int maxEdges)
{
    const int nodeCap = std::clamp(maxNodes, 4, 512);
    const int edgeCap = std::clamp(maxEdges, 4, 1024);
    struct LayoutNode {
        QString id;
        QString name;
        QString guid;
        QString subtitle;
        QString footnote;
        bool unresolved = false;
        bool cycle = false;
        int layer = 0;
    };
    QHash<QString, LayoutNode> nodes;
    QHash<QString, DependencyNode> sourceNodes;
    for (const DependencyNode &n : result.nodes)
        sourceNodes.insert(n.id, n);
    QSet<QString> cycleNodes;
    for (const DependencyResearchCycle &c : result.cycles)
        for (const QString &id : c.nodeIds)
            cycleNodes.insert(id);

    auto addSourceNode = [&](const QString &id) -> bool {
        if (nodes.contains(id))
            return true;
        if (nodes.size() >= nodeCap)
            return false;
        const DependencyNode n = sourceNodes.value(id);
        if (n.id.isEmpty())
            return false;
        LayoutNode ln;
        ln.id = n.id;
        ln.name = n.kind == QStringLiteral("package")
                      ? (n.label.isEmpty() ? n.id : n.label)
                      : (n.path.isEmpty() ? (n.label.isEmpty() ? n.id : n.label) : n.path);
        ln.guid = n.kind == QStringLiteral("package") ? n.id.left(80)
                                                      : (n.artifactSha.isEmpty() ? n.id.left(80) : QStringLiteral("sha256:") + n.artifactSha.left(20));
        ln.subtitle = n.kind == QStringLiteral("package")
                          ? QStringLiteral("package · observed metadata")
                          : (n.soname.isEmpty() ? QStringLiteral("executable/artifact · static metadata")
                                                : QStringLiteral("soname ") + n.soname.left(60));
        const QStringList hints = n.rpath + n.runpath;
        ln.footnote = n.kind == QStringLiteral("package")
                          ? QStringLiteral("declared package dependency scope")
                          : (hints.isEmpty() ? QStringLiteral("no rpath/runpath metadata")
                                             : QStringLiteral("rpath/runpath recorded; not runtime proof"));
        ln.unresolved = false;
        ln.cycle = cycleNodes.contains(n.id);
        nodes.insert(ln.id, ln);
        return true;
    };
    auto placeholderId = [&](const DependencyDeclarationEdge &e) -> QString {
        const QString normalized = e.targetNameNormalized.isEmpty() ? e.targetName.trimmed().toLower().left(160) : e.targetNameNormalized;
        return QStringLiteral("declared:") + e.stateKey + QLatin1Char(':') + normalized;
    };
    auto addPlaceholder = [&](const DependencyDeclarationEdge &e) -> QString {
        const QString id = placeholderId(e);
        if (nodes.contains(id))
            return id;
        if (nodes.size() >= nodeCap)
            return {};
        LayoutNode ln;
        ln.id = id;
        const QString stateText = e.state == DependencyEdgeState::DeclaredAmbiguousCandidates
                                      ? trDep("ambiguous (%1 candidates)").arg(e.candidateNodeIds.size())
                                  : e.state == DependencyEdgeState::DeclaredMissingFromScope
                                      ? trDep("missing from inspected scope")
                                      : trDep("unsupported syntax");
        ln.name = QStringLiteral("%1: %2").arg(stateText, e.targetName.left(80));
        ln.guid = e.declarationKind.left(60);
        ln.subtitle = stateText;
        ln.footnote = trDep("declared only; runtime resolution unknown");
        ln.unresolved = true;
        ln.cycle = false;
        nodes.insert(id, ln);
        return id;
    };

    QVector<const DependencyDeclarationEdge *> ordered;
    ordered.reserve(result.edges.size());
    for (const DependencyDeclarationEdge &e : result.edges)
        ordered.append(&e);
    auto stateRank = [](DependencyEdgeState s) {
        if (s == DependencyEdgeState::DeclaredAmbiguousCandidates)
            return 0;
        if (s == DependencyEdgeState::DeclaredMissingFromScope)
            return 1;
        if (s == DependencyEdgeState::DeclaredUnsupportedSyntax)
            return 2;
        return 3;
    };
    std::sort(ordered.begin(), ordered.end(), [&](const DependencyDeclarationEdge *a, const DependencyDeclarationEdge *b) {
        const int ra = stateRank(a->state);
        const int rb = stateRank(b->state);
        if (ra != rb)
            return ra < rb;
        const QString ka = a->fromNodeId + QLatin1Char('|') + a->targetName + QLatin1Char('|') + a->id;
        const QString kb = b->fromNodeId + QLatin1Char('|') + b->targetName + QLatin1Char('|') + b->id;
        return ka < kb;
    });
    struct LayoutEdge {
        QString from;
        QString to;
        QString kind;
    };
    QVector<LayoutEdge> edges;
    bool truncated = result.truncated || result.edges.size() > edgeCap;
    for (const DependencyDeclarationEdge *e : ordered) {
        if (edges.size() >= edgeCap) {
            truncated = true;
            break;
        }
        if (!addSourceNode(e->fromNodeId))
            continue;
        QString toId;
        QString kind;
        if (e->state == DependencyEdgeState::DeclaredResolvedUnique && !e->toNodeId.isEmpty()) {
            if (!addSourceNode(e->toNodeId)) {
                truncated = true;
                continue;
            }
            toId = e->toNodeId;
            kind = QStringLiteral("confirmed");
        } else {
            toId = addPlaceholder(*e);
            if (toId.isEmpty()) {
                truncated = true;
                continue;
            }
            kind = e->state == DependencyEdgeState::DeclaredAmbiguousCandidates ? QStringLiteral("ambiguous") : QStringLiteral("unresolved");
        }
        edges.append({e->fromNodeId, toId, kind});
    }
    // Dependency-depth layering for deterministic presentation (bounded iterations; cycles clamp).
    QHash<QString, int> layer;
    for (const LayoutEdge &e : edges) {
        if (!layer.contains(e.from))
            layer.insert(e.from, 0);
        if (!layer.contains(e.to))
            layer.insert(e.to, 0);
    }
    for (int iter = 0; iter < 16; ++iter) {
        bool changed = false;
        for (const LayoutEdge &e : edges) {
            if (e.to.startsWith(QStringLiteral("declared:")))
                continue; // placeholders go to the rightmost layer
            const int want = std::clamp(layer.value(e.from, 0) + 1, 0, 11);
            if (layer.value(e.to, 0) < want && want > layer.value(e.to, 0)) {
                layer[e.to] = want;
                changed = true;
            }
        }
        if (!changed)
            break;
    }
    int maxLayer = 0;
    for (auto it = layer.constBegin(); it != layer.constEnd(); ++it)
        maxLayer = std::max(maxLayer, it.value());
    bool hasPlaceholder = false;
    for (auto it = nodes.constBegin(); it != nodes.constEnd(); ++it)
        if (it.key().startsWith(QStringLiteral("declared:")))
            hasPlaceholder = true;
    if (hasPlaceholder)
        ++maxLayer; // keep declared-only placeholders visually separate
    QMap<int, QStringList> columns;
    for (auto it = nodes.constBegin(); it != nodes.constEnd(); ++it) {
        int col = layer.value(it.key(), 0);
        if (it.key().startsWith(QStringLiteral("declared:")))
            col = maxLayer;
        columns[col].append(it.key());
    }
    QJsonArray jsonNodes;
    for (auto cit = columns.begin(); cit != columns.end(); ++cit) {
        QStringList ids = cit.value();
        ids.sort();
        for (int row = 0; row < ids.size(); ++row) {
            const LayoutNode &ln = nodes[ids[row]];
            const int col = cit.key();
            jsonNodes.append(QJsonObject{{QStringLiteral("id"), ln.id},
                                         {QStringLiteral("name"), ln.name.left(180)},
                                         {QStringLiteral("guid"), ln.guid.left(120)},
                                         {QStringLiteral("subtitle"), ln.subtitle.left(180)},
                                         {QStringLiteral("footnote"), ln.footnote.left(180)},
                                         {QStringLiteral("x"), 20.0 + static_cast<double>(col) * 280.0},
                                         {QStringLiteral("y"), 20.0 + static_cast<double>(row) * 92.0},
                                         {QStringLiteral("w"), 240.0},
                                         {QStringLiteral("h"), 62.0},
                                         {QStringLiteral("unresolved"), ln.unresolved},
                                         {QStringLiteral("cycle"), ln.cycle},
                                         {QStringLiteral("fileCount"), 1}});
            if (ln.cycle)
                cycleNodes.insert(ln.id);
        }
    }
    QJsonArray jsonEdges;
    for (const LayoutEdge &e : edges)
        jsonEdges.append(QJsonObject{{QStringLiteral("from"), e.from}, {QStringLiteral("to"), e.to}, {QStringLiteral("kind"), e.kind}});
    QJsonObject out;
    out.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.dependency-graph-view.v1"));
    out.insert(QStringLiteral("ok"), result.ok);
    out.insert(QStringLiteral("error"), result.error);
    out.insert(QStringLiteral("nodes"), jsonNodes);
    out.insert(QStringLiteral("edges"), jsonEdges);
    out.insert(QStringLiteral("nodeCount"), jsonNodes.size());
    out.insert(QStringLiteral("edgeCount"), jsonEdges.size());
    out.insert(QStringLiteral("totalGraphNodes"), result.nodeCount);
    out.insert(QStringLiteral("totalGraphEdges"), result.declarationCount);
    out.insert(QStringLiteral("truncated"), truncated);
    out.insert(QStringLiteral("cycleCount"), result.cycleCount);
    out.insert(QStringLiteral("explanation"), trDep("Bounded dependency graph layout: %1 of %2 declared edge(s) and %3 node(s) rendered; column order is a deterministic presentation layering, not runtime load order. Orange nodes/edges are missing, ambiguous or unsupported declarations; dashed blue edges are resolved declaration candidates; solid blue edges are uniquely resolved declared relationships. Runtime loader selection and execution are not established.")
                                                  .arg(jsonEdges.size())
                                                  .arg(result.declarationCount)
                                                  .arg(jsonNodes.size()));
    out.insert(QStringLiteral("limitation"), result.limitation);
    return out;
}

QJsonObject dependencyImpactToJson(const DependencyImpactProjection &p)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.dependency-impact.v1"));
    o.insert(QStringLiteral("ok"), p.ok);
    o.insert(QStringLiteral("error"), p.error);
    o.insert(QStringLiteral("targetNodeId"), p.targetNodeId);
    o.insert(QStringLiteral("depthReached"), p.depthReached);
    o.insert(QStringLiteral("affectedNodeCount"), p.affectedNodeCount);
    o.insert(QStringLiteral("truncated"), p.truncated);
    o.insert(QStringLiteral("affectedNodeIds"), QJsonArray::fromStringList(p.affectedNodeIds));
    QJsonArray edges;
    for (const DependencyDeclarationEdge &e : p.supportingEdges.mid(0, 512))
        edges.append(dependencyEdgeToJson(e));
    o.insert(QStringLiteral("supportingEdges"), edges);
    o.insert(QStringLiteral("explanation"), p.explanation);
    o.insert(QStringLiteral("limitation"), p.limitation);
    return o;
}

namespace {

QString depMdEscape(const QString &text)
{
    QString s = text;
    s.replace(QLatin1Char('|'), QStringLiteral("\\|"));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    return s.left(600);
}

} // namespace

QByteArray renderDependencyResearchMarkdown(const DependencyResearchResult &r)
{
    QString out;
    out += QStringLiteral("# FirmwareScope static dependency research report\n\n");
    out += QStringLiteral("- Schema: `%1`; methodology: `%2`\n- Firmware scope: `%3` (%4)\n- Tool: FirmwareScope\n\n").arg(r.schema).arg(r.methodology).arg(r.firmwareSha).arg(depMdEscape(r.firmwareLabel));
    if (!r.ok)
        out += QStringLiteral("Analysis unavailable: %1\n\n").arg(r.error);
    out += r.summary + QStringLiteral("\n\n");
    out += QStringLiteral("- Nodes: %1 (%2 executable artifacts, %3 packages)\n- Declarations: %4; resolved: %5; ambiguous: %6; missing from scope: %7; unsupported syntax: %8; cycles: %9; truncated: %10\n\n").arg(r.nodeCount).arg(r.executableNodeCount).arg(r.packageNodeCount).arg(r.declarationCount).arg(r.resolvedCount).arg(r.ambiguousCount).arg(r.missingCount).arg(r.unsupportedCount).arg(r.cycleCount).arg(r.truncated ? QStringLiteral("yes") : QStringLiteral("no"));
    if (!r.truncationReasons.isEmpty()) {
        out += QStringLiteral("## Truncation\n\n");
        for (const QString &t : r.truncationReasons)
            out += QStringLiteral("- %1\n").arg(depMdEscape(t));
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("## Declared dependency observations\n\n| Source node | Declaration | Target | State | Resolution basis |\n| --- | --- | --- | --- | --- |\n");
    for (const DependencyDeclarationEdge &e : r.edges.mid(0, 2000)) {
        out += QStringLiteral("| `%1` | %2 | %3 | %4 | %5 |\n")
                   .arg(depMdEscape(e.fromNodeId), depMdEscape(e.declarationKind), depMdEscape(e.targetName), depMdEscape(e.stateKey), depMdEscape(e.resolutionBasis));
    }
    out += QLatin1Char('\n');
    if (!r.cycles.isEmpty()) {
        out += QStringLiteral("## Declared cycles\n\n");
        for (const DependencyResearchCycle &c : r.cycles.mid(0, 64))
            out += QStringLiteral("- %1\n").arg(depMdEscape(c.nodeIds.join(QStringLiteral(" -> "))));
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("## Limitations\n\n%1\n").arg(r.limitation);
    return out.toUtf8();
}

QByteArray renderDependencyImpactMarkdown(const DependencyImpactProjection &p)
{
    QString out;
    out += QStringLiteral("# FirmwareScope declared reverse dependency impact projection\n\n");
    out += QStringLiteral("- Target node: `%1`\n- Schema: `firmwarescope.dependency-impact.v1`\n- Affected declared dependents: %2 (depth reached %3; truncated: %4)\n\n").arg(p.targetNodeId).arg(p.affectedNodeCount).arg(p.depthReached).arg(p.truncated ? QStringLiteral("yes") : QStringLiteral("no"));
    if (!p.ok)
        out += QStringLiteral("Projection unavailable: %1\n\n").arg(p.error);
    out += p.explanation + QStringLiteral("\n\n");
    if (!p.affectedNodeIds.isEmpty()) {
        out += QStringLiteral("## Affected declared dependent nodes\n\n");
        for (const QString &id : p.affectedNodeIds.mid(0, 500))
            out += QStringLiteral("- `%1`\n").arg(depMdEscape(id));
        out += QLatin1Char('\n');
    }
    if (!p.supportingEdges.isEmpty()) {
        out += QStringLiteral("## Supporting declared edges\n\n");
        for (const DependencyDeclarationEdge &e : p.supportingEdges.mid(0, 500))
            out += QStringLiteral("- `%1` -> `%2` (%3; %4)\n").arg(depMdEscape(e.fromNodeId), depMdEscape(e.toNodeId), depMdEscape(e.declarationKind), depMdEscape(e.stateKey));
        out += QLatin1Char('\n');
    }
    out += QStringLiteral("## Limitations\n\n%1\n").arg(p.limitation);
    return out.toUtf8();
}

} // namespace fs
