#include "firmware/DependencyAnalysis.h"

#include "firmware/Depex.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QSet>

#include <algorithm>
#include <functional>

namespace fs {
namespace {

QString trDeps(const char *text)
{
    return QCoreApplication::translate("DependencyAnalysis", text);
}

QString guidText(const std::optional<Guid> &guid)
{
    if (!guid || guid->isNil())
        return {};
    const QString s = QString::fromStdString(guid->toString()).toUpper();
    if (s == QStringLiteral("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"))
        return {};
    return s;
}

QString fileKey(uint32_t type)
{
    return fileTypeKey(static_cast<uint8_t>(type));
}

QString stageForFileType(uint32_t fileType)
{
    switch (fileType) {
    case 0x03: return QStringLiteral("sec");
    case 0x04:
    case 0x06:
    case 0x08: return QStringLiteral("pei"); // 0x08 combined PEIM/DXE driver is shown in PEI bucket with note.
    case 0x05:
    case 0x07:
    case 0x09: return QStringLiteral("dxe");
    case 0x0A:
    case 0x0C:
    case 0x0D: return QStringLiteral("smm");
    case 0x0E:
    case 0x0F: return QStringLiteral("mm");
    default: return QStringLiteral("other");
    }
}

QString stageLabel(const QString &key)
{
    if (key == QStringLiteral("sec"))
        return trDeps("SEC / security core stage evidence");
    if (key == QStringLiteral("pei"))
        return trDeps("PEI stage evidence");
    if (key == QStringLiteral("dxe"))
        return trDeps("DXE stage evidence");
    if (key == QStringLiteral("smm"))
        return trDeps("SMM stage evidence");
    if (key == QStringLiteral("mm"))
        return trDeps("MM stage evidence");
    return trDeps("Other / unclassified module file types");
}

QString decodeUiName(const FirmwareNode &file)
{
    if (!file.name.trimmed().isEmpty())
        return file.name.trimmed().left(200);
    // Look for a bounded UI section (0x15) containing UTF-16LE text.
    std::vector<const FirmwareNode *> stack;
    for (const auto &c : file.children)
        stack.push_back(c.get());
    int guard = 0;
    while (!stack.empty() && guard++ < 1024) {
        const FirmwareNode *n = stack.back();
        stack.pop_back();
        if (!n)
            continue;
        for (const auto &c : n->children)
            stack.push_back(c.get());
        if (n->type != NodeType::Section || n->sectionType != 0x15 || !n->source)
            continue;
        const uint64_t payloadSize = n->payloadSize();
        if (payloadSize < 4 || payloadSize > 2048 || !n->source->inRange(n->payloadOffset(), payloadSize))
            continue;
        const Bytes bytes = n->source->read(n->payloadOffset(), payloadSize);
        // UI sections may carry a small fixed prefix before UTF-16LE text; try even-aligned
        // offsets in the bounded prefix and accept the first substantial printable run.
        for (size_t start = 0; start < std::min<size_t>(bytes.size(), 32); start += 2) {
            QString name;
            for (size_t i = start; i + 1 < bytes.size() && name.size() < 100; i += 2) {
                const uint8_t lo = bytes[i];
                const uint8_t hi = bytes[i + 1];
                if (lo == 0 && hi == 0) {
                    if (name.size() >= 2)
                        break;
                    continue;
                }
                if (hi == 0 && lo >= 0x20 && lo < 0x7F) {
                    name.append(QChar(lo));
                } else {
                    if (!name.isEmpty())
                        break;
                }
            }
            if (name.size() >= 2) {
                // Trim any leading garbage/empty alignment artifacts.
                return name.trimmed().left(200);
            }
        }
    }
    return {};
}

QString expressionToText(const DepexExpression &expr, int maxTokens = 64)
{
    QStringList parts;
    std::function<void(int, int)> visit = [&](int idx, int depth) {
        if (idx < 0 || idx >= static_cast<int>(expr.nodes.size()) || parts.size() >= maxTokens || depth > 128)
            return;
        const DepexExprNode &n = expr.nodes[static_cast<size_t>(idx)];
        switch (n.kind) {
        case DepexNodeKind::PushGuid:
            parts << QStringLiteral("PUSH %1").arg(n.guid ? QString::fromStdString(n.guid->toString()).toUpper() : QStringLiteral("?"));
            break;
        case DepexNodeKind::BeforeGuid:
            parts << QStringLiteral("BEFORE %1").arg(n.guid ? QString::fromStdString(n.guid->toString()).toUpper() : QStringLiteral("?"));
            break;
        case DepexNodeKind::AfterGuid:
            parts << QStringLiteral("AFTER %1").arg(n.guid ? QString::fromStdString(n.guid->toString()).toUpper() : QStringLiteral("?"));
            break;
        case DepexNodeKind::And:
            visit(n.left, depth + 1);
            visit(n.right, depth + 1);
            parts << QStringLiteral("AND");
            break;
        case DepexNodeKind::Or:
            visit(n.left, depth + 1);
            visit(n.right, depth + 1);
            parts << QStringLiteral("OR");
            break;
        case DepexNodeKind::Sor:
            visit(n.left, depth + 1);
            visit(n.right, depth + 1);
            parts << QStringLiteral("SOR");
            break;
        case DepexNodeKind::Not:
            visit(n.left, depth + 1);
            parts << QStringLiteral("NOT");
            break;
        case DepexNodeKind::True: parts << QStringLiteral("TRUE"); break;
        case DepexNodeKind::False: parts << QStringLiteral("FALSE"); break;
        }
    };
    visit(expr.root >= 0 ? expr.root : 0, 0);
    return parts.join(QLatin1Char(' ')).left(2000);
}

} // namespace

FirmwareDependencyResult analyzeFirmwareDependencies(const FirmwareImage &image, const CancellationToken &token,
                                                     const ProgressFn &progress)
{
    FirmwareDependencyResult result;
    result.limitation = trDeps("Static dependency expressions and stage buckets are reconstructed from parsed FFS headers/sections. Depex expressions are never evaluated; references may name protocols, PCDs or external modules and are not proof of missing modules, loading, dispatch order, execution or security.");
    if (!image.root) {
        result.error = trDeps("No parsed firmware image is available.");
        return result;
    }
    try {
        QHash<QString, int> moduleByGuid;
        int visited = 0;
        std::function<void(const FirmwareNode *)> walk = [&](const FirmwareNode *node) {
            if (!node || ++visited > 120000 || result.modules.size() >= 4096) {
                result.truncated = true;
                return;
            }
            token.throwIfCancelled();
            if ((visited & 0xFF) == 0 && progress)
                progress(static_cast<uint64_t>(visited), 250000);
            if (node->type == NodeType::File && node->fileType != 0xF0) {
                DependencyModule m;
                m.guid = guidText(node->guid);
                m.name = decodeUiName(*node);
                if (m.name.isEmpty())
                    m.name = m.guid.isEmpty() ? trDeps("Unnamed FFS module") : m.guid;
                m.fileType = node->fileType;
                m.fileTypeKey = fileKey(node->fileType);
                m.moduleRole = stageForFileType(node->fileType);
                m.physicalOffset = node->physicalOffset;
                m.logicalOffset = node->logicalOffset;
                m.derived = node->derived;
                // Find all dependency expressions in descendant sections.
                std::function<void(const FirmwareNode *)> findDepex = [&](const FirmwareNode *n) {
                    if (!n)
                        return;
                    if (n->type == NodeType::Section &&
                        (n->sectionType == 0x13 || n->sectionType == 0x1B || n->sectionType == 0x1C)) {
                        ++m.depexSectionCount;
                        m.hasDepex = true;
                        const uint64_t len = n->payloadSize();
                        if (!n->source || len == 0 || len > 1024 * 1024 || !n->source->inRange(n->payloadOffset(), len)) {
                            m.warnings.append(trDeps("Dependency expression section is empty, out of bounds or exceeds the 1 MiB parse bound."));
                            return;
                        }
                        const Bytes payload = n->source->read(n->payloadOffset(), len);
                        const DepexParseResult parsed = parseDepex(payload);
                        if (!parsed.ok)
                            m.depexValid = false;
                        else if (m.depexSectionCount == 1)
                            m.depexValid = true;
                        else
                            m.depexValid = m.depexValid && parsed.ok;
                        m.depexComplete = m.depexComplete || parsed.complete;
                        m.depexTruncated = m.depexTruncated || parsed.truncated;
                        for (const QString &w : parsed.warnings.mid(0, 8))
                            m.warnings.append(w.left(400));
                        for (const DepexExpression &e : parsed.expressions) {
                            if (m.depexExpressions.size() < 8)
                                m.depexExpressions.append(expressionToText(e));
                            if (e.beforeGuid && e.beforeGuid->isNil() == false)
                                m.beforeGuids.append(QString::fromStdString(e.beforeGuid->toString()).toUpper());
                            if (e.afterGuid && e.afterGuid->isNil() == false)
                                m.afterGuids.append(QString::fromStdString(e.afterGuid->toString()).toUpper());
                        }
                        for (const Guid &g : parsed.referencedGuids) {
                            const QString gs = QString::fromStdString(g.toString()).toUpper();
                            if (!m.referencedGuids.contains(gs) && m.referencedGuids.size() < 256)
                                m.referencedGuids.append(gs);
                        }
                    }
                    for (const auto &c : n->children)
                        findDepex(c.get());
                };
                for (const auto &c : node->children)
                    findDepex(c.get());
                m.beforeGuids.removeDuplicates();
                m.afterGuids.removeDuplicates();
                if (!m.guid.isEmpty() && !moduleByGuid.contains(m.guid))
                    moduleByGuid.insert(m.guid, result.modules.size());
                result.modules.append(std::move(m));
            }
            for (const auto &c : node->children)
                walk(c.get());
        };
        walk(image.root.get());
        if (visited > 120000)
            result.truncated = true;
        result.moduleCount = result.modules.size();
        // Resolve GUID references to module GUIDs and build dependency edges.
        for (DependencyModule &m : result.modules) {
            token.throwIfCancelled();
            if (m.hasDepex) {
                ++result.depexModuleCount;
                if (m.depexValid)
                    ++result.validDepexCount;
                if (m.depexComplete)
                    ++result.completeDepexCount;
            }
            for (const QString &ref : m.referencedGuids) {
                if (moduleByGuid.contains(ref) && ref != m.guid) {
                    if (!m.resolvedDependencyGuids.contains(ref) && m.resolvedDependencyGuids.size() < 256) {
                        m.resolvedDependencyGuids.append(ref);
                        result.edges[m.guid].append(ref);
                        ++result.resolvedDependencyEdges;
                    }
                } else if (ref != m.guid) {
                    if (!m.unresolvedReferenceGuids.contains(ref) && m.unresolvedReferenceGuids.size() < 256)
                        m.unresolvedReferenceGuids.append(ref);
                }
            }
            m.resolvedDependencyGuids.removeDuplicates();
            result.unresolvedReferenceCount += m.unresolvedReferenceGuids.size();
            if (m.depexTruncated && result.warnings.size() < 128)
                result.warnings.append(trDeps("Dependency expression for module %1 was truncated by parser bounds.").arg(m.name.left(120)));
        }
        // Cycle detection with DFS colors over resolved module->dependency edges.
        QHash<QString, int> color; // 0/unset white, 1 gray, 2 black
        QStringList stack;
        QSet<QString> seenCycles;
        std::function<void(const QString &)> dfs = [&](const QString &guid) {
            token.throwIfCancelled();
            if (result.cycles.size() >= 64) {
                result.truncated = true;
                return;
            }
            color[guid] = 1;
            stack.append(guid);
            for (const QString &dep : result.edges.value(guid)) {
                if (color.value(dep, 0) == 0) {
                    dfs(dep);
                } else if (color.value(dep, 0) == 1) {
                    const int start = stack.indexOf(dep);
                    if (start >= 0 && stack.size() - start >= 2) {
                        QStringList cycleGuids = stack.mid(start);
                        QStringList sortedKey = cycleGuids;
                        sortedKey.sort();
                        const QString key = sortedKey.join(QLatin1Char('|'));
                        if (!seenCycles.contains(key)) {
                            seenCycles.insert(key);
                            DependencyCycle cycle;
                            cycle.moduleGuids = cycleGuids;
                            for (const QString &g : cycleGuids) {
                                const int idx = moduleByGuid.value(g, -1);
                                cycle.moduleNames.append(idx >= 0 ? result.modules[idx].name : g);
                            }
                            cycle.note = trDeps("Static cycle in reconstituted dependency expressions (bounded graph); cycle presence does not prove runtime deadlock or execution failure.");
                            result.cycles.append(std::move(cycle));
                        }
                    }
                }
            }
            stack.removeLast();
            color[guid] = 2;
        };
        for (const DependencyModule &m : result.modules) {
            if (!m.guid.isEmpty() && color.value(m.guid, 0) == 0)
                dfs(m.guid);
        }
        result.cycleCount = result.cycles.size();
        if (!result.cycles.isEmpty())
            result.warnings.append(trDeps("%1 dependency cycle(s) found in reconstituted depex references; inspect expressions and do not infer runtime failure.").arg(result.cycleCount));
        // Boot-stage projection grouped by evidence-derived module file type buckets.
        const QStringList stageOrder = {QStringLiteral("sec"), QStringLiteral("pei"), QStringLiteral("dxe"),
                                        QStringLiteral("smm"), QStringLiteral("mm"), QStringLiteral("other")};
        for (const QString &key : stageOrder) {
            BootStageProjection p;
            p.key = key;
            p.label = stageLabel(key);
            p.evidence = trDeps("Grouped from validated FFS file-type bytes; combined PEIM/DXE (0x08) or SMM/DXE (0x0C) modules are shown in one bucket with that caveat. This projection is not a runtime dispatch order.");
            p.limitation = result.limitation;
            for (const DependencyModule &m : result.modules) {
                if (m.moduleRole != key)
                    continue;
                if (!m.guid.isEmpty() && !p.moduleGuids.contains(m.guid))
                    p.moduleGuids.append(m.guid);
                if (p.moduleNames.size() < 256)
                    p.moduleNames.append(m.name.left(160));
            }
            result.stages.append(std::move(p));
        }
        result.ok = true;
        result.summary = trDeps("UEFI dependency analysis: %1 module(s), %2 with depex (%3 valid, %4 complete), %5 resolved dependency edge(s), %6 unresolved reference GUID(s), %7 cycle(s); module evidence is static and depex expressions were never evaluated.")
                             .arg(result.moduleCount)
                             .arg(result.depexModuleCount)
                             .arg(result.validDepexCount)
                             .arg(result.completeDepexCount)
                             .arg(result.resolvedDependencyEdges)
                             .arg(result.unresolvedReferenceCount)
                             .arg(result.cycleCount);
        if (progress)
            progress(1, 1);
        return result;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        result.ok = false;
        result.error = trDeps("UEFI dependency analysis failed: %1").arg(QString::fromUtf8(e.what()));
        return result;
    }
}

QJsonObject dependencyAnalysisToJson(const FirmwareDependencyResult &result)
{
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.dependency-analysis.v1"));
    root.insert(QStringLiteral("ok"), result.ok);
    root.insert(QStringLiteral("error"), result.error);
    root.insert(QStringLiteral("summary"), result.summary);
    root.insert(QStringLiteral("methodology"), result.methodology);
    root.insert(QStringLiteral("truncated"), result.truncated);
    root.insert(QStringLiteral("limitation"), result.limitation);
    root.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings));
    root.insert(QStringLiteral("moduleCount"), result.moduleCount);
    root.insert(QStringLiteral("depexModuleCount"), result.depexModuleCount);
    root.insert(QStringLiteral("validDepexCount"), result.validDepexCount);
    root.insert(QStringLiteral("completeDepexCount"), result.completeDepexCount);
    root.insert(QStringLiteral("resolvedDependencyEdges"), result.resolvedDependencyEdges);
    root.insert(QStringLiteral("unresolvedReferenceCount"), result.unresolvedReferenceCount);
    root.insert(QStringLiteral("cycleCount"), result.cycleCount);
    QJsonArray modules;
    for (const DependencyModule &m : result.modules) {
        QJsonObject o;
        o.insert(QStringLiteral("guid"), m.guid);
        o.insert(QStringLiteral("name"), m.name);
        o.insert(QStringLiteral("fileTypeKey"), m.fileTypeKey);
        o.insert(QStringLiteral("moduleRole"), m.moduleRole);
        o.insert(QStringLiteral("fileType"), static_cast<int>(m.fileType));
        o.insert(QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(m.physicalOffset, 0, 16));
        o.insert(QStringLiteral("logicalOffset"), QStringLiteral("0x%1").arg(m.logicalOffset, 0, 16));
        o.insert(QStringLiteral("derived"), m.derived);
        o.insert(QStringLiteral("hasDepex"), m.hasDepex);
        o.insert(QStringLiteral("depexValid"), m.depexValid);
        o.insert(QStringLiteral("depexComplete"), m.depexComplete);
        o.insert(QStringLiteral("depexTruncated"), m.depexTruncated);
        o.insert(QStringLiteral("depexSectionCount"), m.depexSectionCount);
        o.insert(QStringLiteral("depexExpressions"), QJsonArray::fromStringList(m.depexExpressions));
        o.insert(QStringLiteral("referencedGuids"), QJsonArray::fromStringList(m.referencedGuids));
        o.insert(QStringLiteral("beforeGuids"), QJsonArray::fromStringList(m.beforeGuids));
        o.insert(QStringLiteral("afterGuids"), QJsonArray::fromStringList(m.afterGuids));
        o.insert(QStringLiteral("resolvedDependencyGuids"), QJsonArray::fromStringList(m.resolvedDependencyGuids));
        o.insert(QStringLiteral("unresolvedReferenceGuids"), QJsonArray::fromStringList(m.unresolvedReferenceGuids));
        o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(m.warnings));
        modules.append(o);
    }
    root.insert(QStringLiteral("modules"), modules);
    QJsonArray stages;
    for (const BootStageProjection &p : result.stages) {
        QJsonObject o;
        o.insert(QStringLiteral("key"), p.key);
        o.insert(QStringLiteral("label"), p.label);
        o.insert(QStringLiteral("evidence"), p.evidence);
        o.insert(QStringLiteral("limitation"), p.limitation);
        o.insert(QStringLiteral("moduleCount"), static_cast<int>(p.moduleGuids.size()));
        o.insert(QStringLiteral("moduleGuids"), QJsonArray::fromStringList(p.moduleGuids));
        o.insert(QStringLiteral("moduleNames"), QJsonArray::fromStringList(p.moduleNames));
        stages.append(o);
    }
    root.insert(QStringLiteral("stages"), stages);
    QJsonArray cycles;
    for (const DependencyCycle &c : result.cycles) {
        QJsonObject o;
        o.insert(QStringLiteral("moduleGuids"), QJsonArray::fromStringList(c.moduleGuids));
        o.insert(QStringLiteral("moduleNames"), QJsonArray::fromStringList(c.moduleNames));
        o.insert(QStringLiteral("note"), c.note);
        cycles.append(o);
    }
    root.insert(QStringLiteral("cycles"), cycles);
    QJsonObject edges;
    for (auto it = result.edges.constBegin(); it != result.edges.constEnd(); ++it)
        edges.insert(it.key(), QJsonArray::fromStringList(it.value()));
    root.insert(QStringLiteral("edges"), edges);
    return root;
}

} // namespace fs
