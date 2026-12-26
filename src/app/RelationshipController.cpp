#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "app/VisualItems.h"
#include "graph/RelationshipGraph.h"
#include "reporting/Reporting.h"

#include <QDir>
#include <QJsonDocument>

#include <algorithm>
#include <cmath>

namespace fs {

namespace {

QString htmlEscape(const QString &s)
{
    return s.toHtmlEscaped();
}

QString dependencyGraphSvg(const QVariantMap &graph)
{
    struct N {
        QString id, name, guid;
        double x = 0, y = 0, w = 230, h = 62;
        bool unresolved = false, cycle = false;
        int files = 0;
    };
    std::vector<N> nodes;
    for (const QVariant &v : graph.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap m = v.toMap();
        N n;
        n.id = m.value(QStringLiteral("id")).toString();
        n.name = m.value(QStringLiteral("name")).toString();
        n.guid = m.value(QStringLiteral("guid")).toString();
        n.x = m.value(QStringLiteral("x")).toDouble();
        n.y = m.value(QStringLiteral("y")).toDouble();
        n.w = m.value(QStringLiteral("w"), 230.0).toDouble();
        n.h = m.value(QStringLiteral("h"), 62.0).toDouble();
        n.unresolved = m.value(QStringLiteral("unresolved")).toBool();
        n.cycle = m.value(QStringLiteral("cycle")).toBool();
        n.files = m.value(QStringLiteral("fileCount")).toInt();
        nodes.push_back(n);
    }
    double maxX = 0, maxY = 0;
    for (const N &n : nodes) {
        maxX = std::max(maxX, n.x + n.w);
        maxY = std::max(maxY, n.y + n.h);
    }
    const int width = static_cast<int>(std::max(320.0, maxX + 40.0));
    const int height = static_cast<int>(std::max(160.0, maxY + 50.0));
    auto findNode = [&](const QString &id) -> const N * {
        for (const N &n : nodes)
            if (n.id == id)
                return &n;
        return nullptr;
    };
    QString svg = QStringLiteral("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%1\" height=\"%2\" viewBox=\"0 0 %1 %2\">\n").arg(width).arg(height);
    svg += QStringLiteral("<defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#549aa8\"/></marker></defs>\n");
    svg += QStringLiteral("<rect width=\"100%\" height=\"100%\" fill=\"#0b1117\"/>\n");
    svg += QStringLiteral("<text x=\"20\" y=\"24\" fill=\"#9fb0c0\" font-family=\"DejaVu Sans, Arial, sans-serif\" font-size=\"12\">FirmwareScope dependency graph - static dependency-expression references; no execution order is inferred.</text>\n");
    for (const QVariant &v : graph.value(QStringLiteral("edges")).toList()) {
        const QVariantMap e = v.toMap();
        const N *a = findNode(e.value(QStringLiteral("from")).toString());
        const N *b = findNode(e.value(QStringLiteral("to")).toString());
        if (!a || !b)
            continue;
        const QString kind = e.value(QStringLiteral("kind")).toString();
        const QString color = kind == QStringLiteral("cycle") ? QStringLiteral("#ff6b6b") : QStringLiteral("#549aa8");
        const double x1 = a->x + a->w, y1 = a->y + a->h / 2.0, x2 = b->x, y2 = b->y + b->h / 2.0;
        const double dx = std::max(30.0, std::abs(x2 - x1) * 0.45);
        svg += QStringLiteral("<path d=\"M %1 %2 C %3 %2, %4 %5, %6 %5\" fill=\"none\" stroke=\"%7\" stroke-width=\"1.6\" marker-end=\"url(#arrow)\"/>\n")
                   .arg(x1, 0, 'f', 1)
                   .arg(y1, 0, 'f', 1)
                   .arg(x1 + dx, 0, 'f', 1)
                   .arg(x2 - dx, 0, 'f', 1)
                   .arg(y2, 0, 'f', 1)
                   .arg(x2, 0, 'f', 1)
                   .arg(color);
    }
    for (const N &n : nodes) {
        const QString border = n.unresolved ? QStringLiteral("#f0a63a") : n.cycle ? QStringLiteral("#ff6b6b")
                                                                                  : QStringLiteral("#335a66");
        const QString fill = n.unresolved ? QStringLiteral("#3a2a16") : n.cycle ? QStringLiteral("#3a1d20")
                                                                                : QStringLiteral("#14222c");
        svg += QStringLiteral("<rect x=\"%1\" y=\"%2\" width=\"%3\" height=\"%4\" rx=\"6\" fill=\"%5\" stroke=\"%6\" stroke-width=\"1.2\"/>\n")
                   .arg(n.x, 0, 'f', 1)
                   .arg(n.y, 0, 'f', 1)
                   .arg(n.w, 0, 'f', 1)
                   .arg(n.h, 0, 'f', 1)
                   .arg(fill, border);
        const QString title = htmlEscape(n.name.isEmpty() ? n.guid : n.name).left(40);
        const QString sub = n.unresolved ? QStringLiteral("Unresolved reference") : n.guid;
        const QString meta = QStringLiteral("%1 file(s)%2%3").arg(std::max(1, n.files)).arg(n.cycle ? QStringLiteral(" | cycle") : QString()).arg(n.unresolved ? QStringLiteral(" | no matching file") : QString());
        svg += QStringLiteral("<text x=\"%1\" y=\"%2\" fill=\"#e6edf3\" font-family=\"DejaVu Sans, Arial, sans-serif\" font-size=\"12\" font-weight=\"bold\">%3</text>\n").arg(n.x + 9, 0, 'f', 1).arg(n.y + 19, 0, 'f', 1).arg(title);
        svg += QStringLiteral("<text x=\"%1\" y=\"%2\" fill=\"#93a6b8\" font-family=\"DejaVu Sans Mono, monospace\" font-size=\"9\">%3</text>\n").arg(n.x + 9, 0, 'f', 1).arg(n.y + 34, 0, 'f', 1).arg(htmlEscape(sub.left(34)));
        svg += QStringLiteral("<text x=\"%1\" y=\"%2\" fill=\"#93a6b8\" font-family=\"DejaVu Sans, Arial, sans-serif\" font-size=\"9\">%3</text>\n").arg(n.x + 9, 0, 'f', 1).arg(n.y + 49, 0, 'f', 1).arg(htmlEscape(meta));
    }
    svg += QStringLiteral("</svg>\n");
    return svg;
}

} // namespace

void AppController::selectGraphNode(const QString &guid)
{
    selectedGraphGuid_ = guid;
    updateInspector();
}

QVariantMap AppController::findRelationshipNode(const QString &id) const
{
    if (id.isEmpty())
        return {};
    for (const QVariant &v : relationshipGraph_.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap n = v.toMap();
        if (n.value(QStringLiteral("id")).toString() == id)
            return n;
    }
    return {};
}

void AppController::refreshRelationshipList()
{
    relationshipList_.clear();
    const QString needle = relationshipSearch_.trimmed();
    for (const QVariant &v : relationshipGraph_.value(QStringLiteral("nodes")).toList()) {
        if (relationshipList_.size() >= 500)
            break;
        const QVariantMap n = v.toMap();
        if (!relationshipShowInferred_ && !n.value(QStringLiteral("confirmed"), true).toBool())
            continue;
        const QString kind = n.value(QStringLiteral("kind")).toString();
        if (relationshipFilterKind_ == QStringLiteral("inferred")) {
            if (n.value(QStringLiteral("confirmed"), true).toBool())
                continue;
        } else if (relationshipFilterKind_ != QStringLiteral("all") && !relationshipFilterKind_.isEmpty() &&
                   kind != relationshipFilterKind_) {
            continue;
        }
        if (!needle.isEmpty()) {
            const QString haystack = n.value(QStringLiteral("label")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("subtitle")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("provenance")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("annotationText")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("stableKey")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("guid")).toString() + QLatin1Char(' ') +
                                     n.value(QStringLiteral("id")).toString() + QLatin1Char(' ') + kind;
            if (!haystack.contains(needle, Qt::CaseInsensitive))
                continue;
        }
        relationshipList_.append(n);
    }
}

void AppController::updateRelationshipSelection()
{
    relationshipSelection_.clear();
    if (relationshipSelectedId_.isEmpty())
        return;
    QVariantMap selected = findRelationshipNode(relationshipSelectedId_);
    if (selected.isEmpty())
        return;
    QVariantList related;
    for (const QVariant &v : relationshipGraph_.value(QStringLiteral("edges")).toList()) {
        const QVariantMap e = v.toMap();
        if (e.value(QStringLiteral("from")).toString() == relationshipSelectedId_ ||
            e.value(QStringLiteral("to")).toString() == relationshipSelectedId_) {
            related.append(e);
            if (related.size() >= 64)
                break;
        }
    }
    selected.insert(QStringLiteral("edges"), related);
    relationshipSelection_ = selected;
}

void AppController::refreshRelationshipGraph()
{
    ImageDocument *doc = activeDocument();
    relationshipGraph_.clear();
    relationshipList_.clear();
    relationshipSelection_.clear();
    relationshipSummary_.clear();
    if (!doc || !doc->image_ || !doc->image_->root) {
        relationshipStatus_ = trApp("No firmware image open. Open an image to explore its evidence relationship graph.");
        relationshipImageSha_.clear();
        emit relationshipGraphChanged();
        emit relationshipSelectionChanged();
        return;
    }
    if (relationshipImageSha_ != doc->sha256_) {
        relationshipImageSha_ = doc->sha256_;
        relationshipExpanded_.clear();
        relationshipExpanded_.insert(QStringLiteral("image:root"));
        relationshipSelectedId_.clear();
    }
    if (relationshipExpanded_.isEmpty())
        relationshipExpanded_.insert(QStringLiteral("image:root"));

    RelationshipGraphInputs inputs;
    inputs.image = doc->image_.get();
    inputs.imageLabel = doc->name_;
    inputs.imageSha256 = doc->sha256_;
    inputs.acpi = &doc->acpi_;
    inputs.aml = doc->amlState_ == QStringLiteral("done") ? &doc->aml_ : nullptr;
    inputs.security = doc->securityInventoryState_ == QStringLiteral("done") ? &doc->securityInventory_ : nullptr;
    inputs.components = doc->componentInventoryState_ == QStringLiteral("done") ? &doc->componentInventory_ : nullptr;
    inputs.dependencies = doc->dependencyState_ == QStringLiteral("done") ? &doc->dependencies_ : nullptr;
    inputs.ghidra = &doc->ghidraAnalyses_;
    if (structReady_) {
        ImageDocument *other = nullptr;
        if (doc->sha256_.compare(structShaA_, Qt::CaseInsensitive) == 0)
            other = documentForSha(structShaB_);
        else if (doc->sha256_.compare(structShaB_, Qt::CaseInsensitive) == 0)
            other = documentForSha(structShaA_);
        if (other && other != doc && other->image_ && other->image_->root) {
            inputs.otherImage = other->image_.get();
            inputs.otherImageLabel = other->name_;
            inputs.otherImageSha256 = other->sha256_;
            inputs.comparison = &structResult_;
        }
    }
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString err;
        for (const ProjectBookmark &b : docStore->bookmarks(doc->projectImageId, &err)) {
            if (!b.nodeKey.isEmpty())
                inputs.annotations[b.nodeKey].append(b.label.isEmpty() ? trApp("Bookmark") : b.label);
        }
        for (const ProjectNote &n : docStore->notes(doc->projectImageId, &err)) {
            if (!n.nodeKey.isEmpty() && !n.text.trimmed().isEmpty())
                inputs.annotations[n.nodeKey].append(n.text.trimmed());
        }
    }
    relationshipGraph_ = buildRelationshipGraph(inputs, relationshipExpanded_, CancellationToken{});
    const int nodeCount = relationshipGraph_.value(QStringLiteral("nodeCount")).toInt();
    const int edgeCount = relationshipGraph_.value(QStringLiteral("edgeCount")).toInt();
    relationshipSummary_ = relationshipGraph_;
    relationshipSummary_.insert(QStringLiteral("selectedId"), relationshipSelectedId_);
    relationshipSummary_.insert(QStringLiteral("expandedCount"), static_cast<int>(relationshipExpanded_.size()));
    relationshipSummary_.insert(QStringLiteral("hasNode"), !findRelationshipNode(relationshipSelectedId_).isEmpty());
    if (!relationshipSelectedId_.isEmpty() && findRelationshipNode(relationshipSelectedId_).isEmpty())
        relationshipSelectedId_.clear();
    relationshipStatus_ = trApp("%1 node(s) · %2 edge(s) · %3 expanded node(s)%4")
                              .arg(nodeCount)
                              .arg(edgeCount)
                              .arg(relationshipExpanded_.size())
                              .arg(relationshipGraph_.value(QStringLiteral("truncated")).toBool() ? trApp(" · bounded/truncated") : QString());
    refreshRelationshipList();
    updateRelationshipSelection();
    emit relationshipGraphChanged();
    emit relationshipSelectionChanged();
}

void AppController::resetRelationshipGraph()
{
    relationshipExpanded_.clear();
    relationshipExpanded_.insert(QStringLiteral("image:root"));
    relationshipSelectedId_.clear();
    relationshipSearch_.clear();
    relationshipFilterKind_ = QStringLiteral("all");
    relationshipShowInferred_ = true;
    emit relationshipFilterChanged();
    refreshRelationshipGraph();
}

void AppController::setRelationshipSearch(const QString &text)
{
    const QString bounded = text.left(200);
    if (relationshipSearch_ == bounded)
        return;
    relationshipSearch_ = bounded;
    refreshRelationshipList();
    emit relationshipFilterChanged();
    emit relationshipGraphChanged();
}

void AppController::setRelationshipFilterKind(const QString &kind)
{
    const QString k = kind.trimmed().isEmpty() ? QStringLiteral("all") : kind.trimmed().left(64);
    if (relationshipFilterKind_ == k)
        return;
    relationshipFilterKind_ = k;
    refreshRelationshipList();
    emit relationshipFilterChanged();
    emit relationshipGraphChanged();
}

void AppController::setRelationshipShowInferred(bool value)
{
    if (relationshipShowInferred_ == value)
        return;
    relationshipShowInferred_ = value;
    refreshRelationshipList();
    emit relationshipFilterChanged();
    emit relationshipGraphChanged();
}

void AppController::selectRelationshipNode(const QString &id)
{
    relationshipSelectedId_ = id.left(256);
    updateRelationshipSelection();
    if (relationshipSummary_.contains(QStringLiteral("selectedId")))
        relationshipSummary_.insert(QStringLiteral("selectedId"), relationshipSelectedId_);
    emit relationshipGraphChanged();
    emit relationshipSelectionChanged();
}

void AppController::expandRelationshipNode(const QString &id)
{
    if (id.isEmpty() || id.startsWith(QStringLiteral("more:")) || id.startsWith(QStringLiteral("annotation:")) ||
        id.startsWith(QStringLiteral("symbol:")) || id.startsWith(QStringLiteral("ghidra:")))
        return;
    if (relationshipExpanded_.contains(id))
        relationshipExpanded_.remove(id);
    else
        relationshipExpanded_.insert(id);
    relationshipSelectedId_ = id;
    refreshRelationshipGraph();
}

void AppController::toggleRelationshipNode(const QString &id)
{
    expandRelationshipNode(id);
}

void AppController::navigateRelationshipNodeToTree()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("acpi-group")) {
        setCurrentPage(QStringLiteral("acpi"));
        return;
    }
    if (kind == QStringLiteral("acpi-table")) {
        setCurrentPage(QStringLiteral("acpi"));
        selectAcpiRow(node.value(QStringLiteral("tableIndex")).toInt());
        return;
    }
    if (kind == QStringLiteral("ghidra-function")) {
        setCurrentPage(QStringLiteral("ghidra"));
        return;
    }
    const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
    if (!stableKey.isEmpty()) {
        navigateToEvidence(QStringLiteral("node:") + stableKey);
        return;
    }
    if (kind == QStringLiteral("image"))
        setCurrentPage(QStringLiteral("overview"));
    else
        showMessage(QStringLiteral("info"), trApp("This relationship node has no direct firmware-tree target."));
}

void AppController::navigateRelationshipNodeToHex()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("acpi-table")) {
        navigateRelationshipNodeToTree();
        return;
    }
    if (kind == QStringLiteral("ghidra-function")) {
        setCurrentPage(QStringLiteral("ghidra"));
        return;
    }
    if (kind == QStringLiteral("image")) {
        ImageDocument *doc = activeDocument();
        if (doc) {
            setCurrentPage(QStringLiteral("hex"));
            attachHexSourceFromNode(doc, doc->treeModel_->currentNodeId(), false);
        }
        return;
    }
    const QString imageSha = node.value(QStringLiteral("imageSha256")).toString();
    if (!imageSha.isEmpty()) {
        for (int i = 0; i < static_cast<int>(documents_.size()); ++i) {
            if (documents_[static_cast<size_t>(i)] && documents_[static_cast<size_t>(i)]->sha256_.compare(imageSha, Qt::CaseInsensitive) == 0 && activeIndex_ != i)
                setActiveImageIndex(i);
        }
    }
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
    if (stableKey.isEmpty())
        return;
    const int nodeId = doc->treeModel_->nodeIdForStableKey(stableKey);
    if (nodeId < 0) {
        showMessage(QStringLiteral("warning"), trApp("The selected relationship node is no longer present in the current firmware tree."));
        return;
    }
    doc->treeModel_->selectStableKey(stableKey);
    selectTreeNode(nodeId);
    attachHexSourceFromNode(doc, nodeId, true);
    setCurrentPage(QStringLiteral("hex"));
}

void AppController::navigateRelationshipNodeToSource()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("annotation") || kind == QStringLiteral("module-guid") ||
        kind == QStringLiteral("imported-symbol") || kind == QStringLiteral("exported-symbol")) {
        const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
        if (!stableKey.isEmpty()) {
            navigateToEvidence(QStringLiteral("node:") + stableKey);
            return;
        }
    }
    navigateRelationshipNodeToTree();
}

void AppController::explainRelationshipNode()
{
    const QVariantMap node = findRelationshipNode(relationshipSelectedId_);
    if (node.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a relationship node first."));
        return;
    }
    const QString kind = node.value(QStringLiteral("kind")).toString();
    if (kind == QStringLiteral("acpi-table")) {
        setCurrentPage(QStringLiteral("acpi"));
        selectAcpiRow(node.value(QStringLiteral("tableIndex")).toInt());
        askAssistant(QStringLiteral("acpi"));
        return;
    }
    if (kind == QStringLiteral("ghidra-function")) {
        ImageDocument *doc = activeDocument();
        const QString fnName = node.value(QStringLiteral("functionName")).toString();
        const QString moduleGuid = node.value(QStringLiteral("moduleGuid")).toString();
        if (doc) {
            for (int ai = static_cast<int>(doc->ghidraAnalyses_.size()) - 1; ai >= 0; --ai) {
                const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(ai)];
                if (!moduleGuid.isEmpty() && analysis.moduleGuid.compare(moduleGuid, Qt::CaseInsensitive) != 0)
                    continue;
                for (int row = 0; row < static_cast<int>(analysis.functions.size()); ++row) {
                    if (analysis.functions[static_cast<size_t>(row)].name == fnName) {
                        doc->selectGhidraAnalysis(ai);
                        doc->selectGhidraFunction(row);
                        askAssistant(QStringLiteral("ghidra"));
                        return;
                    }
                }
            }
        }
        showMessage(QStringLiteral("info"), trApp("The referenced imported Ghidra function is not present in the current analysis."));
        return;
    }
    const QString stableKey = node.value(QStringLiteral("stableKey")).toString();
    ImageDocument *doc = activeDocument();
    if (!stableKey.isEmpty() && doc) {
        if (const int nodeId = doc->treeModel_->nodeIdForStableKey(stableKey); nodeId >= 0) {
            doc->treeModel_->selectNode(nodeId);
            selectTreeNode(nodeId);
            askAssistant(kind == QStringLiteral("file") ? QStringLiteral("module") : QStringLiteral("node"));
            return;
        }
    }
    askAssistant(QStringLiteral("summary"));
}

void AppController::exportDependencyGraph(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->dependencyGraph_.value(QStringLiteral("nodeCount")).toInt() == 0) {
        showMessage(QStringLiteral("info"), trApp("No dependency graph nodes are available to export."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("svg") && fmt != QStringLiteral("json")) {
        showMessage(QStringLiteral("warning"), trApp("Dependency graph export supports SVG and structured JSON."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Export dependency graph"), QDir::home().filePath(doc->name_ + QStringLiteral("_dependencies.") + fmt),
                                        fmt == QStringLiteral("svg") ? trApp("SVG vector graphics (*.svg)") : trApp("JSON files (*.json)"));
    if (path.isEmpty())
        return;
    QByteArray bytes;
    if (fmt == QStringLiteral("svg")) {
        bytes = dependencyGraphSvg(doc->dependencyGraph_).toUtf8();
    } else {
        QVariantMap g = doc->dependencyGraph_;
        g.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.dependency-graph.v1"));
        g.insert(QStringLiteral("imageSha256"), doc->sha256_);
        g.insert(QStringLiteral("imageName"), doc->name_);
        g.insert(QStringLiteral("note"), trApp("Graph edges are GUID references parsed statically from DXE/MM dependency expressions. File order and graph layout do not imply execution order."));
        bytes = QJsonDocument::fromVariant(g).toJson(QJsonDocument::Indented);
    }
    QString err;
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Dependency graph export failed: %1").arg(err));
        return;
    }
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(doc->sha256_, fmt, path, &dbErr);
        refreshProjectModels();
    }
    showMessage(QStringLiteral("info"), trApp("Exported dependency graph as %1 to %2").arg(fmt.toUpper(), path));
}

} // namespace fs
