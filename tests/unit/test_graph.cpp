#include <catch2/catch_test_macros.hpp>

#include "acpi/Acpi.h"
#include "comparison/Compare.h"
#include "graph/RelationshipGraph.h"

#include "Fixtures.h"

#include <QSet>
#include <QVariantList>
#include <QVariantMap>

#include <cstring>

using namespace fs;
using namespace fs::test;

namespace {

void collectIds(const FirmwareNode *node, const QString &parentKey, QSet<QString> &expanded,
                QHash<const FirmwareNode *, QString> &keys)
{
    if (!node)
        return;
    const QString key = firmwareNodeStableKey(node, parentKey);
    keys.insert(node, key);
    expanded.insert(node->type == NodeType::Image ? QStringLiteral("image:root") : QStringLiteral("node:") + key);
    for (const auto &child : node->children)
        collectIds(child.get(), key, expanded, keys);
}

const FirmwareNode *findFile(const FirmwareNode *node, const char *guid)
{
    if (!node)
        return nullptr;
    if (node->type == NodeType::File && node->guid && QString::fromStdString(node->guid->toString()).compare(QString::fromLatin1(guid), Qt::CaseInsensitive) == 0)
        return node;
    for (const auto &child : node->children) {
        if (const FirmwareNode *found = findFile(child.get(), guid))
            return found;
    }
    return nullptr;
}

bool hasEdge(const QVariantList &edges, const QString &kind)
{
    for (const QVariant &v : edges) {
        if (v.toMap().value(QStringLiteral("kind")).toString() == kind)
            return true;
    }
    return false;
}

bool hasEdgePrefix(const QVariantList &edges, const QString &prefix)
{
    for (const QVariant &v : edges) {
        if (v.toMap().value(QStringLiteral("kind")).toString().startsWith(prefix))
            return true;
    }
    return false;
}

bool hasNodeKind(const QVariantList &nodes, const QString &kind)
{
    for (const QVariant &v : nodes) {
        if (v.toMap().value(QStringLiteral("kind")).toString() == kind)
            return true;
    }
    return false;
}

QByteArray amlPayload()
{
    QByteArray payload(128, '\0');
    const unsigned char bytes[] = {0x08, '_', 'S', 'B', '_', 0x00};
    std::memcpy(payload.data(), bytes, sizeof(bytes));
    return payload;
}

} // namespace

TEST_CASE("relationship graph builds bounded evidence, compression and inference edges", "[graph][relationships]")
{
    QByteArray nestedAcpi = makeSection(0x19, makeAcpiTable("DSDT", 2, amlPayload(), true, "FSTEST", "DSDT0001"));
    const QByteArray filePe = makeFfsFile("AA000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                          makeUiSection("Driver Module") + makeSection(0x10, makePe64()));
    const QByteArray fileDuplicate = makeFfsFile("AA000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                                 makeUiSection("Second Driver Instance") + makeSection(0x19, QByteArray("SECOND")));
    const QByteArray fileAcpi = makeFfsFile("DD000000-1111-2222-3333-444444444444", 0x02, 0x00, makeLzmaGuidSection(nestedAcpi));
    const QByteArray fvBytes = makeFirmwareVolume({filePe, fileDuplicate, fileAcpi});
    auto source = std::make_shared<VectorByteSource>(fvBytes);
    auto image = parseFirmware(source);
    REQUIRE(image != nullptr);
    REQUIRE(image->root != nullptr);

    const QByteArray modifiedPe = makeFfsFile("AA000000-1111-2222-3333-444444444444", 0x07, 0x00,
                                              makeUiSection("Driver Module Revised") + makeSection(0x10, makePe64()));
    auto otherSource = std::make_shared<VectorByteSource>(makeFirmwareVolume({modifiedPe, fileDuplicate, fileAcpi}));
    auto otherImage = parseFirmware(otherSource);
    REQUIRE(otherImage != nullptr);
    const StructuralCompareResult comparison = compareStructures(*image, *otherImage);
    REQUIRE(comparison.ok);
    REQUIRE_FALSE(comparison.entries.empty());

    const AcpiScanResult acpi = scanAcpiInFirmware(*image);
    REQUIRE_FALSE(acpi.tables.empty());

    QSet<QString> expanded;
    QHash<const FirmwareNode *, QString> keys;
    collectIds(image->root.get(), QString(), expanded, keys);
    expanded.insert(QStringLiteral("acpi:group"));

    const FirmwareNode *filePeNode = findFile(image->root.get(), "AA000000-1111-2222-3333-444444444444");
    REQUIRE(filePeNode != nullptr);
    const QString fileKey = keys.value(filePeNode);
    REQUIRE_FALSE(fileKey.isEmpty());

    GhidraAnalysisResult ghidra;
    ghidra.ok = true;
    ghidra.moduleGuid = QStringLiteral("AA000000-1111-2222-3333-444444444444");
    ghidra.ghidraVersion = QStringLiteral("12.2-FAKE");
    GhidraFunction fnA;
    fnA.name = QStringLiteral("DriverEntry");
    fnA.signature = QStringLiteral("int DriverEntry(void)");
    fnA.entry = 0x180001000;
    GhidraReference callee;
    callee.name = QStringLiteral("Helper");
    fnA.callees.push_back(callee);
    GhidraFunction fnB;
    fnB.name = QStringLiteral("Helper");
    fnB.signature = QStringLiteral("void Helper(void)");
    fnB.entry = 0x180001020;
    ghidra.functions.push_back(fnA);
    ghidra.functions.push_back(fnB);
    std::vector<GhidraAnalysisResult> ghidraList{ghidra};

    RelationshipGraphInputs inputs;
    inputs.image = image.get();
    inputs.otherImage = otherImage.get();
    inputs.comparison = &comparison;
    inputs.acpi = &acpi;
    inputs.ghidra = &ghidraList;
    inputs.imageLabel = QStringLiteral("Synthetic A");
    inputs.imageSha256 = QString(64, QLatin1Char('a'));
    inputs.otherImageLabel = QStringLiteral("Synthetic B");
    inputs.otherImageSha256 = QString(64, QLatin1Char('b'));
    inputs.annotations.insert(fileKey, {QStringLiteral("Inspect this module in the next revision.")});

    const QVariantMap graph = buildRelationshipGraph(inputs, expanded);
    REQUIRE(graph.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.relationship-graph.v1"));
    REQUIRE(graph.value(QStringLiteral("truncated")).toBool() == false);
    const QVariantList nodes = graph.value(QStringLiteral("nodes")).toList();
    const QVariantList edges = graph.value(QStringLiteral("edges")).toList();
    REQUIRE(graph.value(QStringLiteral("nodeCount")).toInt() == nodes.size());
    REQUIRE(graph.value(QStringLiteral("edgeCount")).toInt() == edges.size());
    REQUIRE(nodes.size() > 10);
    REQUIRE(hasEdge(edges, QStringLiteral("contains")));
    REQUIRE(hasEdge(edges, QStringLiteral("decoded-layer")));
    REQUIRE(hasEdge(edges, QStringLiteral("duplicate-guid")));
    REQUIRE(hasEdge(edges, QStringLiteral("imports")));
    REQUIRE(hasEdge(edges, QStringLiteral("exports")));
    REQUIRE(hasEdge(edges, QStringLiteral("ghidra-function")));
    REQUIRE(hasEdge(edges, QStringLiteral("calls")));
    REQUIRE(hasEdge(edges, QStringLiteral("annotated-by")));
    REQUIRE(hasEdge(edges, QStringLiteral("located-in")));
    REQUIRE(hasEdgePrefix(edges, QStringLiteral("revision-")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("firmware-volume")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("file")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("compressed-section")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("module-guid")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("imported-symbol")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("ghidra-function")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("annotation")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("acpi-table")));
    REQUIRE(hasNodeKind(nodes, QStringLiteral("image")));

    bool sawDerivedProvenance = false;
    bool sawConfirmedContains = false;
    bool sawInferredGhidra = false;
    for (const QVariant &v : nodes) {
        const QVariantMap n = v.toMap();
        if (n.value(QStringLiteral("derived")).toBool() && n.value(QStringLiteral("sourceKind")).toString() == QStringLiteral("derived") &&
            n.value(QStringLiteral("physicalOffset")).toString() != n.value(QStringLiteral("logicalOffset")).toString()) {
            sawDerivedProvenance = !n.value(QStringLiteral("provenance")).toString().isEmpty();
        }
        REQUIRE(n.contains(QStringLiteral("x")));
        REQUIRE(n.contains(QStringLiteral("y")));
    }
    for (const QVariant &v : edges) {
        const QVariantMap e = v.toMap();
        if (e.value(QStringLiteral("kind")).toString() == QStringLiteral("contains") &&
            e.value(QStringLiteral("confirmed")).toBool() && e.value(QStringLiteral("confidence")).toString() == QStringLiteral("confirmed"))
            sawConfirmedContains = true;
        if (e.value(QStringLiteral("kind")).toString() == QStringLiteral("ghidra-function") &&
            !e.value(QStringLiteral("confirmed")).toBool() &&
            e.value(QStringLiteral("confidence")).toString() == QStringLiteral("tool_interpretation"))
            sawInferredGhidra = true;
    }
    REQUIRE(sawDerivedProvenance);
    REQUIRE(sawConfirmedContains);
    REQUIRE(sawInferredGhidra);

    // Bounds and cancellation.
    RelationshipGraphInputs bounded = inputs;
    bounded.maxNodes = 16;
    const QVariantMap small = buildRelationshipGraph(bounded, expanded);
    REQUIRE(small.value(QStringLiteral("truncated")).toBool());
    REQUIRE(small.value(QStringLiteral("nodes")).toList().size() <= 16);
    REQUIRE(graph.value(QStringLiteral("nodeCount")).toInt() > small.value(QStringLiteral("nodes")).toList().size());

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(buildRelationshipGraph(inputs, expanded, cancelled), Cancelled);
}
