#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/Diagnostics.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>
#include <optional>

namespace fs {

/// Bounds applied to Flattened Device Tree (FDT/DTB) parsing and semantic projection.
struct DeviceTreeLimits {
    int maxNodes = 16384;
    int maxDepth = 64;
    int maxProperties = 65536;
    int maxTokens = 262144;
    int maxReservations = 1024;
    int maxStrings = 32768;
    int maxPropertyBytes = 1024 * 1024;
    int maxTopologyNodes = 8192;
    uint64_t maxMetadataBytes = 32ULL * 1024 * 1024;
    uint64_t maxBlobBytes = 64ULL * 1024 * 1024;
    int maxReferences = 65536;
    int maxComparisonDiffs = 2048;
};

/// How a static observation was obtained. "Declared" means a literal property in the blob;
/// "inferred" means derived by resolving declared references or inherited rules; "unknown"
/// means the blob did not provide enough evidence.
enum class DtEvidence {
    Declared,
    Inferred,
    Unknown,
};

[[nodiscard]] QString dtEvidenceKey(DtEvidence evidence);
[[nodiscard]] QString dtEvidenceLabel(DtEvidence evidence);

struct DtProperty {
    QString name;
    uint64_t structOffset = 0; // absolute offset of the PROP token in the backing source
    uint64_t valueOffset = 0; // absolute offset of the property value bytes
    uint32_t length = 0;
    QByteArray raw;
    bool rawTruncated = false;
    bool duplicate = false;
    QString valueSummary;
    QStringList strings;
    QVector<uint32_t> cells;
    bool cellsValid = false;
};

struct DtNode {
    int index = -1;
    int parent = -1;
    int depth = 0;
    QString name;
    QString path;
    QString unitAddress;
    QVector<int> children;
    QVector<DtProperty> properties;
    bool duplicatePath = false;
    std::optional<uint32_t> phandle;
    QStringList compatible;
    QString deviceType;
    QString model;
    QString status;
    int addressCells = 2; // #address-cells declared on this node for its children
    int sizeCells = 1; // #size-cells declared on this node for its children
};

struct DtMemoryRange {
    QString kind; // system-memory | reserved-memory
    uint64_t address = 0;
    uint64_t size = 0;
    int nodeIndex = -1;
    QString path;
    QString label;
    bool noMap = false;
    bool reusable = false;
};

struct DtBusRange {
    int nodeIndex = -1;
    QString path;
    uint64_t childBase = 0;
    uint64_t parentBase = 0;
    uint64_t size = 0;
    bool identityMapping = false;
};

struct DtInterrupt {
    int nodeIndex = -1;
    QString path;
    int controllerNode = -1;
    QString controllerPath;
    QVector<uint32_t> specifiers;
    QString property;
    DtEvidence evidence = DtEvidence::Unknown;
};

struct DtClockLink {
    int consumerNode = -1;
    int providerNode = -1;
    QString consumerPath;
    QString providerPath;
    QString name;
    QString property;
    QVector<uint32_t> specifiers;
    DtEvidence evidence = DtEvidence::Unknown;
};

struct DtReference {
    int sourceNode = -1;
    int targetNode = -1;
    QString sourcePath;
    QString targetPath;
    QString property;
    uint32_t phandle = 0;
    QVector<uint32_t> specifiers;
    bool resolved = false;
    DtEvidence evidence = DtEvidence::Inferred;
};

struct DtAlias {
    QString alias;
    QString target;
    int nodeIndex = -1;
    bool resolved = false;
};

struct DtChosen {
    QString stdoutPath;
    QString stdoutNodePath;
    QString bootargs;
    bool hasInitrdStart = false;
    bool hasInitrdEnd = false;
    uint64_t initrdStart = 0;
    uint64_t initrdEnd = 0;
};

enum class DtTopologyKind {
    Root,
    Bus,
    Memory,
    ReservedMemory,
    Cpu,
    InterruptController,
    ClockController,
    Device,
    Unknown,
};

[[nodiscard]] QString dtTopologyKindKey(DtTopologyKind kind);
[[nodiscard]] QString dtTopologyKindLabel(DtTopologyKind kind);

struct DtTopologyNode {
    int nodeIndex = -1;
    int parent = -1;
    QString path;
    QString name;
    DtTopologyKind kind = DtTopologyKind::Unknown;
    QString label;
    QStringList compatible;
    int propertyCount = 0;
};

struct DtTopologyEdge {
    int fromNode = -1;
    int toNode = -1;
    QString fromPath;
    QString toPath;
    QString kind; // parent-child | phandle | clock | interrupt
    QString property;
    DtEvidence evidence = DtEvidence::Declared;
    QString detail;
};

struct DtReservation {
    uint64_t address = 0;
    uint64_t size = 0;
    uint64_t blockOffset = 0;
};

struct DeviceTreeDocument {
    bool ok = false;
    QString error;
    bool truncated = false;
    QStringList warnings;

    uint64_t sourceOffset = 0;
    uint32_t totalsize = 0;
    uint32_t offStruct = 0;
    uint32_t offStrings = 0;
    uint32_t offRsvMap = 0;
    uint32_t version = 0;
    uint32_t lastCompVersion = 0;
    uint32_t bootCpuidPhys = 0;
    uint32_t sizeStrings = 0;
    uint32_t sizeStruct = 0;
    bool fitDetected = false;

    QVector<DtNode> nodes;
    QVector<DtReservation> reservations;
    QVector<DtMemoryRange> memoryRanges;
    QVector<DtMemoryRange> reservedRanges;
    QVector<DtBusRange> busRanges;
    QVector<DtInterrupt> interrupts;
    QVector<DtClockLink> clockLinks;
    QVector<DtReference> references;
    QVector<DtAlias> aliases;
    DtChosen chosen;
    QVector<DtTopologyNode> topologyNodes;
    QVector<DtTopologyEdge> topologyEdges;
    QStringList compatible;

    [[nodiscard]] int findPath(const QString &path) const;
    [[nodiscard]] int resolvePhandle(uint32_t phandle) const;
    [[nodiscard]] const DtNode *node(int index) const;
    [[nodiscard]] const DtProperty *property(int nodeIndex, const QString &name) const;
    [[nodiscard]] QString stringProperty(int nodeIndex, const QString &name) const;
    [[nodiscard]] QStringList stringListProperty(int nodeIndex, const QString &name) const;
    [[nodiscard]] std::optional<uint32_t> u32Property(int nodeIndex, const QString &name) const;
};

/// Parse a flattened device tree from a bounded view. All offsets, lengths, alignment,
/// string references, token nesting, memory reservations, version/header fields and budgets
/// are validated with checked arithmetic before use. No bytes are copied beyond metadata bounds.
[[nodiscard]] DeviceTreeDocument parseDeviceTree(const ByteSource &source, uint64_t offset, uint64_t available,
                                                 const DeviceTreeLimits &limits = {}, const CancellationToken &token = {});

/// Semantic projection helpers that operate only on a successfully parsed document.
[[nodiscard]] QStringList dtPropertyCellsSummary(const DtProperty &property, int maxCells = 8);
[[nodiscard]] QByteArray dtPropertyValueText(const DtProperty &property, int maxBytes = 160);

[[nodiscard]] QJsonObject deviceTreeSummaryToJson(const DeviceTreeDocument &doc);
[[nodiscard]] QJsonObject deviceTreeToJson(const DeviceTreeDocument &doc, bool includeProperties = false,
                                           bool includeSemantics = true);

enum class DtDiffKind {
    AddedNode,
    RemovedNode,
    AddedProperty,
    RemovedProperty,
    ChangedProperty,
};

struct DtDifference {
    DtDiffKind kind = DtDiffKind::ChangedProperty;
    QString kindKey;
    QString path;
    QString property;
    QString leftSummary;
    QString rightSummary;
    QString leftValueSha256;
    QString rightValueSha256;
    QString detail;
};

struct DeviceTreeComparison {
    bool ok = false;
    QString error;
    bool truncated = false;
    QStringList warnings;
    int leftNodeCount = 0;
    int rightNodeCount = 0;
    int addedNodes = 0;
    int removedNodes = 0;
    int addedProperties = 0;
    int removedProperties = 0;
    int changedProperties = 0;
    int unchangedProperties = 0;
    QVector<DtDifference> differences;
};

[[nodiscard]] DeviceTreeComparison compareDeviceTrees(const DeviceTreeDocument &left,
                                                      const DeviceTreeDocument &right,
                                                      int maxDifferences = 2048);
[[nodiscard]] QJsonObject deviceTreeComparisonToJson(const DeviceTreeComparison &comparison);

} // namespace fs
