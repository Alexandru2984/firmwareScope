#include "formats/DeviceTree.h"

#include "core/Hash.h"

#include <QCoreApplication>
#include <QHash>
#include <QJsonArray>
#include <QJsonValue>
#include <QSet>

#include <algorithm>
#include <cstring>
#include <limits>

namespace fs {
namespace {

QString trDt(const char *text)
{
    return QCoreApplication::translate("DeviceTree", text);
}

uint32_t be32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

QString hex32(uint32_t v)
{
    return QStringLiteral("0x%1").arg(v, 8, 16, QLatin1Char('0'));
}

QString hex64(uint64_t v)
{
    return QStringLiteral("0x%1").arg(v, 16, 16, QLatin1Char('0'));
}

QString offsetLabel(uint64_t offset)
{
    return QStringLiteral("0x%1").arg(offset, 0, 16);
}

QStringList splitStrings(const QByteArray &raw)
{
    QStringList out;
    qsizetype start = 0;
    while (start < raw.size() && out.size() < 256) {
        const qsizetype nul = raw.indexOf('\0', start);
        if (nul < 0) {
            // Be tolerant of legacy test/tool output that omitted the trailing NUL for a
            // single printable string. The raw bytes are still preserved verbatim.
            bool printable = true;
            for (qsizetype i = start; i < raw.size(); ++i) {
                const auto b = static_cast<unsigned char>(raw.at(i));
                if (b < 0x20 || b > 0x7E) {
                    printable = false;
                    break;
                }
            }
            if (printable && raw.size() > start && out.isEmpty())
                out.append(QString::fromUtf8(raw.constData() + start, raw.size() - start).left(512));
            break;
        }
        if (nul > start)
            out.append(QString::fromUtf8(raw.constData() + start, nul - start).left(512));
        else if (out.isEmpty())
            out.append(QString());
        start = nul + 1;
    }
    return out;
}

bool quoteStringList(const QByteArray &raw, QString &out)
{
    if (raw.isEmpty()) {
        out = QString();
        return true;
    }
    // Accept both the specified NUL-terminated string list and a single printable string
    // without a trailing NUL (legacy fixture convenience); raw bytes remain untouched.
    for (char c : raw) {
        const auto b = static_cast<unsigned char>(c);
        if (b != 0 && (b < 0x20 || b > 0x7E))
            return false;
    }
    if (!raw.endsWith('\0')) {
        if (raw.indexOf('\0') >= 0)
            return false;
        out = QString::fromUtf8(raw.constData(), raw.size());
        return true;
    }
    const QStringList strings = splitStrings(raw);
    if (strings.isEmpty())
        return false;
    out = strings.join(QStringLiteral(", "));
    return true;
}

QString summarizeRaw(const QByteArray &raw)
{
    if (raw.isEmpty())
        return QString();
    QString text;
    if (quoteStringList(raw, text))
        return text.left(320);
    if (raw.size() == 4)
        return hex32(be32(reinterpret_cast<const uint8_t *>(raw.constData())));
    if (raw.size() == 8 && raw.size() % 4 == 0) {
        QStringList cells;
        for (qsizetype i = 0; i < raw.size() && i < 8; i += 4)
            cells << hex32(be32(reinterpret_cast<const uint8_t *>(raw.constData() + i)));
        return cells.join(QLatin1Char(' '));
    }
    if (raw.size() % 4 == 0 && raw.size() <= 128) {
        QStringList cells;
        const qsizetype count = std::min<qsizetype>(raw.size() / 4, 16);
        for (qsizetype i = 0; i < count; ++i)
            cells << hex32(be32(reinterpret_cast<const uint8_t *>(raw.constData() + i * 4)));
        if (raw.size() / 4 > count)
            cells << QStringLiteral("...");
        return cells.join(QLatin1Char(' '));
    }
    return QStringLiteral("hex:") +
           bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(raw.constData()), static_cast<size_t>(raw.size())), false, false).left(128);
}

QVector<uint32_t> decodeCells(const QByteArray &raw)
{
    QVector<uint32_t> cells;
    if (raw.isEmpty() || raw.size() % 4 != 0)
        return cells;
    const qsizetype count = raw.size() / 4;
    cells.reserve(static_cast<qsizetype>(std::min<qsizetype>(count, 65536)));
    const auto *p = reinterpret_cast<const uint8_t *>(raw.constData());
    for (qsizetype i = 0; i < count && cells.size() < 65536; ++i)
        cells.append(be32(p + i * 4));
    return cells;
}

bool combineCells(const QVector<uint32_t> &cells, int &pos, int count, uint64_t &out)
{
    if (count < 0 || count > 4 || pos < 0 || pos + count > cells.size())
        return false;
    uint64_t value = 0;
    for (int i = 0; i < count; ++i) {
        if (value > (std::numeric_limits<uint64_t>::max() >> 32))
            return false;
        value = (value << 32) | cells[pos++];
    }
    out = value;
    return true;
}

QString splitUnitAddress(const QString &name, QString &base)
{
    const qsizetype at = name.indexOf(QLatin1Char('@'));
    if (at < 0) {
        base = name;
        return {};
    }
    base = name.left(at);
    return name.mid(at + 1);
}

bool hasCompat(const DtNode &node, const char *value)
{
    const QString v = QString::fromLatin1(value);
    for (const QString &c : node.compatible) {
        if (c == v)
            return true;
    }
    return false;
}

const DtProperty *findProperty(const DtNode &node, const QString &name)
{
    for (const DtProperty &p : node.properties) {
        if (p.name == name)
            return &p;
    }
    return nullptr;
}

bool boolProperty(const DtNode &node, const QString &name)
{
    const DtProperty *p = findProperty(node, name);
    return p != nullptr; // empty boolean property or any present property counts per DT conventions
}

bool readCStringBounded(const ByteSource &source, uint64_t offset, uint64_t limit, uint64_t maxLen, QString &out,
                        uint64_t &consumed)
{
    out.clear();
    consumed = 0;
    if (offset > limit || limit > source.size())
        return false;
    const uint64_t available = std::min<uint64_t>(limit - offset, maxLen);
    if (available == 0)
        return false;
    // Read in small bounded chunks until the terminator is found.
    uint64_t consumedLocal = 0;
    while (consumedLocal < available) {
        const uint64_t chunk = std::min<uint64_t>(available - consumedLocal, 256);
        const Bytes bytes = source.read(offset + consumedLocal, chunk);
        for (size_t i = 0; i < bytes.size(); ++i) {
            if (bytes[i] == 0) {
                const QByteArray raw = toQByteArray(source.read(offset, consumedLocal + i));
                out = QString::fromLatin1(raw.constData(), static_cast<qsizetype>(raw.size())).left(512);
                consumed = consumedLocal + i + 1;
                return true;
            }
        }
        consumedLocal += bytes.size();
        if (bytes.empty())
            break;
    }
    return false;
}

QString resolveAlias(const DeviceTreeDocument &doc, const QString &aliasesPath, const QString &target);
int findAliasesNode(const DeviceTreeDocument &doc);

struct SemanticBuilder {
    DeviceTreeDocument &doc;
    QStringList &warnings;
    bool &truncated;
    uint64_t metadataBudget;
    uint64_t metadataUsed = 0;
    int maxTopologyNodes = 8192;

    SemanticBuilder(DeviceTreeDocument &d, QStringList &w, bool &t, uint64_t budget, int topoLimit)
        : doc(d), warnings(w), truncated(t), metadataBudget(budget), maxTopologyNodes(topoLimit) {}

    void warn(const QString &message)
    {
        if (warnings.size() < 512 && !message.isEmpty())
            warnings.append(message.left(1000));
    }

    void build();
    void decodeReferences();
    void decodeMemoryAndBuses();
    void decodeInterrupts();
    void decodeClocks();
    void decodeAliasesAndChosen();
    void buildTopology();
    void addReference(int sourceNode, const QString &propName, int segments, bool purePhandles,
                      const QString &cellsProperty);
    void addTypedReferenceList(int nodeIndex, const QString &propName, const QString &cellsProperty, int defaultSpecifiers,
                               bool pureList, bool isClock);
};

void SemanticBuilder::addTypedReferenceList(int nodeIndex, const QString &propName, const QString &cellsProperty,
                                            int defaultSpecifiers, bool pureList, bool isClock)
{
    if (nodeIndex < 0 || nodeIndex >= doc.nodes.size())
        return;
    const DtNode &node = doc.nodes[static_cast<size_t>(nodeIndex)];
    const DtProperty *prop = findProperty(node, propName);
    if (!prop || prop->rawTruncated || prop->raw.isEmpty() || prop->raw.size() % 4 != 0)
        return;
    if (prop->cells.isEmpty())
        return;
    int pos = 0;
    const auto &cells = prop->cells;
    while (pos < cells.size() && doc.references.size() < 8192) {
        const uint32_t phandle = cells[pos++];
        const int target = doc.resolvePhandle(phandle);
        int specCount = 0;
        if (!pureList) {
            specCount = defaultSpecifiers;
            if (target >= 0) {
                const DtNode &tn = doc.nodes[static_cast<size_t>(target)];
                const DtProperty *cprop = findProperty(tn, cellsProperty);
                if (cprop && !cprop->rawTruncated && cprop->raw.size() == 4) {
                    const uint32_t raw = be32(reinterpret_cast<const uint8_t *>(cprop->raw.constData()));
                    if (raw <= 8) {
                        specCount = static_cast<int>(raw);
                    } else {
                        warn(trDt("Node %1 declares an implausible %2 value (%3); phandle specifier count was not assumed.")
                                 .arg(tn.path, cellsProperty)
                                 .arg(raw));
                        specCount = 0;
                    }
                } else {
                    warn(trDt("Clock/reference provider %1 (%2) lacks %3; specifier cells were parsed conservatively as zero.")
                             .arg(tn.path, propName, cellsProperty));
                    specCount = 0;
                }
            }
        }
        if (pos + specCount > cells.size()) {
            warn(trDt("Property %1 on %2 has a truncated phandle specifier sequence.")
                     .arg(propName, node.path));
            break;
        }
        DtReference ref;
        ref.sourceNode = nodeIndex;
        ref.sourcePath = node.path;
        ref.property = propName;
        ref.phandle = phandle;
        ref.targetNode = target;
        ref.resolved = target >= 0;
        ref.evidence = target >= 0 ? DtEvidence::Inferred : DtEvidence::Unknown;
        for (int i = 0; i < specCount; ++i)
            ref.specifiers.append(cells[pos + i]);
        pos += specCount;
        if (target >= 0)
            ref.targetPath = doc.nodes[static_cast<size_t>(target)].path;
        doc.references.append(ref);
        if (isClock) {
            DtClockLink link;
            link.consumerNode = nodeIndex;
            link.providerNode = target;
            link.consumerPath = node.path;
            link.providerPath = ref.targetPath;
            link.name.clear();
            link.property = propName;
            link.specifiers = ref.specifiers;
            link.evidence = ref.evidence;
            doc.clockLinks.append(link);
        }
        if (!ref.resolved)
            warn(trDt("Property %1 on %2 references unresolved phandle %3.")
                     .arg(propName, node.path, hex32(phandle)));
    }
}

void SemanticBuilder::decodeReferences()
{
    for (int i = 0; i < doc.nodes.size(); ++i) {
        const DtNode &node = doc.nodes[static_cast<size_t>(i)];
        // Single pure phandle properties.
        for (const char *name : {"remote-endpoint", "next-level-cache", "firmware", "cpu"}) {
            const QString propName = QString::fromLatin1(name);
            if (const DtProperty *p = findProperty(node, propName)) {
                if (p->rawTruncated || p->raw.size() != 4) {
                    warn(trDt("Property %1 on %2 is not a single 32-bit phandle.").arg(propName, node.path));
                    continue;
                }
                const uint32_t ph = be32(reinterpret_cast<const uint8_t *>(p->raw.constData()));
                const int target = doc.resolvePhandle(ph);
                DtReference ref;
                ref.sourceNode = i;
                ref.sourcePath = node.path;
                ref.property = propName;
                ref.phandle = ph;
                ref.targetNode = target;
                ref.resolved = target >= 0;
                ref.evidence = target >= 0 ? DtEvidence::Inferred : DtEvidence::Unknown;
                if (target >= 0)
                    ref.targetPath = doc.nodes[static_cast<size_t>(target)].path;
                doc.references.append(ref);
                if (target < 0)
                    warn(trDt("Property %1 on %2 references unresolved phandle %3.").arg(propName, node.path, hex32(ph)));
            }
        }
        // interrupt-parent is also a single phandle; avoid duplicate decode in interrupt pass.
        if (const DtProperty *p = findProperty(node, QStringLiteral("interrupt-parent"))) {
            if (p->rawTruncated || p->raw.size() != 4) {
                warn(trDt("interrupt-parent on %1 is not a 32-bit phandle.").arg(node.path));
            } else {
                const uint32_t ph = be32(reinterpret_cast<const uint8_t *>(p->raw.constData()));
                const int target = doc.resolvePhandle(ph);
                DtReference ref;
                ref.sourceNode = i;
                ref.sourcePath = node.path;
                ref.property = QStringLiteral("interrupt-parent");
                ref.phandle = ph;
                ref.targetNode = target;
                ref.resolved = target >= 0;
                ref.evidence = target >= 0 ? DtEvidence::Inferred : DtEvidence::Unknown;
                if (target >= 0)
                    ref.targetPath = doc.nodes[static_cast<size_t>(target)].path;
                doc.references.append(ref);
                if (target < 0)
                    warn(trDt("interrupt-parent on %1 references unresolved phandle %2.").arg(node.path, hex32(ph)));
            }
        }
        addTypedReferenceList(i, QStringLiteral("clocks"), QStringLiteral("#clock-cells"), 0, false, true);
        addTypedReferenceList(i, QStringLiteral("resets"), QStringLiteral("#reset-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("power-domains"), QStringLiteral("#power-domain-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("iommus"), QStringLiteral("#iommu-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("dmas"), QStringLiteral("#dma-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("pwms"), QStringLiteral("#pwm-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("phys"), QStringLiteral("#phy-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("thermal-sensors"), QStringLiteral("#thermal-sensor-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("power-domain"), QStringLiteral("#power-domain-cells"), 0, false, false);
        addTypedReferenceList(i, QStringLiteral("memory-region"), QString(), 0, true, false);
        addTypedReferenceList(i, QStringLiteral("monitored-battery"), QString(), 0, true, false);
        addTypedReferenceList(i, QStringLiteral("interrupts-extended"), QStringLiteral("#interrupt-cells"), 1, false, false);
    }
    // Populate clock names where the counts line up.
    for (int i = 0; i < doc.nodes.size(); ++i) {
        const DtNode &node = doc.nodes[static_cast<size_t>(i)];
        QStringList clockNames;
        if (const DtProperty *np = findProperty(node, QStringLiteral("clock-names")); np && !np->rawTruncated)
            clockNames = splitStrings(np->raw);
        if (clockNames.isEmpty())
            continue;
        int index = 0;
        for (DtClockLink &link : doc.clockLinks) {
            if (link.consumerNode != i)
                continue;
            if (index < clockNames.size())
                link.name = clockNames.at(index);
            ++index;
        }
    }
}

void SemanticBuilder::decodeMemoryAndBuses()
{
    const int aliasesNode = findAliasesNode(doc);
    for (int i = 0; i < doc.nodes.size(); ++i) {
        const DtNode &node = doc.nodes[static_cast<size_t>(i)];
        int addrCells = 2;
        int sizeCells = 1;
        if (node.parent >= 0 && node.parent < doc.nodes.size()) {
            const DtNode &parent = doc.nodes[static_cast<size_t>(node.parent)];
            addrCells = parent.addressCells;
            sizeCells = parent.sizeCells;
        } else {
            addrCells = node.addressCells;
            sizeCells = node.sizeCells;
        }
        if (const DtProperty *reg = findProperty(node, QStringLiteral("reg")); reg && !reg->rawTruncated) {
            if (!reg->cellsValid || reg->cells.isEmpty()) {
                warn(trDt("reg property on %1 is not a valid 32-bit cell array.").arg(node.path));
            } else if (addrCells > 4 || sizeCells > 4) {
                warn(trDt("Address/size cell width on %1 exceeds four cells.").arg(node.path));
            } else {
                int pos = 0;
                QString base;
                const QString unit = splitUnitAddress(node.name, base);
                Q_UNUSED(unit);
                int entries = 0;
                while (pos < reg->cells.size() && entries < 64) {
                    uint64_t address = 0;
                    uint64_t size = 0;
                    if (!combineCells(reg->cells, pos, addrCells, address) ||
                        !combineCells(reg->cells, pos, sizeCells, size)) {
                        warn(trDt("reg property on %1 has a truncated address/size tuple.").arg(node.path));
                        break;
                    }
                    ++entries;
                    const QString pathLower = node.path.toLower();
                    const bool isReserved = pathLower.startsWith(QStringLiteral("/reserved-memory/")) ||
                                            pathLower.contains(QStringLiteral("/reserved-memory/"));
                    const bool isMemory = isReserved || base == QStringLiteral("memory") ||
                                          node.deviceType == QStringLiteral("memory") || node.path == QStringLiteral("/memory");
                    if (isReserved) {
                        DtMemoryRange r;
                        r.kind = QStringLiteral("reserved-memory");
                        r.address = address;
                        r.size = size;
                        r.nodeIndex = i;
                        r.path = node.path;
                        r.label = node.model.isEmpty() ? node.name : node.model;
                        r.noMap = boolProperty(node, QStringLiteral("no-map"));
                        r.reusable = boolProperty(node, QStringLiteral("reusable"));
                        doc.reservedRanges.append(r);
                    } else if (isMemory) {
                        DtMemoryRange r;
                        r.kind = QStringLiteral("system-memory");
                        r.address = address;
                        r.size = size;
                        r.nodeIndex = i;
                        r.path = node.path;
                        r.label = node.model.isEmpty() ? node.name : node.model;
                        doc.memoryRanges.append(r);
                    }
                }
            }
        }
        // Bus windows: ranges property translates child addresses to parent addresses.
        if (const DtProperty *ranges = findProperty(node, QStringLiteral("ranges")); ranges && !ranges->rawTruncated) {
            DtBusRange br;
            br.nodeIndex = i;
            br.path = node.path;
            if (ranges->length == 0) {
                br.identityMapping = true;
                doc.busRanges.append(br);
            } else if (!ranges->cellsValid || ranges->cells.isEmpty()) {
                warn(trDt("ranges property on %1 is not a valid cell array.").arg(node.path));
            } else {
                const int childCells = node.addressCells;
                int parentCells = 2;
                if (node.parent >= 0 && node.parent < doc.nodes.size()) {
                    const DtNode &parent = doc.nodes[static_cast<size_t>(node.parent)];
                    parentCells = parent.addressCells;
                } else {
                    parentCells = node.addressCells;
                }
                const int sizeCells = node.sizeCells;
                int pos = 0;
                int entries = 0;
                if (childCells > 4 || parentCells > 4 || sizeCells > 4) {
                    warn(trDt("ranges cell width on %1 exceeds four cells.").arg(node.path));
                } else {
                    while (pos < ranges->cells.size() && entries < 64) {
                        uint64_t childBase = 0;
                        uint64_t parentBase = 0;
                        uint64_t size = 0;
                        if (!combineCells(ranges->cells, pos, childCells, childBase) ||
                            !combineCells(ranges->cells, pos, parentCells, parentBase) ||
                            !combineCells(ranges->cells, pos, sizeCells, size)) {
                            warn(trDt("ranges property on %1 has a truncated tuple.").arg(node.path));
                            break;
                        }
                        DtBusRange entry;
                        entry.nodeIndex = i;
                        entry.path = node.path;
                        entry.childBase = childBase;
                        entry.parentBase = parentBase;
                        entry.size = size;
                        doc.busRanges.append(entry);
                        ++entries;
                    }
                }
            }
        }
    }
    (void)aliasesNode;
}

void SemanticBuilder::decodeInterrupts()
{
    for (int i = 0; i < doc.nodes.size(); ++i) {
        const DtNode &node = doc.nodes[static_cast<size_t>(i)];
        const DtProperty *ext = findProperty(node, QStringLiteral("interrupts-extended"));
        const DtProperty *plain = findProperty(node, QStringLiteral("interrupts"));
        if ((!ext || ext->rawTruncated) && (!plain || plain->rawTruncated || plain->raw.isEmpty()))
            continue;
        if (ext && !ext->rawTruncated && ext->cellsValid && !ext->cells.isEmpty() && plain && !plain->rawTruncated && !plain->raw.isEmpty()) {
            warn(trDt("Node %1 declares both interrupts and interrupts-extended.").arg(node.path));
        }
        // Resolve interrupt parent: explicit property first, otherwise nearest ancestor declaration.
        int controller = -1;
        DtEvidence parentEvidence = DtEvidence::Unknown;
        int current = i;
        int guard = 0;
        while (current >= 0 && current < doc.nodes.size() && guard++ < 64) {
            const DtNode &cn = doc.nodes[static_cast<size_t>(current)];
            if (const DtProperty *ip = findProperty(cn, QStringLiteral("interrupt-parent")); ip && !ip->rawTruncated && ip->raw.size() == 4) {
                const uint32_t ph = be32(reinterpret_cast<const uint8_t *>(ip->raw.constData()));
                controller = doc.resolvePhandle(ph);
                parentEvidence = current == i ? DtEvidence::Inferred : DtEvidence::Inferred;
                break;
            }
            current = cn.parent;
        }
        int specifierCells = 1;
        if (controller >= 0 && controller < doc.nodes.size()) {
            const DtNode &ctrl = doc.nodes[static_cast<size_t>(controller)];
            if (const DtProperty *ic = findProperty(ctrl, QStringLiteral("#interrupt-cells")); ic && !ic->rawTruncated && ic->raw.size() == 4) {
                const uint32_t c = be32(reinterpret_cast<const uint8_t *>(ic->raw.constData()));
                if (c <= 8)
                    specifierCells = static_cast<int>(c);
                else
                    warn(trDt("Interrupt controller %1 has an implausible #interrupt-cells value.").arg(ctrl.path));
            }
        }
        auto emitFromSequence = [&](const QVector<uint32_t> &cellsSeq, bool extended) {
            int pos = 0;
            while (pos < cellsSeq.size() && doc.interrupts.size() < 8192) {
                int ctrl = controller;
                DtEvidence ev = extended ? DtEvidence::Inferred : parentEvidence;
                if (extended) {
                    if (pos >= cellsSeq.size())
                        break;
                    const uint32_t ph = cellsSeq[pos++];
                    ctrl = doc.resolvePhandle(ph);
                    if (ctrl < 0) {
                        warn(trDt("interrupts-extended on %1 references unresolved phandle %2.").arg(node.path, hex32(ph)));
                        break;
                    }
                    const DtNode &ctrlNode = doc.nodes[static_cast<size_t>(ctrl)];
                    if (const DtProperty *ic = findProperty(ctrlNode, QStringLiteral("#interrupt-cells")); ic && !ic->rawTruncated && ic->raw.size() == 4) {
                        const uint32_t c = be32(reinterpret_cast<const uint8_t *>(ic->raw.constData()));
                        if (c <= 8) {
                            specifierCells = static_cast<int>(c);
                        } else {
                            warn(trDt("Interrupt controller %1 has an implausible #interrupt-cells value.").arg(ctrlNode.path));
                            break;
                        }
                    }
                }
                if (pos + specifierCells > cellsSeq.size()) {
                    warn(trDt("Interrupt specifiers on %1 are truncated.").arg(node.path));
                    break;
                }
                DtInterrupt irq;
                irq.nodeIndex = i;
                irq.path = node.path;
                irq.controllerNode = ctrl;
                if (ctrl >= 0)
                    irq.controllerPath = doc.nodes[static_cast<size_t>(ctrl)].path;
                irq.property = extended ? QStringLiteral("interrupts-extended") : QStringLiteral("interrupts");
                irq.evidence = ctrl >= 0 ? ev : DtEvidence::Unknown;
                for (int c = 0; c < specifierCells; ++c)
                    irq.specifiers.append(cellsSeq[pos + c]);
                pos += specifierCells;
                if (ctrl < 0)
                    warn(trDt("Interrupts on %1 could not be linked to an interrupt controller.").arg(node.path));
                doc.interrupts.append(irq);
            }
        };
        if (ext && !ext->rawTruncated && ext->cellsValid && !ext->cells.isEmpty()) {
            emitFromSequence(ext->cells, true);
        } else if (plain && !plain->rawTruncated && plain->cellsValid && !plain->cells.isEmpty()) {
            emitFromSequence(plain->cells, false);
        } else if (plain && plain->length > 0) {
            warn(trDt("interrupts property on %1 is not a valid cell array.").arg(node.path));
        }
    }
}

void SemanticBuilder::decodeClocks()
{
    // Clock links are already created during generic reference decoding. Here we only emit
    // explicit warnings for malformed clock-names counts without inventing missing clocks.
    for (int i = 0; i < doc.nodes.size(); ++i) {
        const DtNode &node = doc.nodes[static_cast<size_t>(i)];
        const DtProperty *names = findProperty(node, QStringLiteral("clock-names"));
        if (!names)
            continue;
        int links = 0;
        for (const DtClockLink &link : doc.clockLinks)
            if (link.consumerNode == i)
                ++links;
        const QStringList list = splitStrings(names->raw);
        if (!list.isEmpty() && links > 0 && list.size() != links)
            warn(trDt("clock-names on %1 has %2 names but clocks references %3 entries.").arg(node.path).arg(list.size()).arg(links));
    }
}

int findAliasesNode(const DeviceTreeDocument &doc)
{
    for (const DtNode &n : doc.nodes) {
        if (n.path == QStringLiteral("/aliases"))
            return n.index;
    }
    return -1;
}

QString resolveAlias(const DeviceTreeDocument &doc, const QString &aliasesPath, const QString &target)
{
    if (target.isEmpty())
        return {};
    if (target.startsWith(QLatin1Char('/')))
        return target;
    const int aliasNode = findAliasesNode(doc);
    if (aliasNode < 0)
        return {};
    for (const DtAlias &a : doc.aliases) {
        if (a.alias == target && a.resolved)
            return a.target;
    }
    (void)aliasesPath;
    return {};
}

void SemanticBuilder::decodeAliasesAndChosen()
{
    const int aliasesNode = findAliasesNode(doc);
    if (aliasesNode >= 0) {
        for (const DtProperty &p : doc.nodes[static_cast<size_t>(aliasesNode)].properties) {
            if (p.rawTruncated)
                continue;
            const QStringList vals = splitStrings(p.raw);
            if (vals.isEmpty())
                continue;
            DtAlias alias;
            alias.alias = p.name;
            alias.target = vals.front();
            alias.nodeIndex = doc.findPath(alias.target);
            alias.resolved = alias.nodeIndex >= 0;
            doc.aliases.append(alias);
            if (!alias.resolved)
                warn(trDt("Alias %1 points to unresolved path %2.").arg(alias.alias, alias.target));
        }
    }
    const int chosenNode = doc.findPath(QStringLiteral("/chosen"));
    if (chosenNode < 0)
        return;
    const DtNode &chosen = doc.nodes[static_cast<size_t>(chosenNode)];
    if (const DtProperty *p = findProperty(chosen, QStringLiteral("bootargs")); p && !p->rawTruncated) {
        doc.chosen.bootargs = QString::fromUtf8(p->raw.constData()).trimmed().left(1024);
    }
    if (const DtProperty *p = findProperty(chosen, QStringLiteral("stdout-path")); p && !p->rawTruncated) {
        QString raw = QString::fromUtf8(p->raw.constData()).trimmed();
        const qsizetype colon = raw.indexOf(QLatin1Char(':'));
        if (colon >= 0)
            raw = raw.left(colon);
        doc.chosen.stdoutPath = raw.left(512);
        const QString resolved = resolveAlias(doc, QStringLiteral("/aliases"), raw);
        if (!resolved.isEmpty() && doc.findPath(resolved) >= 0)
            doc.chosen.stdoutNodePath = resolved;
        else if (raw.startsWith(QLatin1Char('/')) && doc.findPath(raw) >= 0)
            doc.chosen.stdoutNodePath = raw;
        else if (!raw.isEmpty())
            warn(trDt("chosen/stdout-path '%1' did not resolve to a node in this device tree.").arg(raw));
    }
    if (const DtProperty *s = findProperty(chosen, QStringLiteral("linux,initrd-start")); s && !s->rawTruncated && s->raw.size() % 4 == 0) {
        const QVector<uint32_t> cells = decodeCells(s->raw);
        uint64_t value = 0;
        bool ok = true;
        if (cells.size() == 1) {
            value = cells[0];
        } else if (cells.size() == 2) {
            value = (uint64_t(cells[0]) << 32) | cells[1];
        } else {
            ok = false;
        }
        if (ok) {
            doc.chosen.hasInitrdStart = true;
            doc.chosen.initrdStart = value;
        }
    }
    if (const DtProperty *e = findProperty(chosen, QStringLiteral("linux,initrd-end")); e && !e->rawTruncated && e->raw.size() % 4 == 0) {
        const QVector<uint32_t> cells = decodeCells(e->raw);
        uint64_t value = 0;
        bool ok = true;
        if (cells.size() == 1) {
            value = cells[0];
        } else if (cells.size() == 2) {
            value = (uint64_t(cells[0]) << 32) | cells[1];
        } else {
            ok = false;
        }
        if (ok) {
            doc.chosen.hasInitrdEnd = true;
            doc.chosen.initrdEnd = value;
        }
    }
    if (doc.chosen.hasInitrdStart && doc.chosen.hasInitrdEnd && doc.chosen.initrdEnd < doc.chosen.initrdStart)
        warn(trDt("chosen initrd range ends below its start address; the declared range was preserved without correction."));
}

void SemanticBuilder::buildTopology()
{
    if (maxTopologyNodes <= 0)
        return;
    const int cap = std::min<int>(static_cast<int>(std::min<qsizetype>(doc.nodes.size(), 8192)),
                                  std::min(maxTopologyNodes, 8192));
    for (int i = 0; i < cap && doc.topologyNodes.size() < maxTopologyNodes; ++i) {
        const DtNode &n = doc.nodes[static_cast<size_t>(i)];
        DtTopologyNode t;
        t.nodeIndex = i;
        t.parent = n.parent;
        t.path = n.path;
        t.name = n.name;
        t.compatible = n.compatible;
        t.propertyCount = n.properties.size();
        t.label = n.model.isEmpty() ? (n.compatible.isEmpty() ? n.name : n.compatible.front()) : n.model;
        const QString base = n.name.section(QLatin1Char('@'), 0, 0);
        if (i == 0) {
            t.kind = DtTopologyKind::Root;
        } else if (base == QStringLiteral("memory")) {
            t.kind = DtTopologyKind::Memory;
        } else if (n.path.contains(QStringLiteral("/reserved-memory/"))) {
            t.kind = DtTopologyKind::ReservedMemory;
        } else if (n.path.startsWith(QStringLiteral("/cpus/cpu")) || base.startsWith(QStringLiteral("cpu"))) {
            t.kind = DtTopologyKind::Cpu;
        } else if (boolProperty(n, QStringLiteral("interrupt-controller"))) {
            t.kind = DtTopologyKind::InterruptController;
        } else if (findProperty(n, QStringLiteral("#clock-cells"))) {
            t.kind = DtTopologyKind::ClockController;
        } else if (hasCompat(n, "simple-bus") || hasCompat(n, "simple-mfd") || findProperty(n, QStringLiteral("ranges"))) {
            t.kind = DtTopologyKind::Bus;
        } else {
            t.kind = DtTopologyKind::Device;
        }
        doc.topologyNodes.append(t);
        if (n.parent >= 0 && n.parent < doc.topologyNodes.size()) {
            DtTopologyEdge e;
            e.fromNode = n.parent;
            e.toNode = i;
            e.fromPath = doc.nodes[static_cast<size_t>(n.parent)].path;
            e.toPath = n.path;
            e.kind = QStringLiteral("parent-child");
            e.property = QStringLiteral("parent");
            e.evidence = DtEvidence::Declared;
            doc.topologyEdges.append(e);
        }
    }
    if (doc.nodes.size() > cap)
        truncated = true;
    for (const DtReference &r : doc.references) {
        if (doc.topologyEdges.size() >= 16384)
            break;
        if (r.sourceNode < 0 || r.targetNode < 0)
            continue;
        if (r.sourceNode >= doc.topologyNodes.size() || r.targetNode >= doc.topologyNodes.size())
            continue;
        DtTopologyEdge e;
        e.fromNode = r.sourceNode;
        e.toNode = r.targetNode;
        e.fromPath = r.sourcePath;
        e.toPath = r.targetPath;
        e.kind = QStringLiteral("phandle");
        e.property = r.property;
        e.evidence = r.evidence;
        e.detail = r.specifiers.isEmpty() ? QString() : trDt("specifier cells: %1").arg(r.specifiers.size());
        doc.topologyEdges.append(e);
    }
    for (const DtInterrupt &irq : doc.interrupts) {
        if (doc.topologyEdges.size() >= 16384)
            break;
        if (irq.nodeIndex < 0 || irq.controllerNode < 0)
            continue;
        if (irq.nodeIndex >= doc.topologyNodes.size() || irq.controllerNode >= doc.topologyNodes.size())
            continue;
        DtTopologyEdge e;
        e.fromNode = irq.nodeIndex;
        e.toNode = irq.controllerNode;
        e.fromPath = irq.path;
        e.toPath = irq.controllerPath;
        e.kind = QStringLiteral("interrupt");
        e.property = irq.property;
        e.evidence = irq.evidence;
        QStringList cells;
        for (uint32_t c : irq.specifiers)
            cells << hex32(c);
        e.detail = trDt("interrupt specifier cells (not an operating-system IRQ number): %1").arg(cells.join(QLatin1Char(' ')));
        doc.topologyEdges.append(e);
    }
}

void SemanticBuilder::build()
{
    // Header-level compatible/model from root node.
    if (!doc.nodes.isEmpty()) {
        doc.compatible = doc.nodes.front().compatible;
        doc.chosen = DtChosen();
    }
    // Basic property interpretation, independent of semantic budget.
    for (int i = 0; i < doc.nodes.size(); ++i) {
        DtNode &node = doc.nodes[static_cast<size_t>(i)];
        if (const DtProperty *p = findProperty(node, QStringLiteral("compatible")); p && !p->rawTruncated)
            node.compatible = splitStrings(p->raw);
        if (const DtProperty *p = findProperty(node, QStringLiteral("device_type")); p && !p->rawTruncated)
            node.deviceType = QString::fromUtf8(p->raw.constData()).trimmed().left(128);
        if (const DtProperty *p = findProperty(node, QStringLiteral("model")); p && !p->rawTruncated)
            node.model = QString::fromUtf8(p->raw.constData()).trimmed().left(256);
        if (const DtProperty *p = findProperty(node, QStringLiteral("status")); p && !p->rawTruncated)
            node.status = QString::fromUtf8(p->raw.constData()).trimmed().left(64);
        if (const DtProperty *p = findProperty(node, QStringLiteral("#address-cells")); p && !p->rawTruncated && p->raw.size() == 4) {
            const uint32_t v = be32(reinterpret_cast<const uint8_t *>(p->raw.constData()));
            if (v <= 4) {
                node.addressCells = static_cast<int>(v);
            } else {
                warn(trDt("#address-cells on %1 exceeds four cells; default 2 retained.").arg(node.path));
            }
        }
        if (const DtProperty *p = findProperty(node, QStringLiteral("#size-cells")); p && !p->rawTruncated && p->raw.size() == 4) {
            const uint32_t v = be32(reinterpret_cast<const uint8_t *>(p->raw.constData()));
            if (v <= 4) {
                node.sizeCells = static_cast<int>(v);
            } else {
                warn(trDt("#size-cells on %1 exceeds four cells; default 1 retained.").arg(node.path));
            }
        }
        // Phandles are only trusted when they are exactly one 32-bit cell.
        if (const DtProperty *p = findProperty(node, QStringLiteral("phandle")); p && !p->rawTruncated && p->raw.size() == 4)
            node.phandle = be32(reinterpret_cast<const uint8_t *>(p->raw.constData()));
        else if (const DtProperty *p2 = findProperty(node, QStringLiteral("linux,phandle")); p2 && !p2->rawTruncated && p2->raw.size() == 4)
            node.phandle = be32(reinterpret_cast<const uint8_t *>(p2->raw.constData()));
    }
    // Detect FIT via /images/<child>/type.
    for (const DtNode &n : doc.nodes) {
        if (n.path == QStringLiteral("/images")) {
            for (int c : n.children) {
                if (c >= 0 && c < doc.nodes.size() && findProperty(doc.nodes[static_cast<size_t>(c)], QStringLiteral("type"))) {
                    doc.fitDetected = true;
                    break;
                }
            }
        }
        if (doc.fitDetected)
            break;
    }
    // Duplicate phandle detection.
    {
        QHash<uint32_t, int> seen;
        for (const DtNode &n : doc.nodes) {
            if (!n.phandle)
                continue;
            const auto it = seen.constFind(*n.phandle);
            if (it != seen.constEnd()) {
                warn(trDt("Duplicate phandle %1 on %2 and %3.")
                         .arg(hex32(*n.phandle), doc.nodes[static_cast<size_t>(it.value())].path, n.path));
            } else {
                seen.insert(*n.phandle, n.index);
            }
        }
    }
    decodeReferences();
    decodeMemoryAndBuses();
    decodeInterrupts();
    decodeClocks();
    decodeAliasesAndChosen();
    buildTopology();
}

} // namespace

QString dtEvidenceKey(DtEvidence evidence)
{
    switch (evidence) {
    case DtEvidence::Declared: return QStringLiteral("declared");
    case DtEvidence::Inferred: return QStringLiteral("inferred");
    case DtEvidence::Unknown: return QStringLiteral("unknown");
    }
    return QStringLiteral("unknown");
}

QString dtEvidenceLabel(DtEvidence evidence)
{
    switch (evidence) {
    case DtEvidence::Declared: return trDt("Declared in device tree");
    case DtEvidence::Inferred: return trDt("Inferred by resolving declared references");
    case DtEvidence::Unknown: return trDt("Unknown / unresolved");
    }
    return trDt("Unknown / unresolved");
}

QString dtTopologyKindKey(DtTopologyKind kind)
{
    switch (kind) {
    case DtTopologyKind::Root: return QStringLiteral("root");
    case DtTopologyKind::Bus: return QStringLiteral("bus");
    case DtTopologyKind::Memory: return QStringLiteral("memory");
    case DtTopologyKind::ReservedMemory: return QStringLiteral("reserved-memory");
    case DtTopologyKind::Cpu: return QStringLiteral("cpu");
    case DtTopologyKind::InterruptController: return QStringLiteral("interrupt-controller");
    case DtTopologyKind::ClockController: return QStringLiteral("clock-controller");
    case DtTopologyKind::Device: return QStringLiteral("device");
    case DtTopologyKind::Unknown: return QStringLiteral("unknown");
    }
    return QStringLiteral("unknown");
}

QString dtTopologyKindLabel(DtTopologyKind kind)
{
    switch (kind) {
    case DtTopologyKind::Root: return trDt("Root node");
    case DtTopologyKind::Bus: return trDt("Bus node");
    case DtTopologyKind::Memory: return trDt("Memory node");
    case DtTopologyKind::ReservedMemory: return trDt("Reserved-memory node");
    case DtTopologyKind::Cpu: return trDt("CPU node");
    case DtTopologyKind::InterruptController: return trDt("Interrupt controller");
    case DtTopologyKind::ClockController: return trDt("Clock controller");
    case DtTopologyKind::Device: return trDt("Device node");
    case DtTopologyKind::Unknown: return trDt("Unknown");
    }
    return trDt("Unknown");
}

int DeviceTreeDocument::findPath(const QString &path) const
{
    for (const DtNode &n : nodes) {
        if (n.path == path)
            return n.index;
    }
    return -1;
}

int DeviceTreeDocument::resolvePhandle(uint32_t phandle) const
{
    if (phandle == 0)
        return -1;
    for (const DtNode &n : nodes) {
        if (n.phandle && *n.phandle == phandle)
            return n.index;
    }
    return -1;
}

const DtNode *DeviceTreeDocument::node(int index) const
{
    if (index < 0 || index >= nodes.size())
        return nullptr;
    return &nodes[static_cast<size_t>(index)];
}

const DtProperty *DeviceTreeDocument::property(int nodeIndex, const QString &name) const
{
    const DtNode *n = node(nodeIndex);
    return n ? findProperty(*n, name) : nullptr;
}

QString DeviceTreeDocument::stringProperty(int nodeIndex, const QString &name) const
{
    const DtProperty *p = property(nodeIndex, name);
    if (!p || p->rawTruncated || p->raw.isEmpty())
        return {};
    return QString::fromUtf8(p->raw.constData()).trimmed().left(512);
}

QStringList DeviceTreeDocument::stringListProperty(int nodeIndex, const QString &name) const
{
    const DtProperty *p = property(nodeIndex, name);
    if (!p || p->rawTruncated)
        return {};
    return splitStrings(p->raw);
}

std::optional<uint32_t> DeviceTreeDocument::u32Property(int nodeIndex, const QString &name) const
{
    const DtProperty *p = property(nodeIndex, name);
    if (!p || p->rawTruncated || p->raw.size() != 4)
        return std::nullopt;
    return be32(reinterpret_cast<const uint8_t *>(p->raw.constData()));
}

DeviceTreeDocument parseDeviceTree(const ByteSource &source, uint64_t offset, uint64_t available,
                                   const DeviceTreeLimits &limits, const CancellationToken &token)
{
    DeviceTreeDocument doc;
    doc.sourceOffset = offset;
    if (offset > source.size() || available > source.size() - offset) {
        doc.error = trDt("Device tree view lies outside its backing byte source.");
        return doc;
    }
    if (available < 40) {
        doc.error = trDt("Device tree blob is shorter than the 40-byte header.");
        return doc;
    }
    const Bytes header = source.read(offset, 40);
    if (header.size() < 40) {
        doc.error = trDt("Device tree header could not be read.");
        return doc;
    }
    const uint32_t magic = be32(header.data());
    if (magic != 0xd00dfeedu) {
        doc.error = trDt("FDT magic 0xD00DFEED was not found.");
        return doc;
    }
    doc.totalsize = be32(header.data() + 4);
    doc.offStruct = be32(header.data() + 8);
    doc.offStrings = be32(header.data() + 12);
    doc.offRsvMap = be32(header.data() + 16);
    doc.version = be32(header.data() + 20);
    doc.lastCompVersion = be32(header.data() + 24);
    doc.bootCpuidPhys = be32(header.data() + 28);
    doc.sizeStrings = be32(header.data() + 32);
    doc.sizeStruct = be32(header.data() + 36);

    if (doc.totalsize < 40 || doc.totalsize > available || doc.totalsize > limits.maxBlobBytes) {
        doc.error = doc.totalsize > limits.maxBlobBytes
                        ? trDt("FDT totalsize %1 exceeds the configured blob bound %2.").arg(doc.totalsize).arg(limits.maxBlobBytes)
                        : trDt("FDT totalsize is smaller than its header or extends beyond the bounded view.");
        return doc;
    }
    if (doc.version < 16 || doc.version > 17 || doc.lastCompVersion < 16 || doc.lastCompVersion > doc.version) {
        doc.error = trDt("Unsupported FDT version %1 (last compatible %2).").arg(doc.version).arg(doc.lastCompVersion);
        return doc;
    }
    const uint64_t total = doc.totalsize;
    const uint64_t structStart = doc.offStruct;
    const uint64_t structSize = doc.sizeStruct;
    const uint64_t stringsStart = doc.offStrings;
    const uint64_t stringsSize = doc.sizeStrings;
    const uint64_t rsvStart = doc.offRsvMap;
    if (structStart < 40 || structStart % 4 != 0 || structSize < 4 || structStart > total || structSize > total - structStart) {
        doc.error = trDt("FDT structure block bounds/alignment are invalid.");
        return doc;
    }
    if (stringsStart < 40 || stringsStart > total || stringsSize > total - stringsStart) {
        doc.error = trDt("FDT strings block bounds are invalid.");
        return doc;
    }
    if (rsvStart < 40 || rsvStart % 8 != 0 || rsvStart > total || total - rsvStart < 16) {
        doc.error = trDt("FDT memory reservation block bounds/alignment are invalid.");
        return doc;
    }
    // Blocks must not overlap the header or each other. The reservation block size is only known
    // after scanning its terminating 0/0 pair.
    auto intervalsOverlap = [](uint64_t aStart, uint64_t aLen, uint64_t bStart, uint64_t bLen) {
        if (aLen == 0 || bLen == 0)
            return false;
        uint64_t aEnd = 0, bEnd = 0;
        if (!checkedAdd(aStart, aLen, aEnd) || !checkedAdd(bStart, bLen, bEnd))
            return true;
        return aStart < bEnd && bStart < aEnd;
    };
    if (intervalsOverlap(structStart, structSize, stringsStart, stringsSize)) {
        doc.error = trDt("FDT structure and strings blocks overlap.");
        return doc;
    }
    if (intervalsOverlap(rsvStart, total - rsvStart, structStart, structSize) ||
        intervalsOverlap(rsvStart, total - rsvStart, stringsStart, stringsSize)) {
        // The memory reservation block is variable-length; if it starts before a later block it
        // can still terminate before that block. Actual overlap is checked after scanning it.
    }

    // Parse memory reservation entries first (variable length), verifying termination and overlap.
    uint64_t rsvPos = rsvStart;
    uint64_t rsvEnd = rsvStart;
    while (true) {
        token.throwIfCancelled();
        if (doc.reservations.size() >= limits.maxReservations) {
            doc.truncated = true;
            doc.warnings.append(trDt("FDT memory reservation count reached its configured bound."));
            break;
        }
        if (rsvPos + 16 > total) {
            doc.error = trDt("FDT memory reservation block is not terminated within totalsize.");
            return doc;
        }
        const Bytes pair = source.read(offset + rsvPos, 16);
        if (pair.size() < 16) {
            doc.error = trDt("FDT memory reservation entry could not be read.");
            return doc;
        }
        const uint64_t addr = (uint64_t(be32(pair.data())) << 32) | be32(pair.data() + 4);
        const uint64_t size = (uint64_t(be32(pair.data() + 8)) << 32) | be32(pair.data() + 12);
        if (addr == 0 && size == 0) {
            rsvEnd = rsvPos + 16;
            break;
        }
        if (addr > 0 && size > std::numeric_limits<uint64_t>::max() - addr) {
            doc.warnings.append(trDt("FDT reserved-memory entry at %1 wraps the 64-bit address space.").arg(offsetLabel(offset + rsvPos)));
        }
        DtReservation r;
        r.address = addr;
        r.size = size;
        r.blockOffset = offset + rsvPos;
        doc.reservations.append(r);
        rsvPos += 16;
    }
    if (intervalsOverlap(rsvStart, rsvEnd - rsvStart, structStart, structSize) ||
        intervalsOverlap(rsvStart, rsvEnd - rsvStart, stringsStart, stringsSize)) {
        doc.error = trDt("FDT memory reservation block overlaps the structure or strings block.");
        return doc;
    }
    if (intervalsOverlap(rsvStart, rsvEnd - rsvStart, 0, 40)) {
        doc.error = trDt("FDT memory reservation block overlaps the header.");
        return doc;
    }

    const uint64_t structEnd = structStart + structSize;
    uint64_t pos = structStart;
    int tokenCount = 0;
    int propertyCount = 0;
    uint64_t metadataUsed = 0;
    QVector<int> stack;
    bool ended = false;
    QHash<QString, int> pathCounts;

    auto fail = [&](const QString &msg) -> DeviceTreeDocument {
        doc.ok = false;
        doc.error = msg;
        return doc;
    };
    auto readStringInBlock = [&](uint64_t absolutePos, uint64_t blockEnd, uint64_t maxLen, QString &out, uint64_t &consumed) {
        return readCStringBounded(source, absolutePos, blockEnd, maxLen, out, consumed);
    };

    while (pos + 4 <= structEnd) {
        token.throwIfCancelled();
        if (++tokenCount > limits.maxTokens) {
            doc.truncated = true;
            doc.warnings.append(trDt("FDT token bound reached."));
            break;
        }
        const Bytes tb = source.read(offset + pos, 4);
        if (tb.size() < 4)
            return fail(trDt("Truncated FDT token."));
        const uint32_t t = be32(tb.data());
        const uint64_t tokenPos = pos;
        pos += 4;
        if (t == 1) { // BEGIN_NODE
            if (doc.nodes.size() >= limits.maxNodes) {
                doc.truncated = true;
                doc.warnings.append(trDt("FDT node bound reached."));
                break;
            }
            if (stack.size() >= static_cast<size_t>(limits.maxDepth)) {
                doc.truncated = true;
                doc.warnings.append(trDt("FDT node depth bound reached."));
                break;
            }
            QString name;
            uint64_t consumed = 0;
            if (!readStringInBlock(offset + pos, offset + structEnd, 1024, name, consumed))
                return fail(trDt("FDT node name is not NUL-terminated inside the structure block."));
            if (stack.isEmpty() && !doc.nodes.isEmpty())
                return fail(trDt("FDT contains more than one root node."));
            if (!stack.isEmpty() && name.isEmpty())
                return fail(trDt("Non-root FDT node has an empty name."));
            const uint64_t nameEnd = pos + consumed;
            const uint64_t alignedNext = (nameEnd + 3) & ~uint64_t(3);
            if (alignedNext > structEnd)
                return fail(trDt("FDT node name padding extends beyond the structure block."));
            // Padding bytes must be zero as required by the flattened format.
            for (uint64_t p = nameEnd; p < alignedNext; ++p) {
                if (source.read(offset + p, 1)[0] != 0)
                    return fail(trDt("FDT node name padding contains non-zero bytes."));
            }
            DtNode node;
            node.index = doc.nodes.size();
            node.parent = stack.isEmpty() ? -1 : stack.back();
            node.depth = static_cast<int>(stack.size());
            node.name = name.left(512);
            QString base;
            node.unitAddress = splitUnitAddress(node.name, base);
            if (node.parent >= 0) {
                const DtNode &parentNode = doc.nodes[static_cast<size_t>(node.parent)];
                node.path = parentNode.path == QStringLiteral("/") ? QStringLiteral("/") + node.name
                                                                   : parentNode.path + QLatin1Char('/') + node.name;
            } else {
                node.path = node.name.isEmpty() ? QStringLiteral("/") : QStringLiteral("/") + node.name;
            }
            if (pathCounts.contains(node.path)) {
                node.duplicatePath = true;
                doc.warnings.append(trDt("Duplicate device tree node path %1 was preserved with an index qualifier.").arg(node.path));
            }
            pathCounts.insert(node.path, pathCounts.value(node.path) + 1);
            if (node.parent >= 0)
                doc.nodes[static_cast<size_t>(node.parent)].children.append(node.index);
            doc.nodes.append(std::move(node));
            stack.append(doc.nodes.size() - 1);
            pos = alignedNext;
        } else if (t == 2) { // END_NODE
            if (stack.isEmpty())
                return fail(trDt("FDT END_NODE token has no matching BEGIN_NODE."));
            stack.removeLast();
        } else if (t == 3) { // PROP
            if (stack.isEmpty())
                return fail(trDt("FDT property token appears outside any node."));
            if (++propertyCount > limits.maxProperties) {
                doc.truncated = true;
                doc.warnings.append(trDt("FDT property bound reached."));
                break;
            }
            if (pos + 8 > structEnd)
                return fail(trDt("Truncated FDT property header."));
            const Bytes ph = source.read(offset + pos, 8);
            const uint32_t plen = be32(ph.data());
            const uint32_t nameOff = be32(ph.data() + 4);
            pos += 8;
            const uint64_t padded = (uint64_t(plen) + 3) & ~uint64_t(3);
            if (padded < plen || padded > structEnd - pos)
                return fail(trDt("FDT property length/padding extends beyond the structure block."));
            if (uint64_t(nameOff) >= stringsSize)
                return fail(trDt("FDT property name offset exceeds the strings block."));
            QString propName;
            uint64_t consumed = 0;
            if (!readStringInBlock(offset + stringsStart + nameOff, offset + stringsStart + stringsSize, 512, propName, consumed))
                return fail(trDt("FDT property name is not NUL-terminated inside the strings block."));
            if (propName.isEmpty())
                return fail(trDt("FDT property name is empty."));
            DtProperty prop;
            prop.name = propName;
            prop.structOffset = offset + tokenPos;
            prop.valueOffset = offset + pos;
            prop.length = plen;
            if (plen > uint64_t(limits.maxPropertyBytes)) {
                prop.rawTruncated = true;
                doc.warnings.append(trDt("FDT property %1 on %2 exceeds the per-property metadata bound; raw bytes were not copied.")
                                        .arg(propName, doc.nodes[static_cast<size_t>(stack.back())].path));
            } else if (plen > 0) {
                if (metadataUsed + plen > limits.maxMetadataBytes) {
                    prop.rawTruncated = true;
                    doc.truncated = true;
                    doc.warnings.append(trDt("FDT metadata budget reached; remaining property values are referenced by offset only."));
                } else {
                    prop.raw = toQByteArray(source.read(offset + pos, plen));
                    metadataUsed += plen;
                    prop.strings = splitStrings(prop.raw);
                    prop.cells = decodeCells(prop.raw);
                    prop.cellsValid = !prop.raw.isEmpty() && prop.raw.size() % 4 == 0;
                    prop.valueSummary = summarizeRaw(prop.raw);
                }
            }
            DtNode &targetNode = doc.nodes[static_cast<size_t>(stack.back())];
            for (const DtProperty &existing : targetNode.properties) {
                if (existing.name == prop.name) {
                    prop.duplicate = true;
                    doc.warnings.append(trDt("Duplicate property %1 on %2.").arg(prop.name, targetNode.path));
                    break;
                }
            }
            targetNode.properties.append(std::move(prop));
            // Padding bytes should be zero; tolerate erased 0xFF only with an explicit warning.
            uint64_t dataEnd = pos + plen;
            for (uint64_t p = dataEnd; p < pos + padded; ++p) {
                const uint8_t b = source.read(offset + p, 1)[0];
                if (b != 0) {
                    if (b == 0xFF)
                        doc.warnings.append(trDt("FDT property padding on %1 contains erased 0xFF bytes.").arg(doc.nodes[static_cast<size_t>(stack.back())].path));
                    else
                        return fail(trDt("FDT property padding contains non-zero bytes."));
                }
            }
            pos += padded;
        } else if (t == 4) { // NOP
            continue;
        } else if (t == 9) { // END
            if (!stack.isEmpty())
                return fail(trDt("FDT END token appears before all nodes were closed."));
            ended = true;
            break;
        } else {
            return fail(trDt("Unknown FDT structure token %1 at offset %2.").arg(t).arg(offsetLabel(offset + tokenPos)));
        }
    }
    if (!ended) {
        if (doc.truncated)
            doc.warnings.append(trDt("FDT parsing stopped at a resource bound before the END token."));
        else
            return fail(trDt("FDT structure ended without the END token."));
    }
    if (!doc.truncated && pos != structEnd) {
        // Only NOP tokens are permitted after END within size_dt_struct.
        uint64_t rest = pos;
        while (rest + 4 <= structEnd) {
            const uint32_t t = be32(source.read(offset + rest, 4).data());
            if (t != 4)
                return fail(trDt("FDT structure contains trailing bytes or tokens after END."));
            rest += 4;
        }
        if (rest != structEnd)
            return fail(trDt("FDT structure has trailing partial bytes after END."));
    }
    if (doc.nodes.isEmpty())
        return fail(trDt("FDT contains no root node."));
    if (doc.nodes.front().parent != -1)
        return fail(trDt("FDT root node has an invalid parent chain."));
    if (doc.nodes.front().depth != 0)
        return fail(trDt("FDT root node depth is inconsistent."));

    doc.ok = true;
    QStringList &warnings = doc.warnings;
    bool truncated = doc.truncated;
    SemanticBuilder builder(doc, warnings, truncated, limits.maxMetadataBytes, limits.maxTopologyNodes);
    builder.build();
    doc.truncated = truncated;
    return doc;
}

QStringList dtPropertyCellsSummary(const DtProperty &property, int maxCells)
{
    QStringList out;
    if (property.rawTruncated)
        return {trDt("raw value exceeded the metadata bound")};
    const int limit = std::max(1, maxCells);
    const int count = std::min<int>(static_cast<int>(property.cells.size()), limit);
    for (int i = 0; i < count; ++i)
        out << hex32(property.cells.at(i));
    if (property.cells.size() > limit)
        out << QStringLiteral("...");
    return out;
}

QByteArray dtPropertyValueText(const DtProperty &property, int maxBytes)
{
    if (property.rawTruncated)
        return trDt("(not copied: exceeds per-property metadata bound)").toUtf8();
    QString text = property.valueSummary;
    if (text.isEmpty() && !property.raw.isEmpty())
        text = summarizeRaw(property.raw);
    QByteArray out = text.toUtf8();
    if (out.size() > maxBytes)
        out = out.left(maxBytes);
    return out;
}

QJsonObject deviceTreeSummaryToJson(const DeviceTreeDocument &doc)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), doc.ok);
    if (!doc.error.isEmpty())
        o.insert(QStringLiteral("error"), doc.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.devicetree.summary.v1"));
    o.insert(QStringLiteral("totalsize"), static_cast<double>(doc.totalsize));
    o.insert(QStringLiteral("version"), static_cast<int>(doc.version));
    o.insert(QStringLiteral("lastCompatibleVersion"), static_cast<int>(doc.lastCompVersion));
    o.insert(QStringLiteral("bootCpuidPhys"), hex32(doc.bootCpuidPhys));
    o.insert(QStringLiteral("offStruct"), QString::number(doc.offStruct));
    o.insert(QStringLiteral("sizeStruct"), static_cast<double>(doc.sizeStruct));
    o.insert(QStringLiteral("offStrings"), QString::number(doc.offStrings));
    o.insert(QStringLiteral("sizeStrings"), static_cast<double>(doc.sizeStrings));
    o.insert(QStringLiteral("offMemRsvMap"), QString::number(doc.offRsvMap));
    o.insert(QStringLiteral("nodeCount"), doc.nodes.size());
    o.insert(QStringLiteral("reservationCount"), doc.reservations.size());
    o.insert(QStringLiteral("memoryRangeCount"), doc.memoryRanges.size());
    o.insert(QStringLiteral("reservedRangeCount"), doc.reservedRanges.size());
    o.insert(QStringLiteral("busRangeCount"), doc.busRanges.size());
    o.insert(QStringLiteral("interruptCount"), doc.interrupts.size());
    o.insert(QStringLiteral("clockLinkCount"), doc.clockLinks.size());
    o.insert(QStringLiteral("referenceCount"), doc.references.size());
    o.insert(QStringLiteral("truncated"), doc.truncated);
    o.insert(QStringLiteral("fitDetected"), doc.fitDetected);
    o.insert(QStringLiteral("limitations"),
             trDt("Semantic fields are static declarations and resolved references only; they do not prove runtime hardware behavior, driver binding or boot success."));
    return o;
}

QJsonObject deviceTreeToJson(const DeviceTreeDocument &doc, bool includeProperties, bool includeSemantics)
{
    QJsonObject o = deviceTreeSummaryToJson(doc);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.devicetree.v1"));
    QJsonArray warnings;
    for (const QString &w : doc.warnings)
        warnings.append(w);
    o.insert(QStringLiteral("warnings"), warnings);

    if (includeProperties) {
        QJsonArray nodes;
        for (const DtNode &n : doc.nodes) {
            QJsonObject no;
            no.insert(QStringLiteral("index"), n.index);
            no.insert(QStringLiteral("parent"), n.parent);
            no.insert(QStringLiteral("depth"), n.depth);
            no.insert(QStringLiteral("name"), n.name);
            no.insert(QStringLiteral("path"), n.path);
            no.insert(QStringLiteral("unitAddress"), n.unitAddress);
            no.insert(QStringLiteral("duplicatePath"), n.duplicatePath);
            if (n.phandle)
                no.insert(QStringLiteral("phandle"), static_cast<qint64>(*n.phandle));
            no.insert(QStringLiteral("addressCells"), n.addressCells);
            no.insert(QStringLiteral("sizeCells"), n.sizeCells);
            if (!n.compatible.isEmpty())
                no.insert(QStringLiteral("compatible"), QJsonArray::fromStringList(n.compatible));
            if (!n.deviceType.isEmpty())
                no.insert(QStringLiteral("deviceType"), n.deviceType);
            if (!n.model.isEmpty())
                no.insert(QStringLiteral("model"), n.model);
            if (!n.status.isEmpty())
                no.insert(QStringLiteral("status"), n.status);
            QJsonArray children;
            for (int c : n.children)
                children.append(c);
            no.insert(QStringLiteral("children"), children);
            QJsonArray props;
            for (const DtProperty &p : n.properties) {
                QJsonObject po;
                po.insert(QStringLiteral("name"), p.name);
                po.insert(QStringLiteral("length"), static_cast<double>(p.length));
                po.insert(QStringLiteral("structOffset"), QString::number(p.structOffset));
                po.insert(QStringLiteral("summary"), p.valueSummary);
                po.insert(QStringLiteral("rawTruncated"), p.rawTruncated);
                po.insert(QStringLiteral("duplicate"), p.duplicate);
                if (!p.raw.isEmpty()) {
                    const qsizetype cap = std::min<qsizetype>(p.raw.size(), 64);
                    po.insert(QStringLiteral("rawHexPrefix"),
                              bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(p.raw.constData()), static_cast<size_t>(cap))));
                    po.insert(QStringLiteral("rawHexTruncated"), p.raw.size() > cap);
                    po.insert(QStringLiteral("valueSha256"), sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(p.raw.constData()), static_cast<size_t>(p.raw.size()))));
                }
                QString quoted;
                if (!p.raw.isEmpty() && quoteStringList(p.raw, quoted))
                    po.insert(QStringLiteral("strings"), QJsonArray::fromStringList(p.strings));
                props.append(po);
            }
            no.insert(QStringLiteral("properties"), props);
            nodes.append(no);
        }
        o.insert(QStringLiteral("nodes"), nodes);
    }
    if (includeSemantics) {
        QJsonArray rsv;
        for (const DtReservation &r : doc.reservations) {
            rsv.append(QJsonObject{{QStringLiteral("address"), hex64(r.address)},
                                   {QStringLiteral("size"), hex64(r.size)},
                                   {QStringLiteral("blockOffset"), QString::number(r.blockOffset)}});
        }
        o.insert(QStringLiteral("reservations"), rsv);
        auto rangesJson = [](const QVector<DtMemoryRange> &ranges) {
            QJsonArray arr;
            for (const DtMemoryRange &r : ranges) {
                QJsonObject ro;
                ro.insert(QStringLiteral("kind"), r.kind);
                ro.insert(QStringLiteral("address"), hex64(r.address));
                ro.insert(QStringLiteral("size"), hex64(r.size));
                ro.insert(QStringLiteral("nodeIndex"), r.nodeIndex);
                ro.insert(QStringLiteral("path"), r.path);
                ro.insert(QStringLiteral("label"), r.label);
                if (r.kind == QStringLiteral("reserved-memory")) {
                    ro.insert(QStringLiteral("noMap"), r.noMap);
                    ro.insert(QStringLiteral("reusable"), r.reusable);
                }
                arr.append(ro);
            }
            return arr;
        };
        o.insert(QStringLiteral("memoryRanges"), rangesJson(doc.memoryRanges));
        o.insert(QStringLiteral("reservedMemoryRanges"), rangesJson(doc.reservedRanges));
        QJsonArray bus;
        for (const DtBusRange &b : doc.busRanges) {
            bus.append(QJsonObject{{QStringLiteral("nodeIndex"), b.nodeIndex},
                                   {QStringLiteral("path"), b.path},
                                   {QStringLiteral("childBase"), hex64(b.childBase)},
                                   {QStringLiteral("parentBase"), hex64(b.parentBase)},
                                   {QStringLiteral("size"), hex64(b.size)},
                                   {QStringLiteral("identityMapping"), b.identityMapping}});
        }
        o.insert(QStringLiteral("busRanges"), bus);
        QJsonArray irqs;
        for (const DtInterrupt &irq : doc.interrupts) {
            QJsonArray cells;
            for (uint32_t c : irq.specifiers)
                cells.append(static_cast<double>(c));
            irqs.append(QJsonObject{{QStringLiteral("nodeIndex"), irq.nodeIndex},
                                    {QStringLiteral("path"), irq.path},
                                    {QStringLiteral("controllerNode"), irq.controllerNode},
                                    {QStringLiteral("controllerPath"), irq.controllerPath},
                                    {QStringLiteral("property"), irq.property},
                                    {QStringLiteral("specifierCells"), cells},
                                    {QStringLiteral("evidence"), dtEvidenceKey(irq.evidence)}});
        }
        o.insert(QStringLiteral("interrupts"), irqs);
        QJsonArray clocks;
        for (const DtClockLink &c : doc.clockLinks) {
            QJsonArray cells;
            for (uint32_t v : c.specifiers)
                cells.append(static_cast<double>(v));
            clocks.append(QJsonObject{{QStringLiteral("consumerNode"), c.consumerNode},
                                      {QStringLiteral("providerNode"), c.providerNode},
                                      {QStringLiteral("consumerPath"), c.consumerPath},
                                      {QStringLiteral("providerPath"), c.providerPath},
                                      {QStringLiteral("name"), c.name},
                                      {QStringLiteral("property"), c.property},
                                      {QStringLiteral("specifierCells"), cells},
                                      {QStringLiteral("evidence"), dtEvidenceKey(c.evidence)}});
        }
        o.insert(QStringLiteral("clockLinks"), clocks);
        QJsonArray refs;
        for (const DtReference &r : doc.references) {
            refs.append(QJsonObject{{QStringLiteral("sourceNode"), r.sourceNode},
                                    {QStringLiteral("sourcePath"), r.sourcePath},
                                    {QStringLiteral("property"), r.property},
                                    {QStringLiteral("phandle"), hex32(r.phandle)},
                                    {QStringLiteral("targetNode"), r.targetNode},
                                    {QStringLiteral("targetPath"), r.targetPath},
                                    {QStringLiteral("resolved"), r.resolved},
                                    {QStringLiteral("evidence"), dtEvidenceKey(r.evidence)}});
        }
        o.insert(QStringLiteral("references"), refs);
        QJsonArray aliases;
        for (const DtAlias &a : doc.aliases) {
            aliases.append(QJsonObject{{QStringLiteral("alias"), a.alias},
                                       {QStringLiteral("target"), a.target},
                                       {QStringLiteral("nodeIndex"), a.nodeIndex},
                                       {QStringLiteral("resolved"), a.resolved}});
        }
        o.insert(QStringLiteral("aliases"), aliases);
        QJsonObject chosen;
        chosen.insert(QStringLiteral("stdoutPath"), doc.chosen.stdoutPath);
        chosen.insert(QStringLiteral("stdoutNodePath"), doc.chosen.stdoutNodePath);
        chosen.insert(QStringLiteral("bootargs"), doc.chosen.bootargs);
        chosen.insert(QStringLiteral("hasInitrdStart"), doc.chosen.hasInitrdStart);
        chosen.insert(QStringLiteral("hasInitrdEnd"), doc.chosen.hasInitrdEnd);
        if (doc.chosen.hasInitrdStart)
            chosen.insert(QStringLiteral("initrdStart"), hex64(doc.chosen.initrdStart));
        if (doc.chosen.hasInitrdEnd)
            chosen.insert(QStringLiteral("initrdEnd"), hex64(doc.chosen.initrdEnd));
        o.insert(QStringLiteral("chosen"), chosen);
        QJsonArray topoNodes;
        for (const DtTopologyNode &t : doc.topologyNodes) {
            topoNodes.append(QJsonObject{{QStringLiteral("nodeIndex"), t.nodeIndex},
                                         {QStringLiteral("parent"), t.parent},
                                         {QStringLiteral("path"), t.path},
                                         {QStringLiteral("name"), t.name},
                                         {QStringLiteral("kind"), dtTopologyKindKey(t.kind)},
                                         {QStringLiteral("label"), t.label},
                                         {QStringLiteral("compatible"), QJsonArray::fromStringList(t.compatible)},
                                         {QStringLiteral("propertyCount"), t.propertyCount}});
        }
        o.insert(QStringLiteral("topologyNodes"), topoNodes);
        QJsonArray topoEdges;
        for (const DtTopologyEdge &e : doc.topologyEdges) {
            topoEdges.append(QJsonObject{{QStringLiteral("fromNode"), e.fromNode},
                                         {QStringLiteral("toNode"), e.toNode},
                                         {QStringLiteral("fromPath"), e.fromPath},
                                         {QStringLiteral("toPath"), e.toPath},
                                         {QStringLiteral("kind"), e.kind},
                                         {QStringLiteral("property"), e.property},
                                         {QStringLiteral("evidence"), dtEvidenceKey(e.evidence)},
                                         {QStringLiteral("detail"), e.detail}});
        }
        o.insert(QStringLiteral("topologyEdges"), topoEdges);
    }
    return o;
}

namespace {

QString diffKindKey(DtDiffKind k)
{
    switch (k) {
    case DtDiffKind::AddedNode: return QStringLiteral("added-node");
    case DtDiffKind::RemovedNode: return QStringLiteral("removed-node");
    case DtDiffKind::AddedProperty: return QStringLiteral("added-property");
    case DtDiffKind::RemovedProperty: return QStringLiteral("removed-property");
    case DtDiffKind::ChangedProperty: return QStringLiteral("changed-property");
    }
    return QStringLiteral("changed-property");
}

void appendDiff(DeviceTreeComparison &out, DtDifference diff, int max)
{
    if (out.differences.size() >= max) {
        out.truncated = true;
        return;
    }
    diff.kindKey = diffKindKey(diff.kind);
    out.differences.append(std::move(diff));
}

void diffNodes(const DtNode &left, const DtNode &right, DeviceTreeComparison &out, int max)
{
    QHash<QString, const DtProperty *> rightProps;
    for (const DtProperty &p : right.properties)
        rightProps.insert(p.name, &p);
    QSet<QString> leftNames;
    for (const DtProperty &lp : left.properties) {
        leftNames.insert(lp.name);
        const auto it = rightProps.constFind(lp.name);
        if (it == rightProps.constEnd()) {
            DtDifference d;
            d.kind = DtDiffKind::RemovedProperty;
            d.path = left.path;
            d.property = lp.name;
            d.leftSummary = lp.valueSummary;
            if (!lp.rawTruncated && !lp.raw.isEmpty())
                d.leftValueSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(lp.raw.constData()), static_cast<size_t>(lp.raw.size())));
            ++out.removedProperties;
            appendDiff(out, d, max);
            continue;
        }
        const DtProperty &rp = **it;
        if (lp.rawTruncated != rp.rawTruncated || lp.raw != rp.raw) {
            DtDifference d;
            d.kind = DtDiffKind::ChangedProperty;
            d.path = left.path;
            d.property = lp.name;
            d.leftSummary = lp.valueSummary;
            d.rightSummary = rp.valueSummary;
            if (!lp.rawTruncated && !lp.raw.isEmpty())
                d.leftValueSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(lp.raw.constData()), static_cast<size_t>(lp.raw.size())));
            if (!rp.rawTruncated && !rp.raw.isEmpty())
                d.rightValueSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(rp.raw.constData()), static_cast<size_t>(rp.raw.size())));
            if (lp.rawTruncated || rp.rawTruncated)
                d.detail = trDt("Comparison is based on truncated metadata; raw value equality was not established.");
            ++out.changedProperties;
            appendDiff(out, d, max);
        } else {
            ++out.unchangedProperties;
        }
    }
    for (const DtProperty &rp : right.properties) {
        if (leftNames.contains(rp.name))
            continue;
        DtDifference d;
        d.kind = DtDiffKind::AddedProperty;
        d.path = right.path;
        d.property = rp.name;
        d.rightSummary = rp.valueSummary;
        if (!rp.rawTruncated && !rp.raw.isEmpty())
            d.rightValueSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(rp.raw.constData()), static_cast<size_t>(rp.raw.size())));
        ++out.addedProperties;
        appendDiff(out, d, max);
    }
}

} // namespace

DeviceTreeComparison compareDeviceTrees(const DeviceTreeDocument &left, const DeviceTreeDocument &right, int maxDifferences)
{
    DeviceTreeComparison out;
    if (!left.ok || !right.ok) {
        out.error = trDt("Both device trees must parse successfully before semantic comparison.");
        return out;
    }
    out.leftNodeCount = left.nodes.size();
    out.rightNodeCount = right.nodes.size();
    const int max = std::max(1, maxDifferences);
    QHash<QString, int> leftPaths;
    QHash<QString, int> rightPaths;
    for (int i = 0; i < left.nodes.size(); ++i) {
        if (!leftPaths.contains(left.nodes[static_cast<size_t>(i)].path))
            leftPaths.insert(left.nodes[static_cast<size_t>(i)].path, i);
    }
    for (int i = 0; i < right.nodes.size(); ++i) {
        if (!rightPaths.contains(right.nodes[static_cast<size_t>(i)].path))
            rightPaths.insert(right.nodes[static_cast<size_t>(i)].path, i);
    }
    for (const DtNode &ln : left.nodes) {
        const auto it = rightPaths.constFind(ln.path);
        if (it == rightPaths.constEnd()) {
            DtDifference d;
            d.kind = DtDiffKind::RemovedNode;
            d.path = ln.path;
            d.leftSummary = ln.compatible.join(QStringLiteral(", "));
            ++out.removedNodes;
            appendDiff(out, d, max);
            continue;
        }
        diffNodes(ln, right.nodes[static_cast<size_t>(it.value())], out, max);
    }
    for (const DtNode &rn : right.nodes) {
        if (leftPaths.contains(rn.path))
            continue;
        DtDifference d;
        d.kind = DtDiffKind::AddedNode;
        d.path = rn.path;
        d.rightSummary = rn.compatible.join(QStringLiteral(", "));
        ++out.addedNodes;
        appendDiff(out, d, max);
    }
    out.ok = true;
    if (out.truncated) {
        out.warnings.append(trDt("Device tree comparison reached the configured difference bound; counts cover all visited entries while the list was capped at %1.").arg(max));
    }
    return out;
}

QJsonObject deviceTreeComparisonToJson(const DeviceTreeComparison &comparison)
{
    QJsonObject o;
    o.insert(QStringLiteral("ok"), comparison.ok);
    if (!comparison.error.isEmpty())
        o.insert(QStringLiteral("error"), comparison.error);
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.devicetree.compare.v1"));
    o.insert(QStringLiteral("leftNodeCount"), comparison.leftNodeCount);
    o.insert(QStringLiteral("rightNodeCount"), comparison.rightNodeCount);
    o.insert(QStringLiteral("addedNodes"), comparison.addedNodes);
    o.insert(QStringLiteral("removedNodes"), comparison.removedNodes);
    o.insert(QStringLiteral("addedProperties"), comparison.addedProperties);
    o.insert(QStringLiteral("removedProperties"), comparison.removedProperties);
    o.insert(QStringLiteral("changedProperties"), comparison.changedProperties);
    o.insert(QStringLiteral("unchangedProperties"), comparison.unchangedProperties);
    o.insert(QStringLiteral("truncated"), comparison.truncated);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(comparison.warnings));
    QJsonArray diffs;
    for (const DtDifference &d : comparison.differences) {
        diffs.append(QJsonObject{{QStringLiteral("kind"), d.kindKey},
                                 {QStringLiteral("path"), d.path},
                                 {QStringLiteral("property"), d.property},
                                 {QStringLiteral("leftSummary"), d.leftSummary},
                                 {QStringLiteral("rightSummary"), d.rightSummary},
                                 {QStringLiteral("leftValueSha256"), d.leftValueSha256},
                                 {QStringLiteral("rightValueSha256"), d.rightValueSha256},
                                 {QStringLiteral("detail"), d.detail}});
    }
    o.insert(QStringLiteral("differences"), diffs);
    o.insert(QStringLiteral("limitations"),
             trDt("Comparison reports differences between parsed static declarations; it does not establish hardware equivalence or runtime behavior."));
    return o;
}

} // namespace fs
