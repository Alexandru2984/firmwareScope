#include "comparison/Compare.h"

#include "executables/Executable.h"

#include <QCoreApplication>
#include <QCryptographicHash>

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <unordered_map>

#include <QSet>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Compare", text);
}

constexpr uint64_t kWindow = 32;
constexpr uint64_t kRollBase = 11400714819323198485ULL; // odd constant; overflow arithmetic is intentional

uint64_t windowHash(const uint8_t *p)
{
    uint64_t h = 0;
    for (uint64_t i = 0; i < kWindow; ++i)
        h = h * kRollBase + p[i];
    return h;
}

uint64_t powRoll(uint64_t n)
{
    uint64_t result = 1;
    uint64_t base = kRollBase;
    while (n > 0) {
        if (n & 1u)
            result *= base;
        base *= base;
        n >>= 1;
    }
    return result;
}

uint64_t rollHash(uint64_t h, uint8_t outgoing, uint8_t incoming, uint64_t powWMinus1)
{
    return (h - static_cast<uint64_t>(outgoing) * powWMinus1) * kRollBase + incoming;
}

struct Resync {
    bool found = false;
    uint64_t p = 0;
    uint64_t q = 0;
};

Resync findResync(Bytes a, uint64_t i, Bytes b, uint64_t j, uint64_t lookahead, const CancellationToken &token)
{
    Resync r;
    const uint64_t na = a.size();
    const uint64_t nb = b.size();
    if (na - i < kWindow || nb - j < kWindow)
        return r;

    // Fast path: small equal-length substitutions, insertions or deletions.
    constexpr uint64_t small = 8;
    for (uint64_t cost = 1; cost <= small; ++cost) {
        for (uint64_t p = 0; p <= cost; ++p) {
            const uint64_t q = cost - p;
            if (i + p + kWindow > na || j + q + kWindow > nb)
                continue;
            if (std::memcmp(a.data() + i + p, b.data() + j + q, static_cast<size_t>(kWindow)) == 0) {
                r.found = true;
                r.p = p;
                r.q = q;
                return r;
            }
        }
    }

    const uint64_t maxP = std::min<uint64_t>(lookahead, na - i - kWindow);
    const uint64_t maxQ = std::min<uint64_t>(lookahead, nb - j - kWindow);
    if (maxP == 0 && maxQ == 0)
        return r;

    // Open-addressed table keyed by 64-bit window hash; the smallest p for each hash is kept.
    size_t tableSize = 16;
    while (tableSize < static_cast<size_t>(maxP + 1) * 2)
        tableSize <<= 1;
    struct Slot {
        uint64_t hash = 0;
        uint32_t p = std::numeric_limits<uint32_t>::max();
    };
    std::vector<Slot> table(tableSize);
    const size_t mask = tableSize - 1;
    auto insert = [&](uint64_t hash, uint32_t p) {
        size_t idx = static_cast<size_t>(hash ^ (hash >> 32)) & mask;
        for (size_t probe = 0; probe < tableSize; ++probe) {
            Slot &slot = table[(idx + probe) & mask];
            if (slot.p == std::numeric_limits<uint32_t>::max()) {
                slot.hash = hash;
                slot.p = p;
                return;
            }
            if (slot.hash == hash) {
                if (p < slot.p)
                    slot.p = p;
                return;
            }
        }
    };
    auto lookup = [&](uint64_t hash, uint32_t &outP) -> bool {
        size_t idx = static_cast<size_t>(hash ^ (hash >> 32)) & mask;
        for (size_t probe = 0; probe < tableSize; ++probe) {
            const Slot &slot = table[(idx + probe) & mask];
            if (slot.p == std::numeric_limits<uint32_t>::max())
                return false;
            if (slot.hash == hash) {
                outP = slot.p;
                return true;
            }
        }
        return false;
    };

    const uint64_t powWm1 = powRoll(kWindow - 1);
    uint64_t h = windowHash(a.data() + i);
    insert(h, 0);
    for (uint64_t p = 1; p <= maxP; ++p) {
        if ((p & 0x0FFFu) == 0)
            token.throwIfCancelled();
        h = rollHash(h, a[static_cast<size_t>(i + p - 1)], a[static_cast<size_t>(i + p + kWindow - 1)], powWm1);
        insert(h, static_cast<uint32_t>(std::min<uint64_t>(p, std::numeric_limits<uint32_t>::max() - 1)));
    }

    uint64_t bestCost = std::numeric_limits<uint64_t>::max();
    uint64_t bestP = 0, bestQ = 0;
    uint64_t hb = windowHash(b.data() + j);
    for (uint64_t q = 0; q <= maxQ; ++q) {
        if (q >= bestCost)
            break;
        if ((q & 0x0FFFu) == 0)
            token.throwIfCancelled();
        if (q > 0) {
            hb = rollHash(hb, b[static_cast<size_t>(j + q - 1)], b[static_cast<size_t>(j + q + kWindow - 1)], powWm1);
        }
        uint32_t p = 0;
        if (lookup(hb, p)) {
            const uint64_t cost = uint64_t(p) + q;
            if (cost < bestCost && p <= maxP) {
                if (std::memcmp(a.data() + i + p, b.data() + j + q, static_cast<size_t>(kWindow)) == 0) {
                    bestCost = cost;
                    bestP = p;
                    bestQ = q;
                }
            }
        }
    }
    if (bestCost != std::numeric_limits<uint64_t>::max()) {
        r.found = true;
        r.p = bestP;
        r.q = bestQ;
    }
    return r;
}

uint64_t equalRun(const ByteSource &srcA, Bytes a, uint64_t i, const ByteSource &srcB, Bytes b, uint64_t j,
                  const CancellationToken &token)
{
    const uint64_t limit = std::min(a.size() - i, b.size() - j);
    uint64_t done = 0;
    constexpr uint64_t chunk = 64 * 1024;
    while (done < limit) {
        token.throwIfCancelled();
        const uint64_t take = std::min(chunk, limit - done);
        const int cmp = std::memcmp(a.data() + i + done, b.data() + j + done, static_cast<size_t>(take));
        if (cmp == 0) {
            srcA.releaseRange(i + done, take);
            srcB.releaseRange(j + done, take);
            done += take;
            continue;
        }
        uint64_t k = 0;
        while (k < take && a[static_cast<size_t>(i + done + k)] == b[static_cast<size_t>(j + done + k)])
            ++k;
        srcA.releaseRange(i + done, take);
        srcB.releaseRange(j + done, take);
        done += k;
        break;
    }
    return done;
}

} // namespace

QString rawChangeKey(RawChangeKind kind)
{
    switch (kind) {
    case RawChangeKind::Equal: return QStringLiteral("equal");
    case RawChangeKind::Changed: return QStringLiteral("changed");
    case RawChangeKind::Removed: return QStringLiteral("removed");
    case RawChangeKind::Inserted: return QStringLiteral("inserted");
    }
    return QStringLiteral("changed");
}

QString rawChangeLabel(RawChangeKind kind)
{
    switch (kind) {
    case RawChangeKind::Equal: return tr("Equal");
    case RawChangeKind::Changed: return tr("Changed");
    case RawChangeKind::Removed: return tr("Only in A (removed)");
    case RawChangeKind::Inserted: return tr("Only in B (inserted)");
    }
    return tr("Changed");
}

RawCompareResult compareRaw(const ByteSource &a, const ByteSource &b, const RawCompareOptions &options,
                            const CancellationToken &token, const ProgressFn &progress)
{
    RawCompareResult result;
    const uint64_t na = a.size();
    const uint64_t nb = b.size();
    result.sizeA = na;
    result.sizeB = nb;
    result.algorithmNote = tr("Byte-exact comparison with bounded lookahead and 32-byte rolling-window resynchronization. Regions without a resynchronization match inside the lookahead are reported as replaced blocks.");
    Bytes da, db;
    try {
        da = a.all();
        db = b.all();
    } catch (const std::exception &e) {
        result.error = tr("Cannot access comparison inputs: %1").arg(QString::fromUtf8(e.what()));
        return result;
    }
    const uint64_t lookahead = std::clamp<uint64_t>(options.lookahead, 256, 4ULL * 1024 * 1024);
    const uint32_t maxSegments = std::clamp<uint32_t>(options.maxSegments, 64, 2000000);
    uint64_t i = 0, j = 0;
    uint64_t releasedA = 0, releasedB = 0;
    uint64_t nextProgress = 0;
    uint64_t totalProgressDenominator = std::max<uint64_t>(1, na + nb);

    auto push = [&](RawChangeKind kind, uint64_t offA, uint64_t offB, uint64_t lenA, uint64_t lenB) {
        if (lenA == 0 && lenB == 0)
            return;
        ++result.segmentCount;
        switch (kind) {
        case RawChangeKind::Equal: result.equalBytes += lenA; break;
        case RawChangeKind::Changed:
            result.changedBytesA += lenA;
            result.changedBytesB += lenB;
            break;
        case RawChangeKind::Removed: result.removedBytes += lenA; break;
        case RawChangeKind::Inserted: result.insertedBytes += lenB; break;
        }
        if (kind == RawChangeKind::Equal && !options.includeEqualSegments)
            return;
        if (result.segments.size() >= maxSegments) {
            if (kind != RawChangeKind::Equal || !result.segments.empty()) {
                result.truncated = true;
                result.approximate = true;
            }
            return;
        }
        if (!result.segments.empty()) {
            RawDiffSegment &last = result.segments.back();
            if (last.kind == kind && last.offsetA + last.lengthA == offA && last.offsetB + last.lengthB == offB) {
                last.lengthA += lenA;
                last.lengthB += lenB;
                return;
            }
        }
        result.segments.push_back({kind, offA, offB, lenA, lenB});
    };

    while (i < na || j < nb) {
        token.throwIfCancelled();
        const uint64_t processed = i + j;
        if (processed >= nextProgress) {
            if (progress)
                progress(processed, totalProgressDenominator);
            nextProgress = processed + 256 * 1024;
        }
        if (i == na) {
            push(RawChangeKind::Inserted, i, j, 0, nb - j);
            j = nb;
            break;
        }
        if (j == nb) {
            push(RawChangeKind::Removed, i, j, na - i, 0);
            i = na;
            break;
        }
        if (da[static_cast<size_t>(i)] == db[static_cast<size_t>(j)]) {
            const uint64_t same = equalRun(a, da, i, b, db, j, token);
            if (same > 0) {
                push(RawChangeKind::Equal, i, j, same, same);
                i += same;
                j += same;
                if (i > releasedA + 1024 * 1024) {
                    a.releaseRange(releasedA, i - releasedA);
                    releasedA = i;
                }
                if (j > releasedB + 1024 * 1024) {
                    b.releaseRange(releasedB, j - releasedB);
                    releasedB = j;
                }
                continue;
            }
        }
        // Release consumed pages outside the bounded lookahead before resync scans.
        if (i > releasedA + 1024 * 1024) {
            a.releaseRange(releasedA, i - releasedA);
            releasedA = i;
        }
        if (j > releasedB + 1024 * 1024) {
            b.releaseRange(releasedB, j - releasedB);
            releasedB = j;
        }
        const uint64_t remA = na - i;
        const uint64_t remB = nb - j;
        const Resync r = findResync(da, i, db, j, lookahead, token);
        if (r.found && (r.p > 0 || r.q > 0)) {
            if (r.p > 0 && r.q > 0)
                push(RawChangeKind::Changed, i, j, r.p, r.q);
            else if (r.p > 0)
                push(RawChangeKind::Removed, i, j, r.p, 0);
            else
                push(RawChangeKind::Inserted, i, j, 0, r.q);
            i += r.p;
            j += r.q;
            continue;
        }
        // No resynchronization inside the lookahead: consume a bounded replaced block.
        const uint64_t step = std::max<uint64_t>(kWindow, std::min<uint64_t>(lookahead, 64 * 1024));
        const uint64_t ca = std::min(remA, step);
        const uint64_t cb = std::min(remB, step);
        push(RawChangeKind::Changed, i, j, ca, cb);
        i += ca;
        j += cb;
    }
    result.ok = true;
    if (progress)
        progress(totalProgressDenominator, totalProgressDenominator);
    return result;
}

// ---------------------------------------------------------------------------
// Structural comparison
// ---------------------------------------------------------------------------

QString structuralChangeKey(StructuralChangeKind kind)
{
    switch (kind) {
    case StructuralChangeKind::Added: return QStringLiteral("added");
    case StructuralChangeKind::Removed: return QStringLiteral("removed");
    case StructuralChangeKind::ContentChanged: return QStringLiteral("content-changed");
    case StructuralChangeKind::MetadataChanged: return QStringLiteral("metadata-changed");
    case StructuralChangeKind::Moved: return QStringLiteral("moved");
    }
    return QStringLiteral("content-changed");
}

QString structuralChangeLabel(StructuralChangeKind kind)
{
    switch (kind) {
    case StructuralChangeKind::Added: return tr("Added");
    case StructuralChangeKind::Removed: return tr("Removed");
    case StructuralChangeKind::ContentChanged: return tr("Content changed");
    case StructuralChangeKind::MetadataChanged: return tr("Metadata changed");
    case StructuralChangeKind::Moved: return tr("Moved / relocated content");
    }
    return tr("Content changed");
}

namespace {

QString nodeHash(FirmwareNode *node, const CancellationToken &token)
{
    token.throwIfCancelled();
    if (!node || !node->source || !node->source->inRange(node->sourceOffset, node->size))
        return {};
    return sha256HexRange(*node->source, node->sourceOffset, node->size, token, {}, true);
}

QString nodePayloadHash(FirmwareNode *node, const CancellationToken &token)
{
    token.throwIfCancelled();
    if (!node || !node->source)
        return {};
    const uint64_t off = node->payloadOffset();
    const uint64_t len = node->payloadSize();
    if (!node->source->inRange(off, len))
        return {};
    return sha256HexRange(*node->source, off, len, token, {}, true);
}

QString displayName(const FirmwareNode *node)
{
    if (!node->name.isEmpty())
        return node->name;
    if (node->type == NodeType::File)
        return fileTypeLabel(static_cast<uint8_t>(node->fileType));
    if (node->type == NodeType::FirmwareVolume)
        return node->guid ? QStringLiteral("FV ") + QString::fromStdString(node->guid->toString()) : tr("Firmware volume");
    return nodeTypeLabel(node->type);
}

void collectNodesByType(FirmwareNode *node, NodeType type, std::vector<FirmwareNode *> &out)
{
    if (!node)
        return;
    if (node->type == type)
        out.push_back(node);
    for (auto &child : node->children)
        collectNodesByType(child.get(), type, out);
}

std::vector<FirmwareNode *> directChildrenOfType(FirmwareNode *node, NodeType type)
{
    std::vector<FirmwareNode *> out;
    if (!node)
        return out;
    for (auto &child : node->children) {
        if (child->type == type)
            out.push_back(child.get());
    }
    return out;
}

QString fileKey(const FirmwareNode *node)
{
    return (node->guid ? QString::fromStdString(node->guid->toString()) : QString()) + QStringLiteral(":") + QString::number(node->fileType);
}

QString sectionKey(const FirmwareNode *node)
{
    return nodeTypeKey(node->type) + QStringLiteral(":") + QString::number(node->sectionType) + QStringLiteral(":") + (node->guid ? QString::fromStdString(node->guid->toString()) : QString());
}

struct PairResult {
    std::vector<std::pair<FirmwareNode *, FirmwareNode *>> pairs;
    std::vector<FirmwareNode *> oldLeft;
    std::vector<FirmwareNode *> newLeft;
};

PairResult pairByKeyAndContent(const std::vector<FirmwareNode *> &oldNodes, const std::vector<FirmwareNode *> &newNodes,
                               const std::function<QString(const FirmwareNode *)> &keyFn,
                               const std::vector<QString> &oldHashes, const std::vector<QString> &newHashes)
{
    PairResult pr;
    std::vector<std::vector<size_t>> buckets(newNodes.size());
    std::unordered_map<QString, std::vector<size_t>> byKey;
    for (size_t ni = 0; ni < newNodes.size(); ++ni)
        byKey[keyFn(newNodes[ni])].push_back(ni);
    std::vector<bool> newUsed(newNodes.size(), false);
    std::vector<bool> oldUsed(oldNodes.size(), false);

    // First pair exact content matches within the same key bucket, then pair remaining occurrences by order.
    for (size_t oi = 0; oi < oldNodes.size(); ++oi) {
        auto it = byKey.find(keyFn(oldNodes[oi]));
        if (it == byKey.end())
            continue;
        if (oldHashes.empty() || newHashes.empty())
            continue;
        for (size_t ni : it->second) {
            if (newUsed[ni] || ni >= newHashes.size() || oi >= oldHashes.size() || newHashes[ni] != oldHashes[oi])
                continue;
            pr.pairs.emplace_back(oldNodes[oi], newNodes[ni]);
            oldUsed[oi] = true;
            newUsed[ni] = true;
            break;
        }
    }
    for (size_t oi = 0; oi < oldNodes.size(); ++oi) {
        if (oldUsed[oi])
            continue;
        auto it = byKey.find(keyFn(oldNodes[oi]));
        if (it == byKey.end())
            continue;
        for (size_t ni : it->second) {
            if (newUsed[ni])
                continue;
            pr.pairs.emplace_back(oldNodes[oi], newNodes[ni]);
            oldUsed[oi] = true;
            newUsed[ni] = true;
            break;
        }
    }
    for (size_t oi = 0; oi < oldNodes.size(); ++oi) {
        if (!oldUsed[oi])
            pr.oldLeft.push_back(oldNodes[oi]);
    }
    for (size_t ni = 0; ni < newNodes.size(); ++ni) {
        if (!newUsed[ni])
            pr.newLeft.push_back(newNodes[ni]);
    }
    return pr;
}

struct EntrySink {
    StructuralCompareResult &result;
    static constexpr size_t kCap = 20000;

    bool add(StructuralDiffEntry e)
    {
        ++result.entriesTotal;
        switch (e.kind) {
        case StructuralChangeKind::Added: ++result.added; break;
        case StructuralChangeKind::Removed: ++result.removed; break;
        case StructuralChangeKind::ContentChanged: ++result.contentChanged; break;
        case StructuralChangeKind::MetadataChanged: ++result.metadataChanged; break;
        case StructuralChangeKind::Moved: ++result.moved; break;
        }
        if (result.entries.size() >= kCap) {
            result.truncated = true;
            return false;
        }
        result.entries.push_back(std::move(e));
        return true;
    }
};

bool integrityUncertain(const FirmwareNode *n)
{
    return n && (n->integrity == QStringLiteral("invalid") || n->integrity == QStringLiteral("unsupported"));
}

QString stableHash(const QString &input)
{
    return QString::fromLatin1(QCryptographicHash::hash(input.toUtf8(), QCryptographicHash::Sha1).toHex().left(24));
}

// Mirrors FirmwareTreeModel's path-derived stable key so comparison entries can select the exact
// tree node in either image without relying on ambiguous names/GUIDs.
QString treeStableKey(const FirmwareNode *node)
{
    if (!node)
        return {};
    const QString parentKey = node->parent ? treeStableKey(node->parent) : QString();
    const QString identity = QStringLiteral("%1|%2|%3|%4|%5|%6|%7")
                                 .arg(parentKey, QString::fromLatin1(nodeTypeKey(node->type)),
                                      node->guid ? QString::fromStdString(node->guid->toString()) : QString(),
                                      QString::number(node->physicalOffset), QString::number(node->logicalOffset),
                                      QString::number(node->sourceOffset), QString::number(node->size));
    return stableHash(identity);
}

QString defaultCategory(StructuralChangeKind kind)
{
    switch (kind) {
    case StructuralChangeKind::Added: return QStringLiteral("added");
    case StructuralChangeKind::Removed: return QStringLiteral("removed");
    case StructuralChangeKind::MetadataChanged: return QStringLiteral("metadata");
    case StructuralChangeKind::Moved: return QStringLiteral("moved");
    case StructuralChangeKind::ContentChanged: return QStringLiteral("content");
    }
    return QStringLiteral("content");
}

StructuralDiffEntry baseEntry(StructuralChangeKind kind, const FirmwareNode *node, const FirmwareNode *oldNode,
                              const FirmwareNode *newNode)
{
    StructuralDiffEntry e;
    e.kind = kind;
    e.category = defaultCategory(kind);
    const FirmwareNode *primary = node ? node : oldNode ? oldNode
                                                        : newNode;
    e.nodeType = nodeTypeLabel(primary->type);
    e.nodeTypeKey = QString::fromLatin1(nodeTypeKey(primary->type));
    e.name = displayName(primary);
    if (primary->guid)
        e.guid = QString::fromStdString(primary->guid->toString());
    e.oldStableKey = oldNode ? treeStableKey(oldNode) : QString();
    e.newStableKey = newNode ? treeStableKey(newNode) : QString();
    e.oldIntegrity = oldNode ? oldNode->integrity : QString();
    e.newIntegrity = newNode ? newNode->integrity : QString();
    e.oldOffset = oldNode ? oldNode->physicalOffset : kInvalidOffset;
    e.newOffset = newNode ? newNode->physicalOffset : kInvalidOffset;
    e.oldSize = oldNode ? oldNode->size : 0;
    e.newSize = newNode ? newNode->size : 0;
    e.parserUncertainty = integrityUncertain(oldNode) || integrityUncertain(newNode);
    return e;
}

QString describeMetadataDifference(const FirmwareNode *oldNode, const FirmwareNode *newNode)
{
    QStringList parts;
    if (oldNode->attributes != newNode->attributes)
        parts << tr("attributes 0x%1 -> 0x%2").arg(oldNode->attributes, 0, 16).arg(newNode->attributes, 0, 16);
    if (oldNode->headerSize != newNode->headerSize)
        parts << tr("header size %1 -> %2").arg(oldNode->headerSize).arg(newNode->headerSize);
    if (oldNode->size != newNode->size)
        parts << tr("size %1 -> %2").arg(oldNode->size).arg(newNode->size);
    if (oldNode->integrity != newNode->integrity)
        parts << tr("integrity %1 -> %2").arg(oldNode->integrity, newNode->integrity);
    if (oldNode->warnings != newNode->warnings)
        parts << tr("parser warnings changed");
    if (oldNode->fileType != newNode->fileType)
        parts << tr("file type 0x%1 -> 0x%2").arg(oldNode->fileType, 2, 16, QLatin1Char('0')).arg(newNode->fileType, 2, 16, QLatin1Char('0'));
    return parts.join(QStringLiteral("; "));
}

struct ExecutableDelta {
    QStringList parts;
    QStringList relocationParts;
    bool metadataChanged() const { return !parts.isEmpty(); }
    bool relocationChanged() const { return !relocationParts.isEmpty(); }
    bool solelyRelocationMetadata() const { return relocationChanged() && parts.size() == relocationParts.size(); }
};

ExecutableDelta describeExecutableChange(const FirmwareNode *oldSec, const FirmwareNode *newSec)
{
    ExecutableDelta delta;
    const auto oldPayload = oldSec->source->read(oldSec->payloadOffset(), oldSec->payloadSize());
    const auto newPayload = newSec->source->read(newSec->payloadOffset(), newSec->payloadSize());
    const ExecutableInfo oldExe = inspectExecutable(oldPayload);
    const ExecutableInfo newExe = inspectExecutable(newPayload);
    if (oldSec->source == newSec->source && oldSec->payloadOffset() == newSec->payloadOffset() && oldSec->payloadSize() == newSec->payloadSize()) {
        // Same underlying bytes; release once.
    } else {
        oldSec->source->releaseRange(oldSec->payloadOffset(), oldSec->payloadSize());
        newSec->source->releaseRange(newSec->payloadOffset(), newSec->payloadSize());
    }
    if (oldExe.valid && newExe.valid) {
        if (oldExe.arch != newExe.arch)
            delta.parts << tr("architecture %1 -> %2").arg(oldExe.arch, newExe.arch);
        if (oldExe.entryPoint != newExe.entryPoint)
            delta.parts << tr("entry point 0x%1 -> 0x%2").arg(oldExe.entryPoint, 0, 16).arg(newExe.entryPoint, 0, 16);
        if (oldExe.sections.size() != newExe.sections.size())
            delta.parts << tr("section count %1 -> %2").arg(oldExe.sections.size()).arg(newExe.sections.size());
        if (oldExe.imports.size() != newExe.imports.size())
            delta.parts << tr("import count %1 -> %2").arg(oldExe.imports.size()).arg(newExe.imports.size());
        if (oldExe.exports.size() != newExe.exports.size())
            delta.parts << tr("export count %1 -> %2").arg(oldExe.exports.size()).arg(newExe.exports.size());
        if (oldExe.relocationCount != newExe.relocationCount || oldExe.relocationBlockCount != newExe.relocationBlockCount || oldExe.relocationTypeCounts != newExe.relocationTypeCounts || oldExe.relocationTablePresent != newExe.relocationTablePresent) {
            QString reloc = tr("relocation metadata %1 entries/%2 blocks -> %3 entries/%4 blocks")
                                .arg(oldExe.relocationCount)
                                .arg(oldExe.relocationBlockCount)
                                .arg(newExe.relocationCount)
                                .arg(newExe.relocationBlockCount);
            delta.parts << reloc;
            delta.relocationParts << reloc;
        }
    } else if (oldExe.valid != newExe.valid) {
        const QString msg = tr("executable validity changed (old: %1, new: %2)")
                                .arg(oldExe.valid ? tr("valid") : tr("%1/%2").arg(oldExe.parseStatus, tr("not valid")),
                                     newExe.valid ? tr("valid") : tr("%1/%2").arg(newExe.parseStatus, tr("not valid")));
        delta.parts << msg;
    }
    return delta;
}

QString decodedHashOf(const FirmwareNode *node, const CancellationToken &token)
{
    if (!node || !node->decodedSource)
        return {};
    return sha256HexRange(*node->decodedSource, 0, node->decodedSource->size(), token, {}, true);
}

bool isPaddingOnlyFileChange(const FirmwareNode *oldFile, const FirmwareNode *newFile, const CancellationToken &token)
{
    if (!oldFile || !newFile || !oldFile->source || !newFile->source)
        return false;
    if (oldFile->size != newFile->size || oldFile->headerSize != newFile->headerSize || oldFile->headerSize < 24)
        return false;
    if (!oldFile->source->inRange(oldFile->sourceOffset, oldFile->size) || !newFile->source->inRange(newFile->sourceOffset, newFile->size))
        return false;
    const auto oldBytes = oldFile->source->read(oldFile->sourceOffset, oldFile->size);
    const auto newBytes = newFile->source->read(newFile->sourceOffset, newFile->size);
    if (oldBytes.size() != newBytes.size())
        return false;
    // Compare header except the two FFS checksum bytes (offset 16 header checksum, offset 17 data
    // checksum) which legitimately change when padding bytes change; state/attributes/size remain.
    for (uint64_t i = 0; i < oldFile->headerSize; ++i) {
        if (i == 16 || i == 17)
            continue;
        if (oldBytes[static_cast<size_t>(i)] != newBytes[static_cast<size_t>(i)])
            return false;
    }
    auto directSections = [](const FirmwareNode *file) {
        std::vector<const FirmwareNode *> out;
        for (const auto &c : file->children) {
            if (c->type == NodeType::Section || c->type == NodeType::CompressedSection || c->type == NodeType::GuidDefinedSection)
                out.push_back(c.get());
        }
        return out;
    };
    const auto oldSecs = directSections(oldFile);
    const auto newSecs = directSections(newFile);
    if (oldSecs.empty() || oldSecs.size() != newSecs.size())
        return false;
    std::vector<std::pair<uint64_t, uint64_t>> covered;
    covered.emplace_back(0, oldFile->headerSize);
    for (size_t i = 0; i < oldSecs.size(); ++i) {
        token.throwIfCancelled();
        const FirmwareNode *os = oldSecs[i];
        const FirmwareNode *ns = newSecs[i];
        if (os->type != ns->type || os->sectionType != ns->sectionType || os->headerSize != ns->headerSize || os->size != ns->size)
            return false;
        if (os->guid.has_value() != ns->guid.has_value() || (os->guid && ns->guid && os->guid->toString() != ns->guid->toString()))
            return false;
        const uint64_t oldRel = os->sourceOffset >= oldFile->sourceOffset ? os->sourceOffset - oldFile->sourceOffset : kInvalidOffset;
        const uint64_t newRel = ns->sourceOffset >= newFile->sourceOffset ? ns->sourceOffset - newFile->sourceOffset : kInvalidOffset;
        uint64_t relEnd = 0;
        if (oldRel == kInvalidOffset || oldRel != newRel || !checkedAdd(oldRel, os->size, relEnd) || relEnd > oldFile->size)
            return false;
        const uint64_t secRel = os->sourceOffset - oldFile->sourceOffset;
        for (uint64_t j = 0; j < os->size; ++j) {
            if (oldBytes[static_cast<size_t>(secRel + j)] != newBytes[static_cast<size_t>(secRel + j)])
                return false;
        }
        covered.emplace_back(secRel, secRel + os->size);
    }
    auto inCovered = [&](uint64_t off) {
        for (const auto &r : covered) {
            if (off >= r.first && off < r.second)
                return true;
        }
        return false;
    };
    bool gapChanged = false;
    for (uint64_t i = 0; i < oldFile->size; ++i) {
        if (inCovered(i))
            continue;
        if (oldBytes[static_cast<size_t>(i)] != newBytes[static_cast<size_t>(i)])
            gapChanged = true;
    }
    return gapChanged;
}

} // namespace

StructuralCompareResult compareStructures(const FirmwareImage &oldImage, const FirmwareImage &newImage,
                                          const CancellationToken &token)
{
    StructuralCompareResult result;
    if (!oldImage.root || !newImage.root) {
        result.error = tr("Both images must be parsed before a structural comparison.");
        return result;
    }
    result.ok = true;
    EntrySink sink{result};

    std::vector<FirmwareNode *> oldFvs, newFvs;
    collectNodesByType(oldImage.root.get(), NodeType::FirmwareVolume, oldFvs);
    collectNodesByType(newImage.root.get(), NodeType::FirmwareVolume, newFvs);
    if (oldFvs.empty() || newFvs.empty()) {
        result.warnings.append(tr("At least one image contains no parsed firmware volumes; no structural module comparison was possible. Use raw binary comparison for arbitrary data."));
    }

    auto fvKey = [](const FirmwareNode *n) {
        return n->guid ? QString::fromStdString(n->guid->toString()) : QStringLiteral("<no-guid>");
    };
    // Pair FVs by file-system GUID; exact content hashes match duplicate-GUID instances first,
    // only when either side has duplicate keys. With unique keys, pairing is already unambiguous
    // and hashing whole multi-hundred-MiB volumes would be wasted I/O.
    auto keysHaveDuplicates = [](const std::vector<FirmwareNode *> &a, const std::vector<FirmwareNode *> &b,
                                 const std::function<QString(const FirmwareNode *)> &keyFn) {
        std::map<QString, int> counts;
        for (FirmwareNode *n : a) {
            if (++counts[keyFn(n)] > 1)
                return true;
        }
        for (FirmwareNode *n : b) {
            if (++counts[keyFn(n)] > 1)
                return true;
        }
        return false;
    };
    std::vector<QString> oldFvHashes, newFvHashes;
    if (keysHaveDuplicates(oldFvs, newFvs, fvKey)) {
        oldFvHashes.reserve(oldFvs.size());
        newFvHashes.reserve(newFvs.size());
        for (FirmwareNode *fv : oldFvs)
            oldFvHashes.push_back(nodeHash(fv, token));
        for (FirmwareNode *fv : newFvs)
            newFvHashes.push_back(nodeHash(fv, token));
    }
    PairResult fvs = pairByKeyAndContent(oldFvs, newFvs, fvKey, oldFvHashes, newFvHashes);

    struct LeftFile {
        FirmwareNode *node;
        FirmwareNode *fv;
        QString hash;
    };
    std::vector<LeftFile> oldFileLeft, newFileLeft;

    auto emitUnmatchedFv = [&](FirmwareNode *fv, bool added) {
        StructuralDiffEntry fe = baseEntry(added ? StructuralChangeKind::Added : StructuralChangeKind::Removed, fv, added ? nullptr : fv, added ? fv : nullptr);
        fe.key = fvKey(fv);
        fe.details = added ? tr("Firmware volume is present only in image B.") : tr("Firmware volume is present only in image A.");
        if (integrityUncertain(fv))
            fe.confidence = QStringLiteral("uncertain");
        sink.add(std::move(fe));
        for (FirmwareNode *file : directChildrenOfType(fv, NodeType::File)) {
            StructuralDiffEntry f = baseEntry(added ? StructuralChangeKind::Added : StructuralChangeKind::Removed, file,
                                              added ? nullptr : file, added ? file : nullptr);
            f.key = fileKey(file);
            f.details = added ? tr("File is inside a firmware volume added in image B.")
                              : tr("File is inside a firmware volume removed from image B.");
            if (integrityUncertain(file))
                f.confidence = QStringLiteral("uncertain");
            if (!sink.add(std::move(f)))
                return;
        }
    };

    for (FirmwareNode *fv : fvs.oldLeft)
        emitUnmatchedFv(fv, false);
    for (FirmwareNode *fv : fvs.newLeft)
        emitUnmatchedFv(fv, true);

    for (auto &[oldFv, newFv] : fvs.pairs) {
        token.throwIfCancelled();
        ++result.firmwareVolumesCompared;
        StructuralDiffEntry moved = baseEntry(StructuralChangeKind::Moved, oldFv, oldFv, newFv);
        moved.key = fvKey(oldFv);
        const QString meta = describeMetadataDifference(oldFv, newFv);
        if (!meta.isEmpty()) {
            StructuralDiffEntry e = baseEntry(StructuralChangeKind::MetadataChanged, oldFv, oldFv, newFv);
            e.key = fvKey(oldFv);
            e.details = tr("Firmware volume metadata changed: %1.").arg(meta);
            if (oldFv->physicalOffset != newFv->physicalOffset)
                e.details += tr(" Physical offset changed from 0x%1 to 0x%2.").arg(oldFv->physicalOffset, 0, 16).arg(newFv->physicalOffset, 0, 16);
            if (integrityUncertain(oldFv) || integrityUncertain(newFv))
                e.confidence = QStringLiteral("uncertain");
            sink.add(std::move(e));
        } else if (oldFv->physicalOffset != newFv->physicalOffset) {
            moved.details = tr("Firmware volume with the same file-system GUID is at a different physical offset (0x%1 -> 0x%2).").arg(oldFv->physicalOffset, 0, 16).arg(newFv->physicalOffset, 0, 16);
            moved.confidence = QStringLiteral("confirmed");
            sink.add(std::move(moved));
        }

        const std::vector<FirmwareNode *> oldFiles = directChildrenOfType(oldFv, NodeType::File);
        const std::vector<FirmwareNode *> newFiles = directChildrenOfType(newFv, NodeType::File);
        std::vector<QString> oldHashes, newHashes;
        oldHashes.reserve(oldFiles.size());
        newHashes.reserve(newFiles.size());
        for (FirmwareNode *f : oldFiles)
            oldHashes.push_back(nodeHash(f, token));
        for (FirmwareNode *f : newFiles)
            newHashes.push_back(nodeHash(f, token));
        PairResult files = pairByKeyAndContent(oldFiles, newFiles, fileKey, oldHashes, newHashes);

        auto hashOfOld = [&](FirmwareNode *n) -> QString {
            for (size_t k = 0; k < oldFiles.size(); ++k)
                if (oldFiles[k] == n)
                    return oldHashes[k];
            return {};
        };
        auto hashOfNew = [&](FirmwareNode *n) -> QString {
            for (size_t k = 0; k < newFiles.size(); ++k)
                if (newFiles[k] == n)
                    return newHashes[k];
            return {};
        };

        for (auto &[oldFile, newFile] : files.pairs) {
            token.throwIfCancelled();
            ++result.filesCompared;
            const QString oldHash = hashOfOld(oldFile);
            const QString newHash = hashOfNew(newFile);
            const QString meta = describeMetadataDifference(oldFile, newFile);
            if (oldHash == newHash) {
                if (!meta.isEmpty()) {
                    StructuralDiffEntry e = baseEntry(StructuralChangeKind::MetadataChanged, oldFile, oldFile, newFile);
                    e.key = fileKey(oldFile);
                    e.oldHash = oldHash;
                    e.newHash = newHash;
                    e.details = tr("File content is identical, but metadata changed: %1.").arg(meta);
                    if (integrityUncertain(oldFile) || integrityUncertain(newFile))
                        e.confidence = QStringLiteral("uncertain");
                    sink.add(std::move(e));
                } else {
                    ++result.unchangedCount;
                }
                continue;
            }
            StructuralDiffEntry e = baseEntry(StructuralChangeKind::ContentChanged, oldFile, oldFile, newFile);
            e.key = fileKey(oldFile);
            e.oldHash = oldHash;
            e.newHash = newHash;
            e.details = tr("File content hash changed (SHA-256 old %1..., new %2...).")
                            .arg(oldHash.left(12), newHash.left(12));
            if (integrityUncertain(oldFile) || integrityUncertain(newFile))
                e.confidence = QStringLiteral("uncertain");
            if (isPaddingOnlyFileChange(oldFile, newFile, token)) {
                e.category = QStringLiteral("padding");
                e.paddingOnly = true;
                e.details += tr(" Padding-only change: bytes differ only in alignment/padding gaps outside the validated file header and parsed section ranges; section bytes are identical.");
                sink.add(std::move(e));
                continue;
            }
            // Section-level refinement for changed files, including recursive nested/decoded sections.
            std::function<QString(FirmwareNode *, FirmwareNode *, int, const QString &)> compareSectionRecursive;
            compareSectionRecursive = [&](FirmwareNode *os, FirmwareNode *ns, int secDepth, const QString &containerDesc) -> QString {
                token.throwIfCancelled();
                const QString oh = nodePayloadHash(os, token);
                const QString nh = nodePayloadHash(ns, token);
                if (oh == nh)
                    return {};
                const bool oldCompressed = os->type == NodeType::CompressedSection || os->type == NodeType::GuidDefinedSection;
                const bool newCompressed = ns->type == NodeType::CompressedSection || ns->type == NodeType::GuidDefinedSection;
                StructuralDiffEntry se = baseEntry(StructuralChangeKind::ContentChanged, os, os, ns);
                se.key = sectionKey(os);
                se.oldHash = oh;
                se.newHash = nh;
                se.depth = secDepth;
                se.details = tr("Inside %1: section '%2' payload changed (%3 -> %4 bytes).")
                                 .arg(containerDesc, displayName(os))
                                 .arg(os->payloadSize())
                                 .arg(ns->payloadSize());
                QString summary;
                if (oldCompressed && newCompressed && os->decodedSource && ns->decodedSource) {
                    const QString od = decodedHashOf(os, token);
                    const QString nd = decodedHashOf(ns, token);
                    if (!od.isEmpty() && od == nd) {
                        se.category = QStringLiteral("compression");
                        se.compressionOnly = true;
                        se.details = tr("Inside %1: compressed section '%2' raw bytes differ, but decoded content is byte-identical (SHA-256 %3...). This is a compression/container change, not a decoded content change.")
                                         .arg(containerDesc, displayName(os), od.left(12));
                        if (integrityUncertain(os) || integrityUncertain(ns))
                            se.confidence = QStringLiteral("uncertain");
                        summary = tr("%1 (compression-only)").arg(displayName(os));
                        sink.add(std::move(se));
                        return summary;
                    }
                    se.category = QStringLiteral("compression");
                    se.details += tr(" Decoded content also differs (decoded SHA-256 old %1..., new %2...).")
                                      .arg(od.left(12), nd.left(12));
                } else if (os->sectionType == 0x10 || os->sectionType == 0x12) {
                    const ExecutableDelta delta = describeExecutableChange(os, ns);
                    if (delta.metadataChanged()) {
                        se.category = delta.relocationChanged() ? QStringLiteral("relocation")
                                                                : (delta.solelyRelocationMetadata() ? QStringLiteral("relocation") : QStringLiteral("executable"));
                        se.relocationMetadataChanged = delta.relocationChanged();
                        se.details += tr(" Executable metadata changed: %1.").arg(delta.parts.join(QStringLiteral(", ")));
                        if (delta.relocationChanged())
                            se.details += tr(" Relocation metadata changed and raw bytes differ; relocation-only equivalence is not claimed.");
                    } else {
                        se.details += tr(" Executable payload changed; format, architecture, entry point and inspected metadata are unchanged.");
                    }
                }
                if (integrityUncertain(os) || integrityUncertain(ns))
                    se.confidence = QStringLiteral("uncertain");
                summary = tr("%1 (%2)").arg(displayName(os), se.category);
                sink.add(std::move(se));

                // Recurse into nested section children (decoded children for compressed sections,
                // direct children for containers such as uncompressed compression sections).
                auto childSections = [](FirmwareNode *parent) {
                    std::vector<FirmwareNode *> v;
                    for (auto &c : parent->children) {
                        if (c->type == NodeType::Section || c->type == NodeType::CompressedSection || c->type == NodeType::GuidDefinedSection)
                            v.push_back(c.get());
                    }
                    return v;
                };
                const auto oc = childSections(os);
                const auto nc = childSections(ns);
                if (!oc.empty() || !nc.empty()) {
                    std::vector<QString> och, nch;
                    if (keysHaveDuplicates(oc, nc, sectionKey)) {
                        for (FirmwareNode *c : oc)
                            och.push_back(nodePayloadHash(c, token));
                        for (FirmwareNode *c : nc)
                            nch.push_back(nodePayloadHash(c, token));
                    }
                    PairResult children = pairByKeyAndContent(oc, nc, sectionKey, och, nch);
                    const QString childContainer = tr("section '%1' in %2").arg(displayName(os), containerDesc);
                    for (auto &[ocs, ncs] : children.pairs)
                        compareSectionRecursive(ocs, ncs, secDepth + 1, childContainer);
                    for (FirmwareNode *ocs : children.oldLeft) {
                        StructuralDiffEntry ce = baseEntry(StructuralChangeKind::Removed, ocs, ocs, nullptr);
                        ce.key = sectionKey(ocs);
                        ce.depth = secDepth + 1;
                        ce.details = tr("Inside %1: nested section '%2' was removed.").arg(childContainer, displayName(ocs));
                        if (integrityUncertain(ocs))
                            ce.confidence = QStringLiteral("uncertain");
                        sink.add(std::move(ce));
                    }
                    for (FirmwareNode *ncs : children.newLeft) {
                        StructuralDiffEntry ce = baseEntry(StructuralChangeKind::Added, ncs, nullptr, ncs);
                        ce.key = sectionKey(ncs);
                        ce.depth = secDepth + 1;
                        ce.details = tr("Inside %1: nested section '%2' was added.").arg(childContainer, displayName(ncs));
                        if (integrityUncertain(ncs))
                            ce.confidence = QStringLiteral("uncertain");
                        sink.add(std::move(ce));
                    }
                }
                return summary;
            };
            const std::vector<FirmwareNode *> oldSections = [&]() {
                std::vector<FirmwareNode *> v;
                for (auto &c : oldFile->children) {
                    if (c->type == NodeType::Section || c->type == NodeType::CompressedSection || c->type == NodeType::GuidDefinedSection)
                        v.push_back(c.get());
                }
                return v;
            }();
            const std::vector<FirmwareNode *> newSections = [&]() {
                std::vector<FirmwareNode *> v;
                for (auto &c : newFile->children) {
                    if (c->type == NodeType::Section || c->type == NodeType::CompressedSection || c->type == NodeType::GuidDefinedSection)
                        v.push_back(c.get());
                }
                return v;
            }();
            std::vector<QString> oldSecHashes, newSecHashes;
            if (keysHaveDuplicates(oldSections, newSections, sectionKey)) {
                for (FirmwareNode *s : oldSections)
                    oldSecHashes.push_back(nodePayloadHash(s, token));
                for (FirmwareNode *s : newSections)
                    newSecHashes.push_back(nodePayloadHash(s, token));
            }
            PairResult sections = pairByKeyAndContent(oldSections, newSections, sectionKey, oldSecHashes, newSecHashes);
            QStringList changedDetails;
            for (auto &[os, ns] : sections.pairs) {
                const QString summary = compareSectionRecursive(os, ns, 1, tr("file %1").arg(displayName(oldFile)));
                if (!summary.isEmpty())
                    changedDetails << summary;
            }
            for (FirmwareNode *os : sections.oldLeft) {
                StructuralDiffEntry se = baseEntry(StructuralChangeKind::Removed, os, os, nullptr);
                se.key = sectionKey(os);
                se.depth = 1;
                se.details = tr("Inside changed file %1: section '%2' was removed.").arg(displayName(oldFile), displayName(os));
                if (integrityUncertain(os))
                    se.confidence = QStringLiteral("uncertain");
                sink.add(std::move(se));
                changedDetails << tr("%1 removed").arg(displayName(os));
            }
            for (FirmwareNode *ns : sections.newLeft) {
                StructuralDiffEntry se = baseEntry(StructuralChangeKind::Added, ns, nullptr, ns);
                se.key = sectionKey(ns);
                se.depth = 1;
                se.details = tr("Inside changed file %1: section '%2' was added.").arg(displayName(newFile), displayName(ns));
                if (integrityUncertain(ns))
                    se.confidence = QStringLiteral("uncertain");
                sink.add(std::move(se));
                changedDetails << tr("%1 added").arg(displayName(ns));
            }
            if (!changedDetails.isEmpty()) {
                e.details += tr(" Changed sections: %1.").arg(changedDetails.join(QStringLiteral(", ")));
            } else {
                e.category = QStringLiteral("layout");
                e.details += tr(" No direct section payload difference explains the change (file header, padding or layout bytes differ).");
            }
            sink.add(std::move(e));
        }
        for (FirmwareNode *f : files.oldLeft)
            oldFileLeft.push_back({f, oldFv, hashOfOld(f)});
        for (FirmwareNode *f : files.newLeft)
            newFileLeft.push_back({f, newFv, hashOfNew(f)});
    }

    // Leftover files: pair identical content across firmware volumes/identities as moves.
    std::vector<bool> newUsed(newFileLeft.size(), false);
    for (auto &oldLeft : oldFileLeft) {
        token.throwIfCancelled();
        for (size_t ni = 0; ni < newFileLeft.size(); ++ni) {
            if (newUsed[ni] || newFileLeft[ni].hash != oldLeft.hash)
                continue;
            newUsed[ni] = true;
            StructuralDiffEntry e = baseEntry(StructuralChangeKind::Moved, oldLeft.node, oldLeft.node, newFileLeft[ni].node);
            e.key = fileKey(oldLeft.node) + QStringLiteral(" -> ") + fileKey(newFileLeft[ni].node);
            e.oldHash = oldLeft.hash;
            e.newHash = newFileLeft[ni].hash;
            e.details = tr("Content is byte-identical (SHA-256 %1...) but the file identity or containing volume changed: %2 at %3 -> %4 at %5.")
                            .arg(oldLeft.hash.left(12), fileKey(oldLeft.node), formatOffset(oldLeft.node->physicalOffset),
                                 fileKey(newFileLeft[ni].node), formatOffset(newFileLeft[ni].node->physicalOffset));
            e.oldOffset = oldLeft.node->physicalOffset;
            e.newOffset = newFileLeft[ni].node->physicalOffset;
            e.confidence = QStringLiteral("probable");
            sink.add(std::move(e));
        }
    }
    // Recompute which leftovers were consumed by move pairing (same deterministic pairing as above).
    {
        std::vector<bool> oldMoved(oldFileLeft.size(), false);
        std::vector<bool> newMoved(newFileLeft.size(), false);
        for (size_t oi = 0; oi < oldFileLeft.size(); ++oi) {
            for (size_t ni = 0; ni < newFileLeft.size(); ++ni) {
                if (!newMoved[ni] && newFileLeft[ni].hash == oldFileLeft[oi].hash) {
                    oldMoved[oi] = true;
                    newMoved[ni] = true;
                    break;
                }
            }
        }
        for (size_t oi = 0; oi < oldFileLeft.size(); ++oi) {
            if (oldMoved[oi])
                continue;
            StructuralDiffEntry e = baseEntry(StructuralChangeKind::Removed, oldFileLeft[oi].node, oldFileLeft[oi].node, nullptr);
            e.key = fileKey(oldFileLeft[oi].node);
            e.oldHash = oldFileLeft[oi].hash;
            e.details = tr("File is present only in image A (inside firmware volume %1).").arg(fvKey(oldFileLeft[oi].fv));
            if (integrityUncertain(oldFileLeft[oi].node))
                e.confidence = QStringLiteral("uncertain");
            sink.add(std::move(e));
        }
        for (size_t ni = 0; ni < newFileLeft.size(); ++ni) {
            if (newMoved[ni])
                continue;
            StructuralDiffEntry e = baseEntry(StructuralChangeKind::Added, newFileLeft[ni].node, nullptr, newFileLeft[ni].node);
            e.key = fileKey(newFileLeft[ni].node);
            e.newHash = newFileLeft[ni].hash;
            e.details = tr("File is present only in image B (inside firmware volume %1).").arg(fvKey(newFileLeft[ni].fv));
            if (integrityUncertain(newFileLeft[ni].node))
                e.confidence = QStringLiteral("uncertain");
            sink.add(std::move(e));
        }
    }
    if (result.truncated)
        result.warnings.append(tr("Structural difference list reached the %1-entry cap; summary counts include entries that were not stored.").arg(EntrySink::kCap));
    return result;
}

StringDiff compareExtractedStrings(const StringScanResult &oldStrings, const StringScanResult &newStrings)
{
    StringDiff diff;
    QSet<QString> oldSet;
    QSet<QString> newSet;
    oldSet.reserve(static_cast<qsizetype>(std::min<size_t>(oldStrings.strings.size(), 200000)));
    newSet.reserve(static_cast<qsizetype>(std::min<size_t>(newStrings.strings.size(), 200000)));
    constexpr size_t kMaxStringsConsidered = 200000;
    for (size_t i = 0; i < oldStrings.strings.size() && i < kMaxStringsConsidered; ++i) {
        if (!oldStrings.strings[i].text.isEmpty())
            oldSet.insert(oldStrings.strings[i].text);
    }
    for (size_t i = 0; i < newStrings.strings.size() && i < kMaxStringsConsidered; ++i) {
        if (!newStrings.strings[i].text.isEmpty())
            newSet.insert(newStrings.strings[i].text);
    }
    if (oldStrings.strings.size() > kMaxStringsConsidered || newStrings.strings.size() > kMaxStringsConsidered)
        diff.truncated = true;
    const QSet<QString> common = oldSet & newSet;
    const QSet<QString> onlyOld = oldSet - newSet;
    const QSet<QString> onlyNew = newSet - oldSet;
    diff.uniqueA = static_cast<uint64_t>(oldSet.size());
    diff.uniqueB = static_cast<uint64_t>(newSet.size());
    diff.commonUnique = static_cast<uint64_t>(common.size());
    diff.onlyA = static_cast<uint64_t>(onlyOld.size());
    diff.onlyB = static_cast<uint64_t>(onlyNew.size());
    constexpr size_t kMaxSamples = 200;
    QSet<QString> seen;
    for (size_t i = 0; i < oldStrings.strings.size() && i < kMaxStringsConsidered && diff.onlyASamples.size() < kMaxSamples; ++i) {
        const QString &text = oldStrings.strings[i].text;
        if (!text.isEmpty() && onlyOld.contains(text) && !seen.contains(text)) {
            seen.insert(text);
            diff.onlyASamples.push_back(text);
        }
    }
    if (diff.onlyA > diff.onlyASamples.size())
        diff.truncated = true;
    seen.clear();
    for (size_t i = 0; i < newStrings.strings.size() && i < kMaxStringsConsidered && diff.onlyBSamples.size() < kMaxSamples; ++i) {
        const QString &text = newStrings.strings[i].text;
        if (!text.isEmpty() && onlyNew.contains(text) && !seen.contains(text)) {
            seen.insert(text);
            diff.onlyBSamples.push_back(text);
        }
    }
    if (diff.onlyB > diff.onlyBSamples.size())
        diff.truncated = true;
    return diff;
}

RevisionComparisonResult compareRevisions(const RevisionComparisonInput &input, const CancellationToken &token)
{
    RevisionComparisonResult result;
    if (!input.oldImage || !input.newImage) {
        result.error = tr("Both parsed firmware images are required for revision comparison.");
        return result;
    }
    token.throwIfCancelled();
    result.structural = compareStructures(*input.oldImage, *input.newImage, token);
    if (!result.structural.ok) {
        result.error = result.structural.error;
        return result;
    }
    result.warnings = result.structural.warnings;
    for (const StructuralDiffEntry &e : result.structural.entries) {
        if (e.category == QStringLiteral("executable"))
            ++result.executableChanges;
        else if (e.category == QStringLiteral("relocation") || e.relocationMetadataChanged)
            ++result.relocationChanges;
        else if (e.category == QStringLiteral("metadata"))
            ++result.metadataChanges;
        if (e.paddingOnly)
            ++result.paddingOnlyChanges;
        if (e.compressionOnly)
            ++result.compressionOnlyChanges;
    }
    if (input.oldStrings && input.newStrings) {
        result.stringsCompared = true;
        result.strings = compareExtractedStrings(*input.oldStrings, *input.newStrings);
        if (result.strings.truncated)
            result.warnings.append(tr("String-set comparison was bounded or sample lists were capped; counts refer to unique extracted strings within the scan limits."));
    } else if (input.oldStrings || input.newStrings) {
        result.warnings.append(tr("String comparison requires extracted string results for both images; it was skipped."));
    }
    if (input.oldGhidra && input.newGhidra) {
        if (input.oldGhidra->ok && input.newGhidra->ok) {
            result.functionsCompared = true;
            result.functions = compareGhidraAnalyses(*input.oldGhidra, *input.newGhidra);
            for (const QString &w : result.functions.warnings)
                result.warnings.append(w);
        } else {
            result.warnings.append(tr("Imported function comparison requires successful Ghidra analyses for both images; it was skipped."));
        }
    } else if (input.oldGhidra || input.newGhidra) {
        result.warnings.append(tr("Imported function comparison requires Ghidra analyses for both images; it was skipped."));
    }

    QStringList summary;
    const QString a = input.oldLabel.isEmpty() ? tr("image A") : input.oldLabel;
    const QString b = input.newLabel.isEmpty() ? tr("image B") : input.newLabel;
    summary << tr("Observed between %1 and %2: %3 added, %4 removed, %5 content-modified, %6 metadata-modified, %7 moved/relocated structural entries.")
                   .arg(a, b)
                   .arg(result.structural.added)
                   .arg(result.structural.removed)
                   .arg(result.structural.contentChanged)
                   .arg(result.structural.metadataChanged)
                   .arg(result.structural.moved);
    summary << tr("Executable-category changes: %1; relocation-metadata changes: %2; padding-only: %3; compression-only: %4.")
                   .arg(result.executableChanges)
                   .arg(result.relocationChanges)
                   .arg(result.paddingOnlyChanges)
                   .arg(result.compressionOnlyChanges);
    if (result.stringsCompared)
        summary << tr("Unique extracted strings: %1 in A, %2 in B, %3 common, %4 only in A, %5 only in B. String comparison is set membership over heuristic extraction, not proof of behavior.")
                       .arg(result.strings.uniqueA)
                       .arg(result.strings.uniqueB)
                       .arg(result.strings.commonUnique)
                       .arg(result.strings.onlyA)
                       .arg(result.strings.onlyB);
    else
        summary << tr("Extracted string set comparison was not performed.");
    if (result.functionsCompared)
        summary << tr("Imported function comparison: %1 symbol-identity, %2 normalized-sequence, %3 approximate, %4 ambiguous, %5 only in A, %6 only in B. Only symbol identity is a confirmed name match; approximate/ambiguous pairings are heuristic.")
                       .arg(result.functions.symbolMatches)
                       .arg(result.functions.normalizedMatches)
                       .arg(result.functions.structuralMatches)
                       .arg(result.functions.ambiguousMatches)
                       .arg(result.functions.onlyOld)
                       .arg(result.functions.onlyNew);
    else
        summary << tr("Imported function comparison was not performed (requires completed Ghidra analysis for both revisions).");
    summary << tr("Identical region hashes alone are not claimed as semantic equivalence; relocation-only equivalence and decompiled-code equivalence are not inferred.");
    result.evidenceSummary = summary.join(QLatin1Char(' '));
    result.ok = true;
    return result;
}

} // namespace fs
