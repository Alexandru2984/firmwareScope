#include "app/Models.h"

#include "core/Guid.h"
#include "core/Hash.h"

#include <QFileInfo>

#include <algorithm>
#include <functional>

namespace fs {
namespace {

QString bytesText(uint64_t size)
{
    if (size < 1024)
        return QStringLiteral("%1 B").arg(size);
    if (size < 1024ull * 1024)
        return QStringLiteral("%1 KiB").arg(QString::number(size / 1024.0, 'f', 1));
    if (size < 1024ull * 1024 * 1024)
        return QStringLiteral("%1 MiB").arg(QString::number(size / (1024.0 * 1024.0), 'f', 2));
    return QStringLiteral("%1 GiB").arg(QString::number(size / (1024.0 * 1024.0 * 1024.0), 'f', 2));
}

} // namespace

RecordListModel::RecordListModel(const QStringList &roles, QObject *parent)
    : QAbstractListModel(parent), roleNamesList_(roles)
{
    for (int i = 0; i < roles.size(); ++i) {
        roleKeys_.append(roles[i].toUtf8());
        roles_.insert(Qt::UserRole + 1 + i, roles[i].toUtf8());
    }
}

int RecordListModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : records_.size();
}

QVariant RecordListModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= records_.size())
        return {};
    const int i = role - (Qt::UserRole + 1);
    if (i < 0 || i >= roleNamesList_.size())
        return {};
    return records_[index.row()].value(roleNamesList_[i]);
}

QHash<int, QByteArray> RecordListModel::roleNames() const
{
    return roles_;
}

void RecordListModel::setRecords(const QList<QVariantMap> &records)
{
    beginResetModel();
    records_ = records;
    endResetModel();
    emit countChanged();
}

void RecordListModel::appendRecord(const QVariantMap &record)
{
    const int row = records_.size();
    beginInsertRows(QModelIndex(), row, row);
    records_.append(record);
    endInsertRows();
    emit countChanged();
}

void RecordListModel::updateRecord(int row, const QVariantMap &changes)
{
    if (row < 0 || row >= records_.size())
        return;
    for (auto it = changes.constBegin(); it != changes.constEnd(); ++it)
        records_[row].insert(it.key(), it.value());
    emit dataChanged(index(row, 0), index(row, 0));
}

void RecordListModel::clear()
{
    if (records_.isEmpty())
        return;
    beginResetModel();
    records_.clear();
    endResetModel();
    emit countChanged();
}

QVariantMap RecordListModel::recordAt(int row) const
{
    return (row >= 0 && row < records_.size()) ? records_[row] : QVariantMap{};
}

SearchFilterProxy::SearchFilterProxy(QObject *parent)
    : QSortFilterProxyModel(parent)
{
    setDynamicSortFilter(true);
    connect(this, &QAbstractItemModel::rowsInserted, this, &SearchFilterProxy::countChanged);
    connect(this, &QAbstractItemModel::rowsRemoved, this, &SearchFilterProxy::countChanged);
    connect(this, &QAbstractItemModel::modelReset, this, &SearchFilterProxy::countChanged);
    connect(this, &QAbstractItemModel::layoutChanged, this, &SearchFilterProxy::countChanged);
}

void SearchFilterProxy::setSource(RecordListModel *source)
{
    source_ = source;
    setSourceModel(source);
    if (source) {
        connect(source, &QAbstractItemModel::rowsInserted, this, &SearchFilterProxy::countChanged);
        connect(source, &QAbstractItemModel::rowsRemoved, this, &SearchFilterProxy::countChanged);
        connect(source, &QAbstractItemModel::modelReset, this, &SearchFilterProxy::countChanged);
        connect(source, &QAbstractItemModel::dataChanged, this, [this]() { invalidateFilter(); });
    }
    invalidateFilter();
    emit countChanged();
}

void SearchFilterProxy::setFilterText(const QString &text)
{
    if (filterText_ == text)
        return;
    filterText_ = text;
    invalidateFilter();
    emit filterChanged();
    emit countChanged();
}

void SearchFilterProxy::setFilterKind(const QString &kind)
{
    if (filterKind_ == kind)
        return;
    filterKind_ = kind;
    invalidateFilter();
    emit filterChanged();
    emit countChanged();
}

bool SearchFilterProxy::filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const
{
    if (!source_)
        return false;
    const QModelIndex idx = source_->index(sourceRow, 0, sourceParent);
    if (!idx.isValid())
        return false;
    const QHash<int, QByteArray> names = source_->roleNames();
    if (!filterKind_.isEmpty()) {
        for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
            if (it.value() == "kind") {
                if (idx.data(it.key()).toString().compare(filterKind_, Qt::CaseInsensitive) != 0)
                    return false;
                break;
            }
        }
    }
    const QString needle = filterText_.trimmed();
    if (needle.isEmpty())
        return true;
    for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
        const QVariant v = idx.data(it.key());
        if (!v.isValid() || v.isNull())
            continue;
        const QString s = v.toString();
        if (s.contains(needle, Qt::CaseInsensitive))
            return true;
    }
    return false;
}

bool SearchFilterProxy::lessThan(const QModelIndex &left, const QModelIndex &right) const
{
    return left.row() < right.row();
}

// ---------------------------------------------------------------------------
// FirmwareTreeModel
// ---------------------------------------------------------------------------

FirmwareTreeModel::FirmwareTreeModel(std::shared_ptr<const FirmwareImage> image, QObject *parent)
    : QAbstractListModel(parent), image_(std::move(image))
{
    buildEntries();
    rebuildVisible();
}

void FirmwareTreeModel::buildEntries()
{
    entries_.clear();
    keyToId_.clear();
    visible_.clear();
    if (!image_ || !image_->root)
        return;
    addEntry(image_->root.get(), -1, 0, QString());
    currentNodeId_ = 0;
}

void FirmwareTreeModel::addEntry(FirmwareNode *node, int parentId, int depth, const QString &parentKey)
{
    const int id = static_cast<int>(entries_.size());
    Entry e;
    e.node = node;
    e.parentId = parentId;
    e.depth = depth;
    e.stableKey = firmwareNodeStableKey(node, parentKey);
    e.displayName = !node->name.isEmpty() ? node->name
                    : node->guid          ? nodeTypeLabel(node->type) + QStringLiteral(" ") + QString::fromStdString(node->guid->toString())
                                          : nodeTypeLabel(node->type);
    const bool container = node->type == NodeType::FirmwareVolume || node->type == NodeType::Capsule || node->type == NodeType::FmpImage;
    e.expanded = depth == 0 || (container && depth <= 3);
    entries_.push_back(std::move(e));
    keyToId_.insert(entries_[id].stableKey, id);
    if (parentId >= 0)
        entries_[parentId].childIds.append(id);
    for (auto &child : node->children)
        addEntry(child.get(), id, depth + 1, entries_[id].stableKey);
}

bool FirmwareTreeModel::filterActive() const
{
    return !filterText_.trimmed().isEmpty() || filterType_ != QStringLiteral("all") || filterProblems_;
}

bool FirmwareTreeModel::nodeMatchesFilter(const Entry &e) const
{
    const FirmwareNode *n = e.node;
    const bool problems = !n->supported || n->integrity == QStringLiteral("invalid") || n->integrity == QStringLiteral("unsupported") || !n->warnings.isEmpty();
    if (filterProblems_ && !problems)
        return false;
    const QString typeKey = QString::fromLatin1(nodeTypeKey(n->type));
    if (filterType_ == QStringLiteral("firmware-volume")) {
        if (n->type != NodeType::FirmwareVolume)
            return false;
    } else if (filterType_ == QStringLiteral("file")) {
        if (n->type != NodeType::File)
            return false;
    } else if (filterType_ == QStringLiteral("section")) {
        if (n->type != NodeType::Section && n->type != NodeType::CompressedSection && n->type != NodeType::GuidDefinedSection)
            return false;
    } else if (filterType_ == QStringLiteral("invalid")) {
        if (!problems)
            return false;
    } else if (filterType_ == QStringLiteral("bookmark")) {
        if (!bookmarked_.contains(e.stableKey))
            return false;
    } else if (filterType_ == QStringLiteral("acpi") || filterType_ == QStringLiteral("capsule")) {
        if (n->type != NodeType::Capsule && n->type != NodeType::FmpImage)
            return false;
    }
    const QString needle = filterText_.trimmed().toLower();
    if (needle.isEmpty())
        return true;
    const QString guid = n->guid ? QString::fromStdString(n->guid->toString()).toLower() : QString();
    const QString haystack = (e.displayName + QLatin1Char(' ') + nodeTypeLabel(n->type) + QLatin1Char(' ') + typeKey + QLatin1Char(' ') + guid + QLatin1Char(' ') + formatOffset(n->physicalOffset) + QLatin1Char(' ') + QString::number(n->physicalOffset) + QLatin1Char(' ') + QString::number(n->size) + QLatin1Char(' ') + n->attributesText + QLatin1Char(' ') + n->detail + QLatin1Char(' ') + n->integrity + QLatin1Char(' ') + n->moduleRole + QLatin1Char(' ') + n->moduleRoleEvidence).toLower();
    return haystack.contains(needle);
}

void FirmwareTreeModel::computeFilterMatches(int id, QVector<bool> &subtreeMatch, QVector<bool> &selfMatch) const
{
    bool self = nodeMatchesFilter(entries_[id]);
    selfMatch[id] = self;
    bool any = self;
    for (int child : entries_[id].childIds) {
        computeFilterMatches(child, subtreeMatch, selfMatch);
        any = any || subtreeMatch[child];
    }
    subtreeMatch[id] = any;
}

void FirmwareTreeModel::rebuildVisible()
{
    beginResetModel();
    visible_.clear();
    if (entries_.empty()) {
        endResetModel();
        emit countChanged();
        emit filterChanged();
        return;
    }
    const bool filtering = filterActive();
    if (filtering) {
        QVector<bool> subtree(static_cast<qsizetype>(entries_.size()), false);
        QVector<bool> self(static_cast<qsizetype>(entries_.size()), false);
        computeFilterMatches(0, subtree, self);
        filterSubtree_.clear();
        filterSelf_.clear();
        for (int i = 0; i < static_cast<int>(entries_.size()); ++i) {
            if (subtree[i])
                filterSubtree_.insert(i);
            if (self[i])
                filterSelf_.insert(i);
        }
        std::function<void(int)> append = [&](int id) {
            visible_.push_back(id);
            for (int child : entries_[id].childIds) {
                if (subtree[child])
                    append(child);
            }
        };
        if (subtree[0])
            append(0);
    } else {
        filterSubtree_.clear();
        filterSelf_.clear();
        std::function<void(int)> append = [&](int id) {
            visible_.push_back(id);
            if (!entries_[id].expanded)
                return;
            for (int child : entries_[id].childIds)
                append(child);
        };
        append(0);
    }
    endResetModel();
    emit countChanged();
    emit filterChanged();
}

int FirmwareTreeModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(visible_.size());
}

QVariant FirmwareTreeModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= static_cast<int>(visible_.size()))
        return {};
    const int id = visible_[static_cast<size_t>(index.row())];
    const Entry &e = entries_[static_cast<size_t>(id)];
    const FirmwareNode *n = e.node;
    switch (role) {
    case NodeIdRole: return id;
    case ParentIdRole: return e.parentId;
    case DepthRole: return e.depth;
    case HasChildrenRole: return !e.childIds.isEmpty();
    case ExpandedRole: return e.expanded;
    case TypeKeyRole: return QString::fromLatin1(nodeTypeKey(n->type));
    case TypeLabelRole: return nodeTypeLabel(n->type);
    case NameRole: return e.displayName;
    case GuidRole: return n->guid ? QString::fromStdString(n->guid->toString()) : QString();
    case OffsetHexRole: return formatOffset(n->physicalOffset);
    case LogicalOffsetHexRole: return formatOffset(n->logicalOffset);
    case SizeRole: return static_cast<double>(n->size);
    case SizeTextRole: return bytesText(n->size);
    case HeaderSizeRole: return static_cast<double>(n->headerSize);
    case IntegrityRole: return n->integrity;
    case SupportedRole: return n->supported;
    case DerivedRole: return n->derived;
    case ProvenanceRole: return n->provenance;
    case WarningsRole: return n->warnings.join(QStringLiteral("; "));
    case AttributesRole: return n->attributesText;
    case BookmarkRole: return bookmarked_.contains(e.stableKey);
    case NotedRole: return noted_.contains(e.stableKey);
    case StableKeyRole: return e.stableKey;
    case DetailRole: return n->detail;
    case ModuleRoleRole: return n->moduleRole;
    case ModuleRoleEvidenceRole: return n->moduleRoleEvidence;
    default: return {};
    }
}

QHash<int, QByteArray> FirmwareTreeModel::roleNames() const
{
    return {
        {NodeIdRole, "nodeId"},
        {ParentIdRole, "parentId"},
        {DepthRole, "depth"},
        {HasChildrenRole, "hasChildren"},
        {ExpandedRole, "expanded"},
        {TypeKeyRole, "typeKey"},
        {TypeLabelRole, "type"},
        {NameRole, "name"},
        {GuidRole, "guid"},
        {OffsetHexRole, "offsetHex"},
        {LogicalOffsetHexRole, "logicalOffsetHex"},
        {SizeRole, "size"},
        {SizeTextRole, "sizeText"},
        {HeaderSizeRole, "headerSize"},
        {IntegrityRole, "integrity"},
        {SupportedRole, "supported"},
        {DerivedRole, "derived"},
        {ProvenanceRole, "provenance"},
        {WarningsRole, "warnings"},
        {AttributesRole, "attributes"},
        {BookmarkRole, "bookmark"},
        {NotedRole, "noted"},
        {StableKeyRole, "stableKey"},
        {DetailRole, "detail"},
        {ModuleRoleRole, "moduleRole"},
        {ModuleRoleEvidenceRole, "moduleRoleEvidence"},
    };
}

int FirmwareTreeModel::nodeIdForRow(int row) const
{
    if (row < 0 || row >= static_cast<int>(visible_.size()))
        return -1;
    return visible_[static_cast<size_t>(row)];
}

int FirmwareTreeModel::currentVisibleRow() const
{
    for (size_t row = 0; row < visible_.size(); ++row) {
        if (visible_[row] == currentNodeId_)
            return static_cast<int>(row);
    }
    return -1;
}

int FirmwareTreeModel::nodeIdForStableKey(const QString &key) const
{
    return keyToId_.value(key, -1);
}

int FirmwareTreeModel::nodeIdForPointer(const FirmwareNode *node) const
{
    if (!node)
        return -1;
    for (size_t i = 0; i < entries_.size(); ++i) {
        if (entries_[i].node == node)
            return static_cast<int>(i);
    }
    return -1;
}

FirmwareNode *FirmwareTreeModel::node(int nodeId) const
{
    if (nodeId < 0 || nodeId >= static_cast<int>(entries_.size()))
        return nullptr;
    return entries_[static_cast<size_t>(nodeId)].node;
}

QString FirmwareTreeModel::stableKeyForNode(int nodeId) const
{
    if (nodeId < 0 || nodeId >= static_cast<int>(entries_.size()))
        return {};
    return entries_[static_cast<size_t>(nodeId)].stableKey;
}

QVariantMap FirmwareTreeModel::nodeInfo(int nodeId) const
{
    QVariantMap m;
    if (nodeId < 0 || nodeId >= static_cast<int>(entries_.size()))
        return m;
    const Entry &e = entries_[static_cast<size_t>(nodeId)];
    const FirmwareNode *n = e.node;
    m.insert(QStringLiteral("nodeId"), nodeId);
    m.insert(QStringLiteral("parentId"), e.parentId);
    m.insert(QStringLiteral("typeKey"), QString::fromLatin1(nodeTypeKey(n->type)));
    m.insert(QStringLiteral("type"), nodeTypeLabel(n->type));
    m.insert(QStringLiteral("name"), e.displayName);
    m.insert(QStringLiteral("guid"), n->guid ? QString::fromStdString(n->guid->toString()) : QString());
    m.insert(QStringLiteral("physicalOffset"), formatOffset(n->physicalOffset));
    m.insert(QStringLiteral("logicalOffset"), formatOffset(n->logicalOffset));
    m.insert(QStringLiteral("sourceOffset"), formatOffset(n->sourceOffset));
    m.insert(QStringLiteral("size"), static_cast<double>(n->size));
    m.insert(QStringLiteral("sizeText"), bytesText(n->size));
    m.insert(QStringLiteral("headerSize"), static_cast<double>(n->headerSize));
    m.insert(QStringLiteral("payloadSize"), static_cast<double>(n->payloadSize()));
    m.insert(QStringLiteral("sourceKind"), n->derived ? QStringLiteral("derived") : QStringLiteral("original"));
    m.insert(QStringLiteral("derived"), n->derived);
    m.insert(QStringLiteral("provenance"), n->provenance);
    m.insert(QStringLiteral("integrity"), n->integrity);
    m.insert(QStringLiteral("supported"), n->supported);
    m.insert(QStringLiteral("attributes"), n->attributesText);
    m.insert(QStringLiteral("warnings"), n->warnings);
    m.insert(QStringLiteral("detail"), n->detail);
    m.insert(QStringLiteral("moduleRole"), n->moduleRole);
    m.insert(QStringLiteral("moduleRoleEvidence"), n->moduleRoleEvidence);
    m.insert(QStringLiteral("stableKey"), e.stableKey);
    m.insert(QStringLiteral("hasDecoded"), n->decodedSource != nullptr);
    m.insert(QStringLiteral("decodedSize"), static_cast<double>(n->decodedSize));
    m.insert(QStringLiteral("fileType"), n->fileType);
    m.insert(QStringLiteral("sectionType"), n->sectionType);
    return m;
}

void FirmwareTreeModel::selectNode(int nodeId)
{
    if (nodeId < 0 || nodeId >= static_cast<int>(entries_.size()))
        return;
    if (currentNodeId_ == nodeId)
        return;
    currentNodeId_ = nodeId;
    emit currentNodeIdChanged();
}

void FirmwareTreeModel::toggleExpanded(int nodeId)
{
    if (nodeId < 0 || nodeId >= static_cast<int>(entries_.size()) || entries_[static_cast<size_t>(nodeId)].childIds.isEmpty())
        return;
    entries_[static_cast<size_t>(nodeId)].expanded = !entries_[static_cast<size_t>(nodeId)].expanded;
    rebuildVisible();
}

void FirmwareTreeModel::setExpanded(int nodeId, bool expanded)
{
    if (nodeId < 0 || nodeId >= static_cast<int>(entries_.size()))
        return;
    if (entries_[static_cast<size_t>(nodeId)].expanded == expanded)
        return;
    entries_[static_cast<size_t>(nodeId)].expanded = expanded;
    rebuildVisible();
}

void FirmwareTreeModel::expandAll(int maxNodes)
{
    const int cap = std::clamp(maxNodes, 1, 20000);
    int expanded = 0;
    for (Entry &e : entries_) {
        if (e.childIds.isEmpty())
            continue;
        if (expanded >= cap) {
            e.expanded = false;
            continue;
        }
        e.expanded = true;
        ++expanded;
    }
    rebuildVisible();
}

void FirmwareTreeModel::collapseAll()
{
    for (size_t i = 0; i < entries_.size(); ++i)
        entries_[i].expanded = (i == 0);
    rebuildVisible();
}

void FirmwareTreeModel::setFilter(const QString &text, const QString &typeFilter, bool onlyProblems)
{
    filterText_ = text;
    filterType_ = typeFilter.isEmpty() ? QStringLiteral("all") : typeFilter;
    filterProblems_ = onlyProblems;
    rebuildVisible();
}

void FirmwareTreeModel::clearFilter()
{
    setFilter(QString(), QStringLiteral("all"), false);
}

void FirmwareTreeModel::refreshMarks()
{
    if (!visible_.empty())
        emit dataChanged(index(0, 0), index(static_cast<int>(visible_.size()) - 1, 0), {BookmarkRole, NotedRole});
    if (filterType_ == QStringLiteral("bookmark"))
        rebuildVisible();
}

void FirmwareTreeModel::setMarks(const QSet<QString> &bookmarkedKeys, const QSet<QString> &notedKeys)
{
    bookmarked_ = bookmarkedKeys;
    noted_ = notedKeys;
    emit marksChanged();
    refreshMarks();
}

int FirmwareTreeModel::nodeIdForGuid(const QString &guid) const
{
    const QString needle = guid.trimmed().toLower();
    if (needle.isEmpty())
        return -1;
    for (int i = 0; i < static_cast<int>(entries_.size()); ++i) {
        const FirmwareNode *n = entries_[static_cast<size_t>(i)].node;
        if (n->guid && QString::fromStdString(n->guid->toString()).toLower() == needle)
            return i;
    }
    return -1;
}

void FirmwareTreeModel::revealNode(int nodeId)
{
    if (nodeId < 0 || nodeId >= static_cast<int>(entries_.size()))
        return;
    int cur = entries_[static_cast<size_t>(nodeId)].parentId;
    bool changed = false;
    while (cur >= 0) {
        if (!entries_[static_cast<size_t>(cur)].expanded) {
            entries_[static_cast<size_t>(cur)].expanded = true;
            changed = true;
        }
        cur = entries_[static_cast<size_t>(cur)].parentId;
    }
    if (changed)
        rebuildVisible();
    selectNode(nodeId);
}

void FirmwareTreeModel::selectStableKey(const QString &stableKey)
{
    const int id = nodeIdForStableKey(stableKey);
    if (id < 0)
        return;
    const QString oldFilterText = filterText_;
    const QString oldFilterType = filterType_;
    const bool oldProblems = filterProblems_;
    if (filterActive()) {
        filterText_.clear();
        filterType_ = QStringLiteral("all");
        filterProblems_ = false;
        rebuildVisible();
    }
    Q_UNUSED(oldFilterText);
    Q_UNUSED(oldFilterType);
    Q_UNUSED(oldProblems);
    revealNode(id);
}

QStringList FirmwareTreeModel::bookmarkedStableKeys() const
{
    QStringList keys = bookmarked_.values();
    keys.sort();
    return keys;
}

} // namespace fs
