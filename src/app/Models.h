#pragma once

#include "firmware/FirmwareParser.h"

#include <QAbstractListModel>
#include <QHash>
#include <QSet>
#include <QSortFilterProxyModel>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

#include <memory>
#include <vector>

namespace fs {

/// Generic read-only list model exposing an explicit, stable set of named roles.
class RecordListModel : public QAbstractListModel {
    Q_OBJECT
    Q_PROPERTY(int count READ count NOTIFY countChanged)
public:
    explicit RecordListModel(const QStringList &roles, QObject *parent = nullptr);
    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    void setRecords(const QList<QVariantMap> &records);
    void appendRecord(const QVariantMap &record);
    void updateRecord(int row, const QVariantMap &changes);
    void clear();
    [[nodiscard]] int count() const { return records_.size(); }
    [[nodiscard]] QList<QVariantMap> records() const { return records_; }
    [[nodiscard]] QVariantMap recordAt(int row) const;

signals:
    void countChanged();

private:
    QStringList roleNamesList_;
    QList<QByteArray> roleKeys_;
    QHash<int, QByteArray> roles_;
    QList<QVariantMap> records_;
};

/// Case-insensitive search across all string roles, with optional exact "kind" filtering.
class SearchFilterProxy : public QSortFilterProxyModel {
    Q_OBJECT
    Q_PROPERTY(QString filterText READ filterText WRITE setFilterText NOTIFY filterChanged)
    Q_PROPERTY(QString filterKind READ filterKind WRITE setFilterKind NOTIFY filterChanged)
    Q_PROPERTY(int count READ count NOTIFY countChanged)
public:
    explicit SearchFilterProxy(QObject *parent = nullptr);
    void setSource(RecordListModel *source);
    [[nodiscard]] QString filterText() const { return filterText_; }
    void setFilterText(const QString &text);
    [[nodiscard]] QString filterKind() const { return filterKind_; }
    void setFilterKind(const QString &kind);
    [[nodiscard]] int count() const { return rowCount(); }

signals:
    void filterChanged();
    void countChanged();

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const override;
    bool lessThan(const QModelIndex &left, const QModelIndex &right) const override;

private:
    QString filterText_;
    QString filterKind_;
    RecordListModel *source_ = nullptr;
};

/// Lazy, flat-visible-row model over the parsed firmware tree. Filtering shows matching nodes
/// together with their ancestor chain; expanding/collapsing never allocates QML items per node.
class FirmwareTreeModel : public QAbstractListModel {
    Q_OBJECT
    Q_PROPERTY(int currentNodeId READ currentNodeId WRITE selectNode NOTIFY currentNodeIdChanged)
    Q_PROPERTY(int visibleCount READ rowCount NOTIFY countChanged)
    Q_PROPERTY(bool filterActive READ filterActive NOTIFY filterChanged)
public:
    enum Roles {
        NodeIdRole = Qt::UserRole + 1,
        ParentIdRole,
        DepthRole,
        HasChildrenRole,
        ExpandedRole,
        TypeKeyRole,
        TypeLabelRole,
        NameRole,
        GuidRole,
        OffsetHexRole,
        LogicalOffsetHexRole,
        SizeRole,
        SizeTextRole,
        HeaderSizeRole,
        IntegrityRole,
        SupportedRole,
        DerivedRole,
        ProvenanceRole,
        WarningsRole,
        AttributesRole,
        BookmarkRole,
        NotedRole,
        StableKeyRole,
        DetailRole,
        ModuleRoleRole,
        ModuleRoleEvidenceRole,
    };

    explicit FirmwareTreeModel(std::shared_ptr<const FirmwareImage> image, QObject *parent = nullptr);
    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;

    [[nodiscard]] int currentNodeId() const { return currentNodeId_; }
    [[nodiscard]] bool filterActive() const;
    [[nodiscard]] Q_INVOKABLE int nodeIdForRow(int row) const;
    [[nodiscard]] Q_INVOKABLE int currentVisibleRow() const;
    [[nodiscard]] Q_INVOKABLE int nodeIdForStableKey(const QString &key) const;
    [[nodiscard]] int nodeIdForPointer(const FirmwareNode *node) const;
    [[nodiscard]] Q_INVOKABLE QVariantMap nodeInfo(int nodeId) const;
    [[nodiscard]] FirmwareNode *node(int nodeId) const;
    [[nodiscard]] QString stableKeyForNode(int nodeId) const;
    [[nodiscard]] int rootId() const { return 0; }

    Q_INVOKABLE void selectNode(int nodeId);
    Q_INVOKABLE void toggleExpanded(int nodeId);
    Q_INVOKABLE void setExpanded(int nodeId, bool expanded);
    Q_INVOKABLE void expandAll(int maxNodes = 4000);
    Q_INVOKABLE void collapseAll();
    Q_INVOKABLE void setFilter(const QString &text, const QString &typeFilter, bool onlyProblems);
    Q_INVOKABLE void clearFilter();
    Q_INVOKABLE void refreshMarks();
    Q_INVOKABLE int nodeIdForGuid(const QString &guid) const;
    Q_INVOKABLE void revealNode(int nodeId);
    Q_INVOKABLE void selectStableKey(const QString &stableKey);

    void setMarks(const QSet<QString> &bookmarkedKeys, const QSet<QString> &notedKeys);
    [[nodiscard]] const QSet<QString> &bookmarkedKeys() const { return bookmarked_; }
    [[nodiscard]] const QSet<QString> &notedKeys() const { return noted_; }
    [[nodiscard]] QStringList bookmarkedStableKeys() const;

signals:
    void currentNodeIdChanged();
    void countChanged();
    void filterChanged();
    void marksChanged();

private:
    struct Entry {
        FirmwareNode *node = nullptr;
        int parentId = -1;
        int depth = 0;
        bool expanded = false;
        QString stableKey;
        QString displayName;
        QVector<int> childIds;
    };
    void buildEntries();
    void addEntry(FirmwareNode *node, int parentId, int depth, const QString &parentKey);
    void rebuildVisible();
    bool nodeMatchesFilter(const Entry &e) const;
    void computeFilterMatches(int id, QVector<bool> &subtreeMatch, QVector<bool> &selfMatch) const;

    std::shared_ptr<const FirmwareImage> image_;
    std::vector<Entry> entries_;
    std::vector<int> visible_;
    QHash<QString, int> keyToId_;
    QSet<int> filterSubtree_; // node ids with a matching node in their subtree
    QSet<int> filterSelf_; // node ids that match directly
    QString filterText_;
    QString filterType_ = QStringLiteral("all");
    bool filterProblems_ = false;
    int currentNodeId_ = -1;
    QSet<QString> bookmarked_;
    QSet<QString> noted_;
};

} // namespace fs
