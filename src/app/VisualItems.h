#pragma once

#include <QColor>
#include <QQuickPaintedItem>
#include <QVariantList>
#include <QVariantMap>

#include <QPointF>
#include <vector>

namespace fs {

/// Native Qt-painted entropy chart with wheel zoom, drag pan, click selection and tooltip data.
class EntropyChart : public QQuickPaintedItem {
    Q_OBJECT
    Q_PROPERTY(QVariantList points READ points WRITE setPoints NOTIFY pointsChanged)
    Q_PROPERTY(QColor backgroundColor MEMBER background_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor gridColor MEMBER grid_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor lineColor MEMBER line_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor fillColor MEMBER fill_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor textColor MEMBER text_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor highColor MEMBER high_ NOTIFY colorsChanged)
    Q_PROPERTY(double zoomStart READ zoomStart NOTIFY zoomChanged)
    Q_PROPERTY(double zoomEnd READ zoomEnd NOTIFY zoomChanged)
    Q_PROPERTY(bool zoomed READ zoomed NOTIFY zoomChanged)
public:
    explicit EntropyChart(QQuickItem *parent = nullptr);
    void paint(QPainter *painter) override;
    QVariantList points() const { return points_; }
    void setPoints(const QVariantList &points);
    double zoomStart() const { return zoomStart_; }
    double zoomEnd() const { return zoomEnd_; }
    bool zoomed() const { return zoomStart_ > 0.0001 || zoomEnd_ < 0.9999; }
    Q_INVOKABLE void resetZoom();

signals:
    void pointsChanged();
    void colorsChanged();
    void zoomChanged();
    void pointClicked(qulonglong offset, qulonglong length, double entropy);

protected:
    void wheelEvent(QWheelEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void mouseDoubleClickEvent(QMouseEvent *event) override;
    void geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) override;

private:
    struct Point {
        uint64_t offset = 0;
        uint64_t length = 0;
        double entropy = 0.0;
    };
    QRectF plotRect() const;
    int pointNear(const QPointF &pos) const;
    void clampZoom();

    QVariantList points_;
    std::vector<Point> parsed_;
    QColor background_{0x0F, 0x17, 0x1F};
    QColor grid_{0x24, 0x32, 0x40};
    QColor line_{0x3C, 0xC8, 0xB4};
    QColor fill_{0x3C, 0xC8, 0xB4, 0x44};
    QColor text_{0x9F, 0xB0, 0xC0};
    QColor high_{0xF0, 0xA6, 0x3A};
    double zoomStart_ = 0.0;
    double zoomEnd_ = 1.0;
    bool dragging_ = false;
    QPointF lastMouse_;
    double dragStartZoom0_ = 0.0;
    double dragStartZoom1_ = 1.0;
    int hoverIndex_ = -1;
};

/// Native Qt-painted dependency graph with zoom, pan, click selection, search/filter dimming.
class DependencyGraphView : public QQuickPaintedItem {
    Q_OBJECT
    Q_PROPERTY(QVariantMap graph READ graph WRITE setGraph NOTIFY graphChanged)
    Q_PROPERTY(QString selectedGuid READ selectedGuid WRITE setSelectedGuid NOTIFY selectedGuidChanged)
    Q_PROPERTY(QString highlightText READ highlightText WRITE setHighlightText NOTIFY highlightChanged)
    Q_PROPERTY(QString filterMode READ filterMode WRITE setFilterMode NOTIFY highlightChanged)
    Q_PROPERTY(QString graphMode READ graphMode WRITE setGraphMode NOTIFY graphModeChanged)
    Q_PROPERTY(QColor backgroundColor MEMBER background_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor textColor MEMBER text_ NOTIFY colorsChanged)
public:
    explicit DependencyGraphView(QQuickItem *parent = nullptr);
    void paint(QPainter *painter) override;
    QVariantMap graph() const { return graph_; }
    void setGraph(const QVariantMap &graph);
    QString selectedGuid() const { return selectedGuid_; }
    void setSelectedGuid(const QString &guid);
    QString highlightText() const { return highlightText_; }
    void setHighlightText(const QString &text);
    QString filterMode() const { return filterMode_; }
    void setFilterMode(const QString &mode);
    QString graphMode() const { return graphMode_; }
    void setGraphMode(const QString &mode);
    Q_INVOKABLE void fitView();

signals:
    void graphChanged();
    void selectedGuidChanged();
    void highlightChanged();
    void graphModeChanged();
    void colorsChanged();
    void nodeSelected(const QString &guid);

protected:
    void wheelEvent(QWheelEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) override;

private:
    struct Node {
        QString id;
        QString name;
        QString guid;
        QString subtitle;
        QString footnote;
        double x = 0;
        double y = 0;
        double w = 200;
        double h = 56;
        bool unresolved = false;
        bool cycle = false;
        int fileCount = 0;
    };
    struct Edge {
        QString from;
        QString to;
        QString kind;
    };
    void rebuildFromMap();
    void fitInternal();
    QPointF toScene(const QPointF &viewPos) const;
    QString hitNode(const QPointF &scenePos) const;
    bool nodeVisible(const Node &n) const;

    QVariantMap graph_;
    std::vector<Node> nodes_;
    std::vector<Edge> edges_;
    QString selectedGuid_;
    QString highlightText_;
    QString filterMode_ = QStringLiteral("all");
    QString graphMode_ = QStringLiteral("uefi");
    QColor background_{0x0B, 0x11, 0x17};
    QColor text_{0xD7, 0xE0, 0xE8};
    double zoom_ = 1.0;
    QPointF pan_{20, 20};
    QRectF sceneBounds_;
    bool dragging_ = false;
    bool movedDuringDrag_ = false;
    QPointF lastMouse_;
};

/// Native Qt-painted relationship graph with zoom, pan, search/filter dimming and progressive
/// expansion activation. Edges distinguish confirmed evidence (solid) from inferred/tool
/// interpretations (dashed).
class RelationshipGraphView : public QQuickPaintedItem {
    Q_OBJECT
    Q_PROPERTY(QVariantMap graph READ graph WRITE setGraph NOTIFY graphChanged)
    Q_PROPERTY(QString selectedId READ selectedId WRITE setSelectedId NOTIFY selectedIdChanged)
    Q_PROPERTY(QString highlightText READ highlightText WRITE setHighlightText NOTIFY highlightChanged)
    Q_PROPERTY(QString filterKind READ filterKind WRITE setFilterKind NOTIFY highlightChanged)
    Q_PROPERTY(bool showInferred READ showInferred WRITE setShowInferred NOTIFY highlightChanged)
    Q_PROPERTY(QColor backgroundColor MEMBER background_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor textColor MEMBER text_ NOTIFY colorsChanged)
public:
    explicit RelationshipGraphView(QQuickItem *parent = nullptr);
    void paint(QPainter *painter) override;
    QVariantMap graph() const { return graph_; }
    void setGraph(const QVariantMap &graph);
    QString selectedId() const { return selectedId_; }
    void setSelectedId(const QString &id);
    QString highlightText() const { return highlightText_; }
    void setHighlightText(const QString &text);
    QString filterKind() const { return filterKind_; }
    void setFilterKind(const QString &kind);
    bool showInferred() const { return showInferred_; }
    void setShowInferred(bool value);
    Q_INVOKABLE void fitView();

signals:
    void graphChanged();
    void selectedIdChanged();
    void highlightChanged();
    void colorsChanged();
    void nodeSelected(const QString &id);
    void nodeActivated(const QString &id);

protected:
    void wheelEvent(QWheelEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void mouseDoubleClickEvent(QMouseEvent *event) override;
    void geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) override;

private:
    struct Node {
        QString id;
        QString kind;
        QString label;
        QString subtitle;
        QString confidence;
        bool confirmed = true;
        double x = 0;
        double y = 0;
        double w = 230;
        double h = 64;
    };
    struct Edge {
        QString from;
        QString to;
        QString kind;
        bool confirmed = true;
        QString confidence;
    };
    void rebuildFromMap();
    void fitInternal();
    QPointF toScene(const QPointF &viewPos) const;
    QString hitNode(const QPointF &scenePos) const;
    bool nodeVisible(const Node &n) const;
    bool edgeVisible(const Edge &e) const;

    QVariantMap graph_;
    std::vector<Node> nodes_;
    std::vector<Edge> edges_;
    QString selectedId_;
    QString highlightText_;
    QString filterKind_;
    bool showInferred_ = true;
    QColor background_{0x0B, 0x11, 0x17};
    QColor text_{0xD7, 0xE0, 0xE8};
    double zoom_ = 1.0;
    QPointF pan_{20, 20};
    QRectF sceneBounds_;
    bool dragging_ = false;
    bool movedDuringDrag_ = false;
    QPointF lastMouse_;
};

} // namespace fs
