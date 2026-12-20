#include "app/VisualItems.h"

#include <QFontMetricsF>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>

namespace fs {
namespace {

QColor withAlpha(QColor c, int alpha)
{
    c.setAlpha(alpha);
    return c;
}

} // namespace

// ---------------------------------------------------------------------------
// EntropyChart
// ---------------------------------------------------------------------------

EntropyChart::EntropyChart(QQuickItem *parent)
    : QQuickPaintedItem(parent)
{
    setAcceptedMouseButtons(Qt::LeftButton);
    setAntialiasing(true);
    setOpaquePainting(true);
}

void EntropyChart::setPoints(const QVariantList &points)
{
    points_ = points;
    parsed_.clear();
    parsed_.reserve(static_cast<size_t>(points.size()));
    for (const QVariant &v : points) {
        const QVariantMap m = v.toMap();
        Point p;
        bool ok = false;
        const QString off = m.value(QStringLiteral("offset")).toString();
        p.offset = off.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? off.mid(2).toULongLong(&ok, 16) : off.toULongLong(&ok, 10);
        if (!ok) {
            const QVariant rawOff = m.value(QStringLiteral("offsetValue"));
            p.offset = rawOff.toULongLong();
        }
        p.length = m.value(QStringLiteral("length")).toULongLong();
        p.entropy = m.value(QStringLiteral("entropy")).toDouble();
        parsed_.push_back(p);
    }
    zoomStart_ = 0.0;
    zoomEnd_ = 1.0;
    hoverIndex_ = -1;
    emit pointsChanged();
    emit zoomChanged();
    update();
}

QRectF EntropyChart::plotRect() const
{
    return QRectF(46.0, 18.0, std::max(10.0, width() - 64.0), std::max(10.0, height() - 48.0));
}

void EntropyChart::clampZoom()
{
    zoomStart_ = std::clamp(zoomStart_, 0.0, 0.999);
    zoomEnd_ = std::clamp(zoomEnd_, zoomStart_ + 0.0005, 1.0);
}

void EntropyChart::resetZoom()
{
    zoomStart_ = 0.0;
    zoomEnd_ = 1.0;
    emit zoomChanged();
    update();
}

void EntropyChart::paint(QPainter *painter)
{
    painter->fillRect(boundingRect(), background_);
    QFont ui(QStringLiteral("DejaVu Sans"));
    ui.setPixelSize(10);
    painter->setFont(ui);
    const QRectF plot = plotRect();
    painter->setPen(grid_);
    for (int e = 0; e <= 8; e += 2) {
        const double y = plot.bottom() - (e / 8.0) * plot.height();
        painter->drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y));
        painter->setPen(text_);
        painter->drawText(QRectF(4, y - 8, plot.left() - 8, 16), Qt::AlignRight | Qt::AlignVCenter, QString::number(e));
        painter->setPen(grid_);
    }
    if (parsed_.size() < 2) {
        painter->setPen(text_);
        QFont f(QStringLiteral("DejaVu Sans"));
        f.setPixelSize(13);
        painter->setFont(f);
        painter->drawText(plot, Qt::AlignCenter, parsed_.empty() ? tr("No entropy windows available. Run the entropy analysis to populate this chart.") : tr("Not enough windows to draw an entropy chart."));
        return;
    }
    const int n = static_cast<int>(parsed_.size());
    const int first = std::clamp(static_cast<int>(std::floor(zoomStart_ * (n - 1))), 0, n - 1);
    const int last = std::clamp(static_cast<int>(std::ceil(zoomEnd_ * (n - 1))), first + 1, n - 1);
    auto xForIndex = [&](int i) {
        return plot.left() + (static_cast<double>(i - first) / static_cast<double>(last - first)) * plot.width();
    };
    auto yForEntropy = [&](double e) {
        return plot.bottom() - std::clamp(e / 8.0, 0.0, 1.0) * plot.height();
    };

    // Vertical offset guides.
    painter->setPen(withAlpha(grid_, 160));
    for (int g = 0; g <= 4; ++g) {
        const int idx = first + (last - first) * g / 4;
        const double x = xForIndex(idx);
        painter->drawLine(QPointF(x, plot.top()), QPointF(x, plot.bottom()));
        painter->setPen(text_);
        painter->drawText(QRectF(x - 44, plot.bottom() + 5, 88, 16), Qt::AlignHCenter, QStringLiteral("0x%1").arg(parsed_[static_cast<size_t>(idx)].offset, 0, 16));
        painter->setPen(withAlpha(grid_, 160));
    }

    // High-entropy threshold line at 7.5 bits/byte.
    const double yHigh = yForEntropy(7.5);
    QPen highPen(withAlpha(high_, 150), 1.0, Qt::DashLine);
    painter->setPen(highPen);
    painter->drawLine(QPointF(plot.left(), yHigh), QPointF(plot.right(), yHigh));

    QPainterPath fillPath;
    QPainterPath linePath;
    fillPath.moveTo(xForIndex(first), plot.bottom());
    bool firstPoint = true;
    for (int i = first; i <= last; ++i) {
        const QPointF p(xForIndex(i), yForEntropy(parsed_[static_cast<size_t>(i)].entropy));
        if (firstPoint) {
            linePath.moveTo(p);
            firstPoint = false;
        } else {
            linePath.lineTo(p);
        }
        fillPath.lineTo(p);
    }
    fillPath.lineTo(xForIndex(last), plot.bottom());
    fillPath.closeSubpath();
    painter->fillPath(fillPath, fill_);
    painter->setPen(QPen(line_, 1.6));
    painter->setRenderHint(QPainter::Antialiasing, true);
    painter->drawPath(linePath);
    painter->setRenderHint(QPainter::Antialiasing, false);

    // Hover marker and tooltip.
    if (hoverIndex_ >= first && hoverIndex_ <= last) {
        const auto &p = parsed_[static_cast<size_t>(hoverIndex_)];
        const double x = xForIndex(hoverIndex_);
        const double y = yForEntropy(p.entropy);
        painter->setPen(QPen(high_, 1.0));
        painter->drawLine(QPointF(x, plot.top()), QPointF(x, plot.bottom()));
        painter->setBrush(high_);
        painter->drawEllipse(QPointF(x, y), 3.5, 3.5);
        const QString text = tr("Offset 0x%1 | length %2 | entropy %3 bits/byte%4")
                                 .arg(p.offset, 0, 16)
                                 .arg(p.length)
                                 .arg(p.entropy, 0, 'f', 3)
                                 .arg(p.entropy >= 7.5 ? tr(" (high)") : QString());
        painter->setFont(ui);
        const double tw = QFontMetricsF(ui).horizontalAdvance(text) + 16.0;
        const double tx = std::clamp(x - tw / 2.0, plot.left(), std::max(plot.left(), plot.right() - tw));
        const QRectF tip(tx, plot.top() + 4.0, tw, 22.0);
        painter->setPen(Qt::NoPen);
        painter->setBrush(QColor(0x16, 0x21, 0x2B, 0xEE));
        painter->drawRoundedRect(tip, 3, 3);
        painter->setPen(text_);
        painter->drawText(tip, Qt::AlignCenter, text);
    }
}

int EntropyChart::pointNear(const QPointF &pos) const
{
    if (parsed_.size() < 2)
        return -1;
    const QRectF plot = plotRect();
    if (!plot.adjusted(-6, -6, 6, 6).contains(pos))
        return -1;
    const int n = static_cast<int>(parsed_.size());
    const int a = std::clamp(static_cast<int>(std::floor(zoomStart_ * (n - 1))), 0, n - 1);
    const int b = std::clamp(static_cast<int>(std::ceil(zoomEnd_ * (n - 1))), a + 1, n - 1);
    const double t = std::clamp((pos.x() - plot.left()) / plot.width(), 0.0, 1.0);
    return std::clamp(a + static_cast<int>(std::lround(t * (b - a))), a, b);
}

void EntropyChart::wheelEvent(QWheelEvent *event)
{
    if (parsed_.size() < 2) {
        event->ignore();
        return;
    }
    const QRectF plot = plotRect();
    const double frac = std::clamp((event->position().x() - plot.left()) / plot.width(), 0.0, 1.0);
    const double center = zoomStart_ + frac * (zoomEnd_ - zoomStart_);
    const double factor = event->angleDelta().y() > 0 ? 0.8 : 1.25;
    double span = std::clamp((zoomEnd_ - zoomStart_) * factor, 4.0 / static_cast<double>(std::max(2, static_cast<int>(parsed_.size()) - 1)), 1.0);
    zoomStart_ = center - frac * span;
    zoomEnd_ = zoomStart_ + span;
    if (zoomStart_ < 0.0) {
        zoomStart_ = 0.0;
        zoomEnd_ = span;
    }
    if (zoomEnd_ > 1.0) {
        zoomEnd_ = 1.0;
        zoomStart_ = 1.0 - span;
    }
    clampZoom();
    emit zoomChanged();
    update();
    event->accept();
}

void EntropyChart::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        lastMouse_ = event->position();
        dragging_ = true;
        event->accept();
    } else {
        event->ignore();
    }
}

void EntropyChart::mouseMoveEvent(QMouseEvent *event)
{
    if (dragging_ && zoomed() && (event->buttons() & Qt::LeftButton)) {
        const double span = zoomEnd_ - zoomStart_;
        const double delta = -(event->position().x() - lastMouse_.x()) / std::max(1.0, plotRect().width()) * span;
        zoomStart_ += delta;
        zoomEnd_ += delta;
        if (zoomStart_ < 0.0) {
            zoomStart_ = 0.0;
            zoomEnd_ = span;
        }
        if (zoomEnd_ > 1.0) {
            zoomEnd_ = 1.0;
            zoomStart_ = 1.0 - span;
        }
        lastMouse_ = event->position();
        emit zoomChanged();
    }
    const int idx = pointNear(event->position());
    if (idx != hoverIndex_) {
        hoverIndex_ = idx;
    }
    update();
    event->accept();
}

void EntropyChart::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && dragging_) {
        dragging_ = false;
        const double moved = std::abs(event->position().x() - lastMouse_.x()) + std::abs(event->position().y() - lastMouse_.y());
        if (moved < 4.0) {
            const int idx = pointNear(event->position());
            if (idx >= 0 && idx < static_cast<int>(parsed_.size())) {
                const auto &p = parsed_[static_cast<size_t>(idx)];
                emit pointClicked(p.offset, p.length, p.entropy);
            }
        }
    }
    event->accept();
}

void EntropyChart::mouseDoubleClickEvent(QMouseEvent *event)
{
    resetZoom();
    event->accept();
}

void EntropyChart::geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry)
{
    QQuickPaintedItem::geometryChange(newGeometry, oldGeometry);
    update();
}

// ---------------------------------------------------------------------------
// DependencyGraphView
// ---------------------------------------------------------------------------

DependencyGraphView::DependencyGraphView(QQuickItem *parent)
    : QQuickPaintedItem(parent)
{
    setAcceptedMouseButtons(Qt::LeftButton);
    setAntialiasing(true);
    setOpaquePainting(true);
}

void DependencyGraphView::setGraph(const QVariantMap &graph)
{
    graph_ = graph;
    rebuildFromMap();
    fitInternal();
    emit graphChanged();
    update();
}

void DependencyGraphView::rebuildFromMap()
{
    nodes_.clear();
    edges_.clear();
    for (const QVariant &v : graph_.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap m = v.toMap();
        Node n;
        n.id = m.value(QStringLiteral("id")).toString();
        n.name = m.value(QStringLiteral("name")).toString();
        n.guid = m.value(QStringLiteral("guid")).toString();
        n.subtitle = m.value(QStringLiteral("subtitle")).toString();
        n.footnote = m.value(QStringLiteral("footnote")).toString();
        n.x = m.value(QStringLiteral("x")).toDouble();
        n.y = m.value(QStringLiteral("y")).toDouble();
        n.w = m.value(QStringLiteral("w"), 210.0).toDouble();
        n.h = m.value(QStringLiteral("h"), 58.0).toDouble();
        n.unresolved = m.value(QStringLiteral("unresolved")).toBool();
        n.cycle = m.value(QStringLiteral("cycle")).toBool();
        n.fileCount = m.value(QStringLiteral("fileCount")).toInt();
        nodes_.push_back(std::move(n));
    }
    for (const QVariant &v : graph_.value(QStringLiteral("edges")).toList()) {
        const QVariantMap m = v.toMap();
        Edge e;
        e.from = m.value(QStringLiteral("from")).toString();
        e.to = m.value(QStringLiteral("to")).toString();
        e.kind = m.value(QStringLiteral("kind")).toString();
        edges_.push_back(std::move(e));
    }
    sceneBounds_ = QRectF();
    if (nodes_.empty())
        return;
    double minX = nodes_.front().x, minY = nodes_.front().y, maxX = minX + nodes_.front().w, maxY = minY + nodes_.front().h;
    for (const Node &n : nodes_) {
        minX = std::min(minX, n.x);
        minY = std::min(minY, n.y);
        maxX = std::max(maxX, n.x + n.w);
        maxY = std::max(maxY, n.y + n.h);
    }
    sceneBounds_ = QRectF(QPointF(minX, minY), QPointF(maxX, maxY));
}

void DependencyGraphView::fitInternal()
{
    if (nodes_.empty() || width() < 10 || height() < 10) {
        zoom_ = 1.0;
        pan_ = QPointF(20, 20);
        return;
    }
    const double bw = std::max(1.0, sceneBounds_.width());
    const double bh = std::max(1.0, sceneBounds_.height());
    zoom_ = std::clamp(std::min((width() - 32.0) / bw, (height() - 32.0) / bh), 0.15, 1.25);
    pan_ = QPointF((width() - bw * zoom_) / 2.0 - sceneBounds_.left() * zoom_,
                   (height() - bh * zoom_) / 2.0 - sceneBounds_.top() * zoom_);
}

void DependencyGraphView::fitView()
{
    fitInternal();
    update();
}

QPointF DependencyGraphView::toScene(const QPointF &viewPos) const
{
    return (viewPos - pan_) / std::max(0.001, zoom_);
}

QString DependencyGraphView::hitNode(const QPointF &scenePos) const
{
    for (auto it = nodes_.rbegin(); it != nodes_.rend(); ++it) {
        if (!nodeVisible(*it))
            continue;
        if (QRectF(it->x, it->y, it->w, it->h).contains(scenePos))
            return it->id;
    }
    return {};
}

bool DependencyGraphView::nodeVisible(const Node &n) const
{
    if (filterMode_ == QStringLiteral("unresolved"))
        return n.unresolved;
    if (filterMode_ == QStringLiteral("cycles"))
        return n.cycle;
    if (filterMode_ == QStringLiteral("resolved"))
        return !n.unresolved;
    return true;
}

void DependencyGraphView::setSelectedGuid(const QString &guid)
{
    if (selectedGuid_ == guid)
        return;
    selectedGuid_ = guid;
    emit selectedGuidChanged();
    update();
}

void DependencyGraphView::setHighlightText(const QString &text)
{
    if (highlightText_ == text)
        return;
    highlightText_ = text;
    emit highlightChanged();
    update();
}

void DependencyGraphView::setFilterMode(const QString &mode)
{
    if (filterMode_ == mode)
        return;
    filterMode_ = mode;
    emit highlightChanged();
    update();
}

void DependencyGraphView::setGraphMode(const QString &mode)
{
    const QString normalized = mode.trimmed().isEmpty() ? QStringLiteral("uefi") : mode.trimmed().left(40);
    if (graphMode_ == normalized)
        return;
    graphMode_ = normalized;
    emit graphModeChanged();
    update();
}

void DependencyGraphView::paint(QPainter *painter)
{
    painter->fillRect(boundingRect(), background_);
    QFont ui(QStringLiteral("DejaVu Sans"));
    ui.setPixelSize(11);
    if (nodes_.empty()) {
        ui.setPixelSize(13);
        painter->setFont(ui);
        painter->setPen(text_);
        painter->drawText(boundingRect().adjusted(24, 24, -24, -24), Qt::AlignCenter,
                          graphMode_ == QStringLiteral("binary-dependency")
                              ? tr("No bounded dependency graph nodes are loaded. Run dependency research for an indexed firmware scope; declared-only states and truncation are reported in the edge list and summary.")
                              : tr("No dependency expressions with GUID references were found in this image.\nDXE and MM dependency expression sections are decoded statically; no execution order is inferred."));
        return;
    }
    painter->save();
    painter->translate(pan_);
    painter->scale(zoom_, zoom_);
    painter->setRenderHint(QPainter::Antialiasing, true);

    auto findNode = [&](const QString &id) -> const Node * {
        for (const Node &n : nodes_) {
            if (n.id == id)
                return &n;
        }
        return nullptr;
    };

    // Edges.
    for (const Edge &e : edges_) {
        const Node *a = findNode(e.from);
        const Node *b = findNode(e.to);
        if (!a || !b)
            continue;
        const bool dim = !nodeVisible(*a) || !nodeVisible(*b);
        QColor color = (e.kind == QStringLiteral("cycle"))        ? QColor(0xFF, 0x6B, 0x6B, 0xCC)
                       : (e.kind == QStringLiteral("unresolved")) ? QColor(0xF0, 0xA6, 0x3A, 0xAA)
                                                                  : QColor(0x54, 0x9A, 0xA8, 0xD0);
        if (dim)
            color = withAlpha(color, 35);
        QPen pen(color, 1.4);
        if (e.kind != QStringLiteral("confirmed"))
            pen.setStyle(Qt::DashLine);
        painter->setPen(pen);
        const QPointF from(a->x + a->w, a->y + a->h / 2.0);
        const QPointF to(b->x, b->y + b->h / 2.0);
        QPainterPath path;
        path.moveTo(from);
        const double dx = std::max(24.0, std::abs(to.x() - from.x()) * 0.45);
        if (to.x() < from.x()) {
            path.cubicTo(from.x() + dx, from.y(), to.x() - dx, to.y(), to.x(), to.y());
        } else {
            path.cubicTo(from.x() + dx, from.y(), to.x() - dx, to.y(), to.x(), to.y());
        }
        painter->drawPath(path);
        // Arrow head.
        const QPointF prev = path.pointAtPercent(0.94);
        const QPointF dirVec = to - prev;
        const double len = std::max(0.001, std::hypot(dirVec.x(), dirVec.y()));
        const QPointF u = dirVec / len;
        const QPointF n(-u.y(), u.x());
        QPolygonF arrow;
        arrow << to << (to - u * 8.0 + n * 3.5) << (to - u * 8.0 - n * 3.5);
        painter->setBrush(color);
        painter->drawPolygon(arrow);
    }

    // Nodes.
    QFont title = ui;
    title.setPixelSize(11);
    title.setBold(true);
    QFont meta = ui;
    meta.setPixelSize(9);
    for (const Node &n : nodes_) {
        const QRectF r(n.x, n.y, n.w, n.h);
        const bool visible = nodeVisible(n);
        const bool searched = highlightText_.trimmed().isEmpty() || n.name.contains(highlightText_.trimmed(), Qt::CaseInsensitive) || n.guid.contains(highlightText_.trimmed(), Qt::CaseInsensitive);
        const bool selected = n.id == selectedGuid_;
        QColor fill = n.unresolved ? QColor(0x3A, 0x2A, 0x16) : n.cycle ? QColor(0x3A, 0x1D, 0x20)
                                                                        : QColor(0x14, 0x22, 0x2C);
        QColor border = n.unresolved ? QColor(0xF0, 0xA6, 0x3A) : n.cycle ? QColor(0xFF, 0x6B, 0x6B)
                                                                          : QColor(0x33, 0x5A, 0x66);
        if (selected)
            border = QColor(0x3C, 0xC8, 0xB4);
        painter->setOpacity(visible && searched ? 1.0 : 0.22);
        painter->setPen(QPen(border, selected ? 2.2 : 1.0));
        painter->setBrush(fill);
        painter->drawRoundedRect(r, 5, 5);
        if (selected) {
            painter->setPen(QPen(withAlpha(QColor(0x3C, 0xC8, 0xB4), 90), 1.0));
            painter->setBrush(Qt::NoBrush);
            painter->drawRoundedRect(r.adjusted(-4, -4, 4, 4), 7, 7);
        }
        painter->setPen(QColor(0xE6, 0xED, 0xF3));
        painter->setFont(title);
        const QString titleText = QFontMetricsF(title).elidedText(n.name.isEmpty() ? n.guid : n.name, Qt::ElideMiddle, n.w - 18.0);
        painter->drawText(QRectF(n.x + 9, n.y + 7, n.w - 18, 17), Qt::AlignLeft | Qt::AlignVCenter, titleText);
        painter->setPen(QColor(0x93, 0xA6, 0xB8));
        painter->setFont(meta);
        QString line2;
        if (!n.subtitle.isEmpty()) {
            line2 = n.subtitle;
        } else if (n.unresolved) {
            line2 = tr("Unresolved reference") + QStringLiteral("  ") + n.guid.left(13) + QStringLiteral("...");
        } else {
            line2 = n.guid.isEmpty() ? tr("Module") : n.guid;
        }
        painter->drawText(QRectF(n.x + 9, n.y + 27, n.w - 18, 14), Qt::AlignLeft | Qt::AlignVCenter,
                          QFontMetricsF(meta).elidedText(line2, Qt::ElideMiddle, n.w - 18.0));
        const QString line3 = !n.footnote.isEmpty()
                                  ? n.footnote
                                  : QStringLiteral("%1 file(s)%2%3").arg(std::max(1, n.fileCount)).arg(n.cycle ? QStringLiteral("  |  cycle") : QString()).arg(n.unresolved ? QStringLiteral("  |  no matching file GUID") : QString());
        painter->drawText(QRectF(n.x + 9, n.y + 41, n.w - 18, 13), Qt::AlignLeft | Qt::AlignVCenter, QFontMetricsF(meta).elidedText(line3, Qt::ElideRight, n.w - 18.0));
    }
    painter->setOpacity(1.0);
    painter->restore();

    // Legend.
    QFont legend = ui;
    legend.setPixelSize(10);
    painter->setFont(legend);
    const QString hint = graphMode_ == QStringLiteral("binary-dependency")
                             ? tr("Wheel: zoom  |  Drag: pan  |  Click: select declared node")
                             : tr("Wheel: zoom  |  Drag: pan  |  Click: select node");
    painter->setPen(withAlpha(text_, 190));
    painter->drawText(QRectF(10, height() - 22, width() - 20, 18), Qt::AlignLeft | Qt::AlignVCenter, hint);
}

void DependencyGraphView::wheelEvent(QWheelEvent *event)
{
    if (nodes_.empty()) {
        event->ignore();
        return;
    }
    const QPointF cursor = event->position();
    const QPointF before = toScene(cursor);
    const double factor = event->angleDelta().y() > 0 ? 1.15 : 1.0 / 1.15;
    zoom_ = std::clamp(zoom_ * factor, 0.1, 4.0);
    pan_ = cursor - before * zoom_;
    update();
    event->accept();
}

void DependencyGraphView::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        dragging_ = true;
        movedDuringDrag_ = false;
        lastMouse_ = event->position();
        event->accept();
    } else {
        event->ignore();
    }
}

void DependencyGraphView::mouseMoveEvent(QMouseEvent *event)
{
    if (dragging_ && (event->buttons() & Qt::LeftButton)) {
        const QPointF delta = event->position() - lastMouse_;
        if (std::abs(delta.x()) + std::abs(delta.y()) > 2.0)
            movedDuringDrag_ = true;
        pan_ += delta;
        lastMouse_ = event->position();
        update();
    }
    event->accept();
}

void DependencyGraphView::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && dragging_) {
        dragging_ = false;
        if (!movedDuringDrag_) {
            const QString id = hitNode(toScene(event->position()));
            if (!id.isEmpty()) {
                selectedGuid_ = id;
                emit selectedGuidChanged();
                emit nodeSelected(id);
                update();
            }
        }
    }
    event->accept();
}

void DependencyGraphView::geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry)
{
    QQuickPaintedItem::geometryChange(newGeometry, oldGeometry);
    if (!nodes_.empty())
        fitInternal();
    update();
}

// ---------------------------------------------------------------------------
// RelationshipGraphView
// ---------------------------------------------------------------------------

RelationshipGraphView::RelationshipGraphView(QQuickItem *parent)
    : QQuickPaintedItem(parent)
{
    setAcceptedMouseButtons(Qt::LeftButton);
    setAntialiasing(true);
    setOpaquePainting(true);
}

void RelationshipGraphView::setGraph(const QVariantMap &graph)
{
    graph_ = graph;
    rebuildFromMap();
    fitInternal();
    emit graphChanged();
    update();
}

void RelationshipGraphView::rebuildFromMap()
{
    nodes_.clear();
    edges_.clear();
    for (const QVariant &v : graph_.value(QStringLiteral("nodes")).toList()) {
        const QVariantMap m = v.toMap();
        Node n;
        n.id = m.value(QStringLiteral("id")).toString();
        n.kind = m.value(QStringLiteral("kind")).toString();
        n.label = m.value(QStringLiteral("label")).toString();
        n.subtitle = m.value(QStringLiteral("subtitle")).toString();
        n.confidence = m.value(QStringLiteral("confidence")).toString();
        n.confirmed = m.value(QStringLiteral("confirmed"), true).toBool();
        n.x = m.value(QStringLiteral("x")).toDouble();
        n.y = m.value(QStringLiteral("y")).toDouble();
        n.w = m.value(QStringLiteral("w"), 234.0).toDouble();
        n.h = m.value(QStringLiteral("h"), 66.0).toDouble();
        nodes_.push_back(std::move(n));
    }
    for (const QVariant &v : graph_.value(QStringLiteral("edges")).toList()) {
        const QVariantMap m = v.toMap();
        Edge e;
        e.from = m.value(QStringLiteral("from")).toString();
        e.to = m.value(QStringLiteral("to")).toString();
        e.kind = m.value(QStringLiteral("kind")).toString();
        e.confirmed = m.value(QStringLiteral("confirmed"), true).toBool();
        e.confidence = m.value(QStringLiteral("confidence")).toString();
        edges_.push_back(std::move(e));
    }
    sceneBounds_ = QRectF();
    if (nodes_.empty())
        return;
    double minX = nodes_.front().x, minY = nodes_.front().y, maxX = minX + nodes_.front().w, maxY = minY + nodes_.front().h;
    for (const Node &n : nodes_) {
        minX = std::min(minX, n.x);
        minY = std::min(minY, n.y);
        maxX = std::max(maxX, n.x + n.w);
        maxY = std::max(maxY, n.y + n.h);
    }
    sceneBounds_ = QRectF(QPointF(minX, minY), QPointF(maxX, maxY));
}

void RelationshipGraphView::fitInternal()
{
    if (nodes_.empty() || width() < 10 || height() < 10) {
        zoom_ = 1.0;
        pan_ = QPointF(20, 20);
        return;
    }
    const double bw = std::max(1.0, sceneBounds_.width());
    const double bh = std::max(1.0, sceneBounds_.height());
    zoom_ = std::clamp(std::min((width() - 32.0) / bw, (height() - 32.0) / bh), 0.08, 1.25);
    pan_ = QPointF((width() - bw * zoom_) / 2.0 - sceneBounds_.left() * zoom_,
                   (height() - bh * zoom_) / 2.0 - sceneBounds_.top() * zoom_);
}

void RelationshipGraphView::fitView()
{
    fitInternal();
    update();
}

QPointF RelationshipGraphView::toScene(const QPointF &viewPos) const
{
    return (viewPos - pan_) / std::max(0.001, zoom_);
}

bool RelationshipGraphView::nodeVisible(const Node &n) const
{
    if (!showInferred_ && !n.confirmed)
        return false;
    if (!filterKind_.isEmpty() && filterKind_ != QStringLiteral("all") && filterKind_ != QStringLiteral("inferred") &&
        n.kind != filterKind_)
        return false;
    if (filterKind_ == QStringLiteral("inferred") && n.confirmed)
        return false;
    return true;
}

bool RelationshipGraphView::edgeVisible(const Edge &e) const
{
    if (!showInferred_ && !e.confirmed)
        return false;
    if (!filterKind_.isEmpty() && filterKind_ != QStringLiteral("all") && filterKind_ != QStringLiteral("inferred"))
        return true;
    return true;
}

QString RelationshipGraphView::hitNode(const QPointF &scenePos) const
{
    for (auto it = nodes_.rbegin(); it != nodes_.rend(); ++it) {
        if (!nodeVisible(*it))
            continue;
        if (QRectF(it->x, it->y, it->w, it->h).contains(scenePos))
            return it->id;
    }
    return {};
}

void RelationshipGraphView::setSelectedId(const QString &id)
{
    if (selectedId_ == id)
        return;
    selectedId_ = id;
    emit selectedIdChanged();
    update();
}

void RelationshipGraphView::setHighlightText(const QString &text)
{
    if (highlightText_ == text)
        return;
    highlightText_ = text;
    emit highlightChanged();
    update();
}

void RelationshipGraphView::setFilterKind(const QString &kind)
{
    if (filterKind_ == kind)
        return;
    filterKind_ = kind;
    emit highlightChanged();
    update();
}

void RelationshipGraphView::setShowInferred(bool value)
{
    if (showInferred_ == value)
        return;
    showInferred_ = value;
    emit highlightChanged();
    update();
}

void RelationshipGraphView::paint(QPainter *painter)
{
    painter->fillRect(boundingRect(), background_);
    QFont ui(QStringLiteral("DejaVu Sans"));
    ui.setPixelSize(11);
    if (nodes_.empty()) {
        ui.setPixelSize(13);
        painter->setFont(ui);
        painter->setPen(text_);
        painter->drawText(boundingRect().adjusted(24, 24, -24, -24), Qt::AlignCenter,
                          tr("No relationship graph is available for this image."));
        return;
    }
    painter->save();
    painter->translate(pan_);
    painter->scale(zoom_, zoom_);
    painter->setRenderHint(QPainter::Antialiasing, true);

    auto findNode = [&](const QString &id) -> const Node * {
        for (const Node &n : nodes_) {
            if (n.id == id)
                return &n;
        }
        return nullptr;
    };

    for (const Edge &e : edges_) {
        const Node *a = findNode(e.from);
        const Node *b = findNode(e.to);
        if (!a || !b || !edgeVisible(e))
            continue;
        const bool dim = !nodeVisible(*a) || !nodeVisible(*b);
        QColor color = !e.confirmed                                     ? QColor(0xF0, 0xA6, 0x3A, 0xC8)
                       : e.kind.startsWith(QStringLiteral("revision-")) ? QColor(0x6C, 0x9B, 0xE8, 0xC8)
                       : e.kind == QStringLiteral("duplicate-guid")     ? QColor(0xC6, 0x87, 0xFF, 0xC8)
                       : e.kind == QStringLiteral("annotated-by")       ? QColor(0xE8, 0x8C, 0xC8, 0xC8)
                                                                        : QColor(0x54, 0x9A, 0xA8, 0xD0);
        if (dim)
            color = withAlpha(color, 30);
        QPen pen(color, 1.4);
        if (!e.confirmed)
            pen.setStyle(Qt::DashLine);
        painter->setPen(pen);
        const QPointF from(a->x + a->w, a->y + a->h / 2.0);
        const QPointF to(b->x, b->y + b->h / 2.0);
        QPainterPath path;
        path.moveTo(from);
        const double dx = std::max(24.0, std::abs(to.x() - from.x()) * 0.45);
        path.cubicTo(from.x() + dx, from.y(), to.x() - dx, to.y(), to.x(), to.y());
        painter->drawPath(path);
        const QPointF prev = path.pointAtPercent(0.94);
        const QPointF dirVec = to - prev;
        const double len = std::max(0.001, std::hypot(dirVec.x(), dirVec.y()));
        const QPointF u = dirVec / len;
        const QPointF n(-u.y(), u.x());
        QPolygonF arrow;
        arrow << to << (to - u * 8.0 + n * 3.5) << (to - u * 8.0 - n * 3.5);
        painter->setBrush(color);
        painter->drawPolygon(arrow);
    }

    QFont title = ui;
    title.setPixelSize(11);
    title.setBold(true);
    QFont meta = ui;
    meta.setPixelSize(9);
    auto kindColor = [](const QString &kind) {
        if (kind == QStringLiteral("image"))
            return QColor(0x3C, 0xC8, 0xB4);
        if (kind == QStringLiteral("firmware-volume"))
            return QColor(0x54, 0x9A, 0xA8);
        if (kind == QStringLiteral("file"))
            return QColor(0x78, 0xB8, 0xE8);
        if (kind == QStringLiteral("compressed-section"))
            return QColor(0xB6, 0x8C, 0xE8);
        if (kind == QStringLiteral("executable"))
            return QColor(0xE8, 0x9B, 0x4C);
        if (kind == QStringLiteral("module-guid"))
            return QColor(0xC6, 0x87, 0xFF);
        if (kind == QStringLiteral("imported-symbol") || kind == QStringLiteral("exported-symbol"))
            return QColor(0xD8, 0xC0, 0x6A);
        if (kind == QStringLiteral("ghidra-function"))
            return QColor(0xF0, 0xA6, 0x3A);
        if (kind == QStringLiteral("acpi-group") || kind == QStringLiteral("acpi-table"))
            return QColor(0x7A, 0xC8, 0x8A);
        if (kind == QStringLiteral("annotation"))
            return QColor(0xE8, 0x8C, 0xC8);
        if (kind == QStringLiteral("more"))
            return QColor(0x70, 0x7E, 0x8C);
        return QColor(0x8A, 0x9A, 0xAA);
    };
    for (const Node &n : nodes_) {
        const QRectF r(n.x, n.y, n.w, n.h);
        const bool visible = nodeVisible(n);
        const QString needle = highlightText_.trimmed();
        const bool searched = needle.isEmpty() || n.label.contains(needle, Qt::CaseInsensitive) ||
                              n.subtitle.contains(needle, Qt::CaseInsensitive) || n.kind.contains(needle, Qt::CaseInsensitive) ||
                              n.id.contains(needle, Qt::CaseInsensitive);
        const bool selected = n.id == selectedId_;
        const QColor accent = kindColor(n.kind);
        QColor fill = QColor(0x14, 0x22, 0x2C);
        if (!n.confirmed)
            fill = QColor(0x2C, 0x25, 0x16);
        const QColor border = selected ? QColor(0x3C, 0xC8, 0xB4) : accent;
        painter->setOpacity(visible && searched ? 1.0 : 0.2);
        painter->setPen(QPen(border, selected ? 2.4 : 1.1));
        painter->setBrush(fill);
        painter->drawRoundedRect(r, 5, 5);
        painter->setPen(QPen(accent, 3.0));
        painter->drawLine(QPointF(n.x + 1.5, n.y + 6), QPointF(n.x + 1.5, n.y + n.h - 6));
        if (selected) {
            painter->setPen(QPen(withAlpha(QColor(0x3C, 0xC8, 0xB4), 100), 1.0));
            painter->setBrush(Qt::NoBrush);
            painter->drawRoundedRect(r.adjusted(-4, -4, 4, 4), 7, 7);
        }
        painter->setPen(QColor(0xE6, 0xED, 0xF3));
        painter->setFont(title);
        const QString titleText = QFontMetricsF(title).elidedText(n.label.isEmpty() ? n.id : n.label, Qt::ElideMiddle, n.w - 20.0);
        painter->drawText(QRectF(n.x + 10, n.y + 7, n.w - 20, 17), Qt::AlignLeft | Qt::AlignVCenter, titleText);
        painter->setPen(QColor(0x93, 0xA6, 0xB8));
        painter->setFont(meta);
        const QString line2 = QFontMetricsF(meta).elidedText(n.subtitle, Qt::ElideRight, n.w - 20.0);
        painter->drawText(QRectF(n.x + 10, n.y + 27, n.w - 20, 14), Qt::AlignLeft | Qt::AlignVCenter, line2);
        const QString line3 = n.confirmed ? (n.kind + QStringLiteral(" · ") + (n.confidence.isEmpty() ? QStringLiteral("confirmed") : n.confidence))
                                          : (n.kind + QStringLiteral(" · inferred/") + (n.confidence.isEmpty() ? QStringLiteral("interpretation") : n.confidence));
        painter->drawText(QRectF(n.x + 10, n.y + 43, n.w - 20, 14), Qt::AlignLeft | Qt::AlignVCenter,
                          QFontMetricsF(meta).elidedText(line3, Qt::ElideRight, n.w - 20.0));
    }
    painter->setOpacity(1.0);
    painter->restore();

    QFont legend = ui;
    legend.setPixelSize(10);
    painter->setFont(legend);
    painter->setPen(withAlpha(text_, 190));
    painter->drawText(QRectF(10, height() - 22, width() - 20, 18), Qt::AlignLeft | Qt::AlignVCenter,
                      tr("Wheel: zoom  |  Drag: pan  |  Click: select  |  Double-click: expand/collapse  |  Solid: confirmed  |  Dashed: inferred/tool"));
}

void RelationshipGraphView::wheelEvent(QWheelEvent *event)
{
    if (nodes_.empty()) {
        event->ignore();
        return;
    }
    const QPointF cursor = event->position();
    const QPointF before = toScene(cursor);
    const double factor = event->angleDelta().y() > 0 ? 1.15 : 1.0 / 1.15;
    zoom_ = std::clamp(zoom_ * factor, 0.08, 4.0);
    pan_ = cursor - before * zoom_;
    update();
    event->accept();
}

void RelationshipGraphView::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        dragging_ = true;
        movedDuringDrag_ = false;
        lastMouse_ = event->position();
        event->accept();
    } else {
        event->ignore();
    }
}

void RelationshipGraphView::mouseMoveEvent(QMouseEvent *event)
{
    if (dragging_ && (event->buttons() & Qt::LeftButton)) {
        const QPointF delta = event->position() - lastMouse_;
        if (std::abs(delta.x()) + std::abs(delta.y()) > 2.0)
            movedDuringDrag_ = true;
        pan_ += delta;
        lastMouse_ = event->position();
        update();
    }
    event->accept();
}

void RelationshipGraphView::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && dragging_) {
        dragging_ = false;
        if (!movedDuringDrag_) {
            const QString id = hitNode(toScene(event->position()));
            if (!id.isEmpty()) {
                selectedId_ = id;
                emit selectedIdChanged();
                emit nodeSelected(id);
                update();
            }
        }
    }
    event->accept();
}

void RelationshipGraphView::mouseDoubleClickEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        const QString id = hitNode(toScene(event->position()));
        if (!id.isEmpty()) {
            selectedId_ = id;
            emit selectedIdChanged();
            emit nodeSelected(id);
            emit nodeActivated(id);
            update();
        }
        event->accept();
        return;
    }
    event->ignore();
}

void RelationshipGraphView::geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry)
{
    QQuickPaintedItem::geometryChange(newGeometry, oldGeometry);
    if (!nodes_.empty())
        fitInternal();
    update();
}

} // namespace fs
