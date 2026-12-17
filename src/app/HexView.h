#pragma once

#include <QColor>
#include <QQuickPaintedItem>
#include "binary/Binary.h"

#include <QFont>
#include <QPointF>

#include <memory>

namespace fs {

class ImageDocument;

/// Native, virtualized read-only hexadecimal renderer. Only visible rows are painted; byte data is
/// read on demand from the document's current byte stream (original or derived).
class HexView : public QQuickPaintedItem {
    Q_OBJECT
    Q_PROPERTY(QObject *document READ documentObject WRITE setDocument NOTIFY documentChanged)
    Q_PROPERTY(int bytesPerRow READ bytesPerRow WRITE setBytesPerRow NOTIFY layoutChanged)
    Q_PROPERTY(int grouping READ grouping WRITE setGrouping NOTIFY layoutChanged)
    Q_PROPERTY(double scrollLine READ scrollLine WRITE setScrollLine NOTIFY scrollChanged)
    Q_PROPERTY(double totalLines READ totalLines NOTIFY scrollChanged)
    Q_PROPERTY(double visibleLines READ visibleLines NOTIFY scrollChanged)
    Q_PROPERTY(double rowHeight READ rowHeight NOTIFY layoutChanged)
    Q_PROPERTY(quint64 selectionStart READ selectionStart NOTIFY selectionChanged)
    Q_PROPERTY(quint64 selectionLength READ selectionLength NOTIFY selectionChanged)
    Q_PROPERTY(QString provenance READ provenance NOTIFY documentChanged)
    Q_PROPERTY(bool derivedStream READ derivedStream NOTIFY documentChanged)
    Q_PROPERTY(QColor backgroundColor MEMBER background_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor gutterColor MEMBER gutter_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor textColor MEMBER text_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor mutedColor MEMBER muted_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor selectionColor MEMBER selection_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor nodeHighlightColor MEMBER nodeHighlight_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor searchColor MEMBER searchMatch_ NOTIFY colorsChanged)
    Q_PROPERTY(QColor activeSearchColor MEMBER activeSearch_ NOTIFY colorsChanged)
public:
    explicit HexView(QQuickItem *parent = nullptr);
    ~HexView() override = default;

    void paint(QPainter *painter) override;

    [[nodiscard]] QObject *documentObject() const;
    void setDocument(QObject *document);
    [[nodiscard]] int bytesPerRow() const { return bytesPerRow_; }
    void setBytesPerRow(int value);
    [[nodiscard]] int grouping() const { return grouping_; }
    void setGrouping(int value);
    [[nodiscard]] double scrollLine() const { return scrollLine_; }
    void setScrollLine(double value);
    [[nodiscard]] double totalLines() const;
    [[nodiscard]] double visibleLines() const;
    [[nodiscard]] double rowHeight() const { return rowHeight_; }
    [[nodiscard]] quint64 selectionStart() const { return selectionStart_; }
    [[nodiscard]] quint64 selectionLength() const { return selectionLength_; }
    [[nodiscard]] QString provenance() const;
    [[nodiscard]] bool derivedStream() const;

    Q_INVOKABLE void goToOffset(quint64 offset, quint64 length = 1);
    Q_INVOKABLE void selectAll();
    Q_INVOKABLE void copySelectionHex(bool upper = false, bool spaced = false);
    Q_INVOKABLE void copySelectionAscii();
    Q_INVOKABLE void pageUp();
    Q_INVOKABLE void pageDown();

signals:
    void documentChanged();
    void layoutChanged();
    void scrollChanged();
    void selectionChanged();
    void colorsChanged();
    void focusLost();

protected:
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void wheelEvent(QWheelEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) override;
    void focusInEvent(QFocusEvent *event) override;
    void focusOutEvent(QFocusEvent *event) override;

private:
    void rebindDocument();
    void updateMetrics();
    void setSelection(quint64 start, quint64 length);
    void moveCursor(qint64 delta, bool extend);
    [[nodiscard]] ImageDocument *doc() const;
    [[nodiscard]] quint64 streamLength() const;
    [[nodiscard]] qint64 byteAt(qint64 row, qreal x) const;
    void updateScrollBounds();
    void clampSelection();

    ImageDocument *document_ = nullptr;
    std::shared_ptr<const ByteSource> source_;
    uint64_t sourceLength_ = 0;
    QMetaObject::Connection connView_;
    QMetaObject::Connection connOverlay_;
    QMetaObject::Connection connJump_;
    int bytesPerRow_ = 16;
    int grouping_ = 1;
    int charWidth_ = 8;
    double rowHeight_ = 20.0;
    double scrollLine_ = 0.0;
    quint64 selectionStart_ = 0;
    quint64 selectionLength_ = 0;
    quint64 selectionAnchor_ = 0;
    bool dragging_ = false;
    QColor background_{0x0B, 0x11, 0x17};
    QColor gutter_{0x0F, 0x17, 0x1F};
    QColor text_{0xDA, 0xE3, 0xEA};
    QColor muted_{0x75, 0x87, 0x99};
    QColor selection_{0x2D, 0x6A, 0x8A, 0xB0};
    QColor nodeHighlight_{0xF0, 0xA6, 0x3A, 0x55};
    QColor searchMatch_{0x3C, 0xC8, 0xB4, 0x66};
    QColor activeSearch_{0xFF, 0xD1, 0x66, 0xCC};
};

} // namespace fs
