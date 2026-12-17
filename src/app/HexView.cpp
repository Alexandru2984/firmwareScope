#include "app/HexView.h"

#include "app/AppController.h"
#include "core/Hash.h"

#include <QClipboard>
#include <QFontMetricsF>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>

namespace fs {
namespace {

QString hexByte(uint8_t b)
{
    static const char digits[] = "0123456789ABCDEF";
    QChar buf[2] = {QLatin1Char(digits[b >> 4]), QLatin1Char(digits[b & 0x0F])};
    return QString(buf, 2);
}

} // namespace

HexView::HexView(QQuickItem *parent) : QQuickPaintedItem(parent)
{
    setAcceptedMouseButtons(Qt::LeftButton);
    setActiveFocusOnTab(true);
    setAntialiasing(true);
    setOpaquePainting(true);
    updateMetrics();
}

void HexView::updateMetrics()
{
    QFont font(QStringLiteral("DejaVu Sans Mono"));
    font.setStyleHint(QFont::Monospace);
    font.setPixelSize(13);
    font.setFixedPitch(true);
    const QFontMetricsF fm(font);
    const int newCharWidth = std::max(6, static_cast<int>(std::ceil(fm.horizontalAdvance(QLatin1Char('0')))));
    const double newRowHeight = std::max(16.0, std::ceil(fm.height()) + 4.0);
    if (newCharWidth != charWidth_ || !qFuzzyCompare(newRowHeight, rowHeight_)) {
        charWidth_ = newCharWidth;
        rowHeight_ = newRowHeight;
        emit layoutChanged();
        emit scrollChanged();
    }
}

ImageDocument *HexView::doc() const
{
    return document_;
}

QObject *HexView::documentObject() const
{
    return document_;
}

void HexView::setDocument(QObject *object)
{
    ImageDocument *newDoc = qobject_cast<ImageDocument *>(object);
    if (document_ == newDoc)
        return;
    document_ = newDoc;
    rebindDocument();
    emit documentChanged();
}

void HexView::rebindDocument()
{
    if (connView_)
        disconnect(connView_);
    if (connOverlay_)
        disconnect(connOverlay_);
    if (connJump_)
        disconnect(connJump_);
    source_.reset();
    sourceLength_ = 0;
    selectionStart_ = 0;
    selectionLength_ = 0;
    selectionAnchor_ = 0;
    scrollLine_ = 0.0;
    if (document_) {
        connView_ = connect(document_, &ImageDocument::hexViewChanged, this, [this]() {
            source_ = document_->hexSource_;
            sourceLength_ = source_ ? source_->size() : 0;
            clampSelection();
            if (document_->hexHighlightStart_ != kInvalidOffset) {
                selectionStart_ = std::min<uint64_t>(document_->hexHighlightStart_, sourceLength_ ? sourceLength_ - 1 : 0);
                selectionLength_ = std::max<uint64_t>(1, std::min<uint64_t>(document_->hexHighlightLength_, sourceLength_ - selectionStart_));
                selectionAnchor_ = selectionStart_;
            } else {
                selectionStart_ = 0;
                selectionLength_ = 0;
                selectionAnchor_ = 0;
            }
            updateScrollBounds();
            if (document_->hexHighlightStart_ != kInvalidOffset && sourceLength_ > 0) {
                const double line = static_cast<double>(selectionStart_ / static_cast<uint64_t>(bytesPerRow_));
                const double target = std::max(0.0, line - visibleLines() * 0.35);
                scrollLine_ = std::clamp(target, 0.0, std::max(0.0, totalLines() - visibleLines()));
            } else {
                scrollLine_ = 0.0;
            }
            emit layoutChanged();
            emit scrollChanged();
            emit selectionChanged();
            emit documentChanged();
            update();
        });
        connOverlay_ = connect(document_, &ImageDocument::hexOverlaysChanged, this, [this]() {
            update();
        });
        connJump_ = connect(document_, &ImageDocument::hexJumpRequested, this, [this](qulonglong offset, qulonglong length) {
            goToOffset(offset, length);
        });
        source_ = document_->hexSource_;
        sourceLength_ = source_ ? source_->size() : 0;
        selectionStart_ = 0;
        selectionLength_ = 0;
        selectionAnchor_ = 0;
        if (document_->hexHighlightStart_ != kInvalidOffset && sourceLength_ > 0) {
            selectionStart_ = std::min<uint64_t>(document_->hexHighlightStart_, sourceLength_ - 1);
            selectionLength_ = std::max<uint64_t>(1, std::min<uint64_t>(document_->hexHighlightLength_, sourceLength_ - selectionStart_));
            selectionAnchor_ = selectionStart_;
        }
        updateScrollBounds();
        const double line = static_cast<double>(selectionStart_ / static_cast<uint64_t>(bytesPerRow_));
        scrollLine_ = std::clamp(std::max(0.0, line - visibleLines() * 0.35), 0.0, std::max(0.0, totalLines() - visibleLines()));
    }
    emit layoutChanged();
    emit scrollChanged();
    emit selectionChanged();
    update();
}

quint64 HexView::streamLength() const
{
    return source_ ? source_->size() : 0;
}

double HexView::totalLines() const
{
    if (sourceLength_ == 0)
        return 0.0;
    return std::ceil(static_cast<double>(sourceLength_) / static_cast<double>(bytesPerRow_));
}

double HexView::visibleLines() const
{
    return std::max(1.0, std::floor(std::max(0.0, height() - 8.0) / rowHeight_));
}

QString HexView::provenance() const
{
    return document_ ? document_->hexProvenance_ : QString();
}

bool HexView::derivedStream() const
{
    return document_ && document_->hexDerived_;
}

void HexView::updateScrollBounds()
{
    const double maxScroll = std::max(0.0, totalLines() - visibleLines());
    if (scrollLine_ > maxScroll)
        scrollLine_ = maxScroll;
    if (scrollLine_ < 0.0)
        scrollLine_ = 0.0;
}

void HexView::clampSelection()
{
    if (sourceLength_ == 0) {
        selectionStart_ = 0;
        selectionLength_ = 0;
        selectionAnchor_ = 0;
        return;
    }
    if (selectionStart_ >= sourceLength_)
        selectionStart_ = sourceLength_ - 1;
    selectionLength_ = std::min<uint64_t>(selectionLength_, sourceLength_ - selectionStart_);
    if (selectionAnchor_ >= sourceLength_)
        selectionAnchor_ = sourceLength_ - 1;
}

void HexView::setBytesPerRow(int value)
{
    const int v = std::clamp(value, 4, 64);
    if (v == bytesPerRow_)
        return;
    bytesPerRow_ = v;
    if (grouping_ > bytesPerRow_)
        grouping_ = 1;
    clampSelection();
    updateScrollBounds();
    emit layoutChanged();
    emit scrollChanged();
    update();
}

void HexView::setGrouping(int value)
{
    const int v = std::clamp(value, 1, 32);
    if (v == grouping_)
        return;
    grouping_ = v;
    emit layoutChanged();
    update();
}

void HexView::setScrollLine(double value)
{
    const double maxScroll = std::max(0.0, totalLines() - visibleLines());
    const double clamped = std::clamp(value, 0.0, maxScroll);
    if (qFuzzyCompare(clamped + 1.0, scrollLine_ + 1.0))
        return;
    scrollLine_ = clamped;
    emit scrollChanged();
    update();
}

void HexView::setSelection(quint64 start, quint64 length)
{
    const uint64_t len = streamLength();
    if (len == 0) {
        selectionStart_ = 0;
        selectionLength_ = 0;
    } else {
        selectionStart_ = std::min<uint64_t>(start, len - 1);
        selectionLength_ = std::min<uint64_t>(length, len - selectionStart_);
    }
    emit selectionChanged();
    update();
}

void HexView::goToOffset(quint64 offset, quint64 length)
{
    const uint64_t len = streamLength();
    if (len == 0)
        return;
    const uint64_t start = std::min<uint64_t>(offset, len - 1);
    const uint64_t take = std::max<uint64_t>(1, std::min<uint64_t>(length, len - start));
    selectionStart_ = start;
    selectionLength_ = take;
    selectionAnchor_ = start;
    const double line = static_cast<double>(start / static_cast<uint64_t>(bytesPerRow_));
    const double target = std::clamp(line - visibleLines() * 0.35, 0.0, std::max(0.0, totalLines() - visibleLines()));
    scrollLine_ = target;
    emit scrollChanged();
    emit selectionChanged();
    update();
}

void HexView::selectAll()
{
    if (streamLength() == 0)
        return;
    selectionStart_ = 0;
    selectionLength_ = streamLength();
    selectionAnchor_ = 0;
    emit selectionChanged();
    update();
}

void HexView::copySelectionHex(bool upper, bool spaced)
{
    if (!source_ || selectionLength_ == 0 || !source_->inRange(selectionStart_, selectionLength_))
        return;
    const uint64_t take = std::min<uint64_t>(selectionLength_, 16ULL * 1024 * 1024);
    const QByteArray text = bytesToHex(source_->read(selectionStart_, take), upper, spaced).toUtf8();
    if (QClipboard *clipboard = QGuiApplication::clipboard())
        clipboard->setText(QString::fromUtf8(text));
}

void HexView::copySelectionAscii()
{
    if (!source_ || selectionLength_ == 0 || !source_->inRange(selectionStart_, selectionLength_))
        return;
    const uint64_t take = std::min<uint64_t>(selectionLength_, 16ULL * 1024 * 1024);
    const Bytes bytes = source_->read(selectionStart_, take);
    QString text;
    text.reserve(static_cast<qsizetype>(take));
    for (uint8_t b : bytes)
        text.append((b >= 0x20 && b <= 0x7E) ? QChar(b) : QChar('.'));
    if (QClipboard *clipboard = QGuiApplication::clipboard())
        clipboard->setText(text);
}

void HexView::pageUp()
{
    setScrollLine(scrollLine_ - std::max(1.0, visibleLines() - 1.0));
}

void HexView::pageDown()
{
    setScrollLine(scrollLine_ + std::max(1.0, visibleLines() - 1.0));
}

qint64 HexView::byteAt(qint64 row, qreal x) const
{
    if (row < 0 || sourceLength_ == 0)
        return -1;
    const int addrChars = 8;
    const double pad = 12.0;
    const double xHex = pad + addrChars * charWidth_ + 20.0;
    const int groupBytes = std::max(1, std::min(grouping_, bytesPerRow_));
    const double groupGap = groupBytes > 1 ? charWidth_ * 0.75 : 0.0;
    const int groups = (bytesPerRow_ + groupBytes - 1) / groupBytes;
    const double hexWidth = bytesPerRow_ * 2.0 * charWidth_ + std::max(0, groups - 1) * groupGap;
    const double xAscii = xHex + hexWidth + charWidth_ * 2.0;
    qint64 k = -1;
    if (x >= xHex - 4.0 && x <= xHex + hexWidth + 4.0) {
        for (int i = 0; i < bytesPerRow_; ++i) {
            const double cellX = xHex + i * 2.0 * charWidth_ + (i / groupBytes) * groupGap;
            if (x >= cellX - 2.0 && x < cellX + 2.0 * charWidth_) {
                k = i;
                break;
            }
        }
    } else if (x >= xAscii - 2.0 && x < xAscii + bytesPerRow_ * charWidth_ + 2.0) {
        k = static_cast<qint64>(std::floor((x - xAscii) / charWidth_));
    }
    if (k < 0 || k >= bytesPerRow_)
        return -1;
    const uint64_t offset = static_cast<uint64_t>(row) * static_cast<uint64_t>(bytesPerRow_) + static_cast<uint64_t>(k);
    if (offset >= sourceLength_)
        return -1;
    return static_cast<qint64>(offset);
}

void HexView::paint(QPainter *painter)
{
    painter->fillRect(boundingRect(), background_);
    QFont font(QStringLiteral("DejaVu Sans Mono"));
    font.setStyleHint(QFont::Monospace);
    font.setPixelSize(13);
    font.setFixedPitch(true);
    painter->setFont(font);
    const QFontMetricsF fm(font);
    if (!source_ || sourceLength_ == 0) {
        painter->setPen(muted_);
        QFont uiFont(QStringLiteral("DejaVu Sans"));
        uiFont.setPixelSize(14);
        painter->setFont(uiFont);
        painter->drawText(boundingRect().adjusted(20, 20, -20, -20), Qt::AlignCenter,
                          document_ ? tr("This byte stream is empty.") : tr("No firmware image is open."));
        return;
    }
    const int bpr = bytesPerRow_;
    const int groupBytes = std::max(1, std::min(grouping_, bpr));
    const double groupGap = groupBytes > 1 ? charWidth_ * 0.75 : 0.0;
    const double pad = 12.0;
    const int addrChars = 8;
    const double xAddr = pad;
    const double xHex = pad + addrChars * charWidth_ + 20.0;
    const int groups = (bpr + groupBytes - 1) / groupBytes;
    const double hexWidth = bpr * 2.0 * charWidth_ + std::max(0, groups - 1) * groupGap;
    const double xAscii = xHex + hexWidth + charWidth_ * 2.0;
    const double top = 4.0;

    painter->fillRect(QRectF(0, 0, xHex - charWidth_ * 1.5, height()), gutter_);

    const int firstRow = static_cast<int>(std::floor(scrollLine_));
    const double frac = scrollLine_ - firstRow;
    const int rows = static_cast<int>(std::ceil(height() / rowHeight_)) + 1;
    const double baseY = top - frac * rowHeight_;
    const uint64_t displayBase = document_ ? document_->hexDisplayBase_ : 0;
    const uint64_t highlightStart = document_ ? document_->hexHighlightStart_ : kInvalidOffset;
    const uint64_t highlightEnd = (highlightStart != kInvalidOffset && document_) ? highlightStart + document_->hexHighlightLength_ : 0;

    for (int r = 0; r < rows; ++r) {
        const uint64_t rowIndex = static_cast<uint64_t>(firstRow + r);
        const uint64_t lineOffset = rowIndex * static_cast<uint64_t>(bpr);
        if (lineOffset >= sourceLength_)
            break;
        const uint64_t rowBytes = std::min<uint64_t>(static_cast<uint64_t>(bpr), sourceLength_ - lineOffset);
        const Bytes bytes = source_->read(lineOffset, rowBytes);
        const double y = baseY + r * rowHeight_;
        const double baseline = y + fm.ascent() + 2.0;
        if (y + rowHeight_ < 0.0 || y > height())
            continue;

        // Address gutter.
        painter->setPen(muted_);
        const QString addr = QStringLiteral("%1").arg(displayBase + lineOffset, addrChars, 16, QLatin1Char('0')).toUpper();
        painter->drawText(QPointF(xAddr, baseline), addr);

        for (uint64_t k = 0; k < rowBytes; ++k) {
            const uint64_t offset = lineOffset + k;
            const double cellX = xHex + static_cast<double>(k) * 2.0 * charWidth_
                                 + static_cast<double>(k / static_cast<uint64_t>(groupBytes)) * groupGap;
            const double asciiX = xAscii + static_cast<double>(k) * charWidth_;
            QColor bg;
            if (document_ && document_->hexActiveHit_ >= 0 && document_->hexActiveHit_ < document_->hexSearchHits_.size()) {
                const auto &hit = document_->hexSearchHits_[document_->hexActiveHit_];
                if (offset >= hit.first && offset < hit.first + hit.second)
                    bg = activeSearch_;
            }
            if (!bg.isValid() && document_) {
                for (const auto &hit : document_->hexSearchHits_) {
                    if (offset >= hit.first && offset < hit.first + hit.second) {
                        bg = searchMatch_;
                        break;
                    }
                }
            }
            if (!bg.isValid() && highlightStart != kInvalidOffset && offset >= highlightStart && offset < highlightEnd)
                bg = nodeHighlight_;
            if (offset >= selectionStart_ && offset < selectionStart_ + selectionLength_)
                bg = selection_;
            if (bg.isValid()) {
                painter->fillRect(QRectF(cellX - 1.0, y, 2.0 * charWidth_ + 1.0, rowHeight_), bg);
                painter->fillRect(QRectF(asciiX - 0.5, y, charWidth_, rowHeight_), bg);
            }
            const uint8_t byte = bytes[static_cast<size_t>(k)];
            painter->setPen(text_);
            painter->drawText(QPointF(cellX, baseline), hexByte(byte));
            const QChar ch = (byte >= 0x20 && byte <= 0x7E) ? QChar(byte) : QLatin1Char('.');
            painter->setPen((byte >= 0x20 && byte <= 0x7E) ? text_ : muted_);
            painter->drawText(QPointF(asciiX, baseline), QString(ch));
        }
    }

    if (hasActiveFocus()) {
        painter->setPen(QPen(text_, 1.0));
        painter->setBrush(Qt::NoBrush);
        painter->drawRect(boundingRect().adjusted(0.5, 0.5, -0.5, -0.5));
    }
}

void HexView::mousePressEvent(QMouseEvent *event)
{
    setFocus(true);
    forceActiveFocus();
    if (event->button() != Qt::LeftButton) {
        event->ignore();
        return;
    }
    const double rowD = scrollLine_ + (event->position().y() - 4.0) / rowHeight_;
    const qint64 row = static_cast<qint64>(std::floor(rowD));
    const qint64 offset = byteAt(row, event->position().x());
    if (offset >= 0) {
        const bool shift = (event->modifiers() & Qt::ShiftModifier) != 0;
        if (shift) {
            const uint64_t u = static_cast<uint64_t>(offset);
            const uint64_t start = std::min<uint64_t>(selectionAnchor_, u);
            const uint64_t end = std::max<uint64_t>(selectionAnchor_, u);
            setSelection(start, end - start + 1);
        } else {
            selectionAnchor_ = static_cast<uint64_t>(offset);
            setSelection(static_cast<uint64_t>(offset), 1);
        }
        dragging_ = true;
    }
    event->accept();
}

void HexView::mouseMoveEvent(QMouseEvent *event)
{
    if (!dragging_ || !(event->buttons() & Qt::LeftButton)) {
        event->ignore();
        return;
    }
    const double rowD = scrollLine_ + (event->position().y() - 4.0) / rowHeight_;
    const qint64 row = static_cast<qint64>(std::floor(rowD));
    const qint64 offset = byteAt(row, event->position().x());
    if (offset >= 0) {
        const uint64_t u = static_cast<uint64_t>(offset);
        const uint64_t start = std::min<uint64_t>(selectionAnchor_, u);
        const uint64_t end = std::max<uint64_t>(selectionAnchor_, u);
        setSelection(start, end - start + 1);
    }
    event->accept();
}

void HexView::mouseReleaseEvent(QMouseEvent *event)
{
    dragging_ = false;
    event->accept();
}

void HexView::wheelEvent(QWheelEvent *event)
{
    const int delta = event->angleDelta().y();
    if (delta == 0) {
        event->ignore();
        return;
    }
    const double lines = (delta / 120.0) * 3.0;
    setScrollLine(scrollLine_ - lines);
    event->accept();
}

void HexView::moveCursor(qint64 delta, bool extend)
{
    const uint64_t len = streamLength();
    if (len == 0)
        return;
    const qint64 current = selectionLength_ > 0 ? static_cast<qint64>(selectionStart_ + selectionLength_ - 1) : 0;
    const qint64 target = std::clamp<qint64>(current + delta, 0, static_cast<qint64>(len - 1));
    if (extend) {
        const uint64_t u = static_cast<uint64_t>(target);
        const uint64_t start = std::min<uint64_t>(selectionAnchor_, u);
        const uint64_t end = std::max<uint64_t>(selectionAnchor_, u);
        selectionStart_ = start;
        selectionLength_ = end - start + 1;
    } else {
        selectionAnchor_ = static_cast<uint64_t>(target);
        selectionStart_ = static_cast<uint64_t>(target);
        selectionLength_ = 1;
    }
    const double line = static_cast<double>(selectionStart_ / static_cast<uint64_t>(bytesPerRow_));
    if (line < scrollLine_)
        setScrollLine(line);
    else if (line >= scrollLine_ + visibleLines())
        setScrollLine(line - visibleLines() + 1.0);
    emit selectionChanged();
    update();
}

void HexView::keyPressEvent(QKeyEvent *event)
{
    const bool shift = (event->modifiers() & Qt::ShiftModifier) != 0;
    const bool ctrl = (event->modifiers() & Qt::ControlModifier) != 0;
    switch (event->key()) {
    case Qt::Key_Left: moveCursor(-1, shift); break;
    case Qt::Key_Right: moveCursor(1, shift); break;
    case Qt::Key_Up: moveCursor(-bytesPerRow_, shift); break;
    case Qt::Key_Down: moveCursor(bytesPerRow_, shift); break;
    case Qt::Key_PageUp: moveCursor(-static_cast<qint64>(visibleLines()) * bytesPerRow_, shift); break;
    case Qt::Key_PageDown: moveCursor(static_cast<qint64>(visibleLines()) * bytesPerRow_, shift); break;
    case Qt::Key_Home:
        if (ctrl) {
            moveCursor(-static_cast<qint64>(streamLength()), shift);
        } else {
            const uint64_t lineStart = (selectionLength_ > 0 ? selectionStart_ : 0) / static_cast<uint64_t>(bytesPerRow_) * static_cast<uint64_t>(bytesPerRow_);
            moveCursor(static_cast<qint64>(lineStart) - static_cast<qint64>(selectionLength_ > 0 ? selectionStart_ : 0), shift);
        }
        break;
    case Qt::Key_End:
        if (ctrl) {
            moveCursor(static_cast<qint64>(streamLength()), shift);
        } else {
            const uint64_t cur = selectionLength_ > 0 ? selectionStart_ : 0;
            const uint64_t lineEnd = std::min<uint64_t>(streamLength() - 1, cur / static_cast<uint64_t>(bytesPerRow_) * static_cast<uint64_t>(bytesPerRow_) + static_cast<uint64_t>(bytesPerRow_ - 1));
            moveCursor(static_cast<qint64>(lineEnd) - static_cast<qint64>(cur), shift);
        }
        break;
    case Qt::Key_A:
        if (ctrl)
            selectAll();
        else
            event->ignore();
        break;
    case Qt::Key_C:
        if (ctrl)
            copySelectionHex();
        else
            event->ignore();
        break;
    default:
        event->ignore();
        return;
    }
    event->accept();
}

void HexView::geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry)
{
    QQuickPaintedItem::geometryChange(newGeometry, oldGeometry);
    updateScrollBounds();
    emit scrollChanged();
    update();
}

void HexView::focusInEvent(QFocusEvent *event)
{
    QQuickPaintedItem::focusInEvent(event);
    update();
}

void HexView::focusOutEvent(QFocusEvent *event)
{
    QQuickPaintedItem::focusOutEvent(event);
    emit focusLost();
    update();
}

} // namespace fs
