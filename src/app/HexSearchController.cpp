#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "search/Search.h"

#include <QPointer>

#include <algorithm>
#include <functional>

namespace fs {

void AppController::attachHexSourceFromNode(ImageDocument *doc, int nodeId, bool jump)
{
    if (!doc)
        return;
    FirmwareNode *node = doc->treeModel_->node(nodeId);
    if (!node)
        return;
    std::shared_ptr<const ByteSource> stream;
    QString provenance;
    bool derived = false;
    if (node->derived) {
        stream = node->source;
        provenance = node->provenance;
        derived = true;
    } else {
        stream = doc->fileSource_;
        provenance = trApp("Original image bytes (physical offsets)");
        derived = false;
    }
    if (!stream)
        return;
    uint64_t start = node->sourceOffset;
    if (node->type == NodeType::Image)
        start = 0;
    const uint64_t length = node->type == NodeType::Image && !node->derived ? stream->size() : node->size;
    const uint64_t clampedStart = stream->size() ? std::min(start, stream->size() - 1) : 0;
    const uint64_t clampedLen = std::max<uint64_t>(1, std::min<uint64_t>(length, stream->size() - clampedStart));
    doc->setHexHighlight(clampedStart, clampedLen);
    hexSelStart_ = clampedStart;
    hexSelLength_ = clampedLen;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    if (jump && stream->size() > 0)
        doc->requestHexJump(clampedStart, clampedLen);
}

void AppController::refreshHexInspection()
{
    ImageDocument *doc = activeDocument();
    hexInspection_.clear();
    if (!doc || !doc->hexSource_) {
        hexInspection_.insert(QStringLiteral("fields"), QVariantList{});
        return;
    }
    QVariantList header;
    header.append(QVariantMap{{QStringLiteral("name"), trApp("Byte stream")}, {QStringLiteral("value"), doc->hexDerived_ ? trApp("Derived / decoded data (logical offsets, not original physical offsets)") : trApp("Original image bytes (physical offsets)")}});
    header.append(QVariantMap{{QStringLiteral("name"), trApp("Provenance")}, {QStringLiteral("value"), doc->hexProvenance_}});
    const uint64_t total = doc->hexSource_->size();
    if (hexSelLength_ == 0 || hexSelStart_ >= total) {
        header.append(QVariantMap{{QStringLiteral("name"), trApp("Selection")}, {QStringLiteral("value"), trApp("No bytes selected. Click, drag or use the keyboard in the hex viewer to inspect bytes.")}});
        hexInspection_.insert(QStringLiteral("fields"), header);
        return;
    }
    hexSelStart_ = std::min<uint64_t>(hexSelStart_, total - 1);
    const uint64_t requested = hexSelLength_;
    uint64_t take = std::min<uint64_t>(hexSelLength_, total - hexSelStart_);
    if (take > 4ULL * 1024 * 1024)
        take = 1024 * 1024;
    const Bytes bytes = doc->hexSource_->read(hexSelStart_, take);
    const HexInspection inspection = inspectBytes(bytes, doc->hexDisplayBase_ + hexSelStart_);
    for (const InspectionField &f : inspection.fields)
        header.append(QVariantMap{{QStringLiteral("name"), f.name}, {QStringLiteral("value"), f.value}});
    if (requested > take)
        header.append(QVariantMap{{QStringLiteral("name"), trApp("Large selection notice")}, {QStringLiteral("value"), trApp("Inspector shows and hashes the first %1 bytes of a %2-byte selection. Copy actions use the full selection.").arg(take).arg(requested)}});
    hexInspection_.insert(QStringLiteral("fields"), header);
    hexInspection_.insert(QStringLiteral("offset"), static_cast<double>(doc->hexDisplayBase_ + hexSelStart_));
    hexInspection_.insert(QStringLiteral("length"), static_cast<double>(take));
}

void AppController::updateHexSelection(quint64 start, quint64 length)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->hexSource_)
        return;
    const uint64_t total = doc->hexSource_->size();
    if (total == 0) {
        hexSelStart_ = 0;
        hexSelLength_ = 0;
    } else {
        hexSelStart_ = std::min<uint64_t>(start, total - 1);
        hexSelLength_ = std::min<uint64_t>(length, total - hexSelStart_);
    }
    refreshHexInspection();
    emit hexInspectionChanged();
    if (currentPage_ == QStringLiteral("hex"))
        updateInspector();
}

QVariantList AppController::hexSearchHits() const
{
    QVariantList list;
    for (const auto &hit : hexSearchHits_) {
        list.append(QVariantMap{{QStringLiteral("offset"), formatOffset(hit.first)}, {QStringLiteral("length"), static_cast<double>(hit.second)}});
    }
    return list;
}

void AppController::setHexSearchState(const QVector<QPair<uint64_t, uint64_t>> &hits, int active, const QString &status)
{
    hexSearchHits_ = hits;
    hexSearchActive_ = (active >= 0 && active < hits.size()) ? active : -1;
    hexSearchStatus_ = status;
    if (ImageDocument *doc = activeDocument())
        doc->setHexSearchHits(hits, hexSearchActive_);
    emit hexSearchChanged();
    if (currentPage_ == QStringLiteral("hex"))
        updateInspector();
}

void AppController::searchHex(const QString &query, const QString &mode)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->hexSource_) {
        hexSearchStatus_ = trApp("No byte stream is available to search.");
        emit hexSearchChanged();
        return;
    }
    lastHexQuery_ = query;
    lastHexMode_ = mode;
    BytePattern pattern;
    if (mode == QStringLiteral("text")) {
        const QByteArray utf8 = query.toUtf8();
        if (utf8.isEmpty()) {
            setHexSearchState({}, -1, trApp("Enter text to search for."));
            return;
        }
        pattern.bytes = utf8;
        pattern.mask = QByteArray(utf8.size(), static_cast<char>(0xFF));
        pattern.valid = true;
    } else if (mode == QStringLiteral("utf16le")) {
        const QByteArray bytes = query.toUtf8().isEmpty() ? QByteArray() : [&]() {
            QByteArray out;
            const ushort *u = query.utf16();
            for (qsizetype i = 0; i < query.size(); ++i) {
                out.append(static_cast<char>(u[i] & 0xFF));
                out.append(static_cast<char>(u[i] >> 8));
            }
            return out;
        }();
        if (bytes.isEmpty()) {
            setHexSearchState({}, -1, trApp("Enter text to search for."));
            return;
        }
        pattern.bytes = bytes;
        pattern.mask = QByteArray(bytes.size(), static_cast<char>(0xFF));
        pattern.valid = true;
    } else {
        pattern = parseBytePattern(query);
        if (!pattern.valid) {
            setHexSearchState({}, -1, pattern.error);
            return;
        }
    }
    if (pattern.bytes.size() > 256) {
        setHexSearchState({}, -1, trApp("Search pattern is too long (maximum 256 bytes)."));
        return;
    }
    const uint64_t plen = static_cast<uint64_t>(pattern.bytes.size());
    auto source = doc->hexSource_;
    const QPointer<ImageDocument> docPtr(doc);
    cancelJobsByTag(QStringLiteral("hexsearch"));
    setHexSearchState({}, -1, trApp("Searching byte stream..."));
    auto hits = std::make_shared<QVector<QPair<uint64_t, uint64_t>>>();
    startJob(trApp("Hex search"), QStringLiteral("hexsearch"), [hits, source, pattern, plen](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 const SearchResult r = searchBytes(*source, pattern, 0, 2000, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100, trApp("Searching byte stream..."));
                 });
                 if (!r.ok)
                     throw std::runtime_error(r.error.toStdString());
                 for (uint64_t hit : r.hits)
                     hits->append({hit, plen}); }, [this, hits, docPtr]() {
                 if (!docPtr || docPtr->closed || activeDocument() != docPtr.data())
                     return;
                 if (hits->isEmpty()) {
                     setHexSearchState({}, -1, trApp("No matches found for the current query."));
                     return;
                 }
                 setHexSearchState(*hits, 0, trApp("Hit 1 of %1 at %2").arg(hits->size()).arg(formatOffset(hits->first().first)));
                 docPtr->requestHexJump(hits->first().first, hits->first().second); }, [this, docPtr](const QString &error) {
                 if (!docPtr || docPtr->closed || activeDocument() != docPtr.data())
                     return;
                 if (error == QStringLiteral("__fs_cancelled__"))
                     setHexSearchState({}, -1, trApp("Search cancelled."));
                 else
                     setHexSearchState({}, -1, trApp("Search failed: %1").arg(error)); });
}

void AppController::hexNextHit()
{
    ImageDocument *doc = activeDocument();
    if (!doc || hexSearchHits_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Run a hex search first."));
        return;
    }
    const int next = hexSearchActive_ < 0 ? 0 : (hexSearchActive_ + 1) % hexSearchHits_.size();
    setHexSearchState(hexSearchHits_, next, trApp("Hit %1 of %2 at %3").arg(next + 1).arg(hexSearchHits_.size()).arg(formatOffset(hexSearchHits_[next].first)));
    doc->requestHexJump(hexSearchHits_[next].first, hexSearchHits_[next].second);
}

void AppController::hexPrevHit()
{
    ImageDocument *doc = activeDocument();
    if (!doc || hexSearchHits_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Run a hex search first."));
        return;
    }
    const int prev = hexSearchActive_ <= 0 ? static_cast<int>(hexSearchHits_.size()) - 1 : hexSearchActive_ - 1;
    setHexSearchState(hexSearchHits_, prev, trApp("Hit %1 of %2 at %3").arg(prev + 1).arg(hexSearchHits_.size()).arg(formatOffset(hexSearchHits_[prev].first)));
    doc->requestHexJump(hexSearchHits_[prev].first, hexSearchHits_[prev].second);
}

void AppController::saveHexSearch()
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before saving search queries."));
        return;
    }
    if (lastHexQuery_.trimmed().isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Run a hex search before saving it."));
        return;
    }
    QString err;
    const QString name = trApp("Hex search: %1").arg(lastHexQuery_.left(40));
    if (!projectStore().addSavedSearch(name, lastHexQuery_, lastHexMode_.isEmpty() ? QStringLiteral("hex") : lastHexMode_, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Saved search query to the project."));
}

} // namespace fs
