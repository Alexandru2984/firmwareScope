#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "app/VisualItems.h"
#include "reporting/Reporting.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <functional>

namespace fs {

namespace {

QString excerptHtml(const std::shared_ptr<const ByteSource> &source, uint64_t changedStart, uint64_t changedLen)
{
    if (!source || source->size() == 0)
        return QStringLiteral("<div style=\"opacity:0.6\">(empty stream)</div>");
    const uint64_t total = source->size();
    uint64_t rowStart = 0;
    uint64_t highlightStart = 0;
    uint64_t highlightEnd = 0;
    uint64_t displayLen = 0;
    if (changedLen == 0) {
        const uint64_t anchor = std::min(changedStart, total);
        rowStart = (anchor >= 64 ? anchor - 64 : 0) & ~uint64_t(15);
        displayLen = std::min<uint64_t>(160, total - rowStart);
    } else {
        const uint64_t start = std::min(changedStart, total - 1);
        const uint64_t take = std::min<uint64_t>(changedLen, 160);
        const uint64_t windowStart = start >= 48 ? start - 48 : 0;
        rowStart = windowStart & ~uint64_t(15);
        highlightStart = start;
        highlightEnd = start + take;
        displayLen = std::min<uint64_t>(total - rowStart, (highlightEnd - rowStart) + 48 + (highlightEnd - rowStart) % 16);
    }
    QString html = QStringLiteral("<div style=\"font-family:'DejaVu Sans Mono','Courier New',monospace; font-size:12px; line-height:1.5; white-space:pre;\">");
    for (uint64_t row = rowStart; row < rowStart + displayLen; row += 16) {
        const uint64_t len = std::min<uint64_t>(16, std::min(total - row, rowStart + displayLen - row));
        const Bytes bytes = source->read(row, len);
        QString line = QStringLiteral("<span style=\"opacity:0.60\">%1</span>  ").arg(formatOffset(row));
        QString ascii = QStringLiteral("  ");
        for (uint64_t k = 0; k < len; ++k) {
            const uint64_t off = row + k;
            const bool hl = changedLen > 0 && off >= highlightStart && off < highlightEnd;
            const QString hexPair = QStringLiteral("%1").arg(bytes[static_cast<size_t>(k)], 2, 16, QLatin1Char('0')).toUpper();
            if (hl) {
                line += QStringLiteral("<span style=\"background-color:#d97706;color:#111827;font-weight:700;\">") + hexPair + QStringLiteral("</span> ");
            } else {
                line += hexPair + QLatin1Char(' ');
            }
            const uint8_t b = bytes[static_cast<size_t>(k)];
            QString ch = (b >= 0x20 && b <= 0x7E) ? QString(QChar(b)).toHtmlEscaped() : QStringLiteral(".");
            if (hl)
                ascii += QStringLiteral("<span style=\"background-color:#d97706;color:#111827;font-weight:700;\">") + ch + QStringLiteral("</span>");
            else
                ascii += ch;
        }
        html += line + QLatin1Char('\n') + ascii + QLatin1Char('\n');
        if (len < 16)
            break;
    }
    if (changedLen > 160)
        html += QStringLiteral("<span style=\"opacity:0.6\">... changed region truncated in this preview (first 160 bytes highlighted) ...</span>\n");
    html += QStringLiteral("</div>");
    return html;
}

} // namespace

void AppController::setCompareAIndex(int index)
{
    if (index < -1 || index >= static_cast<int>(documents_.size()) || compareAIndex_ == index)
        return;
    compareAIndex_ = index;
    emit compareSelectionChanged();
}

void AppController::setCompareBIndex(int index)
{
    if (index < -1 || index >= static_cast<int>(documents_.size()) || compareBIndex_ == index)
        return;
    compareBIndex_ = index;
    emit compareSelectionChanged();
}

void AppController::runRawCompare()
{
    ImageDocument *docA = documentAt(compareAIndex_);
    ImageDocument *docB = documentAt(compareBIndex_);
    if (!docA || !docB) {
        rawCompareState_ = QStringLiteral("failed");
        rawCompareError_ = trApp("Select two open images (A and B) in the compare workspace.");
        rawSummary_.clear();
        rawSummary_.insert(QStringLiteral("error"), rawCompareError_);
        emit rawCompareChanged();
        return;
    }
    cancelJobsByTag(QStringLiteral("compare-raw"));
    const quint64 gen = ++rawCompareGeneration_;
    rawSourceA_ = docA->fileSource_;
    rawSourceB_ = docB->fileSource_;
    rawNameA_ = docA->name();
    rawNameB_ = docB->name();
    rawShaA_ = docA->sha256_;
    rawShaB_ = docB->sha256_;
    rawReady_ = false;
    rawCompareState_ = QStringLiteral("running");
    rawCompareError_.clear();
    rawSummary_.clear();
    emit rawCompareChanged();
    auto result = std::make_shared<RawCompareResult>();
    startJob(trApp("Raw binary comparison"), QStringLiteral("compare-raw"), [result, a = rawSourceA_, b = rawSourceB_](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Comparing bytes..."));
                 *result = compareRaw(*a, *b, {}, token, [&](uint64_t done, uint64_t total) {
                     report(5 + static_cast<int>(90.0 * (total ? static_cast<double>(done) / static_cast<double>(total) : 1.0)), trApp("Comparing bytes..."));
                 });
                 if (!result->ok)
                     throw std::runtime_error(result->error.toStdString()); }, [this, gen, result]() {
                 if (gen != rawCompareGeneration_)
                     return;
                 rawResult_ = *result;
                 rawReady_ = true;
                 rawCompareState_ = QStringLiteral("done");
                 rawCompareError_.clear();
                 recordTimeline(QStringLiteral("compare"), trApp("Raw comparison completed"),
                                trApp("%1 vs %2 · %3 changed byte(s)").arg(rawNameA_, rawNameB_).arg(rawResult_.changedBytesA));
                 QList<QVariantMap> rows;
                 constexpr size_t kRowCap = 20000;
                 const size_t count = std::min<size_t>(rawResult_.segments.size(), kRowCap);
                 for (size_t i = 0; i < count; ++i) {
                     const RawDiffSegment &s = rawResult_.segments[i];
                     QVariantMap m;
                     m.insert(QStringLiteral("index"), static_cast<int>(i));
                     m.insert(QStringLiteral("kind"), rawChangeKey(s.kind));
                     m.insert(QStringLiteral("kindLabel"), rawChangeLabel(s.kind));
                     m.insert(QStringLiteral("offsetA"), formatOffset(s.offsetA));
                     m.insert(QStringLiteral("offsetB"), formatOffset(s.offsetB));
                     m.insert(QStringLiteral("lengthA"), static_cast<double>(s.lengthA));
                     m.insert(QStringLiteral("lengthB"), static_cast<double>(s.lengthB));
                     m.insert(QStringLiteral("summary"), trApp("A[%1 +%2]  B[%3 +%4]").arg(formatOffset(s.offsetA)).arg(s.lengthA).arg(formatOffset(s.offsetB)).arg(s.lengthB));
                     rows.append(m);
                 }
                 rawDiffModel_->setRecords(rows);
                 rawSummary_.clear();
                 rawSummary_.insert(QStringLiteral("equalBytes"), static_cast<double>(rawResult_.equalBytes));
                 rawSummary_.insert(QStringLiteral("changedBytesA"), static_cast<double>(rawResult_.changedBytesA));
                 rawSummary_.insert(QStringLiteral("changedBytesB"), static_cast<double>(rawResult_.changedBytesB));
                 rawSummary_.insert(QStringLiteral("removedBytes"), static_cast<double>(rawResult_.removedBytes));
                 rawSummary_.insert(QStringLiteral("insertedBytes"), static_cast<double>(rawResult_.insertedBytes));
                 rawSummary_.insert(QStringLiteral("segmentCount"), static_cast<double>(rawResult_.segmentCount));
                 rawSummary_.insert(QStringLiteral("truncated"), rawResult_.truncated || rawResult_.segments.size() > count);
                 rawSummary_.insert(QStringLiteral("approximate"), rawResult_.approximate);
                 rawSummary_.insert(QStringLiteral("algorithmNote"), rawResult_.algorithmNote);
                 rawSummary_.insert(QStringLiteral("nameA"), rawNameA_);
                 rawSummary_.insert(QStringLiteral("nameB"), rawNameB_);
                 rawSummary_.insert(QStringLiteral("shaA"), rawShaA_);
                 rawSummary_.insert(QStringLiteral("shaB"), rawShaB_);
                 emit rawCompareChanged();
                 // Select the first non-equal segment for immediate navigation.
                 selectedRawRow_ = -1;
                 for (size_t i = 0; i < count; ++i) {
                     if (rawResult_.segments[i].kind != RawChangeKind::Equal) {
                         selectRawDiffRow(static_cast<int>(i));
                         break;
                     }
                 }
                 if (projectStore().isOpen()) {
                     QJsonObject summary;
                     summary.insert(QStringLiteral("mode"), QStringLiteral("raw"));
                     summary.insert(QStringLiteral("segmentCount"), static_cast<double>(rawResult_.segmentCount));
                     summary.insert(QStringLiteral("equalBytes"), static_cast<double>(rawResult_.equalBytes));
                     summary.insert(QStringLiteral("changedBytesA"), static_cast<double>(rawResult_.changedBytesA));
                     summary.insert(QStringLiteral("removedBytes"), static_cast<double>(rawResult_.removedBytes));
                     summary.insert(QStringLiteral("insertedBytes"), static_cast<double>(rawResult_.insertedBytes));
                     summary.insert(QStringLiteral("truncated"), rawResult_.truncated);
                     QString historyErr;
                     projectStore().addComparisonRecord(rawShaA_, rawShaB_, QStringLiteral("raw"),
                                                  QString::fromUtf8(QJsonDocument(summary).toJson(QJsonDocument::Compact)), &historyErr);
                     if (!historyErr.isEmpty())
                         showMessage(QStringLiteral("warning"), trApp("Comparison history could not be stored: %1").arg(historyErr));
                 }
                 showMessage(QStringLiteral("info"), trApp("Raw comparison completed: %1 equal, %2 changed (A), %3 only in A, %4 only in B.")
                                 .arg(rawResult_.equalBytes).arg(rawResult_.changedBytesA).arg(rawResult_.removedBytes).arg(rawResult_.insertedBytes)); }, [this, gen](const QString &error) {
                 if (gen != rawCompareGeneration_)
                     return;
                 if (error == QStringLiteral("__fs_cancelled__")) {
                     rawCompareState_ = QStringLiteral("failed");
                     rawCompareError_ = trApp("Comparison cancelled.");
                 } else {
                     rawCompareState_ = QStringLiteral("failed");
                     rawCompareError_ = error;
                 }
                 rawSummary_.clear();
                 rawSummary_.insert(QStringLiteral("error"), rawCompareError_);
                 emit rawCompareChanged(); });
}

void AppController::runStructuralCompare()
{
    ImageDocument *docA = documentAt(compareAIndex_);
    ImageDocument *docB = documentAt(compareBIndex_);
    if (!docA || !docB) {
        structCompareState_ = QStringLiteral("failed");
        structCompareError_ = trApp("Select two open images (A and B) in the compare workspace.");
        structSummary_.clear();
        structSummary_.insert(QStringLiteral("error"), structCompareError_);
        emit structCompareChanged();
        return;
    }
    cancelJobsByTag(QStringLiteral("compare"));
    const quint64 gen = ++compareGeneration_;
    structNameA_ = docA->name();
    structNameB_ = docB->name();
    structShaA_ = docA->sha256_;
    structShaB_ = docB->sha256_;
    auto srcA = docA->fileSource_;
    auto srcB = docB->fileSource_;
    structReady_ = false;
    revisionResult_ = RevisionComparisonResult{};
    updateSummary_ = UpdateSummary{};
    refreshUpdateSummary();
    structCompareState_ = QStringLiteral("running");
    structCompareError_.clear();
    structSummary_.clear();
    auto result = std::make_shared<RevisionComparisonResult>();
    auto stringsA = docA->stringsReady ? std::make_shared<StringScanResult>(docA->strings_) : nullptr;
    auto stringsB = docB->stringsReady ? std::make_shared<StringScanResult>(docB->strings_) : nullptr;
    auto ghidraA = !docA->ghidraAnalyses_.empty() ? std::make_shared<GhidraAnalysisResult>(docA->ghidraAnalyses_.back()) : nullptr;
    auto ghidraB = !docB->ghidraAnalyses_.empty() ? std::make_shared<GhidraAnalysisResult>(docB->ghidraAnalyses_.back()) : nullptr;
    auto amlA = docA->amlState_ == QStringLiteral("done") ? std::make_shared<AmlAnalysisResult>(docA->aml_) : nullptr;
    auto amlB = docB->amlState_ == QStringLiteral("done") ? std::make_shared<AmlAnalysisResult>(docB->aml_) : nullptr;
    auto structuresA = docA->structuresState_ == QStringLiteral("done") ? std::make_shared<StructureScanResult>(docA->structures_) : nullptr;
    auto structuresB = docB->structuresState_ == QStringLiteral("done") ? std::make_shared<StructureScanResult>(docB->structures_) : nullptr;
    auto semantic = std::make_shared<SemanticComparisonResult>();
    auto update = std::make_shared<UpdateSummary>();
    const QString labelA = docA->name();
    const QString labelB = docB->name();
    emit structCompareChanged();
    startJob(trApp("Structural firmware comparison"), QStringLiteral("compare"), [result, semantic, update, srcA, srcB, stringsA, stringsB, ghidraA, ghidraB, amlA, amlB, structuresA, structuresB, labelA, labelB](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Parsing image A..."));
                 auto a = parseFirmware(srcA, ParseOptions{}, token);
                 report(25, trApp("Parsing image B..."));
                 auto b = parseFirmware(srcB, ParseOptions{}, token);
                 std::optional<StringScanResult> localA, localB;
                 const StringScanResult *strA = nullptr;
                 const StringScanResult *strB = nullptr;
                 if (stringsA) {
                     strA = stringsA.get();
                 } else {
                     report(35, trApp("Extracting strings from A..."));
                     localA = extractStrings(*srcA, StringOptions{4, 1024, 5000, true, true, true, true}, token);
                     strA = &*localA;
                 }
                 if (stringsB) {
                     strB = stringsB.get();
                 } else {
                     report(45, trApp("Extracting strings from B..."));
                     localB = extractStrings(*srcB, StringOptions{4, 1024, 5000, true, true, true, true}, token);
                     strB = &*localB;
                 }
                 report(55, trApp("Comparing firmware structures, strings and imported functions..."));
                 RevisionComparisonInput input;
                 input.oldImage = a.get();
                 input.newImage = b.get();
                 input.oldStrings = strA;
                 input.newStrings = strB;
                 input.oldGhidra = ghidraA ? ghidraA.get() : nullptr;
                 input.newGhidra = ghidraB ? ghidraB.get() : nullptr;
                 input.oldLabel = labelA;
                 input.newLabel = labelB;
                 *result = compareRevisions(input, token);
                 if (!result->ok)
                     throw std::runtime_error(result->error.toStdString());
                 report(85, trApp("Classifying semantic changes, ACPI tables/methods, dependency expressions and AMD directories..."));
                 AcpiScanResult acpiA = scanAcpiInFirmware(*a, token);
                 AcpiScanResult acpiB = scanAcpiInFirmware(*b, token);
                 AmlAnalysisOptions fallbackOpts;
                 fallbackOpts.useExternal = false;
                 AmlAnalysisResult localAmlA, localAmlB;
                 const AmlAnalysisResult *useAmlA = amlA.get();
                 const AmlAnalysisResult *useAmlB = amlB.get();
                 if (!useAmlA) {
                     localAmlA = analyzeAml(acpiA, fallbackOpts, token);
                     useAmlA = &localAmlA;
                 }
                 if (!useAmlB) {
                     localAmlB = analyzeAml(acpiB, fallbackOpts, token);
                     useAmlB = &localAmlB;
                 }
                 StructureScanResult localStructA, localStructB;
                 const StructureScanResult *useStructA = structuresA.get();
                 const StructureScanResult *useStructB = structuresB.get();
                 if (!useStructA) {
                     localStructA = scanFirmwareStructures(*srcA, {}, token);
                     useStructA = &localStructA;
                 }
                 if (!useStructB) {
                     localStructB = scanFirmwareStructures(*srcB, {}, token);
                     useStructB = &localStructB;
                 }
                 SemanticComparisonInputs semIn;
                 semIn.oldImage = a.get();
                 semIn.newImage = b.get();
                 semIn.structural = &result->structural;
                 semIn.oldAcpi = &acpiA;
                 semIn.newAcpi = &acpiB;
                 semIn.oldAml = useAmlA;
                 semIn.newAml = useAmlB;
                 semIn.oldStructures = useStructA;
                 semIn.newStructures = useStructB;
                 *semantic = compareSemantic(semIn, token);
                 if (!semantic->ok)
                     throw std::runtime_error(semantic->error.toStdString());
                 report(95, trApp("Summarizing module versions, microcode and protections..."));
                 *update = summarizeUpdate(*a, *b, token);
                 report(100, trApp("Revision and semantic comparison complete")); }, [this, gen, result, semantic, update]() {
                 if (gen != compareGeneration_)
                     return;
                 revisionResult_ = *result;
                 semanticResult_ = *semantic;
                 refreshSemanticModels();
                 updateSummary_ = std::move(*update);
                 refreshUpdateSummary();
                 structResult_ = revisionResult_.structural;
                 structResult_.comparable = structResult_.firmwareVolumesCompared > 0;
                 structReady_ = true;
                 structCompareState_ = QStringLiteral("done");
                 structCompareError_.clear();
                 recordTimeline(QStringLiteral("compare"), trApp("Structural revision comparison completed"),
                                trApp("%1 vs %2 · %3 change entry(ies)").arg(structNameA_, structNameB_).arg(structResult_.entries.size()));
                 QList<QVariantMap> rows;
                 int idx = 0;
                 for (const StructuralDiffEntry &e : structResult_.entries) {
                     QVariantMap m;
                     m.insert(QStringLiteral("index"), idx++);
                     m.insert(QStringLiteral("kind"), structuralChangeKey(e.kind));
                     m.insert(QStringLiteral("kindLabel"), structuralChangeLabel(e.kind));
                     m.insert(QStringLiteral("category"), e.category);
                     m.insert(QStringLiteral("nodeType"), e.nodeType);
                     m.insert(QStringLiteral("name"), e.name);
                     m.insert(QStringLiteral("guid"), e.guid);
                     m.insert(QStringLiteral("details"), e.details);
                     m.insert(QStringLiteral("oldOffset"), e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset));
                     m.insert(QStringLiteral("newOffset"), e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset));
                     m.insert(QStringLiteral("oldSize"), static_cast<double>(e.oldSize));
                     m.insert(QStringLiteral("newSize"), static_cast<double>(e.newSize));
                     m.insert(QStringLiteral("confidence"), e.confidence);
                     m.insert(QStringLiteral("depth"), e.depth);
                     rows.append(m);
                 }
                 structDiffModel_->setRecords(rows);
                 structSummary_.clear();
                 structSummary_.insert(QStringLiteral("added"), static_cast<double>(structResult_.added));
                 structSummary_.insert(QStringLiteral("removed"), static_cast<double>(structResult_.removed));
                 structSummary_.insert(QStringLiteral("contentChanged"), static_cast<double>(structResult_.contentChanged));
                 structSummary_.insert(QStringLiteral("metadataChanged"), static_cast<double>(structResult_.metadataChanged));
                 structSummary_.insert(QStringLiteral("moved"), static_cast<double>(structResult_.moved));
                 structSummary_.insert(QStringLiteral("unchanged"), static_cast<double>(structResult_.unchangedCount));
                 structSummary_.insert(QStringLiteral("entriesTotal"), static_cast<double>(structResult_.entriesTotal));
                 structSummary_.insert(QStringLiteral("filesCompared"), static_cast<double>(structResult_.filesCompared));
                 structSummary_.insert(QStringLiteral("volumesCompared"), static_cast<double>(structResult_.firmwareVolumesCompared));
                 structSummary_.insert(QStringLiteral("truncated"), structResult_.truncated);
                 structSummary_.insert(QStringLiteral("comparable"), structResult_.comparable);
                 structSummary_.insert(QStringLiteral("warnings"), structResult_.warnings);
                 structSummary_.insert(QStringLiteral("evidenceSummary"), revisionResult_.evidenceSummary);
                 structSummary_.insert(QStringLiteral("stringsCompared"), revisionResult_.stringsCompared);
                 structSummary_.insert(QStringLiteral("stringsOnlyA"), static_cast<double>(revisionResult_.strings.onlyA));
                 structSummary_.insert(QStringLiteral("stringsOnlyB"), static_cast<double>(revisionResult_.strings.onlyB));
                 structSummary_.insert(QStringLiteral("stringsCommon"), static_cast<double>(revisionResult_.strings.commonUnique));
                 structSummary_.insert(QStringLiteral("functionsCompared"), revisionResult_.functionsCompared);
                 structSummary_.insert(QStringLiteral("functionSymbolMatches"), revisionResult_.functions.symbolMatches);
                 structSummary_.insert(QStringLiteral("functionNormalizedMatches"), revisionResult_.functions.normalizedMatches);
                 structSummary_.insert(QStringLiteral("functionApproxMatches"), revisionResult_.functions.structuralMatches);
                 structSummary_.insert(QStringLiteral("functionAmbiguousMatches"), revisionResult_.functions.ambiguousMatches);
                 structSummary_.insert(QStringLiteral("functionOnlyOld"), revisionResult_.functions.onlyOld);
                 structSummary_.insert(QStringLiteral("functionOnlyNew"), revisionResult_.functions.onlyNew);
                 structSummary_.insert(QStringLiteral("executableChanges"), static_cast<double>(revisionResult_.executableChanges));
                 structSummary_.insert(QStringLiteral("relocationChanges"), static_cast<double>(revisionResult_.relocationChanges));
                 structSummary_.insert(QStringLiteral("paddingOnlyChanges"), static_cast<double>(revisionResult_.paddingOnlyChanges));
                 structSummary_.insert(QStringLiteral("compressionOnlyChanges"), static_cast<double>(revisionResult_.compressionOnlyChanges));
                 structSummary_.insert(QStringLiteral("methodology"), revisionResult_.methodology);
                 structSummary_.insert(QStringLiteral("semanticSummary"), semanticResult_.summary);
                 structSummary_.insert(QStringLiteral("semanticPotentialFunctionalChanges"), semanticResult_.potentialFunctionalChanges);
                 structSummary_.insert(QStringLiteral("semanticAcpiModified"), semanticResult_.acpiTablesModified);
                 structSummary_.insert(QStringLiteral("nameA"), structNameA_);
                 structSummary_.insert(QStringLiteral("nameB"), structNameB_);
                 structSummary_.insert(QStringLiteral("shaA"), structShaA_);
                 structSummary_.insert(QStringLiteral("shaB"), structShaB_);
                 emit structCompareChanged();
                 selectedStructRow_ = structResult_.entries.empty() ? -1 : 0;
                 if (selectedStructRow_ >= 0)
                     selectStructDiffRow(0);
                 if (projectStore().isOpen()) {
                     QJsonObject summary;
                     summary.insert(QStringLiteral("mode"), QStringLiteral("structural"));
                     summary.insert(QStringLiteral("filesCompared"), static_cast<double>(structResult_.filesCompared));
                     summary.insert(QStringLiteral("volumesCompared"), static_cast<double>(structResult_.firmwareVolumesCompared));
                     summary.insert(QStringLiteral("added"), static_cast<double>(structResult_.added));
                     summary.insert(QStringLiteral("removed"), static_cast<double>(structResult_.removed));
                     summary.insert(QStringLiteral("contentChanged"), static_cast<double>(structResult_.contentChanged));
                     summary.insert(QStringLiteral("metadataChanged"), static_cast<double>(structResult_.metadataChanged));
                     summary.insert(QStringLiteral("moved"), static_cast<double>(structResult_.moved));
                     summary.insert(QStringLiteral("methodology"), revisionResult_.methodology);
                     QString historyErr;
                     projectStore().addComparisonRecord(structShaA_, structShaB_, QStringLiteral("structural"),
                                                  QString::fromUtf8(QJsonDocument(summary).toJson(QJsonDocument::Compact)), &historyErr);
                     if (!historyErr.isEmpty())
                         showMessage(QStringLiteral("warning"), trApp("Comparison history could not be stored: %1").arg(historyErr));
                 }
                 showMessage(QStringLiteral("info"), trApp("Structural comparison completed: %1 added, %2 removed, %3 content changed, %4 metadata changed, %5 moved.")
                                 .arg(structResult_.added).arg(structResult_.removed).arg(structResult_.contentChanged)
                                 .arg(structResult_.metadataChanged).arg(structResult_.moved)); }, [this, gen](const QString &error) {
                 if (gen != compareGeneration_)
                     return;
                 structCompareState_ = QStringLiteral("failed");
                 structCompareError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Comparison cancelled.") : error;
                 semanticResult_ = SemanticComparisonResult{};
                 refreshSemanticModels();
                 updateSummary_ = UpdateSummary{};
                 refreshUpdateSummary();
                 structSummary_.clear();
                 structSummary_.insert(QStringLiteral("error"), structCompareError_);
                 emit structCompareChanged(); });
}

void AppController::refreshSemanticModels()
{
    QList<QVariantMap> rows;
    int idx = 0;
    for (const SemanticComponentEntry &e : semanticResult_.entries) {
        if (rows.size() >= 30000)
            break;
        const QString oldOff = e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset);
        const QString newOff = e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset);
        rows.append(QVariantMap{
            {QStringLiteral("index"), idx++},
            {QStringLiteral("componentId"), e.componentId},
            {QStringLiteral("layer"), e.layer},
            {QStringLiteral("nodeType"), e.nodeType},
            {QStringLiteral("name"), e.name},
            {QStringLiteral("guid"), e.guid},
            {QStringLiteral("changeClass"), e.changeClass},
            {QStringLiteral("confidence"), e.confidence},
            {QStringLiteral("potentialFunctional"), e.potentialFunctionalChange},
            {QStringLiteral("requiresInvestigation"), e.requiresFurtherInvestigation},
            {QStringLiteral("oldOffset"), oldOff},
            {QStringLiteral("newOffset"), newOff},
            {QStringLiteral("oldSize"), static_cast<double>(e.oldSize)},
            {QStringLiteral("newSize"), static_cast<double>(e.newSize)},
            {QStringLiteral("oldStableKey"), e.oldStableKey},
            {QStringLiteral("newStableKey"), e.newStableKey},
            {QStringLiteral("details"), e.details},
            {QStringLiteral("search"), e.layer + QLatin1Char(' ') + e.nodeType + QLatin1Char(' ') + e.name + QLatin1Char(' ') + e.guid + QLatin1Char(' ') + e.changeClass + QLatin1Char(' ') + e.confidence + QLatin1Char(' ') + e.details},
        });
    }
    semanticModel_->setRecords(rows);
    semanticProxy_->setFilterText(semanticFilter_);
    semanticSummary_.clear();
    semanticSummary_.insert(QStringLiteral("ok"), semanticResult_.ok);
    semanticSummary_.insert(QStringLiteral("error"), semanticResult_.error);
    semanticSummary_.insert(QStringLiteral("summary"), semanticResult_.summary);
    semanticSummary_.insert(QStringLiteral("methodology"), semanticResult_.methodology);
    semanticSummary_.insert(QStringLiteral("truncated"), semanticResult_.truncated);
    semanticSummary_.insert(QStringLiteral("warnings"), semanticResult_.warnings);
    semanticSummary_.insert(QStringLiteral("entryCount"), static_cast<int>(semanticResult_.entries.size()));
    semanticSummary_.insert(QStringLiteral("acpiTableComparisonCount"), static_cast<int>(semanticResult_.acpiTables.size()));
    semanticSummary_.insert(QStringLiteral("potentialFunctionalChanges"), semanticResult_.potentialFunctionalChanges);
    semanticSummary_.insert(QStringLiteral("metadataOnly"), semanticResult_.metadataOnly);
    semanticSummary_.insert(QStringLiteral("recompressedEquivalent"), semanticResult_.recompressedEquivalent);
    semanticSummary_.insert(QStringLiteral("structuralChanges"), semanticResult_.structuralChanges);
    semanticSummary_.insert(QStringLiteral("acpiTablesModified"), semanticResult_.acpiTablesModified);
    semanticSummary_.insert(QStringLiteral("acpiMethodsAdded"), semanticResult_.acpiMethodsAdded);
    semanticSummary_.insert(QStringLiteral("acpiMethodsRemoved"), semanticResult_.acpiMethodsRemoved);
    semanticSummary_.insert(QStringLiteral("depexChanges"), semanticResult_.depexChanges);
    semanticSummary_.insert(QStringLiteral("amdDirectoryChanges"), semanticResult_.amdDirectoryChanges);
    semanticSummary_.insert(QStringLiteral("countsByLayer"), QVariantMap([&]() {
                                QVariantMap m;
                                for (auto it = semanticResult_.countsByLayer.constBegin(); it != semanticResult_.countsByLayer.constEnd(); ++it)
                                    m.insert(it.key(), it.value());
                                return m;
                            }()));
    emit semanticFilterChanged();
}

void AppController::setSemanticFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (semanticFilter_ == bounded)
        return;
    semanticFilter_ = bounded;
    if (semanticProxy_)
        semanticProxy_->setFilterText(semanticFilter_);
    emit semanticFilterChanged();
}

void AppController::refreshUpdateSummary()
{
    QList<QVariantMap> rows;
    const auto add = [&rows](const char *group, const QString &change, const QString &label, const QString &name, const QString &detail, const QString &guid) {
        rows.append({{QStringLiteral("group"), QString::fromLatin1(group)}, {QStringLiteral("change"), change}, {QStringLiteral("changeLabel"), label}, {QStringLiteral("name"), name}, {QStringLiteral("detail"), detail}, {QStringLiteral("guid"), guid}});
    };
    for (const UpdateProtectionChange &p : updateSummary_.protections)
        add("protections", p.change, updateProtectionLabel(p), p.subject, p.detail, p.guid);
    for (const UpdateMicrocodeChange &m : updateSummary_.microcode)
        add("microcode", m.change, updateMicrocodeLabel(m.change), QString(), updateMicrocodeText(m), QString());
    for (const UpdateModuleChange &m : updateSummary_.modules) {
        const QString version = updateVersionText(m);
        QStringList detail{m.fileType, updateSizeText(m)};
        if (!version.isEmpty())
            detail << trApp("version %1").arg(version);
        add("modules", m.change, updateModuleChangeLabel(m.change), updateModuleName(m), detail.join(QStringLiteral(" · ")), m.guid);
    }
    updateModel_->setRecords(rows);
    updateSummaryInfo_ = {{QStringLiteral("ok"), updateSummary_.ok},
                          {QStringLiteral("error"), updateSummary_.error},
                          {QStringLiteral("headline"), updateSummary_.ok ? updateSummary_.headline() : QString()},
                          {QStringLiteral("protectionsLost"), updateSummary_.protectionCount(QStringLiteral("lost"))},
                          {QStringLiteral("limitations"), updateSummary_.limitations}};
}

void AppController::exportUpdateSummary(const QString &format)
{
    ReportFormat fmt = ReportFormat::Html;
    if (!updateSummary_.ok || !parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("info"), trApp("Compare two versions first."));
        return;
    }
    const QString suggested = QFileInfo(structNameB_).completeBaseName() + QStringLiteral("_update.") + reportFormatKey(fmt);
    const QString path = chooseSaveFile(trApp("Export update summary"), QDir::home().filePath(suggested), trApp("Comparison reports (*.json *.html)"));
    if (path.isEmpty())
        return;
    QString err;
    const QByteArray bytes = renderUpdateSummary(updateSummary_, fmt, structNameA_, structNameB_, structShaA_, structShaB_, &err);
    if (!err.isEmpty() || !writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Could not export comparison: %1").arg(err));
        return;
    }
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(structShaA_, QStringLiteral("update-summary-") + reportFormatKey(fmt), path, &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("compare"), trApp("Exported update summary"), path);
    showMessage(QStringLiteral("info"), trApp("Exported the update summary to %1").arg(path));
}

void AppController::exportSemanticComparisonDialog(const QString &format)
{
    if (!semanticResult_.ok) {
        showMessage(QStringLiteral("info"), trApp("Run a structural comparison first."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("json") && fmt != QStringLiteral("html")) {
        showMessage(QStringLiteral("warning"), trApp("Semantic comparison export supports JSON and HTML."));
        return;
    }
    const QString suggested = QFileInfo(structNameA_).completeBaseName() + QStringLiteral("_semantic_") + QFileInfo(structNameB_).completeBaseName() + QLatin1Char('.') + fmt;
    const QString path = chooseSaveFile(trApp("Export semantic comparison"), QDir::home().filePath(suggested), trApp("Comparison reports (*.json *.html)"));
    if (path.isEmpty())
        return;
    QByteArray bytes;
    if (fmt == QStringLiteral("json")) {
        QJsonObject root = semanticComparisonToJson(semanticResult_);
        bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
    } else {
        bytes = renderSemanticComparisonHtml(semanticResult_, structNameA_, structNameB_);
    }
    QString err;
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Semantic comparison export failed: %1").arg(err));
        return;
    }
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(structShaA_, QStringLiteral("semantic-comparison-") + fmt, path, &dbErr);
        projectStore().addComparisonRecord(structShaA_, structShaB_, QStringLiteral("semantic"), QString::fromUtf8(QJsonDocument(semanticComparisonToJson(semanticResult_)).toJson(QJsonDocument::Compact)), &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("compare"), trApp("Exported semantic comparison (%1)").arg(fmt), path);
    showMessage(QStringLiteral("info"), trApp("Exported semantic comparison (%1 bytes) to %2").arg(bytes.size()).arg(path));
}

void AppController::navigateSemanticEntry(int row, const QString &side)
{
    if (!semanticModel_ || row < 0 || row >= semanticModel_->count())
        return;
    const QVariantMap rec = semanticModel_->recordAt(row);
    const bool oldSide = side.compare(QStringLiteral("A"), Qt::CaseInsensitive) == 0;
    const QString stableKey = oldSide ? rec.value(QStringLiteral("oldStableKey")).toString() : rec.value(QStringLiteral("newStableKey")).toString();
    if (stableKey.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("This semantic entry has no direct tree evidence target on side %1.").arg(oldSide ? QStringLiteral("A") : QStringLiteral("B")));
        return;
    }
    const int docIndex = oldSide ? compareAIndex_ : compareBIndex_;
    ImageDocument *doc = documentAt(docIndex);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The referenced comparison image is no longer open."));
        return;
    }
    if (docIndex != activeIndex_)
        setActiveImageIndex(docIndex);
    const int nodeId = doc->treeModel_->nodeIdForStableKey(stableKey);
    if (nodeId < 0) {
        showMessage(QStringLiteral("warning"), trApp("The referenced semantic evidence node is not present in the image tree."));
        return;
    }
    doc->treeModel_->revealNode(nodeId);
    doc->treeModel_->selectStableKey(stableKey);
    setCurrentPage(QStringLiteral("explorer"));
    selectTreeNode(nodeId);
}

void AppController::selectRawDiffRow(int row)
{
    if (!rawReady_ || row < 0 || row >= static_cast<int>(rawResult_.segments.size()))
        return;
    selectedRawRow_ = row;
    const RawDiffSegment &s = rawResult_.segments[static_cast<size_t>(row)];
    const QString kind = rawChangeKey(s.kind);
    const QString label = rawChangeLabel(s.kind);
    QVariantMap d;
    d.insert(QStringLiteral("index"), row);
    d.insert(QStringLiteral("mode"), QStringLiteral("raw"));
    d.insert(QStringLiteral("kind"), kind);
    d.insert(QStringLiteral("kindLabel"), label);
    d.insert(QStringLiteral("title"), label);
    d.insert(QStringLiteral("offsetA"), formatOffset(s.offsetA));
    d.insert(QStringLiteral("offsetB"), formatOffset(s.offsetB));
    d.insert(QStringLiteral("offsetAValue"), static_cast<double>(s.offsetA));
    d.insert(QStringLiteral("offsetBValue"), static_cast<double>(s.offsetB));
    d.insert(QStringLiteral("lengthA"), static_cast<double>(s.lengthA));
    d.insert(QStringLiteral("lengthB"), static_cast<double>(s.lengthB));
    d.insert(QStringLiteral("summary"), trApp("Segment %1: %2 - A[%3 +%4], B[%5 +%6]").arg(row + 1).arg(label, formatOffset(s.offsetA)).arg(s.lengthA).arg(formatOffset(s.offsetB)).arg(s.lengthB));
    d.insert(QStringLiteral("leftTitle"), trApp("A: %1").arg(rawNameA_));
    d.insert(QStringLiteral("rightTitle"), trApp("B: %1").arg(rawNameB_));
    d.insert(QStringLiteral("leftHtml"), excerptHtml(rawSourceA_, s.offsetA, s.kind == RawChangeKind::Inserted ? 0 : s.lengthA));
    d.insert(QStringLiteral("rightHtml"), excerptHtml(rawSourceB_, s.offsetB, s.kind == RawChangeKind::Removed ? 0 : s.lengthB));
    compareDetail_ = d;
    emit compareDetailChanged();
    updateInspector();
}

void AppController::selectStructDiffRow(int row)
{
    if (!structReady_ || row < 0 || row >= static_cast<int>(structResult_.entries.size()))
        return;
    selectedStructRow_ = row;
    const StructuralDiffEntry &e = structResult_.entries[static_cast<size_t>(row)];
    QVariantMap d;
    d.insert(QStringLiteral("index"), row);
    d.insert(QStringLiteral("mode"), QStringLiteral("structural"));
    d.insert(QStringLiteral("kind"), structuralChangeKey(e.kind));
    d.insert(QStringLiteral("kindLabel"), structuralChangeLabel(e.kind));
    d.insert(QStringLiteral("category"), e.category);
    d.insert(QStringLiteral("title"), e.name.isEmpty() ? e.nodeType : e.name);
    d.insert(QStringLiteral("nodeType"), e.nodeType);
    d.insert(QStringLiteral("guid"), e.guid);
    d.insert(QStringLiteral("key"), e.key);
    d.insert(QStringLiteral("oldStableKey"), e.oldStableKey);
    d.insert(QStringLiteral("newStableKey"), e.newStableKey);
    d.insert(QStringLiteral("depth"), e.depth);
    d.insert(QStringLiteral("compressionOnly"), e.compressionOnly);
    d.insert(QStringLiteral("paddingOnly"), e.paddingOnly);
    d.insert(QStringLiteral("relocationMetadataChanged"), e.relocationMetadataChanged);
    d.insert(QStringLiteral("details"), e.details);
    d.insert(QStringLiteral("oldOffset"), e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset));
    d.insert(QStringLiteral("newOffset"), e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset));
    d.insert(QStringLiteral("oldSize"), static_cast<double>(e.oldSize));
    d.insert(QStringLiteral("newSize"), static_cast<double>(e.newSize));
    d.insert(QStringLiteral("confidence"), e.confidence);
    d.insert(QStringLiteral("oldIntegrity"), e.oldIntegrity);
    d.insert(QStringLiteral("newIntegrity"), e.newIntegrity);
    d.insert(QStringLiteral("summary"), trApp("%1: %2 (%3)").arg(structuralChangeLabel(e.kind), e.name.isEmpty() ? e.nodeType : e.name, e.confidence));
    {
        const QString keyA = e.oldStableKey;
        const QString keyB = e.newStableKey;
        const ImageDocument *docA = documentAt(compareAIndex_);
        const ImageDocument *docB = documentAt(compareBIndex_);
        const uint64_t offA = e.oldOffset == kInvalidOffset ? 0 : e.oldOffset;
        const uint64_t lenA = e.oldSize;
        const uint64_t offB = e.newOffset == kInvalidOffset ? 0 : e.newOffset;
        const uint64_t lenB = e.newSize;
        d.insert(QStringLiteral("leftTitle"), trApp("A: %1").arg(docA ? docA->name() : QString()));
        d.insert(QStringLiteral("rightTitle"), trApp("B: %1").arg(docB ? docB->name() : QString()));
        d.insert(QStringLiteral("leftHtml"), docA && docA->fileSource_ && docA->fileSource_->size() > 0
                                                 ? excerptHtml(docA->fileSource_, offA, e.kind == StructuralChangeKind::Added ? 0 : std::max<uint64_t>(1, lenA))
                                                 : QString());
        d.insert(QStringLiteral("rightHtml"), docB && docB->fileSource_ && docB->fileSource_->size() > 0
                                                  ? excerptHtml(docB->fileSource_, offB, e.kind == StructuralChangeKind::Removed ? 0 : std::max<uint64_t>(1, lenB))
                                                  : QString());
        Q_UNUSED(keyA);
        Q_UNUSED(keyB);
    }
    d.insert(QStringLiteral("fields"), fieldList({
                                           {trApp("Change"), structuralChangeLabel(e.kind)},
                                           {trApp("Change category"), e.category},
                                           {trApp("Node type"), e.nodeType},
                                           {trApp("Name"), e.name},
                                           {trApp("GUID"), e.guid.isEmpty() ? trApp("Not applicable") : e.guid},
                                           {trApp("Identity key"), e.key},
                                           {trApp("Depth"), QString::number(e.depth)},
                                           {trApp("Compression-only"), e.compressionOnly ? trApp("yes (decoded content byte-identical)") : trApp("no")},
                                           {trApp("Padding-only"), e.paddingOnly ? trApp("yes (parsed sections byte-identical)") : trApp("no")},
                                           {trApp("Relocation metadata changed"), e.relocationMetadataChanged ? trApp("yes (relocation-only equivalence not claimed)") : trApp("no")},
                                           {trApp("Old physical offset"), e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset)},
                                           {trApp("New physical offset"), e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset)},
                                           {trApp("Old / new size"), QStringLiteral("%1 / %2 bytes").arg(e.oldSize).arg(e.newSize)},
                                           {trApp("Confidence"), e.confidence},
                                           {trApp("Old integrity"), e.oldIntegrity.isEmpty() ? QStringLiteral("-") : e.oldIntegrity},
                                           {trApp("New integrity"), e.newIntegrity.isEmpty() ? QStringLiteral("-") : e.newIntegrity},
                                           {trApp("Old content SHA-256"), e.oldHash.isEmpty() ? QStringLiteral("-") : e.oldHash},
                                           {trApp("New content SHA-256"), e.newHash.isEmpty() ? QStringLiteral("-") : e.newHash},
                                           {trApp("Details"), e.details},
                                       }));
    compareDetail_ = d;
    emit compareDetailChanged();
    updateInspector();
}

void AppController::exportStructuralComparison(const QString &format)
{
    if (!structReady_) {
        showMessage(QStringLiteral("warning"), trApp("Run a structural comparison before exporting."));
        return;
    }
    ReportFormat fmt = ReportFormat::Json;
    if (!parseReportFormat(format, fmt) || (fmt != ReportFormat::Json && fmt != ReportFormat::Csv && fmt != ReportFormat::Html)) {
        showMessage(QStringLiteral("warning"), trApp("Structural comparison export supports JSON, CSV and HTML."));
        return;
    }
    const QString filter = fmt == ReportFormat::Json ? trApp("JSON files (*.json)") : fmt == ReportFormat::Csv ? trApp("CSV files (*.csv)")
                                                                                                               : trApp("HTML reports (*.html)");
    QString path = chooseSaveFile(trApp("Export structural comparison"), QDir::home().filePath(QStringLiteral("firmware-comparison.") + reportFormatKey(fmt)), filter);
    if (path.isEmpty())
        return;
    QString err;
    QByteArray bytes;
    if (fmt == ReportFormat::Json || fmt == ReportFormat::Html)
        bytes = renderRevisionComparisonExport(revisionResult_, fmt, structNameA_, structNameB_, structShaA_, structShaB_, &err);
    else
        bytes = renderComparisonExport(structResult_, fmt, structNameA_, structNameB_, structShaA_, structShaB_, &err);
    if (!err.isEmpty() || !writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Could not export comparison: %1").arg(err));
        return;
    }
    if (projectStore().isOpen()) {
        QString dbErr;
        projectStore().addExportRecord(structShaA_, reportFormatKey(fmt), path, &dbErr);
        refreshProjectModels();
    }
    showMessage(QStringLiteral("info"), trApp("Exported structural comparison to %1").arg(path));
}

void AppController::navigateComparisonToTree(const QString &side)
{
    const bool sideB = side.compare(QStringLiteral("B"), Qt::CaseInsensitive) == 0;
    if (compareDetail_.value(QStringLiteral("mode")).toString() != QStringLiteral("structural")) {
        showMessage(QStringLiteral("info"), trApp("Select a structural difference row first to reveal its tree node."));
        return;
    }
    const QString key = compareDetail_.value(sideB ? QStringLiteral("newStableKey") : QStringLiteral("oldStableKey")).toString();
    if (key.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("This difference has no tree node on image %1 (the node was added or removed).").arg(sideB ? QStringLiteral("B") : QStringLiteral("A")));
        return;
    }
    const int docIndex = sideB ? compareBIndex_ : compareAIndex_;
    ImageDocument *doc = documentAt(docIndex);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The comparison image is no longer open."));
        return;
    }
    const int nodeId = doc->treeModel_->nodeIdForStableKey(key);
    if (nodeId < 0) {
        showMessage(QStringLiteral("warning"), trApp("The comparison evidence node is not present in image %1's current tree.").arg(sideB ? QStringLiteral("B") : QStringLiteral("A")));
        return;
    }
    if (activeIndex_ != docIndex) {
        if (aiBusy_) {
            showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before switching images."));
            return;
        }
        activateDocument(docIndex, true);
        doc = documentAt(docIndex);
    }
    doc->treeModel_->selectStableKey(key);
    setCurrentPage(QStringLiteral("explorer"));
    selectTreeNode(nodeId);
    updateInspector();
}

void AppController::navigateComparisonToHex(const QString &side)
{
    const bool sideB = side.compare(QStringLiteral("B"), Qt::CaseInsensitive) == 0;
    const bool structural = compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("structural");
    if (!structural && compareDetail_.value(QStringLiteral("mode")).toString() != QStringLiteral("raw")) {
        showMessage(QStringLiteral("info"), trApp("Select a comparison difference row first."));
        return;
    }
    const int docIndex = sideB ? compareBIndex_ : compareAIndex_;
    ImageDocument *doc = documentAt(docIndex);
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("The comparison image is no longer open."));
        return;
    }
    if (activeIndex_ != docIndex) {
        if (aiBusy_) {
            showMessage(QStringLiteral("warning"), trApp("Cancel or wait for the active local AI request before switching images."));
            return;
        }
        activateDocument(docIndex, true);
        doc = documentAt(docIndex);
    }
    if (!doc)
        return;

    std::shared_ptr<const ByteSource> stream = doc->fileSource_;
    QString provenance = trApp("Original image bytes (physical offsets)");
    bool derived = false;
    uint64_t offset = 0;
    uint64_t length = 1;
    if (structural) {
        const QString key = compareDetail_.value(sideB ? QStringLiteral("newStableKey") : QStringLiteral("oldStableKey")).toString();
        FirmwareNode *node = nullptr;
        if (!key.isEmpty()) {
            const int nodeId = doc->treeModel_->nodeIdForStableKey(key);
            if (nodeId >= 0)
                node = doc->treeModel_->node(nodeId);
        }
        if (node) {
            if (node->derived && node->source) {
                stream = node->source;
                derived = true;
                provenance = node->provenance;
            }
            offset = node->sourceOffset;
            length = node->size;
        } else {
            const QString offText = compareDetail_.value(sideB ? QStringLiteral("newOffset") : QStringLiteral("oldOffset")).toString();
            bool ok = false;
            const qulonglong parsed = offText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? offText.mid(2).toULongLong(&ok, 16) : 0;
            offset = ok ? static_cast<uint64_t>(parsed) : 0;
            const double sizeValue = compareDetail_.value(sideB ? QStringLiteral("newSize") : QStringLiteral("oldSize")).toDouble();
            length = std::max<uint64_t>(1, static_cast<uint64_t>(std::max(0.0, sizeValue)));
        }
    } else {
        offset = static_cast<uint64_t>(std::max(0.0, compareDetail_.value(sideB ? QStringLiteral("offsetBValue") : QStringLiteral("offsetAValue")).toDouble()));
        length = static_cast<uint64_t>(std::max(0.0, compareDetail_.value(sideB ? QStringLiteral("lengthB") : QStringLiteral("lengthA")).toDouble()));
        if (length == 0)
            length = 1;
    }
    if (!stream || stream->size() == 0) {
        showMessage(QStringLiteral("warning"), trApp("No byte stream is available for this comparison evidence."));
        return;
    }
    const uint64_t total = stream->size();
    const uint64_t start = std::min(offset, total - 1);
    const uint64_t take = std::max<uint64_t>(1, std::min<uint64_t>(std::max<uint64_t>(1, length), total - start));
    doc->setHexHighlight(start, take);
    hexSelStart_ = start;
    hexSelLength_ = take;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(start, take);
    updateInspector();
}

} // namespace fs
