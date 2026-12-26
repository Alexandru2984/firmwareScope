#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "tools/ToolManager.h"

#include <QDateTime>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QStandardPaths>

#include <algorithm>
#include <functional>

namespace fs {

void AppController::compareGhidraAcrossImages()
{
    ImageDocument *docA = documentAt(compareAIndex_);
    ImageDocument *docB = documentAt(compareBIndex_);
    if (!docA || !docB) {
        ghidraCompareState_ = QStringLiteral("failed");
        ghidraCompareError_ = trApp("Select images A and B on the Compare page, then run Ghidra analysis on a module in each image.");
        ghidraCompareSummary_.clear();
        ghidraCompareModel_->clear();
        emit ghidraCompareChanged();
        return;
    }
    if (docA->ghidraAnalyses_.empty() || docB->ghidraAnalyses_.empty()) {
        ghidraCompareState_ = QStringLiteral("failed");
        ghidraCompareError_ = trApp("Both selected images need at least one completed Ghidra analysis. Run 'Analyze selected executable with Ghidra' in each image first.");
        ghidraCompareSummary_.clear();
        ghidraCompareModel_->clear();
        emit ghidraCompareChanged();
        return;
    }
    const GhidraAnalysisResult &a = docA->ghidraAnalyses_.back();
    const GhidraAnalysisResult &b = docB->ghidraAnalyses_.back();
    ghidraCompareNameA_ = docA->name();
    ghidraCompareNameB_ = docB->name();
    ghidraComparison_ = compareGhidraAnalyses(a, b);
    QList<QVariantMap> rows;
    int idx = 0;
    for (const GhidraFunctionMatch &m : ghidraComparison_.entries) {
        QVariantMap r;
        r.insert(QStringLiteral("index"), idx++);
        r.insert(QStringLiteral("kind"), ghidraMatchKey(m.kind));
        r.insert(QStringLiteral("kindLabel"), ghidraMatchLabel(m.kind));
        r.insert(QStringLiteral("oldName"), m.oldName);
        r.insert(QStringLiteral("newName"), m.newName);
        r.insert(QStringLiteral("oldEntry"), formatOffset(m.oldEntry));
        r.insert(QStringLiteral("newEntry"), m.newName.isEmpty() ? QStringLiteral("-") : formatOffset(m.newEntry));
        r.insert(QStringLiteral("oldOffset"), m.oldFileOffset ? formatOffset(*m.oldFileOffset) : QStringLiteral("-"));
        r.insert(QStringLiteral("newOffset"), m.newFileOffset ? formatOffset(*m.newFileOffset) : QStringLiteral("-"));
        r.insert(QStringLiteral("confidence"), m.confidence);
        r.insert(QStringLiteral("details"), m.details);
        r.insert(QStringLiteral("pseudocodeChanged"), m.pseudocodeChanged);
        r.insert(QStringLiteral("instructionsChanged"), m.instructionsChanged);
        rows.append(r);
    }
    ghidraCompareModel_->setRecords(rows);
    ghidraCompareSummary_.clear();
    ghidraCompareSummary_.insert(QStringLiteral("entries"), static_cast<int>(ghidraComparison_.entries.size()));
    ghidraCompareSummary_.insert(QStringLiteral("symbolMatches"), ghidraComparison_.symbolMatches);
    ghidraCompareSummary_.insert(QStringLiteral("normalizedMatches"), ghidraComparison_.normalizedMatches);
    ghidraCompareSummary_.insert(QStringLiteral("structuralMatches"), ghidraComparison_.structuralMatches);
    ghidraCompareSummary_.insert(QStringLiteral("ambiguousMatches"), ghidraComparison_.ambiguousMatches);
    ghidraCompareSummary_.insert(QStringLiteral("onlyOld"), ghidraComparison_.onlyOld);
    ghidraCompareSummary_.insert(QStringLiteral("onlyNew"), ghidraComparison_.onlyNew);
    ghidraCompareSummary_.insert(QStringLiteral("oldExecutable"), a.executableName);
    ghidraCompareSummary_.insert(QStringLiteral("newExecutable"), b.executableName);
    ghidraCompareSummary_.insert(QStringLiteral("nameA"), docA->name());
    ghidraCompareSummary_.insert(QStringLiteral("nameB"), docB->name());
    ghidraCompareSummary_.insert(QStringLiteral("shaA"), docA->sha256_);
    ghidraCompareSummary_.insert(QStringLiteral("shaB"), docB->sha256_);
    ghidraCompareSummary_.insert(QStringLiteral("warnings"), ghidraComparison_.warnings);
    ghidraCompareState_ = QStringLiteral("done");
    ghidraCompareError_.clear();
    emit ghidraCompareChanged();
    selectedGhidraCompareRow_ = ghidraComparison_.entries.empty() ? -1 : 0;
    if (selectedGhidraCompareRow_ >= 0)
        selectGhidraCompareRow(0);
    else {
        ghidraCompareDetail_.clear();
        emit ghidraCompareDetailChanged();
    }
    showMessage(QStringLiteral("info"), trApp("Ghidra analysis comparison completed: %1 symbol, %2 normalized-sequence, %3 approximate and %4 ambiguous matches.")
                                            .arg(ghidraComparison_.symbolMatches)
                                            .arg(ghidraComparison_.normalizedMatches)
                                            .arg(ghidraComparison_.structuralMatches)
                                            .arg(ghidraComparison_.ambiguousMatches));
}

void AppController::selectGhidraCompareRow(int row)
{
    if (row < 0 || row >= static_cast<int>(ghidraComparison_.entries.size()))
        return;
    selectedGhidraCompareRow_ = row;
    const GhidraFunctionMatch &m = ghidraComparison_.entries[static_cast<size_t>(row)];
    QVariantMap d;
    d.insert(QStringLiteral("index"), row);
    d.insert(QStringLiteral("kind"), ghidraMatchKey(m.kind));
    d.insert(QStringLiteral("kindLabel"), ghidraMatchLabel(m.kind));
    d.insert(QStringLiteral("title"), m.oldName.isEmpty() ? m.newName : m.oldName);
    d.insert(QStringLiteral("confidence"), m.confidence);
    d.insert(QStringLiteral("similarity"), m.similarity);
    d.insert(QStringLiteral("details"), m.details);
    d.insert(QStringLiteral("oldName"), m.oldName);
    d.insert(QStringLiteral("newName"), m.newName);
    d.insert(QStringLiteral("oldEntry"), m.oldName.isEmpty() ? QStringLiteral("-") : formatOffset(m.oldEntry));
    d.insert(QStringLiteral("newEntry"), m.newName.isEmpty() ? QStringLiteral("-") : formatOffset(m.newEntry));
    d.insert(QStringLiteral("oldFileOffset"), m.oldFileOffset ? formatOffset(*m.oldFileOffset) : QStringLiteral("-"));
    d.insert(QStringLiteral("newFileOffset"), m.newFileOffset ? formatOffset(*m.newFileOffset) : QStringLiteral("-"));
    d.insert(QStringLiteral("oldPseudocode"), m.oldPseudocode);
    d.insert(QStringLiteral("newPseudocode"), m.newPseudocode);
    d.insert(QStringLiteral("pseudocodeChanged"), m.pseudocodeChanged);
    d.insert(QStringLiteral("instructionsChanged"), m.instructionsChanged);
    d.insert(QStringLiteral("constantsChanged"), m.constantsChanged);
    d.insert(QStringLiteral("callRelationshipsChanged"), m.callRelationshipsChanged);
    d.insert(QStringLiteral("nameA"), ghidraCompareNameA_);
    d.insert(QStringLiteral("nameB"), ghidraCompareNameB_);
    ghidraCompareDetail_ = d;
    emit ghidraCompareDetailChanged();
}

void AppController::selectGhidraFunctionRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectGhidraFunction(row);
    updateInspector();
}

void AppController::selectGhidraSymbolRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectGhidraSymbol(row);
    updateInspector();
}

void AppController::navigateGhidraFunctionToHex()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size()) ||
        doc->selectedGhidraFunction_ < 0 || doc->ghidraFunctionDetail_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select an analyzed Ghidra function first."));
        return;
    }
    const double off = doc->ghidraFunctionDetail_.value(QStringLiteral("fileOffsetValue")).toDouble();
    const uint64_t length = std::max<uint64_t>(1, static_cast<uint64_t>(std::max(0.0, doc->ghidraFunctionDetail_.value(QStringLiteral("bodySize")).toDouble())));
    if (off < 0) {
        showMessage(QStringLiteral("warning"), trApp("This function's address has no unambiguous file-backed mapping to the selected executable payload."));
        return;
    }
    const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)];
    std::shared_ptr<const ByteSource> stream = doc->fileSource_;
    uint64_t base = static_cast<uint64_t>(std::llround(off));
    bool derived = false;
    QString provenance = trApp("Original image bytes (physical offsets)");
    for (const ExecutableRecord &rec : doc->execRecords_) {
        QString recName;
        if (rec.node && !rec.node->name.isEmpty())
            recName = rec.node->name;
        if (rec.node && rec.node->guid)
            recName = QString::fromStdString(rec.node->guid->toString());
        if (recName != analysis.executableName && rec.node)
            continue;
        if (rec.node && rec.node->source && rec.node->payloadSize() > 0) {
            stream = rec.node->source;
            base = rec.node->payloadOffset() + static_cast<uint64_t>(std::llround(off));
            derived = rec.node->derived;
            provenance = derived ? rec.node->provenance : trApp("Original image bytes (physical offsets)");
        } else {
            stream = doc->fileSource_;
            base = static_cast<uint64_t>(std::llround(off));
        }
        break;
    }
    if (!stream || !stream->inRange(base, 1)) {
        showMessage(QStringLiteral("warning"), trApp("The mapped function offset lies outside the available executable byte stream."));
        return;
    }
    const uint64_t take = std::max<uint64_t>(1, std::min<uint64_t>(length, stream->size() - base));
    doc->setHexHighlight(base, take);
    hexSelStart_ = base;
    hexSelLength_ = take;
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(base, take);
    updateInspector();
}

void AppController::navigateGhidraSymbolToHex()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size()) ||
        doc->selectedGhidraSymbol_ < 0 || doc->ghidraSymbolDetail_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select an imported Ghidra symbol first."));
        return;
    }
    const double off = doc->ghidraSymbolDetail_.value(QStringLiteral("fileOffsetValue")).toDouble();
    if (off < 0) {
        showMessage(QStringLiteral("warning"), trApp("This symbol's address has no unambiguous file-backed mapping."));
        return;
    }
    const GhidraAnalysisResult &analysis = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)];
    std::shared_ptr<const ByteSource> stream = doc->fileSource_;
    uint64_t base = static_cast<uint64_t>(std::llround(off));
    bool derived = false;
    QString provenance = trApp("Original image bytes (physical offsets)");
    for (const ExecutableRecord &rec : doc->execRecords_) {
        QString recName;
        if (rec.node && !rec.node->name.isEmpty())
            recName = rec.node->name;
        if (rec.node && rec.node->guid)
            recName = QString::fromStdString(rec.node->guid->toString());
        if (recName != analysis.executableName && rec.node)
            continue;
        if (rec.node && rec.node->source && rec.node->payloadSize() > 0) {
            stream = rec.node->source;
            base = rec.node->payloadOffset() + static_cast<uint64_t>(std::llround(off));
            derived = rec.node->derived;
            provenance = derived ? rec.node->provenance : trApp("Original image bytes (physical offsets)");
        }
        break;
    }
    if (!stream || !stream->inRange(base, 1)) {
        showMessage(QStringLiteral("warning"), trApp("The mapped symbol offset lies outside the available executable byte stream."));
        return;
    }
    doc->setHexHighlight(base, 16);
    hexSelStart_ = base;
    hexSelLength_ = std::min<uint64_t>(16, stream->size() - base);
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
    doc->requestHexJump(base, hexSelLength_);
    updateInspector();
}

void AppController::navigateGhidraToExecutableTree()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size())) {
        showMessage(QStringLiteral("info"), trApp("Run Ghidra analysis on an executable first."));
        return;
    }
    const QString name = doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)].executableName;
    for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i) {
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(i)];
        QString recName;
        if (rec.node && !rec.node->name.isEmpty())
            recName = rec.node->name;
        if (rec.node && rec.node->guid)
            recName = QString::fromStdString(rec.node->guid->toString());
        if (rec.node && recName == name) {
            const int nodeId = doc->treeModel_->nodeIdForPointer(rec.node);
            if (nodeId >= 0) {
                doc->treeModel_->revealNode(nodeId);
                selectTreeNode(nodeId);
                setCurrentPage(QStringLiteral("explorer"));
                updateInspector();
                return;
            }
        }
    }
    showMessage(QStringLiteral("info"), trApp("No matching firmware tree node is available for this analyzed executable."));
}

void AppController::selectGhidraAnalysisRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectGhidraAnalysis(row);
    updateInspector();
}

void AppController::checkGhidraInstallation()
{
    const GhidraInstallationInfo info = discoverGhidra(ghidraInstallDir_);
    ghidraInstallation_.clear();
    ghidraInstallation_.insert(QStringLiteral("valid"), info.valid);
    ghidraInstallation_.insert(QStringLiteral("compatible"), info.compatible);
    ghidraInstallation_.insert(QStringLiteral("installDir"), info.installDir);
    ghidraInstallation_.insert(QStringLiteral("headlessScript"), info.headlessScript);
    ghidraInstallation_.insert(QStringLiteral("guiLauncher"), info.guiLauncher);
    ghidraInstallation_.insert(QStringLiteral("javaPath"), info.javaPath);
    ghidraInstallation_.insert(QStringLiteral("ghidraVersion"), info.ghidraVersion);
    ghidraInstallation_.insert(QStringLiteral("javaVersion"), info.javaVersion);
    ghidraInstallation_.insert(QStringLiteral("requiredJavaMajor"), info.requiredJavaMajor);
    ghidraInstallation_.insert(QStringLiteral("compatibilityNote"), info.compatibilityNote);
    ghidraInstallation_.insert(QStringLiteral("error"), info.error);
    emit ghidraSettingsChanged();
}

void AppController::refreshManagedTools()
{
    const ManagedToolScan scan = scanManagedTools(QString(), true);
    managedTools_ = scan.toVariantList();
    managedToolsSummary_.clear();
    managedToolsSummary_.insert(QStringLiteral("root"), scan.managedRoot);
    managedToolsSummary_.insert(QStringLiteral("registryPath"), scan.registryPath);
    managedToolsSummary_.insert(QStringLiteral("registryOk"), scan.registryOk);
    managedToolsSummary_.insert(QStringLiteral("registryWritten"), scan.registryWritten);
    managedToolsSummary_.insert(QStringLiteral("error"), scan.error);
    managedToolsSummary_.insert(QStringLiteral("count"), managedTools_.size());
    emit managedToolsChanged();
}

void AppController::setGhidraInstallDir(const QString &dir)
{
    if (ghidraInstallDir_ == dir)
        return;
    ghidraInstallDir_ = dir.trimmed();
    saveSetting(QStringLiteral("ghidra/installDir"), ghidraInstallDir_);
    checkGhidraInstallation();
    emit ghidraSettingsChanged();
}

QVariantList AppController::ghidraBatchProfilesFromSettings() const
{
    QVariantList profiles;
    const QString raw = settings_.value(QStringLiteral("ghidra/batchProfiles")).toString();
    if (!raw.isEmpty()) {
        const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8());
        if (doc.isArray()) {
            for (const QJsonValue &v : doc.array()) {
                const QJsonObject o = v.toObject();
                const QString name = o.value(QStringLiteral("name")).toString().trimmed().left(64);
                if (name.isEmpty())
                    continue;
                QVariantMap m;
                m.insert(QStringLiteral("name"), name);
                const QString params = o.contains(QStringLiteral("analysisParameters"))
                                           ? o.value(QStringLiteral("analysisParameters")).toString()
                                           : QStringLiteral("default");
                m.insert(QStringLiteral("analysisParameters"), params.trimmed().isEmpty() ? QStringLiteral("default") : params.trimmed().left(128));
                m.insert(QStringLiteral("maxConcurrency"), std::clamp(o.contains(QStringLiteral("maxConcurrency")) ? o.value(QStringLiteral("maxConcurrency")).toInt() : 2, 1, 4));
                m.insert(QStringLiteral("timeoutMs"), std::clamp(o.contains(QStringLiteral("timeoutMs")) ? o.value(QStringLiteral("timeoutMs")).toInt() : 300000, 1000, 3600000));
                m.insert(QStringLiteral("analysisTimeoutSec"), std::clamp(o.contains(QStringLiteral("analysisTimeoutSec")) ? o.value(QStringLiteral("analysisTimeoutSec")).toInt() : 180, 5, 3600));
                m.insert(QStringLiteral("useCache"), o.contains(QStringLiteral("useCache")) ? o.value(QStringLiteral("useCache")).toBool() : true);
                profiles.append(m);
                if (profiles.size() >= 24)
                    break;
            }
        }
    }
    bool hasDefault = false;
    for (const QVariant &v : profiles) {
        if (v.toMap().value(QStringLiteral("name")).toString() == QStringLiteral("default"))
            hasDefault = true;
    }
    if (!hasDefault) {
        QVariantMap def;
        def.insert(QStringLiteral("name"), QStringLiteral("default"));
        def.insert(QStringLiteral("analysisParameters"), QStringLiteral("default"));
        def.insert(QStringLiteral("maxConcurrency"), 2);
        def.insert(QStringLiteral("timeoutMs"), 300000);
        def.insert(QStringLiteral("analysisTimeoutSec"), 180);
        def.insert(QStringLiteral("useCache"), true);
        profiles.prepend(def);
    }
    return profiles;
}

void AppController::persistGhidraBatchProfiles(const QVariantList &profiles)
{
    QJsonArray arr;
    for (const QVariant &v : profiles) {
        const QVariantMap m = v.toMap();
        QJsonObject o;
        o.insert(QStringLiteral("name"), m.value(QStringLiteral("name")).toString());
        o.insert(QStringLiteral("analysisParameters"), m.value(QStringLiteral("analysisParameters")).toString());
        o.insert(QStringLiteral("maxConcurrency"), m.value(QStringLiteral("maxConcurrency"), 2).toInt());
        o.insert(QStringLiteral("timeoutMs"), m.value(QStringLiteral("timeoutMs"), 300000).toInt());
        o.insert(QStringLiteral("analysisTimeoutSec"), m.value(QStringLiteral("analysisTimeoutSec"), 180).toInt());
        o.insert(QStringLiteral("useCache"), m.value(QStringLiteral("useCache"), true).toBool());
        arr.append(o);
    }
    settings_.setValue(QStringLiteral("ghidra/batchProfiles"), QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Compact)));
    settings_.sync();
}

void AppController::setGhidraBatchHistorySearch(const QString &text)
{
    const QString bounded = text.trimmed().left(128);
    if (ghidraBatchHistorySearch_ == bounded)
        return;
    ghidraBatchHistorySearch_ = bounded;
    refreshGhidraBatchHistoryModel();
}

void AppController::refreshGhidraBatchHistoryModel()
{
    if (!ghidraBatchHistoryModel_)
        return;
    QList<QVariantMap> rows;
    int idx = 0;
    const QString needle = ghidraBatchHistorySearch_.trimmed();
    for (const QVariant &v : ghidraBatchHistory_) {
        const QVariantMap m = v.toMap();
        if (!needle.isEmpty()) {
            const QString hay = QStringLiteral("%1 %2 %3 %4 %5")
                                    .arg(m.value(QStringLiteral("imageLabel")).toString(),
                                         m.value(QStringLiteral("profileName")).toString(),
                                         m.value(QStringLiteral("summary")).toString(),
                                         m.value(QStringLiteral("state")).toString(),
                                         m.value(QStringLiteral("detail")).toString());
            if (!hay.contains(needle, Qt::CaseInsensitive))
                continue;
        }
        QVariantMap row = m;
        row.insert(QStringLiteral("index"), idx++);
        rows.append(row);
    }
    ghidraBatchHistoryModel_->setRecords(rows);
    emit ghidraBatchHistoryChanged();
}

void AppController::refreshGhidraBatchModels()
{
    if (!ghidraBatchModel_)
        return;
    ImageDocument *doc = activeDocument();
    QList<QVariantMap> rows;
    int selectionCount = 0;
    QHash<QString, QVariantMap> resultByKey;
    for (const GhidraBatchItemResult &item : ghidraBatch_.items) {
        QVariantMap m;
        m.insert(QStringLiteral("state"), item.state);
        m.insert(QStringLiteral("stateDetail"), item.stateDetail);
        m.insert(QStringLiteral("functionCount"), static_cast<int>(item.result.functions.size()));
        m.insert(QStringLiteral("cacheHit"), item.result.cacheHit);
        resultByKey.insert(item.executableName + QLatin1Char('|') + item.moduleGuid, m);
    }
    if (doc) {
        for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i) {
            const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(i)];
            const QString name = rec.node ? rec.node->name : doc->name_;
            const QString guid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
            const bool selected = doc->ghidraBatchSelection_.contains(i);
            if (selected)
                ++selectionCount;
            const QVariantMap last = resultByKey.value((name.isEmpty() ? doc->name_ : name) + QLatin1Char('|') + guid);
            rows.append(QVariantMap{
                {QStringLiteral("index"), i},
                {QStringLiteral("name"), name.isEmpty() ? (guid.isEmpty() ? trApp("Embedded executable") : guid) : name},
                {QStringLiteral("guid"), guid},
                {QStringLiteral("format"), rec.info.format},
                {QStringLiteral("arch"), rec.info.arch},
                {QStringLiteral("size"), static_cast<qulonglong>(rec.info.size)},
                {QStringLiteral("selected"), selected},
                {QStringLiteral("state"), last.value(QStringLiteral("state"))},
                {QStringLiteral("stateDetail"), last.value(QStringLiteral("stateDetail"))},
                {QStringLiteral("functionCount"), last.value(QStringLiteral("functionCount"))},
                {QStringLiteral("cacheHit"), last.value(QStringLiteral("cacheHit"))},
                {QStringLiteral("offset"), formatOffset(rec.node ? rec.node->physicalOffset : 0)},
            });
        }
    }
    ghidraBatchModel_->setRecords(rows);
    ghidraBatchInfo_.clear();
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    ghidraBatchInfo_.insert(QStringLiteral("error"), ghidraBatchError_);
    ghidraBatchInfo_.insert(QStringLiteral("profileName"), ghidraBatchProfileName_);
    ghidraBatchInfo_.insert(QStringLiteral("maxConcurrency"), ghidraBatchConcurrency_);
    ghidraBatchInfo_.insert(QStringLiteral("useCache"), ghidraBatchUseCache_);
    ghidraBatchInfo_.insert(QStringLiteral("analysisParameters"), ghidraBatchAnalysisParameters_);
    ghidraBatchInfo_.insert(QStringLiteral("timeoutMs"), ghidraBatchTimeoutMs_);
    ghidraBatchInfo_.insert(QStringLiteral("analysisTimeoutSec"), ghidraBatchAnalysisTimeoutSec_);
    ghidraBatchInfo_.insert(QStringLiteral("selectionCount"), selectionCount);
    ghidraBatchInfo_.insert(QStringLiteral("candidateCount"), static_cast<int>(rows.size()));
    ghidraBatchInfo_.insert(QStringLiteral("succeeded"), ghidraBatch_.succeeded);
    ghidraBatchInfo_.insert(QStringLiteral("cached"), ghidraBatch_.cached);
    ghidraBatchInfo_.insert(QStringLiteral("failed"), ghidraBatch_.failed);
    ghidraBatchInfo_.insert(QStringLiteral("unsupported"), ghidraBatch_.unsupported);
    ghidraBatchInfo_.insert(QStringLiteral("cancelled"), ghidraBatch_.cancelledCount);
    ghidraBatchInfo_.insert(QStringLiteral("durationMs"), static_cast<double>(ghidraBatch_.durationMs));
    ghidraBatchInfo_.insert(QStringLiteral("summary"),
                            ghidraBatchState_ == QStringLiteral("idle")
                                ? trApp("Select one or more executable modules to run bounded-concurrency Ghidra headless analysis.")
                                : trApp("Batch %1: %2 succeeded, %3 cached, %4 failed, %5 unsupported, %6 cancelled · %7 ms")
                                      .arg(ghidraBatchState_)
                                      .arg(ghidraBatch_.succeeded)
                                      .arg(ghidraBatch_.cached)
                                      .arg(ghidraBatch_.failed)
                                      .arg(ghidraBatch_.unsupported)
                                      .arg(ghidraBatch_.cancelledCount)
                                      .arg(ghidraBatch_.durationMs));
    emit ghidraBatchChanged();
}

void AppController::setGhidraBatchModuleSelected(int execIndex, bool selected)
{
    ImageDocument *doc = activeDocument();
    if (!doc || execIndex < 0 || execIndex >= static_cast<int>(doc->execRecords_.size()))
        return;
    if (selected)
        doc->ghidraBatchSelection_.insert(execIndex);
    else
        doc->ghidraBatchSelection_.remove(execIndex);
    refreshGhidraBatchModels();
}

void AppController::selectAllGhidraBatchModules(bool selected)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    if (selected) {
        for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i)
            doc->ghidraBatchSelection_.insert(i);
    } else {
        doc->ghidraBatchSelection_.clear();
    }
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchConcurrency(int concurrency)
{
    ghidraBatchConcurrency_ = std::clamp(concurrency, 1, 4);
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchUseCache(bool enabled)
{
    ghidraBatchUseCache_ = enabled;
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchAnalysisParameters(const QString &parameters)
{
    ghidraBatchAnalysisParameters_ = parameters.trimmed().isEmpty() ? QStringLiteral("default") : parameters.trimmed().left(128);
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchTimeoutMs(int timeoutMs)
{
    ghidraBatchTimeoutMs_ = std::clamp(timeoutMs, 1000, 3600000);
    refreshGhidraBatchModels();
}

void AppController::setGhidraBatchAnalysisTimeoutSec(int seconds)
{
    ghidraBatchAnalysisTimeoutSec_ = std::clamp(seconds, 5, 3600);
    refreshGhidraBatchModels();
}

bool AppController::saveGhidraBatchProfile(const QString &name)
{
    const QString trimmed = name.trimmed().left(64);
    if (trimmed.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Enter a profile name to save the Ghidra batch settings."));
        return false;
    }
    QVariantList profiles = ghidraBatchProfilesFromSettings();
    QVariantMap m;
    m.insert(QStringLiteral("name"), trimmed);
    m.insert(QStringLiteral("analysisParameters"), ghidraBatchAnalysisParameters_);
    m.insert(QStringLiteral("maxConcurrency"), ghidraBatchConcurrency_);
    m.insert(QStringLiteral("timeoutMs"), ghidraBatchTimeoutMs_);
    m.insert(QStringLiteral("analysisTimeoutSec"), ghidraBatchAnalysisTimeoutSec_);
    m.insert(QStringLiteral("useCache"), ghidraBatchUseCache_);
    bool replaced = false;
    for (int i = 0; i < profiles.size(); ++i) {
        if (profiles[i].toMap().value(QStringLiteral("name")).toString() == trimmed) {
            profiles[i] = m;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        if (profiles.size() >= 24) {
            showMessage(QStringLiteral("warning"), trApp("At most 24 Ghidra batch profiles can be stored."));
            return false;
        }
        profiles.append(m);
    }
    ghidraBatchProfiles_ = profiles;
    persistGhidraBatchProfiles(profiles);
    ghidraBatchProfileName_ = trimmed;
    refreshGhidraBatchModels();
    showMessage(QStringLiteral("info"), trApp("Saved Ghidra batch profile '%1'.").arg(trimmed));
    return true;
}

bool AppController::applyGhidraBatchProfile(const QString &name)
{
    for (const QVariant &v : ghidraBatchProfilesFromSettings()) {
        const QVariantMap m = v.toMap();
        if (m.value(QStringLiteral("name")).toString() != name)
            continue;
        ghidraBatchProfileName_ = name;
        ghidraBatchAnalysisParameters_ = m.value(QStringLiteral("analysisParameters")).toString();
        ghidraBatchConcurrency_ = std::clamp(m.value(QStringLiteral("maxConcurrency"), 2).toInt(), 1, 4);
        ghidraBatchTimeoutMs_ = std::clamp(m.value(QStringLiteral("timeoutMs"), 300000).toInt(), 1000, 3600000);
        ghidraBatchAnalysisTimeoutSec_ = std::clamp(m.value(QStringLiteral("analysisTimeoutSec"), 180).toInt(), 5, 3600);
        ghidraBatchUseCache_ = m.value(QStringLiteral("useCache"), true).toBool();
        refreshGhidraBatchModels();
        return true;
    }
    return false;
}

bool AppController::removeGhidraBatchProfile(const QString &name)
{
    if (name == QStringLiteral("default"))
        return false;
    QVariantList kept;
    bool removed = false;
    for (const QVariant &v : ghidraBatchProfilesFromSettings()) {
        if (v.toMap().value(QStringLiteral("name")).toString() == name) {
            removed = true;
            continue;
        }
        kept.append(v);
    }
    if (!removed)
        return false;
    ghidraBatchProfiles_ = kept;
    persistGhidraBatchProfiles(kept);
    if (ghidraBatchProfileName_ == name) {
        ghidraBatchProfileName_ = QStringLiteral("default");
        applyGhidraBatchProfile(QStringLiteral("default"));
    } else {
        refreshGhidraBatchModels();
    }
    return true;
}

void AppController::runGhidraBatchOnSelection()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running a Ghidra batch."));
        return;
    }
    if (ghidraBatchState_ == QStringLiteral("running") || ghidraBatchState_ == QStringLiteral("paused")) {
        showMessage(QStringLiteral("info"), trApp("A Ghidra batch is already running for this image."));
        return;
    }
    const GhidraInstallationInfo install = discoverGhidra(ghidraInstallDir_);
    if (!install.valid) {
        showMessage(QStringLiteral("warning"), trApp("Ghidra is unavailable: %1").arg(install.error));
        return;
    }
    if (doc->ghidraBatchSelection_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Select at least one executable module for the Ghidra batch."));
        return;
    }
    GhidraBatchRequest request;
    request.installDir = ghidraInstallDir_;
    request.imageSha256 = doc->sha256_;
    request.imageLabel = doc->name_;
    request.baseDataDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    request.profile.name = ghidraBatchProfileName_;
    request.profile.analysisParameters = ghidraBatchAnalysisParameters_;
    request.profile.maxConcurrency = ghidraBatchConcurrency_;
    request.profile.timeoutMs = ghidraBatchTimeoutMs_;
    request.profile.analysisTimeoutSec = ghidraBatchAnalysisTimeoutSec_;
    request.profile.useCache = ghidraBatchUseCache_;
    QList<int> selected = doc->ghidraBatchSelection_.values();
    std::sort(selected.begin(), selected.end());
    for (int idx : selected) {
        if (idx < 0 || idx >= static_cast<int>(doc->execRecords_.size()))
            continue;
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(idx)];
        const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : doc->fileSource_->size();
        GhidraBatchItem item;
        item.executableName = rec.node ? rec.node->name : doc->name_;
        if (item.executableName.isEmpty())
            item.executableName = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : doc->name_;
        item.moduleGuid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
        item.executable = rec.info;
        item.provenance = rec.node ? rec.node->provenance : trApp("Original image bytes");
        item.nodeSourceKind = (rec.node && rec.node->derived) ? QStringLiteral("derived") : QStringLiteral("original");
        item.nodePhysicalOffset = rec.node ? rec.node->physicalOffset : 0;
        item.nodeLogicalOffset = rec.node ? rec.node->logicalOffset : 0;
        item.nodeSize = rec.node ? rec.node->size : payloadSize;
        if (payloadSize <= 64ULL * 1024 * 1024) {
            if (rec.node && rec.node->source)
                item.payload = toQByteArray(rec.node->source->read(rec.node->payloadOffset(), rec.node->payloadSize()));
            else
                item.payload = toQByteArray(doc->fileSource_->all());
        }
        request.items.push_back(std::move(item));
    }
    if (request.items.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("No selectable executable modules remain for the Ghidra batch."));
        return;
    }
    ghidraBatchPause_->store(false);
    ghidraBatch_ = GhidraBatchResult{};
    ghidraBatchState_ = QStringLiteral("running");
    ghidraBatchError_.clear();
    refreshGhidraBatchModels();
    const QString tag = QStringLiteral("ghidrabatch:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    auto result = std::make_shared<GhidraBatchResult>();
    auto pauseGate = ghidraBatchPause_;
    const QString profileLabel = request.profile.name;
    startJob(trApp("Ghidra multi-module batch: %1 module(s)").arg(request.items.size()).arg(request.profile.maxConcurrency), tag, [result, request, pauseGate](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = runGhidraBatch(request, token, pauseGate, [&](uint64_t done, uint64_t total) {
                                                                                                                                                                                                                                                              report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 0,
                                                                                                                                                                                                                                                                     QStringLiteral("Ghidra batch %1/%2 module(s) complete").arg(done).arg(total));
                                                                                                                                                                                                                                                          }); }, [this, ptr, result, profileLabel]() {
                 if (ghidraBatchState_ == QStringLiteral("cancelling") || ghidraBatchState_ == QStringLiteral("running") || ghidraBatchState_ == QStringLiteral("paused"))
                     ghidraBatchState_ = result->cancelled ? QStringLiteral("cancelled") : (result->ok ? QStringLiteral("done") : QStringLiteral("failed"));
                 ghidraBatch_ = *result;
                 ghidraBatchError_ = result->error;
                 int imported = 0;
                 if (ptr && !ptr->closed) {
                     for (const GhidraBatchItemResult &item : result->items) {
                         if (item.state == QStringLiteral("done") || item.state == QStringLiteral("cached")) {
                             if (item.result.ok) {
                                 ptr->applyGhidraResult(item.result);
                                 ++imported;
                             }
                         }
                     }
                     if (imported == 0 && ptr->ghidraAnalyses_.empty() && !result->items.isEmpty()) {
                         const GhidraBatchItemResult &first = result->items.front();
                         ptr->setGhidraState(QStringLiteral("failed"), first.stateDetail.isEmpty() ? result->error : first.stateDetail);
                     }
                     if (imported > 0)
                         indexDocumentKnowledge(ptr.data(), false);
                     QString err;
                     if (ProjectStore *docStore = storeForDocument(ptr.data())) {
                         QJsonObject detail;
                         detail.insert(QStringLiteral("profile"), profileLabel);
                         detail.insert(QStringLiteral("succeeded"), result->succeeded);
                         detail.insert(QStringLiteral("cached"), result->cached);
                         detail.insert(QStringLiteral("failed"), result->failed);
                         detail.insert(QStringLiteral("unsupported"), result->unsupported);
                         detail.insert(QStringLiteral("cancelled"), result->cancelledCount);
                         detail.insert(QStringLiteral("imported"), imported);
                         detail.insert(QStringLiteral("durationMs"), static_cast<double>(result->durationMs));
                         docStore->addAnalysisHistory(ptr->sha256_, QStringLiteral("ghidra-batch"), ghidraBatchState_,
                                                      QString::fromUtf8(QJsonDocument(detail).toJson(QJsonDocument::Compact)),
                                                      trApp("Ghidra headless batch profile %1").arg(profileLabel), &err);
                     }
                 }
                 QVariantMap hist;
                 hist.insert(QStringLiteral("time"), QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")));
                 hist.insert(QStringLiteral("imageLabel"), ptr ? ptr->name_ : QString());
                 hist.insert(QStringLiteral("profileName"), profileLabel);
                 hist.insert(QStringLiteral("succeeded"), result->succeeded);
                 hist.insert(QStringLiteral("cached"), result->cached);
                 hist.insert(QStringLiteral("failed"), result->failed);
                 hist.insert(QStringLiteral("unsupported"), result->unsupported);
                 hist.insert(QStringLiteral("cancelled"), result->cancelledCount);
                 hist.insert(QStringLiteral("durationMs"), static_cast<double>(result->durationMs));
                 hist.insert(QStringLiteral("state"), ghidraBatchState_);
                 hist.insert(QStringLiteral("detail"), result->error);
                 hist.insert(QStringLiteral("summary"), trApp("%1 done, %2 cached, %3 failed, %4 unsupported, %5 cancelled · imported %6 · %7 ms")
                                                            .arg(result->succeeded).arg(result->cached).arg(result->failed)
                                                            .arg(result->unsupported).arg(result->cancelledCount).arg(imported).arg(result->durationMs));
                 ghidraBatchHistory_.prepend(hist);
                 while (ghidraBatchHistory_.size() > 50)
                 ghidraBatchHistory_.removeLast();
                 refreshGhidraBatchModels();
                 refreshGhidraBatchHistoryModel();
                 refreshGhidraProjects();
                 if (currentPage_ == QStringLiteral("relationships"))
                     refreshRelationshipGraph();
                 recordTimeline(QStringLiteral("ghidra"), trApp("Ghidra batch finished: %1").arg(ghidraBatchState_),
                                trApp("%1 imported · %2 cached · %3 failed · %4 unsupported").arg(imported).arg(result->cached).arg(result->failed).arg(result->unsupported));
                 showMessage(result->cancelled ? QStringLiteral("warning") : (result->failed > 0 ? QStringLiteral("warning") : QStringLiteral("info")),
                             trApp("Ghidra batch %1: %2 module(s) imported, %3 cached, %4 failed, %5 unsupported, %6 cancelled.")
                                 .arg(ghidraBatchState_)
                                 .arg(imported).arg(result->cached).arg(result->failed).arg(result->unsupported).arg(result->cancelledCount));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 ghidraBatchState_ = error == QStringLiteral("__fs_cancelled__") ? QStringLiteral("cancelled") : QStringLiteral("failed");
                 ghidraBatchError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Ghidra batch cancelled.") : error;
                 ghidraBatch_.error = ghidraBatchError_;
                 refreshGhidraBatchModels();
                 showMessage(QStringLiteral("error"), trApp("Ghidra batch failed: %1").arg(ghidraBatchError_));
                 if (ptr)
                     updateInspector(); });
}

void AppController::retryFailedGhidraBatch()
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    QSet<int> retry;
    for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i) {
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(i)];
        const QString name = rec.node ? rec.node->name : doc->name_;
        const QString guid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
        for (const GhidraBatchItemResult &item : ghidraBatch_.items) {
            if (item.executableName == (name.isEmpty() ? doc->name_ : name) && item.moduleGuid == guid &&
                (item.state == QStringLiteral("failed") || item.state == QStringLiteral("cancelled") || item.state == QStringLiteral("unsupported"))) {
                retry.insert(i);
                break;
            }
        }
    }
    if (retry.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("No failed, cancelled or unsupported modules are available to retry."));
        return;
    }
    doc->ghidraBatchSelection_ = retry;
    refreshGhidraBatchModels();
    runGhidraBatchOnSelection();
}

void AppController::pauseGhidraBatch()
{
    if (ghidraBatchState_ != QStringLiteral("running"))
        return;
    ghidraBatchPause_->store(true);
    ghidraBatchState_ = QStringLiteral("paused");
    ghidraBatchError_ = trApp("Batch is paused before starting further modules; in-flight headless modules are bounded by their timeout.");
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    ghidraBatchInfo_.insert(QStringLiteral("error"), ghidraBatchError_);
    emit ghidraBatchChanged();
}

void AppController::resumeGhidraBatch()
{
    if (ghidraBatchState_ != QStringLiteral("paused"))
        return;
    ghidraBatchPause_->store(false);
    ghidraBatchState_ = QStringLiteral("running");
    ghidraBatchError_.clear();
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    ghidraBatchInfo_.insert(QStringLiteral("error"), ghidraBatchError_);
    emit ghidraBatchChanged();
}

void AppController::cancelGhidraBatch()
{
    if (ghidraBatchState_ != QStringLiteral("running") && ghidraBatchState_ != QStringLiteral("paused"))
        return;
    ghidraBatchPause_->store(false);
    ghidraBatchState_ = QStringLiteral("cancelling");
    if (ImageDocument *doc = activeDocument()) {
        cancelJobsByTag(QStringLiteral("ghidrabatch:%1").arg(doc->docId));
        if (doc->closed)
            return;
    }
    ghidraBatchInfo_.insert(QStringLiteral("state"), ghidraBatchState_);
    emit ghidraBatchChanged();
}

void AppController::invalidateSelectedGhidraCache()
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    const GhidraInstallationInfo install = discoverGhidra(ghidraInstallDir_);
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QSet<int> indices = doc->ghidraBatchSelection_;
    if (indices.isEmpty()) {
        for (int i = 0; i < static_cast<int>(doc->execRecords_.size()); ++i)
            indices.insert(i);
    }
    if (indices.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("No executable modules are available to invalidate from the Ghidra cache."));
        return;
    }
    int invalidated = 0;
    QStringList errors;
    for (int idx : indices) {
        if (idx < 0 || idx >= static_cast<int>(doc->execRecords_.size()))
            continue;
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(idx)];
        const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : doc->fileSource_->size();
        if (payloadSize > 64ULL * 1024 * 1024)
            continue;
        QByteArray payload;
        if (rec.node && rec.node->source)
            payload = toQByteArray(rec.node->source->read(rec.node->payloadOffset(), rec.node->payloadSize()));
        else
            payload = toQByteArray(doc->fileSource_->all());
        const QString sha = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(payload.constData()), static_cast<size_t>(payload.size())));
        QString err;
        if (invalidateGhidraCache(baseDir, sha, install.ghidraVersion, ghidraBatchAnalysisParameters_, &err))
            ++invalidated;
        else if (!err.isEmpty())
            errors.append(err);
    }
    refreshGhidraProjects();
    showMessage(errors.isEmpty() ? QStringLiteral("info") : QStringLiteral("warning"),
                trApp("Invalidated %1 Ghidra cache entr(ies) for the selected module profile%2.")
                    .arg(invalidated)
                    .arg(errors.isEmpty() ? QString() : trApp("; issues: %1").arg(errors.mid(0, 3).join(QStringLiteral(" | ")))));
}

void AppController::clearAllGhidraCache()
{
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QString err;
    const int removed = clearGhidraCache(baseDir, &err);
    refreshGhidraProjects();
    showMessage(err.isEmpty() ? QStringLiteral("info") : QStringLiteral("warning"),
                err.isEmpty() ? trApp("Cleared %1 application-owned Ghidra cache entr(ies); isolated projects and payload snapshots were preserved.").arg(removed)
                              : trApp("Ghidra cache cleanup issue after %1 entr(ies): %2").arg(removed).arg(err));
}

void AppController::refreshGhidraProjects()
{
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QString err;
    const QVector<GhidraProjectRecord> projects = listGhidraProjects(baseDir, &err);
    QVariantList out;
    for (const GhidraProjectRecord &p : projects) {
        QVariantMap m;
        m.insert(QStringLiteral("projectName"), p.projectName);
        m.insert(QStringLiteral("projectDir"), p.projectDir);
        m.insert(QStringLiteral("modifiedAt"), p.modifiedAt);
        m.insert(QStringLiteral("hasExport"), p.hasExport);
        m.insert(QStringLiteral("hasLog"), p.hasLog);
        out.append(m);
        if (out.size() >= 100)
            break;
    }
    ghidraProjects_ = out;
    emit ghidraBatchChanged();
}

bool AppController::removeGhidraProject(const QString &projectName)
{
    const QString baseDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    QString err;
    if (!fs::removeGhidraProject(baseDir, projectName, &err)) {
        showMessage(QStringLiteral("error"), trApp("Ghidra project cleanup failed: %1").arg(err));
        return false;
    }
    refreshGhidraProjects();
    showMessage(QStringLiteral("info"), trApp("Removed application-owned Ghidra project '%1'.").arg(projectName));
    return true;
}

void AppController::runGhidraOnSelectedExecutable()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image first."));
        return;
    }
    if (doc->ghidraState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("A Ghidra analysis is already running for this image."));
        return;
    }
    if (doc->selectedExecutableIndex_ < 0 || doc->selectedExecutableIndex_ >= static_cast<int>(doc->execRecords_.size())) {
        showMessage(QStringLiteral("warning"), trApp("Select an executable in the Executables workspace first."));
        return;
    }
    const GhidraInstallationInfo install = discoverGhidra(ghidraInstallDir_);
    if (!install.valid) {
        doc->setGhidraState(QStringLiteral("unavailable"), install.error);
        showMessage(QStringLiteral("warning"), trApp("Ghidra is unavailable: %1").arg(install.error));
        updateInspector();
        return;
    }
    const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
    const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : doc->fileSource_->size();
    if (payloadSize > 64ULL * 1024 * 1024) {
        showMessage(QStringLiteral("warning"), trApp("The selected executable payload exceeds the 64 MiB Ghidra import bound."));
        return;
    }
    QByteArray payload;
    if (rec.node && rec.node->source) {
        payload = toQByteArray(rec.node->source->read(rec.node->payloadOffset(), rec.node->payloadSize()));
    } else {
        payload = toQByteArray(doc->fileSource_->all());
    }
    GhidraAnalyzeRequest request;
    request.installDir = ghidraInstallDir_;
    request.executableName = rec.node ? rec.node->name : doc->name_;
    if (request.executableName.isEmpty())
        request.executableName = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : doc->name_;
    request.payload = payload;
    request.executable = rec.info;
    request.imageSha256 = doc->sha256_;
    request.imageLabel = doc->name_;
    request.moduleGuid = rec.node && rec.node->guid ? QString::fromStdString(rec.node->guid->toString()) : QString();
    request.provenance = rec.node ? rec.node->provenance : trApp("Original image bytes");
    request.nodeSourceKind = (rec.node && rec.node->derived) ? QStringLiteral("derived") : QStringLiteral("original");
    request.nodePhysicalOffset = rec.node ? rec.node->physicalOffset : 0;
    request.nodeLogicalOffset = rec.node ? rec.node->logicalOffset : 0;
    request.nodeSize = rec.node ? rec.node->size : payloadSize;
    request.baseDataDir = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).absoluteFilePath(QStringLiteral("ghidra-work"));
    request.timeoutMs = 300000;
    request.analysisTimeoutSec = 180;

    const QString tag = QStringLiteral("ghidra:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->setGhidraState(QStringLiteral("running"), QString());
    updateInspector();
    auto result = std::make_shared<GhidraAnalysisResult>();
    startJob(trApp("Ghidra headless analysis: %1").arg(request.executableName), tag, [result, request](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = runGhidraHeadless(request, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                                                                      report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 0, trApp("Running Ghidra headless analyzer in an isolated project..."));
                                                                                                                                                                                                  }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed) return;
                 ptr->applyGhidraResult(*result);
                 if (result->ok) {
                     if (ptr->projectImageId > 0)
                         indexDocumentKnowledge(ptr.data(), false);
                     recordTimeline(QStringLiteral("ghidra"), trApp("Ghidra analysis imported %1 function(s)").arg(result->functions.size()),
                                    trApp("%1 · Ghidra %2%3").arg(result->executableName, result->ghidraVersion,
                                                                  result->cacheHit ? trApp(" · cache") : QString()));
                     showMessage(QStringLiteral("info"), trApp("Ghidra analysis imported: %1 function(s) from %2.").arg(result->functions.size()).arg(result->executableName));
                 } else {
                     showMessage(QStringLiteral("error"), trApp("Ghidra analysis failed: %1").arg(result->error));
                 }
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed) return;
                 ptr->setGhidraState(QStringLiteral("failed"), error == QStringLiteral("__fs_cancelled__") ? trApp("Ghidra analysis cancelled.") : error);
                 showMessage(QStringLiteral("warning"), trApp("Ghidra analysis did not complete: %1").arg(ptr->ghidraInfo_.value(QStringLiteral("error")).toString()));
                 updateInspector(); });
}

void AppController::launchGhidraGui()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraCurrentAnalysis_ < 0 || doc->ghidraCurrentAnalysis_ >= static_cast<int>(doc->ghidraAnalyses_.size())) {
        showMessage(QStringLiteral("info"), trApp("Run a completed Ghidra analysis first; FirmwareScope will then open its isolated project in the Ghidra GUI."));
        return;
    }
    QString error;
    if (!launchGhidraProject(doc->ghidraAnalyses_[static_cast<size_t>(doc->ghidraCurrentAnalysis_)], &error)) {
        showMessage(QStringLiteral("error"), error);
        return;
    }
    showMessage(QStringLiteral("info"), trApp("Launched the Ghidra GUI for the isolated module project. FirmwareScope itself remains read-only."));
}

void AppController::copyGhidraPseudocode()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->ghidraFunctionDetail_.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("Select a Ghidra-analyzed function first."));
        return;
    }
    const QString code = doc->ghidraFunctionDetail_.value(QStringLiteral("decompiled")).toString();
    if (code.isEmpty()) {
        showMessage(QStringLiteral("info"), trApp("No decompiled pseudocode is available for the selected function."));
        return;
    }
    copyText(code);
    showMessage(QStringLiteral("info"), trApp("Copied Ghidra-decompiled pseudocode to the clipboard. It is not a deterministic parser finding."));
}

} // namespace fs
