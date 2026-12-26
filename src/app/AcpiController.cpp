#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"

#include <QDir>
#include <QPointer>
#include <QStandardPaths>

#include <functional>

namespace fs {

void AppController::selectAcpiRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= static_cast<int>(doc->acpi_.tables.size()))
        return;
    selectedAcpiIndex_ = row;
    selectedAmlTableIndex_ = row;
    updateAcpiAslText();
    emit acpiAslChanged();
    updateInspector();
}

void AppController::selectAmlTable(int tableIndex)
{
    ImageDocument *doc = activeDocument();
    if (!doc || tableIndex < 0 || tableIndex >= static_cast<int>(doc->acpi_.tables.size()))
        return;
    selectedAmlTableIndex_ = tableIndex;
    selectedAcpiIndex_ = tableIndex;
    updateAcpiAslText();
    emit acpiAslChanged();
    updateInspector();
}

void AppController::setAmlQuery(const QString &text)
{
    const QString bounded = text.left(160);
    if (amlQuery_ == bounded)
        return;
    amlQuery_ = bounded;
    if (amlObjectsProxy_)
        amlObjectsProxy_->setFilterText(amlQuery_);
    emit amlChanged();
}

void AppController::refreshAmlModels()
{
    ImageDocument *doc = activeDocument();
    amlInfo_.clear();
    amlInfo_.insert(QStringLiteral("state"), doc ? doc->amlState_ : QStringLiteral("idle"));
    amlInfo_.insert(QStringLiteral("error"), doc ? doc->amlError_ : QString());
    if (doc) {
        for (auto it = doc->amlSummary_.constBegin(); it != doc->amlSummary_.constEnd(); ++it)
            amlInfo_.insert(it.key(), it.value());
    }
    QList<QVariantMap> objectRows;
    QList<QVariantMap> referenceRows;
    if (doc) {
        int idx = 0;
        for (const AmlObject &o : doc->aml_.objects) {
            if (objectRows.size() >= 12000)
                break;
            objectRows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("kind"), o.kind},
                {QStringLiteral("name"), o.name},
                {QStringLiteral("simpleName"), o.simpleName},
                {QStringLiteral("tableSignature"), o.tableSignature},
                {QStringLiteral("tableIndex"), o.tableIndex},
                {QStringLiteral("offset"), formatOffset(o.amlOffset)},
                {QStringLiteral("offsetApproximate"), o.offsetApproximate},
                {QStringLiteral("detail"), o.detail},
                {QStringLiteral("sourceLine"), o.sourceLine},
                {QStringLiteral("references"), o.references.join(QStringLiteral(", "))},
                {QStringLiteral("powerRelated"), o.powerRelated},
                {QStringLiteral("securityRelated"), o.securityRelated},
                {QStringLiteral("external"), o.external},
                {QStringLiteral("fromExternalTool"), o.fromExternalTool},
                {QStringLiteral("confidence"), o.confidence},
            });
        }
        idx = 0;
        for (const AmlCrossReference &ref : doc->aml_.crossReferences) {
            if (referenceRows.size() >= 5000)
                break;
            referenceRows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("from"), ref.fromName},
                {QStringLiteral("to"), ref.toName},
                {QStringLiteral("fromTable"), ref.fromTable},
                {QStringLiteral("toTable"), ref.toTable},
                {QStringLiteral("kind"), ref.kind},
                {QStringLiteral("resolved"), ref.resolved},
            });
        }
    }
    amlObjectsModel_->setRecords(objectRows);
    amlReferencesModel_->setRecords(referenceRows);
    amlObjectsProxy_->setFilterText(amlQuery_);
    emit amlChanged();
}

void AppController::updateAcpiAslText()
{
    ImageDocument *doc = activeDocument();
    QString text;
    int tableIndex = selectedAmlTableIndex_ >= 0 ? selectedAmlTableIndex_ : selectedAcpiIndex_;
    if (doc && tableIndex >= 0 && tableIndex < static_cast<int>(doc->acpi_.tables.size())) {
        const AcpiTable &table = doc->acpi_.tables[static_cast<size_t>(tableIndex)];
        const AcpiTableDisassembly *found = nullptr;
        for (const AcpiTableDisassembly &d : doc->aml_.disassemblies) {
            if (d.tableIndex == tableIndex) {
                found = &d;
                break;
            }
        }
        if (found && found->status == QStringLiteral("ok") && !found->aslText.isEmpty()) {
            text = found->aslText;
            if (found->truncated)
                text += QStringLiteral("\n") + trApp("... ASL preview truncated at the configured byte bound; backend %1.").arg(found->backend);
        } else if (found) {
            text = trApp("Table %1 (%2, OEM table id %3): status %4 · backend %5 · %6 object(s)%7")
                       .arg(table.signature, table.oemTableId, found->status, found->backend)
                       .arg(found->objectCount)
                       .arg(found->error.isEmpty() ? QString() : QStringLiteral(" · ") + found->error);
        } else {
            text = trApp("ACPICA/AML analysis has not been run for %1 (%2). Select “Analyze ACPICA/AML” or internal heuristic fallback.").arg(table.signature, table.oemTableId);
        }
    }
    if (text == acpiAslText_)
        return;
    acpiAslText_ = text;
    emit acpiAslChanged();
}

void AppController::analyzeAcpiAml(bool useExternal)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running ACPICA/AML analysis."));
        return;
    }
    if (doc->amlState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("ACPICA/AML analysis is already running for this image."));
        return;
    }
    if (doc->acpi_.tables.empty()) {
        showMessage(QStringLiteral("info"), trApp("No ACPI tables are available on the active image for AML analysis."));
        return;
    }
    auto acpi = std::make_shared<AcpiScanResult>(doc->acpi_);
    AmlAnalysisOptions options;
    options.useExternal = useExternal;
    const QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (!appData.isEmpty()) {
        const QString runtimeRoot = QDir(appData).absoluteFilePath(QStringLiteral("acpi-runtime"));
        QDir().mkpath(runtimeRoot);
        options.tempDir = runtimeRoot;
    }
    const QString tag = QStringLiteral("aml:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->amlError_.clear();
    doc->setAmlState(QStringLiteral("running"), QString());
    refreshAmlModels();
    updateInspector();
    auto result = std::make_shared<AmlAnalysisResult>();
    startJob(trApp("ACPICA/AML analysis"), tag, [result, acpi, options](const CancellationToken &token, const std::function<void(int, const QString &)> &report) { *result = analyzeAml(*acpi, options, token, [&](uint64_t done, uint64_t total) {
                                                                                                                                                                       report(total ? static_cast<int>(100.0 * static_cast<double>(done) / static_cast<double>(total)) : 0,
                                                                                                                                                                              trApp("Analyzing ACPI tables %1/%2...").arg(done).arg(total));
                                                                                                                                                                   }); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->applyAmlResult(*result);
                 if (activeDocument() == ptr.data()) {
                     refreshAmlModels();
                     updateAcpiAslText();
                     emit acpiAslChanged();
                     if (currentPage_ == QStringLiteral("relationships"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("acpi"), trApp("ACPICA/AML analysis completed"),
                                QStringLiteral("%1 · %2 object(s) · %3").arg(result->backend).arg(result->objects.size()).arg(result->summary.left(180)));
                 if (result->ok)
                     showMessage(QStringLiteral("info"), trApp("ACPI/AML analysis finished: %1").arg(result->summary));
                 else
                     showMessage(QStringLiteral("warning"), trApp("ACPI/AML analysis incomplete: %1").arg(result->error));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->setAmlState(QStringLiteral("failed"), error == QStringLiteral("__fs_cancelled__") ? trApp("ACPICA/AML analysis cancelled.") : error);
                 if (activeDocument() == ptr.data())
                     refreshAmlModels();
                 updateInspector(); });
}

void AppController::cancelAcpiAmlAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    cancelJobsByTag(QStringLiteral("aml:%1").arg(doc->docId));
}

} // namespace fs
