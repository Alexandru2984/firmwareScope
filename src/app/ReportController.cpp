#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "reporting/Reporting.h"

#include <QDir>
#include <QFileInfo>

#include <functional>

namespace fs {

namespace {

QVariantMap makeReportResult(const std::shared_ptr<const ByteSource> &source, const QString &path, const QString &sha, const QString &name,
                             ReportFormat format, QString *error)
{
    QVariantMap out;
    ParseOptions po;
    auto image = parseFirmware(source, po);
    AcpiScanResult acpi = scanAcpiInFirmware(*image);
    std::vector<ExecutableInfo> exes;
    std::vector<ExecutableRecord> recs = collectExecutableRecords(*image, {});
    for (const ExecutableRecord &r : recs)
        exes.push_back(r.info);
    EntropyResult entropy = computeEntropy(*source, EntropyOptions{4096});
    StringScanResult strings = extractStrings(*source, StringOptions{}, {});
    SignatureScanResult signatures = scanSignatures(*source, SignatureOptions{}, {});
    StatisticsResult stats = computeStatistics(*source, StatisticsOptions{}, {});
    ReviewInputs ri;
    ri.image = image.get();
    ri.acpi = &acpi;
    ri.executables = &exes;
    if (entropy.ok)
        ri.entropy = &entropy;
    std::vector<Finding> findings = buildSecurityReview(ri);
    // Deterministic offline 0.5 evidence: internal AML heuristic only, never an external tool,
    // so report bytes remain reproducible across machines with different installed toolchains.
    AmlAnalysisOptions amlOpts;
    amlOpts.useExternal = false;
    const AmlAnalysisResult aml = analyzeAml(acpi, amlOpts);
    const SecurityInventoryResult securityInventory = buildSecurityInventory(*image, acpi, &exes, &aml);
    ComponentInventoryOptions componentOpts;
    const ComponentInventoryResult components = analyzeComponents(*image, &acpi, &exes, &aml, &strings, componentOpts);
    ReportInput in;
    in.imageLabel = name;
    in.imagePath = path;
    in.sha256 = sha;
    in.image = image.get();
    in.acpi = &acpi;
    in.executables = &exes;
    in.entropy = &entropy;
    in.strings = &strings;
    in.signatures = &signatures;
    in.statistics = &stats;
    in.findings = &findings;
    in.aml = &aml;
    in.securityInventory = &securityInventory;
    in.components = &components;
    QString err;
    const QByteArray bytes = renderReport(in, format, {}, &err);
    if (!err.isEmpty()) {
        if (error)
            *error = err;
        return out;
    }
    out.insert(QStringLiteral("bytes"), bytes);
    out.insert(QStringLiteral("imageSha256"), sha);
    return out;
}

} // namespace

void AppController::exportReportDialog(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting a report."));
        return;
    }
    ReportFormat fmt = ReportFormat::Html;
    if (!parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported report format '%1'. Use json, csv, html, pdf or txt.").arg(format));
        return;
    }
    const QString ext = reportFormatKey(fmt);
    QString filter;
    switch (fmt) {
    case ReportFormat::Json: filter = trApp("JSON reports (*.json)"); break;
    case ReportFormat::Csv: filter = trApp("CSV reports (*.csv)"); break;
    case ReportFormat::Html: filter = trApp("HTML reports (*.html)"); break;
    case ReportFormat::Pdf: filter = trApp("PDF reports (*.pdf)"); break;
    case ReportFormat::Text: filter = trApp("Text reports (*.txt)"); break;
    }
    const QString suggested = QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_report.") + ext;
    const QString path = chooseSaveFile(trApp("Export analysis report"), QDir::home().filePath(suggested), filter);
    if (path.isEmpty())
        return;
    exportReportToPath(format, path);
}

void AppController::previewReport(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before previewing a report."));
        return;
    }
    ReportFormat fmt = ReportFormat::Html;
    if (!parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported report format '%1'. Use json, csv, html, pdf or txt.").arg(format));
        return;
    }
    auto source = doc->fileSource_;
    const QString imagePath = doc->path_;
    const QString sha = doc->sha256_;
    const QString name = doc->name_;
    const QString formatKey = reportFormatKey(fmt);
    reportPreviewState_ = QStringLiteral("running");
    reportPreview_.clear();
    reportPreview_.insert(QStringLiteral("format"), formatKey);
    emit reportPreviewChanged();
    cancelJobsByTag(QStringLiteral("reportpreview"));
    auto preview = std::make_shared<QVariantMap>();
    startJob(trApp("Preview %1 report").arg(formatKey), QStringLiteral("reportpreview"), [source, imagePath, sha, name, fmt, preview](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(15, trApp("Recomputing deterministic report content from the read-only snapshot..."));
                 token.throwIfCancelled();
                 QString err;
                 const QVariantMap rendered = makeReportResult(source, imagePath, sha, name, fmt, &err);
                 token.throwIfCancelled();
                 if (!err.isEmpty())
                     throw std::runtime_error(err.toStdString());
                 const QByteArray bytes = rendered.value(QStringLiteral("bytes")).toByteArray();
                 preview->insert(QStringLiteral("format"), reportFormatKey(fmt));
                 preview->insert(QStringLiteral("byteCount"), static_cast<double>(bytes.size()));
                 preview->insert(QStringLiteral("truncated"), bytes.size() > 12000);
                 if (fmt == ReportFormat::Pdf)
                     preview->insert(QStringLiteral("text"), trApp("PDF is a binary document format (%1 bytes). Export the PDF to inspect its rendered layout.").arg(bytes.size()));
                 else
                     preview->insert(QStringLiteral("text"), QString::fromUtf8(bytes.left(12000)));
                 report(100, trApp("Report preview ready")); }, [this, preview]() {
                 reportPreview_ = *preview;
                 reportPreviewState_ = QStringLiteral("done");
                 emit reportPreviewChanged(); }, [this](const QString &error) {
                 reportPreviewState_ = QStringLiteral("failed");
                 reportPreview_.insert(QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? trApp("Preview cancelled.") : error);
                 emit reportPreviewChanged(); });
}

void AppController::exportReportToPath(const QString &format, const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting a report."));
        return;
    }
    ReportFormat fmt = ReportFormat::Html;
    if (!parseReportFormat(format, fmt)) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported report format."));
        return;
    }
    auto source = doc->fileSource_;
    const QString imagePath = doc->path_;
    const QString sha = doc->sha256_;
    const QString name = doc->name_;
    const QString formatKey = reportFormatKey(fmt);
    setStatusText(trApp("Generating %1 report...").arg(formatKey));
    startJob(trApp("Export %1 report: %2").arg(formatKey, name), QStringLiteral("export"), [source, imagePath, sha, name, fmt, path](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Recomputing analysis from the read-only source..."));
                 token.throwIfCancelled();
                 QString err;
                 const QVariantMap rendered = makeReportResult(source, imagePath, sha, name, fmt, &err);
                 token.throwIfCancelled();
                 if (!err.isEmpty())
                     throw std::runtime_error(err.toStdString());
                 report(80, trApp("Writing report file..."));
                 if (!writeReportFile(path, rendered.value(QStringLiteral("bytes")).toByteArray(), true, &err))
                     throw std::runtime_error(err.toStdString());
                 report(100, trApp("Report exported")); }, [this, sha, formatKey, path]() {
                 if (projectStore().isOpen()) {
                     QString dbErr;
                     projectStore().addExportRecord(sha, formatKey, path, &dbErr);
                     refreshProjectModels();
                 }
                 recordTimeline(QStringLiteral("export"), trApp("Exported %1 report").arg(formatKey), path);
                 showMessage(QStringLiteral("info"), trApp("Exported %1 report to %2").arg(formatKey, path)); }, [this](const QString &error) { showMessage(QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? trApp("Report export cancelled.") : trApp("Report export failed: %1").arg(error)); });
}

void AppController::exportManifestDialog()
{
    if (!projectStore().isOpen()) {
        showMessage(QStringLiteral("warning"), trApp("Open a project before exporting a project manifest."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Export project manifest (metadata only)"), QDir::home().filePath(QStringLiteral("project-manifest.json")), trApp("JSON manifests (*.json)"));
    if (path.isEmpty())
        return;
    QString err;
    if (!projectStore().exportManifest(path, &err)) {
        showMessage(QStringLiteral("error"), trApp("Manifest export failed: %1").arg(err));
        return;
    }
    QString dbErr;
    if (!projectStore().addExportRecord(QStringLiteral(""), QStringLiteral("manifest"), path, &dbErr))
        showMessage(QStringLiteral("warning"), trApp("Manifest exported, but export history could not be recorded: %1").arg(dbErr));
    refreshProjectModels();
    showMessage(QStringLiteral("info"), trApp("Exported project manifest (no firmware bytes, no AI conversation history) to %1").arg(path));
}

void AppController::importManifestDialog()
{
    const QString manifest = chooseOpenFile(trApp("Select project manifest to import"), QDir::homePath(), trApp("JSON manifests (*.json)"));
    if (manifest.isEmpty())
        return;
    const QString target = chooseSaveFile(trApp("Create new project from manifest"), QDir::home().filePath(QStringLiteral("imported.fsproj")), trApp("FirmwareScope projects (*.fsproj)"));
    if (target.isEmpty())
        return;
    if (projectStore().isOpen())
        closeProject();
    QString err;
    if (!projectStore().importManifest(manifest, target, &err)) {
        setProjectStatus(trApp("Manifest import failed: %1").arg(err));
        showMessage(QStringLiteral("error"), trApp("Manifest import failed: %1").arg(err));
        refreshProjectModels();
        return;
    }
    refreshProjectModels();
    for (ImageDocument *doc : documents_) {
        doc->projectImageId = 0;
        for (const ProjectImage &pi : cachedProjectImages_) {
            if (pi.sha256.compare(doc->sha256_, Qt::CaseInsensitive) == 0) {
                doc->projectImageId = pi.id;
                break;
            }
        }
        refreshDocMarks(doc);
    }
    setProjectStatus(trApp("Imported manifest into new project %1. Source firmware files must be relinked if their paths are not valid on this machine.").arg(target));
    updateInspector();
}

} // namespace fs
