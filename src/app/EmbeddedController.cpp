#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "reporting/Reporting.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QPointer>

#include <functional>

namespace fs {

namespace {

QString byteSizeText(uint64_t size)
{
    if (size < 1024)
        return QStringLiteral("%1 B").arg(size);
    if (size < 1024ull * 1024)
        return QStringLiteral("%1 KiB").arg(QString::number(size / 1024.0, 'f', 1));
    return QStringLiteral("%1 MiB").arg(QString::number(size / (1024.0 * 1024.0), 'f', 2));
}

QString researchSizeText(uint64_t bytes)
{
    if (bytes < 1024)
        return QStringLiteral("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024)
        return QStringLiteral("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    return QStringLiteral("%1 MiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
}

} // namespace

void AppController::setEmbeddedNodeFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (embeddedNodeFilter_ == bounded)
        return;
    embeddedNodeFilter_ = bounded;
    if (embeddedNodeProxy_)
        embeddedNodeProxy_->setFilterText(embeddedNodeFilter_);
    emit embeddedChanged();
}

void AppController::setEmbeddedAnalysisFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (embeddedAnalysisFilter_ == bounded)
        return;
    embeddedAnalysisFilter_ = bounded;
    if (embeddedAnalysisProxy_)
        embeddedAnalysisProxy_->setFilterText(embeddedAnalysisFilter_);
    emit embeddedChanged();
}

void AppController::refreshEmbeddedModels()
{
    ImageDocument *doc = activeDocument();
    embeddedInfo_.clear();
    embeddedInfo_.insert(QStringLiteral("state"), doc ? doc->embeddedState_ : QStringLiteral("idle"));
    embeddedInfo_.insert(QStringLiteral("error"), doc ? doc->embeddedError_ : QString());
    embeddedInfo_.insert(QStringLiteral("analysisState"), doc ? doc->embeddedAnalysisState_ : QStringLiteral("idle"));
    embeddedInfo_.insert(QStringLiteral("analysisError"), doc ? doc->embeddedAnalysisError_ : QString());
    embeddedInfo_.insert(QStringLiteral("componentsState"), doc ? doc->embeddedComponentsState_ : QStringLiteral("idle"));
    embeddedExtractionInfo_.clear();
    embeddedComponentsInfo_.clear();
    QList<QVariantMap> nodeRows;
    QList<QVariantMap> analysisRows;
    QList<QVariantMap> componentRows;
    if (doc) {
        const EmbeddedImageResult &e = doc->embedded_;
        embeddedInfo_.insert(QStringLiteral("formatKey"), e.formatKey);
        embeddedInfo_.insert(QStringLiteral("formatLabel"), e.formatLabel);
        embeddedInfo_.insert(QStringLiteral("confidence"), QString::fromLatin1(confidenceKey(e.confidence)));
        embeddedInfo_.insert(QStringLiteral("evidence"), e.evidence);
        embeddedInfo_.insert(QStringLiteral("summary"), e.summary);
        embeddedInfo_.insert(QStringLiteral("nodeCount"), static_cast<int>(e.nodes.size()));
        embeddedInfo_.insert(QStringLiteral("fileCount"), e.fileCount);
        embeddedInfo_.insert(QStringLiteral("filesystemCount"), e.filesystemCount);
        embeddedInfo_.insert(QStringLiteral("executableCandidateCount"), e.executableCandidateCount);
        embeddedInfo_.insert(QStringLiteral("nestedImageCount"), e.nestedImageCount);
        embeddedInfo_.insert(QStringLiteral("bytesRead"), static_cast<double>(e.bytesRead));
        embeddedInfo_.insert(QStringLiteral("bytesDecompressed"), static_cast<double>(e.bytesDecompressed));
        embeddedInfo_.insert(QStringLiteral("truncated"), e.truncated);
        embeddedInfo_.insert(QStringLiteral("warnings"), e.warnings);
        int row = 0;
        for (const EmbeddedNode &n : e.nodes) {
            if (nodeRows.size() >= 20000)
                break;
            const QString kindLabel = embeddedNodeKindLabel(n.kind);
            const QString warningText = n.warnings.join(QStringLiteral(" · "));
            nodeRows.append(QVariantMap{
                {QStringLiteral("index"), row++},
                {QStringLiteral("nodeIndex"), n.index},
                {QStringLiteral("parent"), n.parent},
                {QStringLiteral("depth"), n.depth},
                {QStringLiteral("path"), n.path},
                {QStringLiteral("name"), n.name},
                {QStringLiteral("kind"), embeddedNodeKindKey(n.kind)},
                {QStringLiteral("kindLabel"), kindLabel},
                {QStringLiteral("formatId"), n.formatId},
                {QStringLiteral("description"), n.description},
                {QStringLiteral("size"), static_cast<double>(n.size)},
                {QStringLiteral("sizeText"), byteSizeText(n.size)},
                {QStringLiteral("linkTarget"), n.linkTarget},
                {QStringLiteral("fileType"), n.fileType},
                {QStringLiteral("sha256"), n.sha256},
                {QStringLiteral("derived"), n.derived},
                {QStringLiteral("executable"), n.executable},
                {QStringLiteral("sourceOffset"), formatOffset(n.sourceOffset)},
                {QStringLiteral("originalOffset"), n.originalOffset == kInvalidOffset ? QString() : formatOffset(n.originalOffset)},
                {QStringLiteral("provenance"), n.provenance},
                {QStringLiteral("warnings"), warningText},
                {QStringLiteral("search"), n.path + QLatin1Char(' ') + n.name + QLatin1Char(' ') + kindLabel + QLatin1Char(' ') + n.formatId + QLatin1Char(' ') + n.fileType + QLatin1Char(' ') + n.linkTarget + QLatin1Char(' ') + warningText},
            });
        }
        const EmbeddedAnalysisResult &a = doc->embeddedAnalysis_;
        embeddedInfo_.insert(QStringLiteral("analysisSummary"), a.summary);
        embeddedInfo_.insert(QStringLiteral("declaredFileCount"), a.declaredFileCount);
        embeddedInfo_.insert(QStringLiteral("referenceOnlyCount"), a.referenceOnlyCount);
        embeddedInfo_.insert(QStringLiteral("executableCount"), static_cast<int>(a.executables.size()));
        embeddedInfo_.insert(QStringLiteral("libraryCount"), static_cast<int>(a.sharedLibraries.size()));
        embeddedInfo_.insert(QStringLiteral("kernelModuleCount"), static_cast<int>(a.kernelModules.size()));
        embeddedInfo_.insert(QStringLiteral("packageCount"), static_cast<int>(a.packages.size()));
        embeddedInfo_.insert(QStringLiteral("certificateCount"), static_cast<int>(a.certificates.size()));
        embeddedInfo_.insert(QStringLiteral("configCount"), static_cast<int>(a.configs.size()));
        embeddedInfo_.insert(QStringLiteral("startupScriptCount"), static_cast<int>(a.startupScripts.size()));
        embeddedInfo_.insert(QStringLiteral("webAssetCount"), static_cast<int>(a.webAssets.size()));
        embeddedInfo_.insert(QStringLiteral("kernelVersion"), a.kernelVersion);
        embeddedInfo_.insert(QStringLiteral("busyboxVersion"), a.busyboxVersion);
        embeddedInfo_.insert(QStringLiteral("osReleasePrettyName"), a.osReleasePrettyName);
        embeddedInfo_.insert(QStringLiteral("osReleaseVersion"), a.osReleaseVersion);
        embeddedInfo_.insert(QStringLiteral("initSystemHints"), a.initSystemHints);
        embeddedInfo_.insert(QStringLiteral("referenceCount"), static_cast<int>(a.references.size()));
        embeddedInfo_.insert(QStringLiteral("analysisWarnings"), a.warnings);
        embeddedInfo_.insert(QStringLiteral("analysisTruncated"), a.truncated);
        auto addExeRows = [&](const QVector<EmbeddedExecutable> &list, const QString &kind) {
            for (const EmbeddedExecutable &ex : list) {
                if (analysisRows.size() >= 6000)
                    break;
                const QString extra = ex.soname.isEmpty() ? ex.needed.join(QStringLiteral(", ")) : ex.soname;
                analysisRows.append(QVariantMap{
                    {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                    {QStringLiteral("kind"), kind},
                    {QStringLiteral("path"), ex.path},
                    {QStringLiteral("detail"), ex.compilerComment},
                    {QStringLiteral("format"), ex.format},
                    {QStringLiteral("arch"), ex.arch},
                    {QStringLiteral("size"), static_cast<double>(ex.size)},
                    {QStringLiteral("extra"), extra},
                    {QStringLiteral("search"), kind + QLatin1Char(' ') + ex.path + QLatin1Char(' ') + ex.format + QLatin1Char(' ') + ex.arch + QLatin1Char(' ') + extra},
                });
            }
        };
        addExeRows(a.executables, QStringLiteral("executable"));
        addExeRows(a.sharedLibraries, QStringLiteral("library"));
        addExeRows(a.kernelModules, QStringLiteral("kernel-module"));
        for (const EmbeddedPackageRecord &p : a.packages) {
            if (analysisRows.size() >= 6000)
                break;
            const QString detail = QStringLiteral("%1 %2 (%3)").arg(p.manager, p.name, p.version);
            analysisRows.append(QVariantMap{
                {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                {QStringLiteral("kind"), QStringLiteral("package")},
                {QStringLiteral("path"), p.sourcePath},
                {QStringLiteral("detail"), detail},
                {QStringLiteral("format"), p.manager},
                {QStringLiteral("arch"), p.architecture},
                {QStringLiteral("size"), 0.0},
                {QStringLiteral("extra"), p.status},
                {QStringLiteral("search"), detail + QLatin1Char(' ') + p.sourcePath + QLatin1Char(' ') + p.status},
            });
        }
        for (const EmbeddedCertificateRef &cert : a.certificates) {
            if (analysisRows.size() >= 6000)
                break;
            const QString detail = cert.subject.isEmpty() ? cert.path : cert.subject;
            analysisRows.append(QVariantMap{
                {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                {QStringLiteral("kind"), QStringLiteral("certificate")},
                {QStringLiteral("path"), cert.path},
                {QStringLiteral("detail"), detail},
                {QStringLiteral("format"), cert.format},
                {QStringLiteral("arch"), QString()},
                {QStringLiteral("size"), 0.0},
                {QStringLiteral("extra"), cert.issuer},
                {QStringLiteral("search"), QStringLiteral("certificate ") + cert.path + QLatin1Char(' ') + detail + QLatin1Char(' ') + cert.issuer},
            });
        }
        for (const EmbeddedServiceReference &ref : a.references) {
            if (analysisRows.size() >= 6000)
                break;
            const QString detail = ref.reference + QStringLiteral(" [") + ref.kind + (ref.targetPresentInImage ? QStringLiteral(", present]") : QStringLiteral(", reference-only]"));
            analysisRows.append(QVariantMap{
                {QStringLiteral("index"), static_cast<int>(analysisRows.size())},
                {QStringLiteral("kind"), QStringLiteral("reference")},
                {QStringLiteral("path"), ref.sourcePath},
                {QStringLiteral("detail"), detail},
                {QStringLiteral("format"), ref.confidence},
                {QStringLiteral("arch"), QString()},
                {QStringLiteral("size"), 0.0},
                {QStringLiteral("extra"), ref.evidence},
                {QStringLiteral("search"), detail + QLatin1Char(' ') + ref.sourcePath + QLatin1Char(' ') + ref.evidence},
            });
        }
        const ComponentInventoryResult &ec = doc->embeddedComponents_;
        embeddedComponentsInfo_.insert(QStringLiteral("state"), doc->embeddedComponentsState_);
        embeddedComponentsInfo_.insert(QStringLiteral("summary"), ec.summary);
        embeddedComponentsInfo_.insert(QStringLiteral("componentCount"), static_cast<int>(ec.components.size()));
        embeddedComponentsInfo_.insert(QStringLiteral("confirmedCount"), ec.confirmedCount);
        embeddedComponentsInfo_.insert(QStringLiteral("probableCount"), ec.probableCount);
        embeddedComponentsInfo_.insert(QStringLiteral("unknownCount"), ec.unknownCount);
        int cidx = 0;
        for (const ComponentFinding &c : ec.components) {
            if (componentRows.size() >= 2000)
                break;
            const QString evidence = c.evidence.join(QStringLiteral(" · "));
            const QString conflicts = c.conflicts.join(QStringLiteral(" · "));
            const QString notices = c.observedLicenseNotices.join(QStringLiteral(" · "));
            componentRows.append(QVariantMap{
                {QStringLiteral("index"), cidx++},
                {QStringLiteral("id"), c.id},
                {QStringLiteral("name"), c.name},
                {QStringLiteral("vendor"), c.vendor},
                {QStringLiteral("componentType"), c.componentType},
                {QStringLiteral("version"), c.version},
                {QStringLiteral("versionConfidence"), c.versionConfidence},
                {QStringLiteral("identificationState"), c.identificationState},
                {QStringLiteral("confidence"), c.confidence},
                {QStringLiteral("source"), c.source},
                {QStringLiteral("evidence"), evidence},
                {QStringLiteral("licenseNotice"), notices},
                {QStringLiteral("advisoryIds"), c.advisoryIds.join(QStringLiteral(", "))},
                {QStringLiteral("conflicts"), conflicts},
                {QStringLiteral("provenanceSummary"), c.provenanceSummary},
                {QStringLiteral("evidenceIds"), c.evidenceIds.join(QStringLiteral(", "))},
                {QStringLiteral("sourcePaths"), c.sourcePaths.join(QStringLiteral(", "))},
                {QStringLiteral("search"), c.id + QLatin1Char(' ') + c.name + QLatin1Char(' ') + c.vendor + QLatin1Char(' ') + c.version + QLatin1Char(' ') + evidence + QLatin1Char(' ') + conflicts},
            });
        }
        const EmbeddedExtractionResult &ex = doc->lastEmbeddedExtraction_;
        if (!ex.destination.isEmpty() || !ex.error.isEmpty()) {
            embeddedExtractionInfo_.insert(QStringLiteral("ok"), ex.ok);
            embeddedExtractionInfo_.insert(QStringLiteral("cancelled"), ex.cancelled);
            embeddedExtractionInfo_.insert(QStringLiteral("error"), ex.error);
            embeddedExtractionInfo_.insert(QStringLiteral("destination"), ex.destination);
            embeddedExtractionInfo_.insert(QStringLiteral("metadataPath"), ex.metadataPath);
            embeddedExtractionInfo_.insert(QStringLiteral("filesWritten"), ex.filesWritten);
            embeddedExtractionInfo_.insert(QStringLiteral("directoriesCreated"), ex.directoriesCreated);
            embeddedExtractionInfo_.insert(QStringLiteral("skippedSymlinks"), ex.skippedSymlinks);
            embeddedExtractionInfo_.insert(QStringLiteral("skippedSpecial"), ex.skippedSpecial);
            embeddedExtractionInfo_.insert(QStringLiteral("hardlinksCreated"), ex.hardlinksCreated);
            embeddedExtractionInfo_.insert(QStringLiteral("bytesWritten"), static_cast<double>(ex.bytesWritten));
            embeddedExtractionInfo_.insert(QStringLiteral("truncated"), ex.truncated);
        }
    }
    embeddedNodeModel_->setRecords(nodeRows);
    embeddedNodeProxy_->setFilterText(embeddedNodeFilter_);
    embeddedAnalysisModel_->setRecords(analysisRows);
    embeddedAnalysisProxy_->setFilterText(embeddedAnalysisFilter_);
    embeddedComponentsModel_->setRecords(componentRows);
    emit embeddedChanged();
    refreshResearchWorkspace();
}

void AppController::runEmbeddedAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before running embedded format analysis."));
        return;
    }
    if (doc->embeddedState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Embedded format analysis is already running for this image."));
        return;
    }
    auto source = doc->fileSource_;
    const QString tag = QStringLiteral("embedded:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->embeddedState_ = QStringLiteral("running");
    doc->embeddedError_.clear();
    refreshEmbeddedModels();
    auto result = std::make_shared<EmbeddedImageResult>();
    startJob(trApp("Embedded firmware format analysis"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Probing containers, filesystems, archives and compressed wrappers..."));
                 EmbeddedProbeOptions opts;
                 *result = analyzeEmbeddedImage(source, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95,
                            trApp("Analyzing embedded structures..."));
                 });
                 report(100, trApp("Embedded format analysis complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embedded_ = *result;
                 ptr->embeddedState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->embeddedError_ = result->ok ? QString() : result->error;
                 ptr->embeddedAnalysisState_ = QStringLiteral("idle");
                 ptr->embeddedComponentsState_ = QStringLiteral("idle");
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 recordTimeline(QStringLiteral("embedded"), trApp("Embedded format analysis completed"),
                                trApp("%1 · %2 node(s) · %3 file(s) · %4 filesystem(s)")
                                    .arg(result->formatKey).arg(result->nodes.size()).arg(result->fileCount).arg(result->filesystemCount));
                 showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             result->ok ? trApp("Embedded analysis finished: %1").arg(result->summary) : result->error);
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embeddedState_ = QStringLiteral("failed");
                 ptr->embeddedError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded format analysis cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 updateInspector(); });
}

void AppController::runEmbeddedLinuxAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before running embedded Linux content analysis."));
        return;
    }
    if (doc->embeddedAnalysisState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Embedded Linux content analysis is already running for this image."));
        return;
    }
    struct EmbeddedLinuxPack {
        EmbeddedImageResult embedded;
        EmbeddedAnalysisResult analysis;
        EmbeddedResearchResult research;
        ComponentInventoryResult components;
    };
    auto source = doc->fileSource_;
    const QString tag = QStringLiteral("embeddedlinux:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->embeddedAnalysisState_ = QStringLiteral("running");
    doc->embeddedAnalysisError_.clear();
    refreshEmbeddedModels();
    auto pack = std::make_shared<EmbeddedLinuxPack>();
    startJob(trApp("Embedded Linux filesystem content analysis"), tag, [pack, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Parsing embedded container/filesystem tree..."));
                 EmbeddedProbeOptions opts;
                 pack->embedded = analyzeEmbeddedImage(source, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(5.0 + 25.0 * static_cast<double>(done) / static_cast<double>(total)) : 28,
                            trApp("Parsing embedded structures..."));
                 });
                 token.throwIfCancelled();
                 report(30, trApp("Inspecting ELF metadata, configurations, packages and certificates..."));
                 pack->analysis = analyzeEmbeddedLinux(pack->embedded, opts.limits, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(30.0 + 50.0 * static_cast<double>(done) / static_cast<double>(total)) : 78,
                            trApp("Analyzing embedded Linux content..."));
                 });
                 token.throwIfCancelled();
                 report(80, trApp("Building unified embedded research model for components and provenance..."));
                 EmbeddedResearchOptions researchOpts;
                 researchOpts.probe = opts;
                 pack->research = analyzeEmbeddedResearch(source, researchOpts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(80.0 + 10.0 * static_cast<double>(done) / static_cast<double>(total)) : 90,
                            trApp("Building embedded research layout/boot-chain model..."));
                 });
                 token.throwIfCancelled();
                 report(91, trApp("Linking embedded component evidence and provenance..."));
                 EmbeddedComponentOptions compOpts;
                 pack->components = analyzeEmbeddedComponents(pack->analysis, compOpts, token, {},
                                                               pack->research.ok ? &pack->research : nullptr);
                 report(100, trApp("Embedded Linux analysis complete")); }, [this, ptr, pack]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embedded_ = pack->embedded;
                 ptr->embeddedState_ = pack->embedded.ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->embeddedError_ = pack->embedded.ok ? QString() : pack->embedded.error;
                 ptr->embeddedAnalysis_ = pack->analysis;
                 ptr->embeddedAnalysisState_ = pack->analysis.ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->embeddedAnalysisError_ = pack->analysis.ok ? QString() : pack->analysis.error;
                 ptr->embeddedComponents_ = pack->components;
                 ptr->embeddedComponentsState_ = pack->components.ok ? QStringLiteral("done") : QStringLiteral("failed");
                 if (pack->research.ok) {
                     ptr->research_ = pack->research;
                     ptr->researchState_ = QStringLiteral("done");
                     ptr->researchError_.clear();
                 } else if (ptr->researchState_ != QStringLiteral("done")) {
                     ptr->researchState_ = QStringLiteral("failed");
                     ptr->researchError_ = pack->research.error;
                 }
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 recordTimeline(QStringLiteral("embedded"), trApp("Embedded Linux content analysis completed"),
                                trApp("%1 executable(s) · %2 libraries · %3 package(s) · %4 certificate(s)")
                                    .arg(pack->analysis.executables.size()).arg(pack->analysis.sharedLibraries.size())
                                    .arg(pack->analysis.packages.size()).arg(pack->analysis.certificates.size()));
                 showMessage(pack->analysis.ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             pack->analysis.ok ? trApp("Embedded Linux analysis finished: %1").arg(pack->analysis.summary)
                                               : (pack->analysis.error.isEmpty() ? pack->embedded.error : pack->analysis.error));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->embeddedAnalysisState_ = QStringLiteral("failed");
                 ptr->embeddedAnalysisError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded Linux analysis cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 updateInspector(); });
}

void AppController::cancelEmbeddedAnalysis()
{
    if (ImageDocument *doc = activeDocument()) {
        cancelJobsByTag(QStringLiteral("embedded:%1").arg(doc->docId));
        cancelJobsByTag(QStringLiteral("embeddedlinux:%1").arg(doc->docId));
    }
}

void AppController::refreshResearchWorkspace()
{
    ImageDocument *doc = activeDocument();
    researchWorkspaceInfo_.clear();
    researchWorkspaceInfo_.insert(QStringLiteral("state"), doc ? doc->researchState_ : QStringLiteral("idle"));
    researchWorkspaceInfo_.insert(QStringLiteral("error"), doc ? doc->researchError_ : QString());
    researchWorkspaceInfo_.insert(QStringLiteral("hasDocument"), doc != nullptr);
    researchWorkspaceInfo_.insert(QStringLiteral("evidencePolicy"),
                                  trApp("Declared, observed, inferred and unknown evidence classes are kept distinct. Static metadata never proves runtime boot behavior."));
    QList<QVariantMap> artifactRows;
    QList<QVariantMap> rangeRows;
    QList<QVariantMap> bootRows;
    QList<QVariantMap> dtRows;
    QList<QVariantMap> execRows;
    if (doc && doc->research_.ok) {
        const EmbeddedResearchResult &r = doc->research_;
        researchWorkspaceInfo_.insert(QStringLiteral("formatKey"), r.formatKey);
        researchWorkspaceInfo_.insert(QStringLiteral("formatLabel"), r.formatLabel);
        researchWorkspaceInfo_.insert(QStringLiteral("summary"), r.summary);
        researchWorkspaceInfo_.insert(QStringLiteral("imageSha256"), r.imageSha256);
        researchWorkspaceInfo_.insert(QStringLiteral("truncated"), r.truncated);
        researchWorkspaceInfo_.insert(QStringLiteral("artifactCount"), static_cast<int>(r.artifacts.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("rangeCount"), static_cast<int>(r.addressRanges.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("deviceTreeCount"), static_cast<int>(r.deviceTrees.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("fitCount"), static_cast<int>(r.fitImages.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("uImageCount"), static_cast<int>(r.uImages.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("ifdCount"), static_cast<int>(r.intelDescriptors.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("cbfsCount"), static_cast<int>(r.cbfsImages.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("partitionTableCount"), static_cast<int>(r.partitionTables.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("executableCount"), static_cast<int>(r.executables.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("bootComponentCount"), static_cast<int>(r.bootComponents.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("bootRelationshipCount"), static_cast<int>(r.bootRelationships.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("topologyNodeCount"), static_cast<int>(r.topologyNodes.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("topologyEdgeCount"), static_cast<int>(r.topologyEdges.size()));
        researchWorkspaceInfo_.insert(QStringLiteral("warnings"), r.warnings);
        researchWorkspaceInfo_.insert(QStringLiteral("limitations"), r.limitations);
        researchWorkspaceInfo_.insert(QStringLiteral("supportMatrixCount"), static_cast<int>(r.supportMatrix.size()));
        for (const ArtifactRecord &a : r.artifacts.mid(0, 8000)) {
            const QString sizeText = researchSizeText(a.size);
            const QString offsetText = a.physicalOffset != kInvalidOffset
                                           ? QStringLiteral("0x%1").arg(a.physicalOffset, 0, 16)
                                           : (a.derived ? trApp("derived stream") : trApp("not directly mapped"));
            const QString shaState = a.sha256.isEmpty() ? (a.hashTruncated ? trApp("hash omitted/truncated") : trApp("not hashed")) : QStringLiteral("sha256");
            artifactRows.append(QVariantMap{
                {QStringLiteral("index"), a.index},
                {QStringLiteral("embeddedNodeIndex"), a.embeddedNodeIndex},
                {QStringLiteral("kind"), a.kind},
                {QStringLiteral("path"), a.path.isEmpty() ? a.name : a.path},
                {QStringLiteral("formatKey"), a.formatKey},
                {QStringLiteral("size"), static_cast<double>(a.size)},
                {QStringLiteral("sizeText"), sizeText},
                {QStringLiteral("provenance"), a.provenance},
                {QStringLiteral("sha256"), a.sha256},
                {QStringLiteral("shaState"), shaState},
                {QStringLiteral("physicalOffsetText"), offsetText},
                {QStringLiteral("derived"), a.derived},
                {QStringLiteral("executable"), a.executable},
                {QStringLiteral("confidence"), a.confidence},
                {QStringLiteral("evidence"), a.evidence},
            });
        }
        for (const AddressRangeRecord &range : r.addressRanges.mid(0, 5000)) {
            const QString startHex = QStringLiteral("0x%1").arg(range.start, 0, 16);
            const QString lenHex = QStringLiteral("0x%1").arg(range.length, 0, 16);
            rangeRows.append(QVariantMap{
                {QStringLiteral("index"), range.index},
                {QStringLiteral("space"), range.space},
                {QStringLiteral("kind"), range.kind},
                {QStringLiteral("start"), static_cast<double>(range.start)},
                {QStringLiteral("startHex"), startHex},
                {QStringLiteral("length"), static_cast<double>(range.length)},
                {QStringLiteral("lengthHex"), lenHex},
                {QStringLiteral("endHex"), range.overflow ? trApp("overflow") : QStringLiteral("0x%1").arg(range.endExclusive, 0, 16)},
                {QStringLiteral("label"), range.label},
                {QStringLiteral("evidence"), researchEvidenceKey(range.evidence)},
                {QStringLiteral("artifactId"), range.artifactId},
                {QStringLiteral("provenance"), range.provenance},
                {QStringLiteral("truncated"), range.truncated},
                {QStringLiteral("overflow"), range.overflow},
            });
        }
        int bootCap = 0;
        for (const BootComponent &c : r.bootComponents) {
            if (bootCap++ >= 2500)
                break;
            QStringList details;
            details << c.kind;
            if (!c.formatKey.isEmpty())
                details << c.formatKey;
            if (!c.architecture.isEmpty())
                details << trApp("arch=%1").arg(c.architecture);
            if (!c.loadAddress.isEmpty())
                details << trApp("load=%1").arg(c.loadAddress);
            if (!c.entryPoint.isEmpty())
                details << trApp("entry=%1").arg(c.entryPoint);
            if (!c.compression.isEmpty() && c.compression != QStringLiteral("none"))
                details << trApp("compression=%1").arg(c.compression);
            if (!c.present)
                details << trApp("not present in image");
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("component")},
                {QStringLiteral("id"), c.id},
                {QStringLiteral("fromId"), c.id},
                {QStringLiteral("toId"), QString()},
                {QStringLiteral("name"), c.name},
                {QStringLiteral("detail"), details.join(QStringLiteral(" · ")) + (c.limitations.isEmpty() ? QString() : QStringLiteral(" · ") + c.limitations.join(QStringLiteral("; ")).left(300))},
                {QStringLiteral("evidence"), researchEvidenceKey(c.evidence)},
                {QStringLiteral("resolved"), c.resolved},
                {QStringLiteral("property"), QString()},
                {QStringLiteral("formatKey"), c.formatKey},
                {QStringLiteral("architecture"), c.architecture},
            });
        }
        for (const BootRelationship &rel : r.bootRelationships) {
            if (bootCap++ >= 6000)
                break;
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("relationship")},
                {QStringLiteral("id"), rel.id},
                {QStringLiteral("fromId"), rel.fromId},
                {QStringLiteral("toId"), rel.resolved ? rel.toId : trApp("unresolved:%1").arg(rel.targetName)},
                {QStringLiteral("name"), rel.kind},
                {QStringLiteral("detail"), (rel.property.isEmpty() ? QString() : trApp("property=%1 · ").arg(rel.property)) + rel.explanation},
                {QStringLiteral("evidence"), researchEvidenceKey(rel.evidence)},
                {QStringLiteral("resolved"), rel.resolved},
                {QStringLiteral("property"), rel.property},
                {QStringLiteral("formatKey"), QString()},
                {QStringLiteral("architecture"), QString()},
            });
        }
        for (const PlatformTopologyNodeRecord &t : r.topologyNodes) {
            if (bootCap++ >= 7000)
                break;
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("topology-node")},
                {QStringLiteral("id"), t.id},
                {QStringLiteral("fromId"), t.id},
                {QStringLiteral("toId"), QString()},
                {QStringLiteral("name"), t.path.isEmpty() ? t.name : t.path},
                {QStringLiteral("detail"), t.kind + (t.label.isEmpty() ? QString() : QStringLiteral(" · ") + t.label)},
                {QStringLiteral("evidence"), QStringLiteral("declared")},
                {QStringLiteral("resolved"), true},
                {QStringLiteral("property"), QString()},
                {QStringLiteral("formatKey"), QStringLiteral("firmware.fdt")},
                {QStringLiteral("architecture"), QString()},
            });
        }
        for (const PlatformTopologyEdgeRecord &e : r.topologyEdges) {
            if (bootCap++ >= 9000)
                break;
            bootRows.append(QVariantMap{
                {QStringLiteral("index"), bootRows.size()},
                {QStringLiteral("rowKind"), QStringLiteral("topology-edge")},
                {QStringLiteral("id"), QStringLiteral("topoedge:%1").arg(e.index)},
                {QStringLiteral("fromId"), e.fromId},
                {QStringLiteral("toId"), e.toId},
                {QStringLiteral("name"), e.kind},
                {QStringLiteral("detail"), (e.property.isEmpty() ? QString() : trApp("property=%1 · ").arg(e.property)) + e.detail},
                {QStringLiteral("evidence"), researchEvidenceKey(e.evidence)},
                {QStringLiteral("resolved"), true},
                {QStringLiteral("property"), e.property},
                {QStringLiteral("formatKey"), QString()},
                {QStringLiteral("architecture"), QString()},
            });
        }
        int dtCap = 0;
        for (int ti = 0; ti < r.deviceTrees.size(); ++ti) {
            const DeviceTreeDocument &dt = r.deviceTrees.at(ti);
            const QString artifactId = r.deviceTreeArtifacts.value(ti);
            for (const DtNode &n : dt.nodes) {
                if (dtCap++ >= 6000)
                    break;
                QString kind = QStringLiteral("node");
                for (const PlatformTopologyNodeRecord &t : r.topologyNodes) {
                    if (t.dtNodeIndex == n.index && t.sourceArtifactId == artifactId) {
                        kind = t.kind;
                        break;
                    }
                }
                QStringList props;
                for (const DtProperty &prop : n.properties) {
                    props << prop.name + QLatin1Char('=') + prop.valueSummary.left(240);
                    if (props.size() >= 24 || props.join(QStringLiteral("; ")).size() > 1800)
                        break;
                }
                dtRows.append(QVariantMap{
                    {QStringLiteral("index"), dtRows.size()},
                    {QStringLiteral("treeIndex"), ti},
                    {QStringLiteral("nodeIndex"), n.index},
                    {QStringLiteral("path"), n.path},
                    {QStringLiteral("name"), n.name.isEmpty() ? QStringLiteral("/") : n.name},
                    {QStringLiteral("depth"), n.depth},
                    {QStringLiteral("kind"), kind},
                    {QStringLiteral("label"), n.model.isEmpty() ? (n.compatible.isEmpty() ? QString() : n.compatible.front()) : n.model},
                    {QStringLiteral("compatible"), n.compatible.join(QStringLiteral(", "))},
                    {QStringLiteral("properties"), props.join(QStringLiteral("; ")).left(2200)},
                    {QStringLiteral("phandle"), n.phandle ? QStringLiteral("0x%1").arg(*n.phandle, 0, 16) : QString()},
                });
            }
        }
        for (const ExecutableResearchRecord &ex : r.executables.mid(0, 2000)) {
            const ExecutableInfo &e = ex.info;
            execRows.append(QVariantMap{
                {QStringLiteral("index"), ex.index},
                {QStringLiteral("path"), ex.path},
                {QStringLiteral("format"), e.format},
                {QStringLiteral("formatKey"), e.formatKey},
                {QStringLiteral("arch"), e.arch},
                {QStringLiteral("bits"), e.bits},
                {QStringLiteral("endianness"), e.endianness},
                {QStringLiteral("entryPoint"), QStringLiteral("0x%1").arg(e.entryPoint, 0, 16)},
                {QStringLiteral("loadInfo"), e.hasImageBase ? trApp("base=0x%1").arg(e.imageBase, 0, 16) : trApp("base unspecified")},
                {QStringLiteral("ghidraLanguageHint"), ex.ghidraLanguageHint},
                {QStringLiteral("ghidraCompilerHint"), ex.ghidraCompilerHint},
                {QStringLiteral("segments"), static_cast<int>(e.segments.size())},
                {QStringLiteral("sections"), static_cast<int>(e.sections.size())},
                {QStringLiteral("imports"), static_cast<int>(e.imports.size())},
                {QStringLiteral("exports"), static_cast<int>(e.exports.size())},
                {QStringLiteral("abi"), ex.abiLabel},
                {QStringLiteral("compilerComment"), ex.compilerComment},
                {QStringLiteral("sha256"), ex.sha256},
            });
        }
    }
    researchArtifactModel_->setRecords(artifactRows);
    researchRangeModel_->setRecords(rangeRows);
    researchBootModel_->setRecords(bootRows);
    researchDeviceTreeModel_->setRecords(dtRows);
    researchExecutableModel_->setRecords(execRows);
    emit researchWorkspaceChanged();
}

void AppController::runEmbeddedResearch()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->fileSource_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before running embedded research."));
        return;
    }
    if (doc->researchState_ == QStringLiteral("running"))
        return;
    auto source = doc->fileSource_;
    const QString tag = QStringLiteral("embeddedresearch:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->researchState_ = QStringLiteral("running");
    doc->researchError_.clear();
    refreshResearchWorkspace();
    auto result = std::make_shared<EmbeddedResearchResult>();
    startJob(trApp("Embedded layout, device-tree and boot-chain research"), tag, [result, source](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(8, trApp("Probing bounded artifacts and regions..."));
                 EmbeddedResearchOptions opts;
                 *result = analyzeEmbeddedResearch(source, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(8.0 + 86.0 * static_cast<double>(done) / static_cast<double>(total)) : 94,
                            trApp("Building address ranges, device-tree semantics and boot-chain evidence..."));
                 });
                 report(100, trApp("Embedded research complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->research_ = *result;
                 ptr->researchState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->researchError_ = result->ok ? QString() : result->error;
                 if (activeDocument() == ptr.data())
                     refreshResearchWorkspace();
                 recordTimeline(QStringLiteral("embedded"),
                                trApp("Embedded research and boot-chain model completed"),
                                trApp("%1 · %2 artifact(s) · %3 range(s) · %4 boot component(s)")
                                    .arg(result->formatKey).arg(result->artifacts.size()).arg(result->addressRanges.size()).arg(result->bootComponents.size()));
                 showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             result->ok ? trApp("Embedded research finished: %1").arg(result->summary) : result->error);
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->researchState_ = QStringLiteral("failed");
                 ptr->researchError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded research cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshResearchWorkspace();
                 updateInspector(); });
}

void AppController::cancelEmbeddedResearch()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("embeddedresearch:%1").arg(doc->docId));
}

bool AppController::extractEmbeddedToPath(const QString &parentDir)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->embedded_.ok || doc->embeddedState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded format analysis before extracting filesystems."));
        return false;
    }
    if (parentDir.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("No extraction destination parent directory was selected."));
        return false;
    }
    const QString tag = QStringLiteral("extractembed:%1").arg(doc->docId);
    cancelJobsByTag(tag);
    const QPointer<ImageDocument> ptr(doc);
    const EmbeddedImageResult imageCopy = doc->embedded_;
    const QString label = doc->name_;
    const QString imageSha = doc->sha256_;
    auto result = std::make_shared<EmbeddedExtractionResult>();
    startJob(trApp("Extract embedded filesystems"), tag, [result, imageCopy, parentDir, label](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Extracting bounded filesystem entries to a new directory..."));
                 EmbeddedExtractionOptions opts;
                 *result = extractEmbeddedFilesystem(imageCopy, parentDir, label, opts, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95,
                            trApp("Writing safe extracted files..."));
                 });
                 report(100, trApp("Embedded filesystem extraction finished")); }, [this, ptr, result, imageSha]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->lastEmbeddedExtraction_ = *result;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 if (result->ok) {
                     recordTimeline(QStringLiteral("export"), trApp("Extracted embedded filesystems"),
                                    trApp("%1 file(s), %2 directory(ies), %3 symlink(s) metadata-only -> %4")
                                        .arg(result->filesWritten).arg(result->directoriesCreated).arg(result->skippedSymlinks).arg(result->destination));
                     showMessage(QStringLiteral("info"), trApp("Extracted %1 file(s) (%2 bytes) to %3; %4 symlink(s) and %5 special file(s) were recorded as metadata only.")
                                                           .arg(result->filesWritten).arg(result->bytesWritten).arg(result->destination)
                                                           .arg(result->skippedSymlinks).arg(result->skippedSpecial));
                 } else {
                     showMessage(QStringLiteral("error"), result->error.isEmpty() ? trApp("Embedded filesystem extraction failed.") : result->error);
                 }
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 EmbeddedExtractionResult fail;
                 fail.error = error == QStringLiteral("__fs_cancelled__") ? trApp("Embedded extraction cancelled; temporary workspace removed.") : error;
                 fail.cancelled = error == QStringLiteral("__fs_cancelled__");
                 ptr->lastEmbeddedExtraction_ = fail;
                 if (activeDocument() == ptr.data())
                     refreshEmbeddedModels();
                 updateInspector(); });
    return true;
}

void AppController::extractEmbeddedDialog()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->embeddedState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded format analysis before extracting filesystems."));
        return;
    }
    const QString parent = chooseDirectory(trApp("Select destination parent directory for safe extraction"), QDir::homePath());
    if (parent.isEmpty())
        return;
    extractEmbeddedToPath(parent);
}

void AppController::navigateEmbeddedNodeToHex(int nodeIndex)
{
    ImageDocument *doc = activeDocument();
    if (!doc || nodeIndex < 0 || nodeIndex >= static_cast<int>(doc->embedded_.nodes.size())) {
        showMessage(QStringLiteral("warning"), trApp("Select a valid embedded node to inspect in Hex view."));
        return;
    }
    const EmbeddedNode &node = doc->embedded_.nodes[static_cast<size_t>(nodeIndex)];
    if (!node.content || node.content->size == 0) {
        showMessage(QStringLiteral("info"), trApp("Embedded node '%1' has no materialized byte content (link/special/directory metadata only).").arg(node.path.isEmpty() ? node.name : node.path));
        return;
    }
    QString err;
    const uint64_t maxBytes = 64ULL * 1024 * 1024;
    const QByteArray bytes = readEmbeddedNodeAll(node, &err, CancellationToken{}, maxBytes);
    if (!err.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Embedded node content could not be read within bounds: %1").arg(err));
        return;
    }
    const QString provenance = trApp("Embedded node '%1' content (%2); %3").arg(node.path.isEmpty() ? node.name : node.path, node.derived ? trApp("decoded/derived bytes, not original physical bytes") : trApp("mapped slice; not original whole image"), node.provenance);
    auto source = std::make_shared<VectorByteSource>(bytes, provenance.toStdString());
    doc->setHexSource(source, provenance, true, 0);
    doc->setHexHighlight(0, static_cast<uint64_t>(bytes.size()));
    doc->hexProvenance_ = provenance;
    doc->hexDerived_ = true;
    hexSelStart_ = 0;
    hexSelLength_ = static_cast<uint64_t>(bytes.size());
    setCurrentPage(QStringLiteral("hex"));
    refreshHexInspection();
    updateInspector();
    showMessage(QStringLiteral("info"), trApp("Loaded embedded node '%1' (%2 bytes) into Hex view as read-only derived content; original image bytes remain unchanged.")
                                            .arg(node.path.isEmpty() ? node.name : node.path)
                                            .arg(bytes.size()));
}

void AppController::exportEmbeddedSbomDialog(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->embeddedComponentsState_ != QStringLiteral("done") || !doc->embeddedComponents_.ok) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded Linux/content analysis before exporting an embedded component SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QString ext = QStringLiteral("json");
    if (fmt == QStringLiteral("spdx"))
        ext = QStringLiteral("spdx.json");
    else if (fmt == QStringLiteral("cyclonedx"))
        ext = QStringLiteral("cdx.json");
    const QString path = chooseSaveFile(trApp("Export embedded %1 SBOM").arg(fmt),
                                        QDir::home().filePath(QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_embedded_sbom.") + ext),
                                        trApp("JSON SBOM documents (*.json)"));
    if (path.isEmpty())
        return;
    exportEmbeddedSbomToPath(format, path);
}

void AppController::exportEmbeddedSbomToPath(const QString &format, const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->embeddedComponentsState_ != QStringLiteral("done") || !doc->embeddedComponents_.ok) {
        showMessage(QStringLiteral("warning"), trApp("Run embedded Linux/content analysis before exporting an embedded component SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QByteArray bytes;
    QString err;
    QString key;
    if (fmt == QStringLiteral("spdx")) {
        key = QStringLiteral("embedded-spdx");
        bytes = exportSpdxSbom(doc->embeddedComponents_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateSpdxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated embedded SPDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("cyclonedx")) {
        key = QStringLiteral("embedded-cyclonedx");
        bytes = exportCycloneDxSbom(doc->embeddedComponents_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateCycloneDxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated embedded CycloneDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("json")) {
        key = QStringLiteral("embedded-components");
        bytes = QJsonDocument(componentInventoryToJson(doc->embeddedComponents_, doc->name_, doc->sha256_)).toJson(QJsonDocument::Indented);
    } else {
        showMessage(QStringLiteral("warning"), trApp("Unsupported embedded SBOM format '%1'. Use spdx, cyclonedx or json.").arg(format));
        return;
    }
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("Embedded SBOM export failed: %1").arg(err));
        return;
    }
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString dbErr;
        docStore->addExportRecord(doc->sha256_, key, path, &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("export"), trApp("Exported %1 SBOM").arg(key), path);
    showMessage(QStringLiteral("info"), trApp("Exported %1 embedded SBOM (%2 bytes) to %3").arg(key).arg(bytes.size()).arg(path));
}

} // namespace fs
