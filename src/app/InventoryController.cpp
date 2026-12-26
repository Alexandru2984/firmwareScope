#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "app/VisualItems.h"
#include "graph/RelationshipGraph.h"
#include "reporting/Reporting.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>

#include <functional>

namespace fs {

void AppController::refreshSecurityInventoryModels()
{
    ImageDocument *doc = activeDocument();
    securityInventoryInfo_.clear();
    securityInventoryInfo_.insert(QStringLiteral("state"), doc ? doc->securityInventoryState_ : QStringLiteral("idle"));
    securityInventoryInfo_.insert(QStringLiteral("error"), doc ? doc->securityInventoryError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const SecurityInventoryResult &inv = doc->securityInventory_;
        securityInventoryInfo_.insert(QStringLiteral("summary"), inv.summary);
        securityInventoryInfo_.insert(QStringLiteral("itemCount"), static_cast<int>(inv.items.size()));
        securityInventoryInfo_.insert(QStringLiteral("signatureListCount"), inv.signatureListCount);
        securityInventoryInfo_.insert(QStringLiteral("certificateCount"), inv.certificateCount);
        securityInventoryInfo_.insert(QStringLiteral("parsedCertificateCount"), inv.parsedCertificateCount);
        securityInventoryInfo_.insert(QStringLiteral("secureBootReferenceCount"), inv.secureBootReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("tpmReferenceCount"), inv.tpmReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("firmwareUpdateReferenceCount"), inv.firmwareUpdateReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("rollbackReferenceCount"), inv.rollbackReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("executableSignatureMetadataCount"), inv.executableSignatureMetadataCount);
        securityInventoryInfo_.insert(QStringLiteral("securityModuleCount"), inv.securityModuleCount);
        securityInventoryInfo_.insert(QStringLiteral("acpiReferenceCount"), inv.acpiReferenceCount);
        securityInventoryInfo_.insert(QStringLiteral("warnings"), inv.warnings);
        securityInventoryInfo_.insert(QStringLiteral("cryptographicallyVerifiedCount"), 0);
        securityInventoryInfo_.insert(QStringLiteral("trustEstablishedCount"), 0);
        securityInventoryInfo_.insert(QStringLiteral("runtimeConfigurationVerifiedCount"), 0);
        int idx = 0;
        for (const SecurityInventoryItem &i : inv.items) {
            if (rows.size() >= 1000)
                break;
            const QString fields = i.fields.join(QStringLiteral(" · "));
            const QString search = i.category + QLatin1Char(' ') + i.label + QLatin1Char(' ') + i.detail + QLatin1Char(' ') + i.parseState + QLatin1Char(' ') + i.confidence + QLatin1Char(' ') + fields + QLatin1Char(' ') + i.provenance + QLatin1Char(' ') + i.fileGuid + QLatin1Char(' ') + i.fileName;
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("id"), i.id},
                {QStringLiteral("category"), i.category},
                {QStringLiteral("label"), i.label},
                {QStringLiteral("detail"), i.detail},
                {QStringLiteral("parseState"), i.parseState},
                {QStringLiteral("confidence"), i.confidence},
                {QStringLiteral("fileGuid"), i.fileGuid},
                {QStringLiteral("fileName"), i.fileName},
                {QStringLiteral("provenance"), i.provenance},
                {QStringLiteral("offset"), formatOffset(i.offset)},
                {QStringLiteral("sourceOffset"), formatOffset(i.sourceOffset)},
                {QStringLiteral("length"), static_cast<double>(i.length)},
                {QStringLiteral("derived"), i.derived},
                {QStringLiteral("fields"), fields},
                {QStringLiteral("search"), search},
            });
        }
    }
    securityInventoryModel_->setRecords(rows);
    securityInventoryProxy_->setFilterText(securityInventoryFilter_);
    emit securityInventoryChanged();
}

void AppController::setSecurityInventoryFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (securityInventoryFilter_ == bounded)
        return;
    securityInventoryFilter_ = bounded;
    if (securityInventoryProxy_)
        securityInventoryProxy_->setFilterText(securityInventoryFilter_);
    emit securityInventoryChanged();
}

void AppController::refreshComponentInventoryModels()
{
    ImageDocument *doc = activeDocument();
    componentInventoryInfo_.clear();
    componentInventoryInfo_.insert(QStringLiteral("state"), doc ? doc->componentInventoryState_ : QStringLiteral("idle"));
    componentInventoryInfo_.insert(QStringLiteral("error"), doc ? doc->componentInventoryError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const ComponentInventoryResult &inv = doc->componentInventory_;
        componentInventoryInfo_.insert(QStringLiteral("summary"), inv.summary);
        componentInventoryInfo_.insert(QStringLiteral("componentCount"), static_cast<int>(inv.components.size()));
        componentInventoryInfo_.insert(QStringLiteral("confirmedCount"), inv.confirmedCount);
        componentInventoryInfo_.insert(QStringLiteral("probableCount"), inv.probableCount);
        componentInventoryInfo_.insert(QStringLiteral("referencedCount"), inv.referencedCount);
        componentInventoryInfo_.insert(QStringLiteral("unknownCount"), inv.unknownCount);
        componentInventoryInfo_.insert(QStringLiteral("unknownVersionCount"), inv.unknownVersionCount);
        componentInventoryInfo_.insert(QStringLiteral("advisoryCount"), static_cast<int>(inv.advisories.size()));
        componentInventoryInfo_.insert(QStringLiteral("advisoryPotentialCount"), inv.advisoryPotentialCount);
        componentInventoryInfo_.insert(QStringLiteral("advisoryConfirmedVersionCount"), inv.advisoryConfirmedVersionCount);
        componentInventoryInfo_.insert(QStringLiteral("referenceDbVersion"), inv.referenceDbVersion);
        componentInventoryInfo_.insert(QStringLiteral("warnings"), inv.warnings);
        int idx = 0;
        for (const ComponentFinding &c : inv.components) {
            const QString evidence = c.evidence.join(QStringLiteral(" · "));
            const QString notices = c.observedLicenseNotices.join(QStringLiteral(" · "));
            const QString adv = c.advisoryIds.join(QStringLiteral(", "));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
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
                {QStringLiteral("advisoryIds"), adv},
                {QStringLiteral("search"), c.id + QLatin1Char(' ') + c.name + QLatin1Char(' ') + c.vendor + QLatin1Char(' ') + c.componentType + QLatin1Char(' ') + c.version + QLatin1Char(' ') + c.identificationState + QLatin1Char(' ') + evidence + QLatin1Char(' ') + notices + QLatin1Char(' ') + adv},
            });
        }
    }
    componentInventoryModel_->setRecords(rows);
    componentInventoryProxy_->setFilterText(componentInventoryFilter_);
    emit componentInventoryChanged();
}

void AppController::setComponentInventoryFilter(const QString &text)
{
    const QString bounded = text.left(160);
    if (componentInventoryFilter_ == bounded)
        return;
    componentInventoryFilter_ = bounded;
    if (componentInventoryProxy_)
        componentInventoryProxy_->setFilterText(componentInventoryFilter_);
    emit componentInventoryChanged();
}

void AppController::runSecurityInventory()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running the security inventory."));
        return;
    }
    if (doc->securityInventoryState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Security inventory analysis is already running for this image."));
        return;
    }
    auto image = doc->image_;
    auto acpi = std::make_shared<AcpiScanResult>(doc->acpi_);
    auto exes = std::make_shared<std::vector<ExecutableInfo>>();
    for (const ExecutableRecord &r : doc->execRecords_)
        exes->push_back(r.info);
    auto aml = std::make_shared<AmlAnalysisResult>(doc->aml_);
    const QString tag = QStringLiteral("security:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->securityInventoryState_ = QStringLiteral("running");
    doc->securityInventoryError_.clear();
    refreshSecurityInventoryModels();
    auto result = std::make_shared<SecurityInventoryResult>();
    startJob(trApp("UEFI security inventory"), tag, [result, image, acpi, exes, aml](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Scanning bounded firmware payloads for security metadata..."));
                 *result = buildSecurityInventory(*image, *acpi, exes.get(), aml.get(), token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95, trApp("Scanning security payloads..."));
                 });
                 report(100, trApp("Security inventory complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->applySecurityInventoryResult(*result);
                 if (activeDocument() == ptr.data()) {
                     refreshSecurityInventoryModels();
                     if (currentPage_ == QStringLiteral("relationships"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("security"), trApp("UEFI security inventory completed"),
                                trApp("%1 item(s) · %2 certificate(s) · 0 verified/trusted/runtime-verified").arg(result->items.size()).arg(result->certificateCount));
                 showMessage(QStringLiteral("info"), trApp("Security inventory finished: %1 item(s), %2 signature list(s), %3 certificate(s); no signature/trust/runtime verification was performed.").arg(result->items.size()).arg(result->signatureListCount).arg(result->certificateCount));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->securityInventoryState_ = QStringLiteral("failed");
                 ptr->securityInventoryError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Security inventory cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshSecurityInventoryModels();
                 updateInspector(); });
}

void AppController::cancelSecurityInventoryAnalysis()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("security:%1").arg(doc->docId));
}

void AppController::runComponentInventory()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_) {
        showMessage(QStringLiteral("warning"), trApp("Open a firmware image before running third-party component inventory."));
        return;
    }
    if (doc->componentInventoryState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Component inventory analysis is already running for this image."));
        return;
    }
    auto image = doc->image_;
    auto acpi = std::make_shared<AcpiScanResult>(doc->acpi_);
    auto exes = std::make_shared<std::vector<ExecutableInfo>>();
    for (const ExecutableRecord &r : doc->execRecords_)
        exes->push_back(r.info);
    auto aml = std::make_shared<AmlAnalysisResult>(doc->aml_);
    const QString tag = QStringLiteral("components:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->componentInventoryState_ = QStringLiteral("running");
    doc->componentInventoryError_.clear();
    refreshComponentInventoryModels();
    auto result = std::make_shared<ComponentInventoryResult>();
    startJob(trApp("Third-party component inventory"), tag, [result, image, acpi, exes, aml](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(5, trApp("Extracting bounded strings and matching local component reference database..."));
                 ComponentInventoryOptions options;
                 *result = analyzeComponents(*image, acpi.get(), exes.get(), aml.get(), nullptr, options, token,
                                             [&](uint64_t done, uint64_t total) {
                                                 report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95, trApp("Matching component evidence..."));
                                             });
                 report(100, trApp("Component inventory complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->applyComponentInventoryResult(*result);
                 if (activeDocument() == ptr.data()) {
                     refreshComponentInventoryModels();
                     if (currentPage_ == QStringLiteral("relationships"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("components"), trApp("Component inventory completed"),
                                trApp("%1 finding(s) · %2 confirmed · %3 probable · %4 referenced").arg(result->components.size()).arg(result->confirmedCount).arg(result->probableCount).arg(result->referencedCount));
                 showMessage(QStringLiteral("info"), trApp("Component inventory finished: %1").arg(result->summary));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->componentInventoryState_ = QStringLiteral("failed");
                 ptr->componentInventoryError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Component inventory cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshComponentInventoryModels();
                 updateInspector(); });
}

void AppController::cancelComponentInventoryAnalysis()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("components:%1").arg(doc->docId));
}

void AppController::exportSbomDialog(const QString &format)
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting an SBOM."));
        return;
    }
    if (doc->componentInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the component inventory before exporting an SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QString ext = QStringLiteral("json");
    QString tag = QStringLiteral("components");
    if (fmt == QStringLiteral("spdx")) {
        ext = QStringLiteral("spdx.json");
        tag = QStringLiteral("spdx");
    } else if (fmt == QStringLiteral("cyclonedx")) {
        ext = QStringLiteral("cdx.json");
        tag = QStringLiteral("cyclonedx");
    } else if (fmt != QStringLiteral("json")) {
        showMessage(QStringLiteral("warning"), trApp("Unsupported SBOM format '%1'. Use spdx, cyclonedx or json.").arg(format));
        return;
    }
    const QString suggested = QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_sbom.") + ext;
    const QString path = chooseSaveFile(trApp("Export %1 SBOM").arg(tag), QDir::home().filePath(suggested), trApp("JSON SBOM documents (*.json)"));
    if (path.isEmpty())
        return;
    exportSbomToPath(fmt, path);
}

void AppController::exportSbomToPath(const QString &format, const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->componentInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the component inventory before exporting an SBOM."));
        return;
    }
    const QString fmt = format.trimmed().toLower();
    QByteArray bytes;
    QString err;
    QString exportKey;
    if (fmt == QStringLiteral("spdx")) {
        exportKey = QStringLiteral("spdx");
        bytes = exportSpdxSbom(doc->componentInventory_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateSpdxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated SPDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("cyclonedx")) {
        exportKey = QStringLiteral("cyclonedx");
        bytes = exportCycloneDxSbom(doc->componentInventory_, doc->name_, doc->sha256_, SbomOptions{});
        if (!validateCycloneDxSbom(bytes, &err)) {
            showMessage(QStringLiteral("error"), trApp("Generated CycloneDX SBOM failed validation: %1").arg(err));
            return;
        }
    } else if (fmt == QStringLiteral("json")) {
        exportKey = QStringLiteral("component-inventory");
        bytes = QJsonDocument(componentInventoryToJson(doc->componentInventory_, doc->name_, doc->sha256_)).toJson(QJsonDocument::Indented);
    } else {
        showMessage(QStringLiteral("warning"), trApp("Unsupported SBOM format '%1'. Use spdx, cyclonedx or json.").arg(format));
        return;
    }
    if (!writeReportFile(path, bytes, true, &err)) {
        showMessage(QStringLiteral("error"), trApp("SBOM export failed: %1").arg(err));
        return;
    }
    if (ProjectStore *docStore = storeForDocument(doc)) {
        QString dbErr;
        docStore->addExportRecord(doc->sha256_, exportKey, path, &dbErr);
        refreshProjectModels();
    }
    recordTimeline(QStringLiteral("export"), trApp("Exported %1 SBOM").arg(exportKey), path);
    showMessage(QStringLiteral("info"), trApp("Exported %1 SBOM (%2 bytes) to %3").arg(exportKey).arg(bytes.size()).arg(path));
}

void AppController::refreshCryptoModels()
{
    ImageDocument *doc = activeDocument();
    cryptoInfo_.clear();
    cryptoInfo_.insert(QStringLiteral("state"), doc ? doc->cryptoState_ : QStringLiteral("idle"));
    cryptoInfo_.insert(QStringLiteral("error"), doc ? doc->cryptoError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const CryptoImageVerificationResult &r = doc->cryptoVerification_;
        cryptoInfo_.insert(QStringLiteral("summary"), r.summary);
        cryptoInfo_.insert(QStringLiteral("ok"), r.ok);
        cryptoInfo_.insert(QStringLiteral("certificateCount"), static_cast<int>(r.certificates.size()));
        cryptoInfo_.insert(QStringLiteral("verifiedTrustedCount"), r.verifiedTrustedCount);
        cryptoInfo_.insert(QStringLiteral("verifiedUntrustedCount"), r.verifiedUntrustedCount);
        cryptoInfo_.insert(QStringLiteral("invalidCount"), r.invalidCount);
        cryptoInfo_.insert(QStringLiteral("unsupportedOrMalformedCount"), r.unsupportedOrMalformedCount);
        cryptoInfo_.insert(QStringLiteral("warnings"), r.warnings);
        int idx = 0;
        for (const CryptoCertificateReport &c : r.certificates) {
            if (rows.size() >= 512)
                break;
            const CertificateVerificationResult &v = c.verification;
            const QString errors = v.errors.join(QStringLiteral(" · "));
            const QString warnings = v.warnings.join(QStringLiteral(" · "));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("source"), c.source},
                {QStringLiteral("state"), cryptoEvidenceStateKey(v.state)},
                {QStringLiteral("stateLabel"), cryptoEvidenceStateLabel(v.state)},
                {QStringLiteral("subject"), v.subject},
                {QStringLiteral("issuer"), v.issuer},
                {QStringLiteral("sha256"), v.sha256},
                {QStringLiteral("signatureValid"), v.signatureValid},
                {QStringLiteral("chainTrusted"), v.chainTrusted},
                {QStringLiteral("validityOk"), v.validityOk},
                {QStringLiteral("errors"), errors},
                {QStringLiteral("warnings"), warnings},
                {QStringLiteral("search"), c.source + QLatin1Char(' ') + cryptoEvidenceStateKey(v.state) + QLatin1Char(' ') + v.subject + QLatin1Char(' ') + v.issuer + QLatin1Char(' ') + errors},
            });
        }
    }
    cryptoModel_->setRecords(rows);
    emit cryptoChanged();
}

void AppController::verifySecurityCertificatesDialog()
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->securityInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the UEFI security inventory before verifying certificates."));
        return;
    }
    const QString path = chooseOpenFile(trApp("Select explicit trust anchor certificate"), QDir::homePath(),
                                        trApp("PEM/DER certificates (*.pem *.crt *.cer *.der);;All files (*)"));
    if (path.isEmpty())
        return;
    verifySecurityCertificatesWithAnchor(path);
}

void AppController::verifySecurityCertificatesWithAnchor(const QString &anchorPath)
{
    ImageDocument *doc = activeDocument();
    if (!doc || doc->securityInventoryState_ != QStringLiteral("done")) {
        showMessage(QStringLiteral("warning"), trApp("Run the UEFI security inventory before verifying certificates."));
        return;
    }
    if (doc->cryptoState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("Certificate verification is already running for this image."));
        return;
    }
    auto inventory = std::make_shared<SecurityInventoryResult>(doc->securityInventory_);
    const QString tag = QStringLiteral("crypto:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->cryptoState_ = QStringLiteral("running");
    doc->cryptoError_.clear();
    refreshCryptoModels();
    auto result = std::make_shared<CryptoImageVerificationResult>();
    startJob(trApp("Offline certificate verification"), tag, [result, inventory, anchorPath](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Loading explicit trust anchors and verifying certificate signatures/chains..."));
                 CryptoVerifyOptions opts;
                 if (!anchorPath.trimmed().isEmpty())
                     opts.trustAnchorPaths = {anchorPath};
                 *result = verifyImageCertificates(*inventory, {}, opts, token);
                 report(100, trApp("Certificate verification finished")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->cryptoVerification_ = *result;
                 ptr->cryptoState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->cryptoError_ = result->ok ? QString() : result->error;
                 if (activeDocument() == ptr.data())
                     refreshCryptoModels();
                 recordTimeline(QStringLiteral("security"), trApp("Offline certificate verification completed"),
                                trApp("%1 trusted · %2 valid-untrusted · %3 invalid/chain-failed")
                                    .arg(result->verifiedTrustedCount).arg(result->verifiedUntrustedCount).arg(result->invalidCount));
                 showMessage(QStringLiteral("info"), trApp("Certificate verification: %1").arg(result->summary));
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->cryptoState_ = QStringLiteral("failed");
                 ptr->cryptoError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("Certificate verification cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshCryptoModels();
                 updateInspector(); });
}

void AppController::cancelCryptoVerification()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("crypto:%1").arg(doc->docId));
}

void AppController::refreshDependencyModels()
{
    ImageDocument *doc = activeDocument();
    dependencyInfo_.clear();
    dependencyInfo_.insert(QStringLiteral("state"), doc ? doc->dependencyState_ : QStringLiteral("idle"));
    dependencyInfo_.insert(QStringLiteral("error"), doc ? doc->dependencyError_ : QString());
    QList<QVariantMap> rows;
    if (doc) {
        const FirmwareDependencyResult &d = doc->dependencies_;
        dependencyInfo_.insert(QStringLiteral("summary"), d.summary);
        dependencyInfo_.insert(QStringLiteral("moduleCount"), d.moduleCount);
        dependencyInfo_.insert(QStringLiteral("depexModuleCount"), d.depexModuleCount);
        dependencyInfo_.insert(QStringLiteral("validDepexCount"), d.validDepexCount);
        dependencyInfo_.insert(QStringLiteral("completeDepexCount"), d.completeDepexCount);
        dependencyInfo_.insert(QStringLiteral("resolvedDependencyEdges"), d.resolvedDependencyEdges);
        dependencyInfo_.insert(QStringLiteral("unresolvedReferenceCount"), d.unresolvedReferenceCount);
        dependencyInfo_.insert(QStringLiteral("cycleCount"), d.cycleCount);
        dependencyInfo_.insert(QStringLiteral("limitation"), d.limitation);
        dependencyInfo_.insert(QStringLiteral("warnings"), d.warnings);
        int idx = 0;
        for (const DependencyModule &m : d.modules) {
            if (rows.size() >= 1200)
                break;
            const QString depexState = !m.hasDepex ? QStringLiteral("none") : m.depexValid ? (m.depexComplete ? QStringLiteral("valid-complete") : QStringLiteral("valid-partial"))
                                                                                           : QStringLiteral("invalid-partial");
            const QString expressions = m.depexExpressions.join(QStringLiteral(" | "));
            const QString resolved = m.resolvedDependencyGuids.join(QStringLiteral(", "));
            const QString unresolved = m.unresolvedReferenceGuids.join(QStringLiteral(", "));
            rows.append(QVariantMap{
                {QStringLiteral("index"), idx++},
                {QStringLiteral("guid"), m.guid},
                {QStringLiteral("name"), m.name},
                {QStringLiteral("fileTypeKey"), m.fileTypeKey},
                {QStringLiteral("moduleRole"), m.moduleRole},
                {QStringLiteral("depexState"), depexState},
                {QStringLiteral("hasDepex"), m.hasDepex},
                {QStringLiteral("depexValid"), m.depexValid},
                {QStringLiteral("depexComplete"), m.depexComplete},
                {QStringLiteral("expressions"), expressions},
                {QStringLiteral("resolved"), resolved},
                {QStringLiteral("unresolved"), unresolved},
                {QStringLiteral("warnings"), m.warnings.join(QStringLiteral(" · "))},
                {QStringLiteral("search"), m.name + QLatin1Char(' ') + m.guid + QLatin1Char(' ') + m.fileTypeKey + QLatin1Char(' ') + m.moduleRole + QLatin1Char(' ') + depexState + QLatin1Char(' ') + expressions},
            });
        }
    }
    dependencyModel_->setRecords(rows);
    emit dependencyChanged();
}

void AppController::runDependencyAnalysis()
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_ || !doc->image_->root) {
        showMessage(QStringLiteral("warning"), trApp("Open a parsed UEFI firmware image before running dependency analysis."));
        return;
    }
    if (doc->dependencyState_ == QStringLiteral("running")) {
        showMessage(QStringLiteral("info"), trApp("UEFI dependency analysis is already running for this image."));
        return;
    }
    auto image = doc->image_;
    const QString tag = QStringLiteral("dependencies:%1").arg(doc->docId);
    const QPointer<ImageDocument> ptr(doc);
    doc->dependencyState_ = QStringLiteral("running");
    doc->dependencyError_.clear();
    refreshDependencyModels();
    auto result = std::make_shared<FirmwareDependencyResult>();
    startJob(trApp("UEFI dependency and boot-stage analysis"), tag, [result, image](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(10, trApp("Parsing dependency expressions and resolving static module references..."));
                 *result = analyzeFirmwareDependencies(*image, token, [&](uint64_t done, uint64_t total) {
                     report(total ? static_cast<int>(10.0 + 85.0 * static_cast<double>(done) / static_cast<double>(total)) : 95,
                            trApp("Analyzing dependency expressions..."));
                 });
                 report(100, trApp("UEFI dependency analysis complete")); }, [this, ptr, result]() {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->dependencies_ = *result;
                 ptr->dependencyState_ = result->ok ? QStringLiteral("done") : QStringLiteral("failed");
                 ptr->dependencyError_ = result->ok ? QString() : result->error;
                 if (activeDocument() == ptr.data()) {
                     refreshDependencyModels();
                     if (currentPage_ == QStringLiteral("relationships") || currentPage_ == QStringLiteral("graph"))
                         refreshRelationshipGraph();
                 }
                 recordTimeline(QStringLiteral("dependencies"), trApp("UEFI dependency analysis completed"),
                                result->summary.left(300));
                 showMessage(result->ok ? QStringLiteral("info") : QStringLiteral("warning"),
                             result->ok ? result->summary : result->error);
                 updateInspector(); }, [this, ptr](const QString &error) {
                 if (!ptr || ptr->closed)
                     return;
                 ptr->dependencyState_ = QStringLiteral("failed");
                 ptr->dependencyError_ = error == QStringLiteral("__fs_cancelled__") ? trApp("UEFI dependency analysis cancelled.") : error;
                 if (activeDocument() == ptr.data())
                     refreshDependencyModels();
                 updateInspector(); });
}

void AppController::cancelDependencyAnalysis()
{
    if (ImageDocument *doc = activeDocument())
        cancelJobsByTag(QStringLiteral("dependencies:%1").arg(doc->docId));
}

void AppController::setBundleInspection(const InvestigationBundleInspection &inspection)
{
    investigationBundleInfo_ = investigationBundleInspectionToJson(inspection).toVariantMap();
    investigationBundleInfo_.insert(QStringLiteral("state"), inspection.ok ? QStringLiteral("done") : QStringLiteral("failed"));
    emit bundleChanged();
}

bool AppController::exportInvestigationBundleToPath(const QString &path)
{
    ImageDocument *doc = activeDocument();
    if (!doc || !doc->image_) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting an investigation bundle."));
        return false;
    }
    if (path.trimmed().isEmpty())
        return false;
    struct BundleSnapshot {
        std::shared_ptr<FirmwareImage> image;
        EmbeddedImageResult embedded;
        EmbeddedAnalysisResult embeddedAnalysis;
        ComponentInventoryResult embeddedComponents;
        SecurityInventoryResult security;
        ComponentInventoryResult components;
        CryptoImageVerificationResult crypto;
        FirmwareDependencyResult dependencies;
        std::vector<Finding> findings;
        QString path;
        QString name;
        QString sha;
        uint64_t size = 0;
        QString formatKey;
        QString formatLabel;
    };
    auto snap = std::make_shared<BundleSnapshot>();
    snap->image = doc->image_;
    snap->embedded = doc->embedded_;
    snap->embeddedAnalysis = doc->embeddedAnalysis_;
    snap->embeddedComponents = doc->embeddedComponents_;
    snap->security = doc->securityInventory_;
    snap->components = doc->componentInventory_;
    snap->crypto = doc->cryptoVerification_;
    snap->dependencies = doc->dependencies_;
    snap->findings = doc->findings_;
    snap->path = doc->path_;
    snap->name = doc->name_;
    snap->sha = doc->sha256_;
    snap->size = doc->image_->imageSize;
    snap->formatKey = doc->embedded_.ok ? doc->embedded_.formatKey : doc->image_->detection.id;
    snap->formatLabel = doc->embedded_.ok ? doc->embedded_.formatLabel : doc->image_->detection.description;
    const bool hasSecurity = doc->securityInventoryState_ == QStringLiteral("done") && doc->securityInventory_.ok;
    const bool hasComponents = doc->componentInventoryState_ == QStringLiteral("done") && doc->componentInventory_.ok;
    const bool hasEmbedded = doc->embeddedState_ == QStringLiteral("done") && doc->embedded_.ok;
    const bool hasEmbeddedAnalysis = doc->embeddedAnalysisState_ == QStringLiteral("done") && doc->embeddedAnalysis_.ok;
    const bool hasEmbeddedComponents = doc->embeddedComponentsState_ == QStringLiteral("done") && doc->embeddedComponents_.ok;
    const bool hasCrypto = doc->cryptoState_ == QStringLiteral("done") && doc->cryptoVerification_.ok;
    const bool hasDeps = doc->dependencyState_ == QStringLiteral("done") && doc->dependencies_.ok;
    const QString tag = QStringLiteral("bundle:%1").arg(doc->docId);
    cancelJobsByTag(tag);
    investigationBundleInfo_.clear();
    investigationBundleInfo_.insert(QStringLiteral("state"), QStringLiteral("running"));
    emit bundleChanged();
    auto exported = std::make_shared<InvestigationBundleInspection>();
    auto byteCount = std::make_shared<qsizetype>(0);
    startJob(trApp("Export investigation bundle"), tag, [snap, path, exported, byteCount, hasSecurity, hasComponents, hasEmbedded, hasEmbeddedAnalysis, hasEmbeddedComponents, hasCrypto, hasDeps](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                 report(15, trApp("Assembling bounded metadata and evidence links..."));
                 InvestigationBundleInputs in;
                 in.imageLabel = snap->name;
                 in.imagePath = snap->path;
                 in.imageSha256 = snap->sha;
                 in.imageSize = snap->size;
                 in.formatKey = snap->formatKey;
                 in.formatLabel = snap->formatLabel;
                 in.firmware = snap->image.get();
                 in.security = hasSecurity ? &snap->security : nullptr;
                 in.components = hasComponents ? &snap->components : nullptr;
                 in.embedded = hasEmbedded ? &snap->embedded : nullptr;
                 in.embeddedAnalysis = hasEmbeddedAnalysis ? &snap->embeddedAnalysis : nullptr;
                 in.embeddedComponents = hasEmbeddedComponents ? &snap->embeddedComponents : nullptr;
                 in.crypto = hasCrypto ? &snap->crypto : nullptr;
                 in.dependencies = hasDeps ? &snap->dependencies : nullptr;
                 in.findings = &snap->findings;
                 const QJsonObject bundle = buildInvestigationBundle(in, token);
                 const QByteArray bytes = serializeInvestigationBundle(bundle);
                 token.throwIfCancelled();
                 report(75, trApp("Writing bounded investigation bundle..."));
                 QString err;
                 if (!writeInvestigationBundleFile(path, bytes, false, &err))
                     throw std::runtime_error(err.toStdString());
                 *byteCount = bytes.size();
                 *exported = inspectInvestigationBundle(bytes, &err);
                 if (!exported->ok)
                     throw std::runtime_error(err.toStdString());
                 report(100, trApp("Investigation bundle exported")); }, [this, exported, byteCount, path]() {
                 setBundleInspection(*exported);
                 investigationBundleInfo_.insert(QStringLiteral("outputPath"), QFileInfo(path).absoluteFilePath());
                 investigationBundleInfo_.insert(QStringLiteral("bytes"), static_cast<double>(*byteCount));
                 emit bundleChanged();
                 recordTimeline(QStringLiteral("export"), trApp("Exported investigation bundle"),
                                trApp("%1 evidence link(s) · %2 byte(s)").arg(exported->evidenceCount).arg(*byteCount));
                 showMessage(QStringLiteral("info"), trApp("Exported investigation bundle (%1 bytes, %2 evidence link(s)) to %3; no firmware bytes were embedded.")
                                                       .arg(*byteCount).arg(exported->evidenceCount).arg(path));
                 updateInspector(); }, [this](const QString &error) {
                 investigationBundleInfo_.clear();
                 investigationBundleInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
                 investigationBundleInfo_.insert(QStringLiteral("error"), error == QStringLiteral("__fs_cancelled__") ? trApp("Investigation bundle export cancelled.") : error);
                 emit bundleChanged();
                 showMessage(QStringLiteral("error"), investigationBundleInfo_.value(QStringLiteral("error")).toString()); });
    return true;
}

void AppController::exportInvestigationBundleDialog()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image before exporting an investigation bundle."));
        return;
    }
    const QString path = chooseSaveFile(trApp("Export investigation bundle (metadata only)"),
                                        QDir::home().filePath(QFileInfo(doc->name_).completeBaseName() + QStringLiteral("_investigation.bundle.json")),
                                        trApp("JSON investigation bundles (*.json)"));
    if (path.isEmpty())
        return;
    exportInvestigationBundleToPath(path);
}

bool AppController::inspectInvestigationBundlePath(const QString &path)
{
    if (path.trimmed().isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("No investigation bundle path was selected."));
        return false;
    }
    const InvestigationBundleInspection inspection = readInvestigationBundleFile(path);
    setBundleInspection(inspection);
    if (inspection.ok) {
        recordTimeline(QStringLiteral("bundle"), trApp("Inspected investigation bundle"),
                       trApp("%1 evidence link(s) · source %2").arg(inspection.evidenceCount).arg(inspection.sourceLabel.left(100)));
        showMessage(QStringLiteral("info"), trApp("Investigation bundle is structurally valid: %1 evidence link(s), %2 component(s), %3 finding(s); inspection does not extract or execute content.")
                                                .arg(inspection.evidenceCount)
                                                .arg(inspection.componentCount)
                                                .arg(inspection.findingCount));
    } else {
        showMessage(QStringLiteral("error"), trApp("Investigation bundle inspection failed: %1").arg(inspection.error));
    }
    return inspection.ok;
}

void AppController::inspectInvestigationBundleDialog()
{
    const QString path = chooseOpenFile(trApp("Select investigation bundle to inspect"), QDir::homePath(),
                                        trApp("JSON investigation bundles (*.json);;All files (*)"));
    if (path.isEmpty())
        return;
    inspectInvestigationBundlePath(path);
}

} // namespace fs
