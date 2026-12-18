#include "app/AppController.h"

#include "core/Hash.h"
#include "firmware/Depex.h"

#include <QCoreApplication>
#include <QFileInfo>

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <unordered_map>

namespace fs {
namespace {

QString trDoc(const char *text)
{
    return QCoreApplication::translate("ImageDocument", text);
}

QString sizeLabel(uint64_t size)
{
    if (size < 1024)
        return QStringLiteral("%1 B").arg(size);
    if (size < 1024ull * 1024)
        return QStringLiteral("%1 KiB").arg(QString::number(size / 1024.0, 'f', 1));
    return QStringLiteral("%1 MiB").arg(QString::number(size / (1024.0 * 1024.0), 'f', 2));
}

QString hexOpt(const std::optional<uint64_t> &value)
{
    return value ? formatOffset(*value) : trDoc("Unmapped");
}

const QStringList kAcpiRoles = {
    QStringLiteral("index"),
    QStringLiteral("signature"),
    QStringLiteral("summary"),
    QStringLiteral("offset"),
    QStringLiteral("length"),
    QStringLiteral("revision"),
    QStringLiteral("checksum"),
    QStringLiteral("oemId"),
    QStringLiteral("warnings"),
    QStringLiteral("physicalOffset"),
    QStringLiteral("logicalOffset"),
    QStringLiteral("sourceKind"),
    QStringLiteral("derived"),
    QStringLiteral("provenance"),
};
const QStringList kExecutableRoles = {
    QStringLiteral("index"),
    QStringLiteral("name"),
    QStringLiteral("format"),
    QStringLiteral("arch"),
    QStringLiteral("entryPoint"),
    QStringLiteral("offset"),
    QStringLiteral("size"),
    QStringLiteral("sections"),
    QStringLiteral("imports"),
    QStringLiteral("exports"),
    QStringLiteral("warnings"),
    QStringLiteral("detail"),
};
const QStringList kFindingRoles = {
    QStringLiteral("index"),
    QStringLiteral("id"),
    QStringLiteral("severity"),
    QStringLiteral("confidence"),
    QStringLiteral("category"),
    QStringLiteral("title"),
    QStringLiteral("description"),
    QStringLiteral("evidence"),
    QStringLiteral("specRef"),
    QStringLiteral("recommendation"),
    QStringLiteral("source"),
    QStringLiteral("offset"),
    QStringLiteral("length"),
};
const QStringList kStringRoles = {QStringLiteral("index"), QStringLiteral("offset"), QStringLiteral("encoding"), QStringLiteral("length"), QStringLiteral("text")};
const QStringList kSignatureRoles = {QStringLiteral("index"), QStringLiteral("offset"), QStringLiteral("name"), QStringLiteral("category"), QStringLiteral("confidence"), QStringLiteral("detail")};
const QStringList kStatRoles = {QStringLiteral("key"), QStringLiteral("value"), QStringLiteral("detail")};
const QStringList kGhidraFunctionRoles = {
    QStringLiteral("index"),
    QStringLiteral("name"),
    QStringLiteral("entry"),
    QStringLiteral("fileOffset"),
    QStringLiteral("signature"),
    QStringLiteral("size"),
    QStringLiteral("hasDecompiled"),
    QStringLiteral("instructionCount"),
};
const QStringList kGhidraSymbolRoles = {
    QStringLiteral("index"),
    QStringLiteral("name"),
    QStringLiteral("address"),
    QStringLiteral("fileOffset"),
    QStringLiteral("type"),
    QStringLiteral("namespace"),
};
const QStringList kGhidraAnalysisRoles = {
    QStringLiteral("index"),
    QStringLiteral("executable"),
    QStringLiteral("project"),
    QStringLiteral("functionCount"),
    QStringLiteral("status"),
    QStringLiteral("detail"),
    QStringLiteral("logPath"),
};
const QStringList kGhidraInstructionRoles = {
    QStringLiteral("address"),
    QStringLiteral("bytes"),
    QStringLiteral("mnemonic"),
    QStringLiteral("operands"),
    QStringLiteral("fileOffset"),
    QStringLiteral("index"),
};
const QStringList kStructureRoles = {
    QStringLiteral("index"),
    QStringLiteral("key"),
    QStringLiteral("kind"),
    QStringLiteral("parentKey"),
    QStringLiteral("name"),
    QStringLiteral("offset"),
    QStringLiteral("size"),
    QStringLiteral("headerSize"),
    QStringLiteral("confidence"),
    QStringLiteral("evidence"),
    QStringLiteral("supported"),
    QStringLiteral("truncated"),
    QStringLiteral("warnings"),
    QStringLiteral("fields"),
};

QString nodeDisplay(const FirmwareNode *n)
{
    if (!n)
        return {};
    if (!n->name.isEmpty())
        return n->name;
    if (n->guid)
        return nodeTypeLabel(n->type) + QStringLiteral(" ") + QString::fromStdString(n->guid->toString());
    return nodeTypeLabel(n->type);
}

} // namespace

ImageDocument::ImageDocument(quint64 id, const QString &path, std::shared_ptr<FileByteSource> fileSource,
                             std::shared_ptr<FirmwareImage> image, QString sha256, QObject *parent)
    : QObject(parent), docId(id), path_(path), name_(QFileInfo(path).fileName()), sha256_(std::move(sha256)),
      fileSource_(std::move(fileSource)), image_(std::move(image))
{
    detectionConfidence_ = QString::fromLatin1(confidenceKey(image_->detection.confidence));
    hexSource_ = fileSource_;
    hexProvenance_ = trDoc("Original image bytes (physical offsets)");
    hexDerived_ = false;
    hexDisplayBase_ = 0;
    hexHighlightStart_ = 0;
    hexHighlightLength_ = image_->imageSize;

    treeModel_ = new FirmwareTreeModel(image_, this);
    acpiModel_ = new RecordListModel(kAcpiRoles, this);
    executableModel_ = new RecordListModel(kExecutableRoles, this);
    findingsModel_ = new RecordListModel(kFindingRoles, this);
    stringsModel_ = new RecordListModel(kStringRoles, this);
    signaturesModel_ = new RecordListModel(kSignatureRoles, this);
    statsModel_ = new RecordListModel(kStatRoles, this);
    ghidraFunctionsModel_ = new RecordListModel(kGhidraFunctionRoles, this);
    ghidraSymbolsModel_ = new RecordListModel(kGhidraSymbolRoles, this);
    ghidraAnalysesModel_ = new RecordListModel(kGhidraAnalysisRoles, this);
    ghidraInstructionsModel_ = new RecordListModel(kGhidraInstructionRoles, this);
    structuresModel_ = new RecordListModel(kStructureRoles, this);
    ghidraFunctionsProxy_ = new SearchFilterProxy(this);
    ghidraFunctionsProxy_->setSource(ghidraFunctionsModel_);
    ghidraSymbolsProxy_ = new SearchFilterProxy(this);
    ghidraSymbolsProxy_->setSource(ghidraSymbolsModel_);
    findingsProxy_ = new SearchFilterProxy(this);
    findingsProxy_->setSource(findingsModel_);
    stringsProxy_ = new SearchFilterProxy(this);
    stringsProxy_->setSource(stringsModel_);
    executableProxy_ = new SearchFilterProxy(this);
    executableProxy_->setSource(executableModel_);

    buildSummary();
}

void ImageDocument::buildSummary()
{
    QVariantMap s;
    s.insert(QStringLiteral("name"), name_);
    s.insert(QStringLiteral("path"), path_);
    s.insert(QStringLiteral("sha256"), sha256_);
    s.insert(QStringLiteral("size"), static_cast<double>(image_->imageSize));
    s.insert(QStringLiteral("sizeText"), sizeLabel(image_->imageSize));
    s.insert(QStringLiteral("format"), image_->detection.description);
    s.insert(QStringLiteral("formatId"), image_->detection.id);
    s.insert(QStringLiteral("confidence"), detectionConfidence_);
    s.insert(QStringLiteral("evidence"), image_->detection.evidence);
    s.insert(QStringLiteral("parserVersion"), image_->parserVersion);
    s.insert(QStringLiteral("nodeCount"), static_cast<double>(image_->stats.nodeCount));
    s.insert(QStringLiteral("firmwareVolumeCount"), static_cast<double>(image_->stats.firmwareVolumeCount));
    s.insert(QStringLiteral("fileCount"), static_cast<double>(image_->stats.fileCount));
    s.insert(QStringLiteral("sectionCount"), static_cast<double>(image_->stats.sectionCount));
    s.insert(QStringLiteral("compressedSectionCount"), static_cast<double>(image_->stats.compressedSectionCount));
    s.insert(QStringLiteral("decodedSectionCount"), static_cast<double>(image_->stats.decodedSectionCount));
    s.insert(QStringLiteral("unsupportedSectionCount"), static_cast<double>(image_->stats.unsupportedSectionCount));
    s.insert(QStringLiteral("decompressedBytes"), static_cast<double>(image_->stats.decompressedBytes));
    s.insert(QStringLiteral("decompressedText"), sizeLabel(image_->stats.decompressedBytes));
    s.insert(QStringLiteral("freeSpaceBytes"), static_cast<double>(image_->stats.freeSpaceBytes));
    s.insert(QStringLiteral("freeSpaceText"), sizeLabel(image_->stats.freeSpaceBytes));
    s.insert(QStringLiteral("acpiTableCount"), static_cast<int>(acpi_.tables.size()));
    s.insert(QStringLiteral("rsdpPresent"), acpi_.rsdpPresent);
    s.insert(QStringLiteral("executableCount"), static_cast<int>(execRecords_.size()));
    s.insert(QStringLiteral("findingCount"), static_cast<int>(findings_.size()));
    s.insert(QStringLiteral("structureCount"), static_cast<int>(structures_.structures.size()));
    int high = 0, medium = 0, low = 0, info = 0;
    for (const Finding &f : findings_) {
        if (f.severity == QStringLiteral("high"))
            ++high;
        else if (f.severity == QStringLiteral("medium"))
            ++medium;
        else if (f.severity == QStringLiteral("low"))
            ++low;
        else
            ++info;
    }
    s.insert(QStringLiteral("findingsHigh"), high);
    s.insert(QStringLiteral("findingsMedium"), medium);
    s.insert(QStringLiteral("findingsLow"), low);
    s.insert(QStringLiteral("findingsInfo"), info);
    s.insert(QStringLiteral("imageWarningCount"), imageWarningCount_);
    s.insert(QStringLiteral("analysisError"), analysisError_);
    s.insert(QStringLiteral("entropyMean"), entropyReady && entropy_.ok ? entropy_.meanEntropy : 0.0);
    s.insert(QStringLiteral("entropyMax"), entropyReady && entropy_.ok ? entropy_.maxEntropy : 0.0);
    s.insert(QStringLiteral("stringsCount"), stringsReady ? static_cast<double>(strings_.totalFound) : -1.0);
    s.insert(QStringLiteral("graphNodeCount"), dependencyGraph_.value(QStringLiteral("nodeCount")).toInt());
    summary_ = s;
    emit summaryChanged();
}

void ImageDocument::setHexSource(std::shared_ptr<const ByteSource> source, const QString &provenance, bool derived, uint64_t displayBase)
{
    hexSource_ = std::move(source);
    hexProvenance_ = provenance;
    hexDerived_ = derived;
    hexDisplayBase_ = displayBase;
    hexSearchHits_.clear();
    hexActiveHit_ = -1;
    emit hexOverlaysChanged();
    emit hexViewChanged();
}

void ImageDocument::setHexHighlight(uint64_t start, uint64_t length)
{
    hexHighlightStart_ = start;
    hexHighlightLength_ = length;
}

void ImageDocument::setHexSearchHits(const QVector<QPair<uint64_t, uint64_t>> &hits, int active)
{
    hexSearchHits_ = hits;
    hexActiveHit_ = active;
    emit hexOverlaysChanged();
}

void ImageDocument::requestHexJump(uint64_t offset, uint64_t length)
{
    emit hexJumpRequested(offset, length);
}

void ImageDocument::replaceBaseline(AcpiScanResult acpi, std::vector<ExecutableInfo> infos, std::vector<ExecutableRecord> records,
                                    std::vector<Finding> findings)
{
    Q_UNUSED(infos);
    acpi_ = std::move(acpi);
    acpiReady = true;
    applyAcpiResult(acpi_);
    applyExecutablesResult(std::move(records));
    applyFindingsResult(std::move(findings));
    acpiState_ = executablesState_ = findingsState_ = QStringLiteral("done");
    imageWarningCount_ = 0;
    for (const Finding &f : findings_) {
        if (f.category == QStringLiteral("structural-integrity") || f.category == QStringLiteral("structural-observation"))
            ++imageWarningCount_;
    }
    emit analysisStateChanged();
    buildDependencyGraph();
    buildSummary();
    hexHighlightStart_ = 0;
    hexHighlightLength_ = image_->imageSize;
    emit hexViewChanged();
}

namespace {
QVector<QVariantMap> acpiRecords(const AcpiScanResult &result)
{
    QVector<QVariantMap> rows;
    int idx = 0;
    for (const AcpiTable &t : result.tables) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("signature"), t.signature);
        m.insert(QStringLiteral("summary"), t.summary);
        m.insert(QStringLiteral("offset"), formatOffset(t.offset));
        m.insert(QStringLiteral("physicalOffset"), formatOffset(t.physicalOffset));
        m.insert(QStringLiteral("logicalOffset"), formatOffset(t.logicalOffset));
        m.insert(QStringLiteral("sourceKind"), t.sourceKind);
        m.insert(QStringLiteral("derived"), t.derived);
        m.insert(QStringLiteral("provenance"), t.provenance);
        m.insert(QStringLiteral("length"), static_cast<double>(t.declaredLength));
        m.insert(QStringLiteral("revision"), int(t.revision));
        m.insert(QStringLiteral("checksum"), t.checksumValid ? QStringLiteral("valid") : QStringLiteral("mismatch"));
        m.insert(QStringLiteral("oemId"), t.oemId);
        m.insert(QStringLiteral("warnings"), t.warnings.join(QStringLiteral("; ")));
        rows.push_back(m);
    }
    return rows;
}
} // namespace

void ImageDocument::applyAcpiResult(AcpiScanResult result)
{
    acpi_ = std::move(result);
    acpiReady = true;
    QList<QVariantMap> rows;
    for (const QVariantMap &m : acpiRecords(acpi_))
        rows.append(m);
    acpiModel_->setRecords(rows);
    acpiSummary_.clear();
    acpiSummary_.insert(QStringLiteral("tableCount"), static_cast<int>(acpi_.tables.size()));
    acpiSummary_.insert(QStringLiteral("rsdpPresent"), acpi_.rsdpPresent);
    acpiSummary_.insert(QStringLiteral("rsdpChecksumValid"), acpi_.rsdpChecksumValid);
    acpiSummary_.insert(QStringLiteral("scannedBytes"), static_cast<double>(acpi_.scannedBytes));
    acpiSummary_.insert(QStringLiteral("warnings"), acpi_.warnings);
    acpiState_ = QStringLiteral("done");
    aml_ = AmlAnalysisResult{};
    amlSummary_.clear();
    amlState_ = QStringLiteral("idle");
    amlError_.clear();
    securityInventory_ = SecurityInventoryResult{};
    securityInventoryState_ = QStringLiteral("idle");
    securityInventoryError_.clear();
    componentInventory_ = ComponentInventoryResult{};
    componentInventoryState_ = QStringLiteral("idle");
    componentInventoryError_.clear();
    emit securityInventoryChanged();
    emit componentInventoryChanged();
    emit acpiChanged();
    emit amlChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::applyAmlResult(AmlAnalysisResult result)
{
    aml_ = std::move(result);
    amlSummary_.clear();
    amlSummary_.insert(QStringLiteral("backend"), aml_.backend);
    amlSummary_.insert(QStringLiteral("iaslAvailable"), aml_.iaslAvailable);
    amlSummary_.insert(QStringLiteral("usedExternal"), aml_.usedExternal);
    amlSummary_.insert(QStringLiteral("iaslVersion"), aml_.iaslVersion);
    amlSummary_.insert(QStringLiteral("iaslPath"), aml_.iaslPath);
    amlSummary_.insert(QStringLiteral("iaslSha256"), aml_.iaslSha256);
    amlSummary_.insert(QStringLiteral("error"), aml_.error);
    amlSummary_.insert(QStringLiteral("summary"), aml_.summary);
    amlSummary_.insert(QStringLiteral("warnings"), aml_.warnings);
    amlSummary_.insert(QStringLiteral("tablesEligible"), aml_.tablesEligible);
    amlSummary_.insert(QStringLiteral("disassembledCount"), aml_.disassembledCount);
    amlSummary_.insert(QStringLiteral("fallbackCount"), aml_.fallbackCount);
    amlSummary_.insert(QStringLiteral("failedCount"), aml_.failedCount);
    amlSummary_.insert(QStringLiteral("objectCount"), static_cast<int>(aml_.objects.size()));
    amlSummary_.insert(QStringLiteral("referenceCount"), static_cast<int>(aml_.crossReferences.size()));
    amlSummary_.insert(QStringLiteral("totalAmlBytes"), static_cast<double>(aml_.totalAmlBytes));
    amlSummary_.insert(QStringLiteral("truncated"), aml_.truncated);
    amlSummary_.insert(QStringLiteral("powerCount"), static_cast<int>(aml_.powerManagementObjects.size()));
    amlSummary_.insert(QStringLiteral("securityCount"), static_cast<int>(aml_.securityRelatedObjects.size()));
    QVariantList disRows;
    for (const AcpiTableDisassembly &d : aml_.disassemblies) {
        QVariantMap row;
        row.insert(QStringLiteral("tableIndex"), d.tableIndex);
        row.insert(QStringLiteral("signature"), d.signature);
        row.insert(QStringLiteral("oemTableId"), d.oemTableId);
        row.insert(QStringLiteral("backend"), d.backend);
        row.insert(QStringLiteral("status"), d.status);
        row.insert(QStringLiteral("error"), d.error);
        row.insert(QStringLiteral("aslSha256"), d.aslSha256);
        row.insert(QStringLiteral("objectCount"), d.objectCount);
        row.insert(QStringLiteral("truncated"), d.truncated);
        row.insert(QStringLiteral("aslBytes"), static_cast<int>(d.aslText.toUtf8().size()));
        disRows.append(row);
    }
    amlSummary_.insert(QStringLiteral("disassemblies"), disRows);
    amlState_ = aml_.ok ? QStringLiteral("done") : QStringLiteral("failed");
    if (!aml_.ok)
        amlError_ = aml_.error;
    emit amlChanged();
    emit analysisStateChanged();
}

void ImageDocument::applySecurityInventoryResult(SecurityInventoryResult result)
{
    securityInventory_ = std::move(result);
    securityInventoryState_ = securityInventory_.ok ? QStringLiteral("done") : QStringLiteral("failed");
    securityInventoryError_ = securityInventory_.ok ? QString() : securityInventory_.error;
    emit securityInventoryChanged();
    emit analysisStateChanged();
}

void ImageDocument::applyComponentInventoryResult(ComponentInventoryResult result)
{
    componentInventory_ = std::move(result);
    componentInventoryState_ = componentInventory_.ok ? QStringLiteral("done") : QStringLiteral("failed");
    componentInventoryError_ = componentInventory_.ok ? QString() : componentInventory_.error;
    emit componentInventoryChanged();
    emit analysisStateChanged();
}

void ImageDocument::applyExecutablesResult(std::vector<ExecutableRecord> records)
{
    execRecords_ = std::move(records);
    execReady = true;
    QList<QVariantMap> rows;
    int idx = 0;
    for (const ExecutableRecord &rec : execRecords_) {
        const ExecutableInfo &e = rec.info;
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("name"), rec.node ? nodeDisplay(rec.node) : name_ + trDoc(" (whole image)"));
        m.insert(QStringLiteral("format"), e.format);
        m.insert(QStringLiteral("arch"), e.arch);
        m.insert(QStringLiteral("entryPoint"), formatOffset(e.entryPoint));
        m.insert(QStringLiteral("offset"), formatOffset(e.entryPointOffset));
        m.insert(QStringLiteral("size"), static_cast<double>(e.size));
        m.insert(QStringLiteral("sections"), static_cast<int>(e.sections.size()));
        m.insert(QStringLiteral("imports"), static_cast<int>(e.imports.size()));
        m.insert(QStringLiteral("exports"), static_cast<int>(e.exports.size()));
        m.insert(QStringLiteral("warnings"), e.warnings.join(QStringLiteral("; ")));
        m.insert(QStringLiteral("detail"), QStringLiteral("%1 %2, entry %3").arg(e.format, e.arch, formatOffset(e.entryPoint)));
        rows.append(m);
    }
    executableModel_->setRecords(rows);
    selectedExecutableIndex_ = -1;
    executableDetail_.clear();
    executablesState_ = QStringLiteral("done");
    emit executableSelectionChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::applyFindingsResult(std::vector<Finding> findings)
{
    findings_ = std::move(findings);
    findingsReady = true;
    QList<QVariantMap> rows;
    int high = 0, medium = 0, low = 0, info = 0;
    int idx = 0;
    for (const Finding &f : findings_) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("id"), f.id);
        m.insert(QStringLiteral("severity"), f.severity);
        m.insert(QStringLiteral("confidence"), f.confidence);
        m.insert(QStringLiteral("category"), f.category);
        m.insert(QStringLiteral("title"), f.title);
        m.insert(QStringLiteral("description"), f.description);
        m.insert(QStringLiteral("evidence"), f.evidence);
        m.insert(QStringLiteral("specRef"), f.specRef);
        m.insert(QStringLiteral("recommendation"), f.recommendation);
        m.insert(QStringLiteral("source"), f.source);
        m.insert(QStringLiteral("offset"), formatOffset(f.offset));
        m.insert(QStringLiteral("length"), static_cast<double>(f.length));
        rows.append(m);
        if (f.severity == QStringLiteral("high"))
            ++high;
        else if (f.severity == QStringLiteral("medium"))
            ++medium;
        else if (f.severity == QStringLiteral("low"))
            ++low;
        else
            ++info;
    }
    findingsModel_->setRecords(rows);
    findingsSummary_.clear();
    findingsSummary_.insert(QStringLiteral("total"), static_cast<int>(findings_.size()));
    findingsSummary_.insert(QStringLiteral("high"), high);
    findingsSummary_.insert(QStringLiteral("medium"), medium);
    findingsSummary_.insert(QStringLiteral("low"), low);
    findingsSummary_.insert(QStringLiteral("info"), info);
    findingsState_ = QStringLiteral("done");
    emit findingsChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::applyEntropyResult(EntropyResult result, uint32_t windowSize)
{
    entropy_ = std::move(result);
    entropyWindow_ = windowSize;
    entropyReady = true;
    entropyPoints_.clear();
    entropySummary_.clear();
    if (entropy_.ok) {
        entropySummary_.insert(QStringLiteral("ok"), true);
        entropySummary_.insert(QStringLiteral("windowSize"), int(entropy_.windowSize));
        entropySummary_.insert(QStringLiteral("windowCount"), static_cast<int>(entropy_.points.size()));
        entropySummary_.insert(QStringLiteral("meanEntropy"), entropy_.meanEntropy);
        entropySummary_.insert(QStringLiteral("minEntropy"), entropy_.minEntropy);
        entropySummary_.insert(QStringLiteral("maxEntropy"), entropy_.maxEntropy);
        entropySummary_.insert(QStringLiteral("highWindows"), static_cast<double>(entropy_.highEntropyWindows));
        for (const EntropyPoint &p : entropy_.points) {
            QVariantMap m;
            m.insert(QStringLiteral("offset"), formatOffset(p.offset));
            m.insert(QStringLiteral("length"), int(p.length));
            m.insert(QStringLiteral("entropy"), p.entropy);
            entropyPoints_.append(m);
        }
        entropyState_ = QStringLiteral("done");
        entropyError_.clear();
    } else {
        entropySummary_.insert(QStringLiteral("ok"), false);
        entropySummary_.insert(QStringLiteral("error"), entropy_.error);
        entropyState_ = QStringLiteral("failed");
        entropyError_ = entropy_.error;
    }
    emit entropyChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::applyStringsResult(StringScanResult result)
{
    strings_ = std::move(result);
    stringsReady = true;
    constexpr int kModelCap = 20000;
    QList<QVariantMap> rows;
    const size_t take = std::min<size_t>(strings_.strings.size(), kModelCap);
    rows.reserve(static_cast<qsizetype>(take));
    for (size_t i = 0; i < take; ++i) {
        const ExtractedString &s = strings_.strings[i];
        QVariantMap m;
        m.insert(QStringLiteral("index"), static_cast<int>(i));
        m.insert(QStringLiteral("offset"), formatOffset(s.offset));
        m.insert(QStringLiteral("encoding"), s.encoding);
        m.insert(QStringLiteral("length"), static_cast<int>(s.byteLength));
        m.insert(QStringLiteral("text"), s.text);
        rows.append(m);
    }
    stringsModel_->setRecords(rows);
    stringsSummary_.clear();
    stringsSummary_.insert(QStringLiteral("totalFound"), static_cast<double>(strings_.totalFound));
    stringsSummary_.insert(QStringLiteral("shown"), static_cast<int>(take));
    stringsSummary_.insert(QStringLiteral("truncated"), strings_.truncated || strings_.strings.size() > take);
    stringsSummary_.insert(QStringLiteral("scanTruncated"), strings_.truncated);
    stringsState_ = QStringLiteral("done");
    stringsError_.clear();
    emit stringsChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::applySignaturesResult(SignatureScanResult result)
{
    signatures_ = std::move(result);
    signaturesReady = true;
    constexpr size_t kModelCap = 5000;
    QList<QVariantMap> rows;
    const size_t take = std::min<size_t>(signatures_.hits.size(), kModelCap);
    int sourceIndex = 0;
    for (const SignatureHit &h : signatures_.hits) {
        if (rows.size() < static_cast<qsizetype>(take)) {
            QVariantMap m;
            m.insert(QStringLiteral("index"), sourceIndex);
            m.insert(QStringLiteral("offset"), formatOffset(h.offset));
            m.insert(QStringLiteral("name"), h.name);
            m.insert(QStringLiteral("category"), h.category);
            m.insert(QStringLiteral("confidence"), h.confidence);
            m.insert(QStringLiteral("detail"), h.detail);
            rows.append(m);
        }
        ++sourceIndex;
    }
    signaturesModel_->setRecords(rows);
    signaturesSummary_.clear();
    signaturesSummary_.insert(QStringLiteral("hits"), static_cast<int>(take));
    signaturesSummary_.insert(QStringLiteral("truncated"), signatures_.truncated || signatures_.hits.size() > take);
    signaturesState_ = QStringLiteral("done");
    emit signaturesChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::applyStatisticsResult(StatisticsResult result)
{
    statistics_ = std::move(result);
    statsReady = true;
    QList<QVariantMap> rows;
    auto add = [&](const QString &key, const QString &value, const QString &detail = QString()) {
        rows.append(QVariantMap{{QStringLiteral("key"), key}, {QStringLiteral("value"), value}, {QStringLiteral("detail"), detail}});
    };
    add(trDoc("Total bytes"), QString::number(statistics_.totalBytes), sizeLabel(statistics_.totalBytes));
    add(trDoc("Printable byte ratio"), QString::number(statistics_.printableRatio * 100.0, 'f', 2) + QStringLiteral("%"), trDoc("Bytes in the printable ASCII range 0x20-0x7E"));
    add(trDoc("Zero bytes"), QString::number(statistics_.zeroBytes));
    add(trDoc("Erased bytes (0xFF)"), QString::number(statistics_.erasedBytes));
    add(trDoc("Large zero runs"), QString::number(statistics_.zeroRunCount));
    add(trDoc("Large erased runs"), QString::number(statistics_.erasedRunCount));
    add(trDoc("Duplicate block groups"), QString::number(statistics_.duplicateGroups), trDoc("Block size %1 bytes; %2 blocks analyzed").arg(statistics_.duplicateBlockSize).arg(statistics_.analyzedBlocks));
    QStringList mods;
    for (size_t i = 0; i < statistics_.nonZeroModulo8.size(); ++i)
        mods << QStringLiteral("%1:%2").arg(i).arg(statistics_.nonZeroModulo8[i]);
    add(trDoc("Non-zero bytes by address modulo 8"), mods.join(QStringLiteral("  ")), trDoc("Alignment observation only; it does not prove a structure boundary."));
    int shown = 0;
    for (const ByteRun &r : statistics_.zeroRuns) {
        if (shown++ >= 20)
            break;
        add(trDoc("Zero run"), QStringLiteral("%1  (%2)").arg(formatOffset(r.offset), sizeLabel(r.length)));
    }
    shown = 0;
    for (const ByteRun &r : statistics_.erasedRuns) {
        if (shown++ >= 20)
            break;
        add(trDoc("Erased run"), QStringLiteral("%1  (%2)").arg(formatOffset(r.offset), sizeLabel(r.length)));
    }
    shown = 0;
    for (const DuplicateBlockGroup &g : statistics_.duplicates) {
        if (shown++ >= 20)
            break;
        QStringList offs;
        for (uint64_t off : g.offsets)
            offs << formatOffset(off);
        add(trDoc("Duplicate block group"), trDoc("%1 occurrence(s), SHA-256 %2...").arg(g.occurrences).arg(g.sha256Hex.left(16)),
            trDoc("Offsets: %1").arg(offs.join(QStringLiteral(", "))));
    }
    statsModel_->setRecords(rows);
    statsSummary_.clear();
    statsSummary_.insert(QStringLiteral("totalBytes"), static_cast<double>(statistics_.totalBytes));
    statsSummary_.insert(QStringLiteral("printableRatio"), statistics_.printableRatio);
    statsSummary_.insert(QStringLiteral("zeroBytes"), static_cast<double>(statistics_.zeroBytes));
    statsSummary_.insert(QStringLiteral("erasedBytes"), static_cast<double>(statistics_.erasedBytes));
    statsSummary_.insert(QStringLiteral("zeroRuns"), static_cast<double>(statistics_.zeroRunCount));
    statsSummary_.insert(QStringLiteral("erasedRuns"), static_cast<double>(statistics_.erasedRunCount));
    statsSummary_.insert(QStringLiteral("duplicateBlockSize"), static_cast<double>(statistics_.duplicateBlockSize));
    statsSummary_.insert(QStringLiteral("analyzedBlocks"), static_cast<double>(statistics_.analyzedBlocks));
    statsSummary_.insert(QStringLiteral("duplicateGroups"), static_cast<double>(statistics_.duplicateGroups));
    statsSummary_.insert(QStringLiteral("truncated"), statistics_.truncated);
    statsState_ = QStringLiteral("done");
    emit statsChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::applyStructuresResult(StructureScanResult result)
{
    structures_ = std::move(result);
    QList<QVariantMap> rows;
    int idx = 0;
    for (const FirmwareStructure &s : structures_.structures) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("key"), s.key);
        m.insert(QStringLiteral("kind"), s.kind);
        m.insert(QStringLiteral("parentKey"), s.parentKey);
        m.insert(QStringLiteral("name"), s.name);
        m.insert(QStringLiteral("offset"), formatOffset(s.physicalOffset));
        m.insert(QStringLiteral("offsetValue"), static_cast<double>(s.physicalOffset));
        m.insert(QStringLiteral("size"), static_cast<double>(s.size));
        m.insert(QStringLiteral("headerSize"), static_cast<double>(s.headerSize));
        m.insert(QStringLiteral("confidence"), s.confidence);
        m.insert(QStringLiteral("evidence"), s.evidence);
        m.insert(QStringLiteral("supported"), s.supported);
        m.insert(QStringLiteral("truncated"), s.truncated);
        m.insert(QStringLiteral("warnings"), s.warnings.join(QStringLiteral(" | ")));
        QVariantList fields;
        for (const StructureField &f : s.fields)
            fields.append(QVariantMap{{QStringLiteral("name"), f.name}, {QStringLiteral("value"), f.value}});
        m.insert(QStringLiteral("fields"), fields);
        rows.append(m);
    }
    structuresModel_->setRecords(rows);
    structuresSummary_.clear();
    structuresSummary_.insert(QStringLiteral("ok"), structures_.ok);
    structuresSummary_.insert(QStringLiteral("count"), static_cast<int>(structures_.structures.size()));
    structuresSummary_.insert(QStringLiteral("error"), structures_.error);
    structuresSummary_.insert(QStringLiteral("warnings"), structures_.warnings);
    structuresSummary_.insert(QStringLiteral("truncatedScan"), structures_.truncatedScan);
    structuresSummary_.insert(QStringLiteral("scannedBytes"), static_cast<double>(structures_.scannedBytes));
    structuresState_ = structures_.ok ? QStringLiteral("done") : QStringLiteral("failed");
    emit structuresChanged();
    emit analysisStateChanged();
    buildSummary();
}

void ImageDocument::selectExecutable(int modelRow)
{
    if (modelRow < 0 || modelRow >= static_cast<int>(execRecords_.size())) {
        selectedExecutableIndex_ = -1;
        executableDetail_.clear();
        emit executableSelectionChanged();
        return;
    }
    selectedExecutableIndex_ = modelRow;
    const ExecutableRecord &rec = execRecords_[static_cast<size_t>(modelRow)];
    const ExecutableInfo &e = rec.info;
    QVariantMap d;
    d.insert(QStringLiteral("name"), rec.node ? nodeDisplay(rec.node) : name_ + trDoc(" (whole image)"));
    d.insert(QStringLiteral("containerNodeId"), rec.node ? -1 : 0);
    d.insert(QStringLiteral("format"), e.format);
    d.insert(QStringLiteral("formatKey"), e.formatKey);
    d.insert(QStringLiteral("architecture"), e.arch);
    d.insert(QStringLiteral("architectureKey"), e.archKey);
    d.insert(QStringLiteral("bits"), e.bits);
    d.insert(QStringLiteral("endianness"), e.endianness);
    d.insert(QStringLiteral("entryPoint"), formatOffset(e.entryPoint));
    d.insert(QStringLiteral("entryPointOffset"), e.entryPointOffset == kInvalidOffset ? trDoc("Not file-backed") : formatOffset(e.entryPointOffset));
    d.insert(QStringLiteral("imageBase"), e.hasImageBase ? formatOffset(e.imageBase) : trDoc("Not applicable"));
    d.insert(QStringLiteral("subsystem"), e.subsystem);
    d.insert(QStringLiteral("size"), static_cast<double>(e.size));
    d.insert(QStringLiteral("sectionCount"), static_cast<int>(e.sections.size()));
    d.insert(QStringLiteral("relocations"), e.relocationTablePresent ? static_cast<double>(e.relocationCount) : -1.0);
    d.insert(QStringLiteral("debugEntries"), static_cast<int>(e.debugEntryCount));
    d.insert(QStringLiteral("certificatePresent"), e.hasCertificateTable);
    d.insert(QStringLiteral("certificateText"), e.hasCertificateTable
                                                    ? trDoc("Certificate table present at file offset %1 (%2 bytes). Signature and trust chain NOT verified.")
                                                          .arg(formatOffset(e.certificateOffset))
                                                          .arg(e.certificateSize)
                                                    : trDoc("No attribute certificate table is present in this image."));
    d.insert(QStringLiteral("warnings"), e.warnings.join(QStringLiteral("; ")));
    d.insert(QStringLiteral("payloadBytes"), rec.node ? static_cast<double>(rec.node->payloadSize()) : static_cast<double>(e.size));

    QVariantList sections;
    for (const ExecutableSection &s : e.sections) {
        QVariantMap sm;
        sm.insert(QStringLiteral("name"), s.name);
        sm.insert(QStringLiteral("virtualAddress"), formatOffset(s.virtualAddress));
        sm.insert(QStringLiteral("virtualSize"), static_cast<double>(s.virtualSize));
        sm.insert(QStringLiteral("rawOffset"), formatOffset(s.rawOffset));
        sm.insert(QStringLiteral("rawSize"), static_cast<double>(s.rawSize));
        sm.insert(QStringLiteral("characteristics"), s.characteristicsText);
        sm.insert(QStringLiteral("executable"), s.executable);
        sm.insert(QStringLiteral("writable"), s.writable);
        sections.append(sm);
    }
    d.insert(QStringLiteral("sections"), sections);
    QVariantList imports;
    for (size_t i = 0; i < e.imports.size() && i < 200; ++i) {
        const ExecutableImport &imp = e.imports[i];
        imports.append(QVariantMap{{QStringLiteral("library"), imp.library}, {QStringLiteral("name"), imp.name}, {QStringLiteral("ordinal"), imp.byOrdinal}});
    }
    d.insert(QStringLiteral("imports"), imports);
    QVariantList exports;
    for (size_t i = 0; i < e.exports.size() && i < 200; ++i) {
        const ExecutableExport &ex = e.exports[i];
        exports.append(QVariantMap{{QStringLiteral("name"), ex.name}, {QStringLiteral("ordinal"), ex.ordinal}, {QStringLiteral("rva"), formatOffset(ex.rva)}});
    }
    d.insert(QStringLiteral("exports"), exports);
    d.insert(QStringLiteral("debugReferences"), e.debugReferences.join(QStringLiteral("; ")));
    QVariantList fields;
    auto field = [&](const QString &name, const QString &value) { fields.append(QVariantMap{{QStringLiteral("name"), name}, {QStringLiteral("value"), value}}); };
    field(trDoc("Format"), e.format);
    field(trDoc("Parse status"), e.parseStatus);
    field(trDoc("Architecture"), QStringLiteral("%1 (%2-bit, %3 endian)").arg(e.arch).arg(e.bits).arg(e.endianness));
    field(trDoc("Subsystem"), e.subsystem);
    if (e.linkerVersionMajor != 0 || e.linkerVersionMinor != 0)
        field(trDoc("Linker version"), QStringLiteral("%1.%2").arg(e.linkerVersionMajor).arg(e.linkerVersionMinor));
    if (e.timeDateStamp != 0)
        field(trDoc("COFF timestamp"), formatOffset(e.timeDateStamp));
    if (e.sectionAlignment != 0 || e.fileAlignment != 0)
        field(trDoc("Section / file alignment"), QStringLiteral("%1 / %2").arg(formatOffset(e.sectionAlignment), formatOffset(e.fileAlignment)));
    if (e.sizeOfImage != 0 || e.sizeOfHeaders != 0)
        field(trDoc("Size of image / headers"), QStringLiteral("%1 / %2").arg(formatOffset(e.sizeOfImage), formatOffset(e.sizeOfHeaders)));
    if (e.peChecksum != 0)
        field(trDoc("PE checksum"), trDoc("%1 (not verified)").arg(formatOffset(e.peChecksum)));
    if (!e.coffCharacteristicsLabels.isEmpty())
        field(trDoc("COFF characteristics"), e.coffCharacteristicsLabels.join(QStringLiteral(", ")));
    if (!e.dllCharacteristicsLabels.isEmpty())
        field(trDoc("DLL characteristics"), e.dllCharacteristicsLabels.join(QStringLiteral(", ")));
    if (!e.elfOsAbiLabel.isEmpty())
        field(trDoc("ELF OS/ABI / flags"), QStringLiteral("%1 / %2").arg(e.elfOsAbiLabel, formatOffset(e.elfFlags)));
    if (!e.segments.empty()) {
        QStringList segTexts;
        for (const auto &seg : e.segments)
            segTexts << trDoc("type %1 offset %2 vaddr %3 filesz %4 memsz %5 flags %6")
                            .arg(seg.type)
                            .arg(formatOffset(seg.offset), formatOffset(seg.virtualAddress))
                            .arg(seg.fileSize)
                            .arg(seg.memorySize)
                            .arg(formatOffset(seg.flags));
        field(trDoc("Program segments"), segTexts.join(QLatin1Char('\n')));
    }
    field(trDoc("Entry point"), formatOffset(e.entryPoint));
    field(trDoc("Entry point file offset"), e.entryPointOffset == kInvalidOffset ? trDoc("Not file-backed") : formatOffset(e.entryPointOffset));
    field(trDoc("Image base"), e.hasImageBase ? formatOffset(e.imageBase) : trDoc("Not applicable"));
    field(trDoc("Image size"), QStringLiteral("%1 bytes").arg(e.size));
    field(trDoc("Sections"), QString::number(e.sections.size()));
    QStringList sectionTexts;
    for (const ExecutableSection &s : e.sections) {
        sectionTexts << QStringLiteral("%1  RVA %2  raw %3  size %4  %5")
                            .arg(s.name, formatOffset(s.virtualAddress), formatOffset(s.rawOffset), formatOffset(s.rawSize), s.characteristicsText);
    }
    field(trDoc("Section table"), sectionTexts.join(QLatin1Char('\n')));
    field(trDoc("Imports"), QString::number(e.imports.size()));
    QStringList importTexts;
    for (size_t i = 0; i < e.imports.size() && i < 40; ++i)
        importTexts << QStringLiteral("%1!%2").arg(e.imports[i].library, e.imports[i].name);
    if (e.imports.size() > 40)
        importTexts << trDoc("... %1 more imports").arg(e.imports.size() - 40);
    field(trDoc("Import list"), importTexts.join(QLatin1Char('\n')));
    field(trDoc("Exports"), QString::number(e.exports.size()));
    QStringList exportTexts;
    for (size_t i = 0; i < e.exports.size() && i < 40; ++i)
        exportTexts << QStringLiteral("%1  ordinal %2  RVA %3").arg(e.exports[i].name).arg(e.exports[i].ordinal).arg(formatOffset(e.exports[i].rva));
    field(trDoc("Export list"), exportTexts.join(QLatin1Char('\n')));
    field(trDoc("Relocations"), e.relocationTablePresent
                                    ? trDoc("%1 entries in %2 blocks").arg(e.relocationCount).arg(e.relocationBlockCount)
                                    : trDoc("No relocation directory"));
    if (!e.relocationTypeCounts.empty()) {
        QStringList relocTypes;
        for (const auto &kv : e.relocationTypeCounts)
            relocTypes << QStringLiteral("type 0x%1: %2").arg(kv.first, 0, 16).arg(kv.second);
        field(trDoc("Relocation types"), relocTypes.join(QStringLiteral(", ")));
    }
    field(trDoc("Debug entries"), QString::number(e.debugEntryCount));
    field(trDoc("Certificate table"), e.hasCertificateTable
                                          ? trDoc("Present at %1 (%2 bytes) - NOT signature-verified").arg(formatOffset(e.certificateOffset)).arg(e.certificateSize)
                                          : trDoc("Not present"));
    if (!e.warnings.isEmpty())
        field(trDoc("Warnings"), e.warnings.join(QStringLiteral(" | ")));
    d.insert(QStringLiteral("fields"), fields);
    executableDetail_ = d;
    emit executableSelectionChanged();
}

void ImageDocument::setGhidraState(const QString &state, const QString &error, const QString &logPath)
{
    ghidraState_ = state;
    ghidraInfo_.clear();
    ghidraInfo_.insert(QStringLiteral("state"), state);
    ghidraInfo_.insert(QStringLiteral("error"), error);
    if (!logPath.isEmpty())
        ghidraInfo_.insert(QStringLiteral("logPath"), logPath);
    ghidraInfo_.insert(QStringLiteral("backend"), QStringLiteral("ghidra-headless"));
    emit ghidraChanged();
}

void ImageDocument::selectGhidraAnalysis(int index)
{
    if (index < 0 || index >= static_cast<int>(ghidraAnalyses_.size()))
        return;
    ghidraCurrentAnalysis_ = index;
    buildGhidraModels();
    emit ghidraChanged();
}

void ImageDocument::buildGhidraModels()
{
    QList<QVariantMap> analyses;
    int idx = 0;
    for (const GhidraAnalysisResult &r : ghidraAnalyses_) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("executable"), r.executableName);
        m.insert(QStringLiteral("project"), r.projectName);
        m.insert(QStringLiteral("functionCount"), static_cast<int>(r.functions.size()));
        m.insert(QStringLiteral("status"), r.ok ? trDoc("Imported") : trDoc("Failed"));
        m.insert(QStringLiteral("detail"), r.ok ? QStringLiteral("%1 function(s), %2 symbol(s)").arg(r.functions.size()).arg(r.symbols.size()) : r.error);
        m.insert(QStringLiteral("logPath"), r.logPath);
        analyses.append(m);
    }
    ghidraAnalysesModel_->setRecords(analyses);
    ghidraFunctionsModel_->clear();
    ghidraSymbolsModel_->clear();
    ghidraInstructionsModel_->clear();
    ghidraFunctionDetail_.clear();
    ghidraSymbolDetail_.clear();
    selectedGhidraFunction_ = -1;
    selectedGhidraSymbol_ = -1;
    emit ghidraSymbolSelectionChanged();
    if (ghidraCurrentAnalysis_ < 0 || ghidraCurrentAnalysis_ >= static_cast<int>(ghidraAnalyses_.size())) {
        ghidraInfo_.clear();
        ghidraFunctionDetail_.clear();
        return;
    }
    const GhidraAnalysisResult &r = ghidraAnalyses_[static_cast<size_t>(ghidraCurrentAnalysis_)];
    QList<QVariantMap> funcs;
    idx = 0;
    for (const GhidraFunction &f : r.functions) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("name"), f.name);
        m.insert(QStringLiteral("entry"), formatOffset(f.entry));
        m.insert(QStringLiteral("fileOffset"), hexOpt(f.fileOffset));
        m.insert(QStringLiteral("signature"), f.signature);
        m.insert(QStringLiteral("size"), static_cast<double>(f.bodySize));
        m.insert(QStringLiteral("hasDecompiled"), f.decompilationAvailable);
        m.insert(QStringLiteral("instructionCount"), static_cast<int>(f.instructions.size()));
        funcs.append(m);
    }
    ghidraFunctionsModel_->setRecords(funcs);
    QList<QVariantMap> symbols;
    idx = 0;
    for (const GhidraSymbol &sym : r.symbols) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("name"), sym.name);
        m.insert(QStringLiteral("address"), formatOffset(sym.address));
        m.insert(QStringLiteral("fileOffset"), hexOpt(sym.fileOffset));
        m.insert(QStringLiteral("type"), sym.type);
        m.insert(QStringLiteral("namespace"), sym.namespaceName);
        symbols.append(m);
    }
    ghidraSymbolsModel_->setRecords(symbols);
    ghidraInfo_.clear();
    ghidraInfo_.insert(QStringLiteral("ok"), r.ok);
    ghidraInfo_.insert(QStringLiteral("state"), QStringLiteral("done"));
    ghidraInfo_.insert(QStringLiteral("executable"), r.executableName);
    ghidraInfo_.insert(QStringLiteral("payloadSha256"), r.payloadSha256);
    ghidraInfo_.insert(QStringLiteral("imageSha256"), r.imageSha256);
    ghidraInfo_.insert(QStringLiteral("moduleGuid"), r.moduleGuid);
    ghidraInfo_.insert(QStringLiteral("provenance"), r.provenance);
    ghidraInfo_.insert(QStringLiteral("nodeSourceKind"), r.nodeSourceKind);
    ghidraInfo_.insert(QStringLiteral("nodePhysicalOffset"), formatOffset(r.nodePhysicalOffset));
    ghidraInfo_.insert(QStringLiteral("nodeLogicalOffset"), formatOffset(r.nodeLogicalOffset));
    ghidraInfo_.insert(QStringLiteral("programName"), r.programName);
    ghidraInfo_.insert(QStringLiteral("language"), r.languageId);
    ghidraInfo_.insert(QStringLiteral("compiler"), r.compilerSpec);
    ghidraInfo_.insert(QStringLiteral("executableFormat"), r.executableFormat);
    ghidraInfo_.insert(QStringLiteral("imageBase"), formatOffset(r.imageBase));
    ghidraInfo_.insert(QStringLiteral("programEntryPoint"), r.programEntryPoint ? formatOffset(*r.programEntryPoint) : QString());
    ghidraInfo_.insert(QStringLiteral("programSha256"), r.programSha256);
    ghidraInfo_.insert(QStringLiteral("programMd5"), r.programMd5);
    ghidraInfo_.insert(QStringLiteral("sourceHashVerified"), r.sourceHashVerified);
    ghidraInfo_.insert(QStringLiteral("sectionCount"), static_cast<int>(r.sections.size()));
    ghidraInfo_.insert(QStringLiteral("functionCount"), static_cast<int>(r.functions.size()));
    ghidraInfo_.insert(QStringLiteral("symbolCount"), static_cast<int>(r.symbols.size()));
    ghidraInfo_.insert(QStringLiteral("dataTypeCount"), static_cast<int>(r.dataTypes.size()));
    ghidraInfo_.insert(QStringLiteral("ghidraVersion"), r.ghidraVersion);
    ghidraInfo_.insert(QStringLiteral("installDir"), r.installDir);
    ghidraInfo_.insert(QStringLiteral("javaPath"), r.javaPath);
    ghidraInfo_.insert(QStringLiteral("projectDir"), r.projectDir);
    ghidraInfo_.insert(QStringLiteral("projectName"), r.projectName);
    ghidraInfo_.insert(QStringLiteral("projectPath"), r.projectPath);
    ghidraInfo_.insert(QStringLiteral("payloadPath"), r.payloadPath);
    ghidraInfo_.insert(QStringLiteral("scriptPath"), r.scriptPath);
    ghidraInfo_.insert(QStringLiteral("exportJsonPath"), r.exportJsonPath);
    ghidraInfo_.insert(QStringLiteral("logPath"), r.logPath);
    ghidraInfo_.insert(QStringLiteral("durationMs"), static_cast<double>(r.durationMs));
    ghidraInfo_.insert(QStringLiteral("warnings"), r.warnings.join(QStringLiteral(" | ")));
    ghidraInfo_.insert(QStringLiteral("errors"), r.errors.join(QStringLiteral(" | ")));
    ghidraInfo_.insert(QStringLiteral("truncated"), r.truncated);
    ghidraInfo_.insert(QStringLiteral("cacheHit"), r.cacheHit);
    ghidraInfo_.insert(QStringLiteral("cacheKey"), r.cacheKey);
    ghidraInfo_.insert(QStringLiteral("backend"), r.backend);
    ghidraInfo_.insert(QStringLiteral("exportNote"), trDoc("Structured results exported by the trusted packaged FirmwareScopeExport.java script running under the configured Ghidra headless analyzer."));
}

void ImageDocument::applyGhidraResult(GhidraAnalysisResult result)
{
    if (!result.ok) {
        ghidraState_ = QStringLiteral("failed");
        ghidraInfo_.clear();
        ghidraInfo_.insert(QStringLiteral("state"), QStringLiteral("failed"));
        ghidraInfo_.insert(QStringLiteral("ok"), false);
        ghidraInfo_.insert(QStringLiteral("error"), result.error);
        ghidraInfo_.insert(QStringLiteral("logPath"), result.logPath);
        if (!result.projectDir.isEmpty()) {
            ghidraInfo_.insert(QStringLiteral("projectDir"), result.projectDir);
            ghidraInfo_.insert(QStringLiteral("projectName"), result.projectName);
            ghidraInfo_.insert(QStringLiteral("projectPath"), result.projectPath);
            ghidraInfo_.insert(QStringLiteral("exportJsonPath"), result.exportJsonPath);
        }
        emit ghidraChanged();
        return;
    }
    // Replace a previous analysis for the same payload/hash so batch retries and re-imports
    // do not accumulate duplicate imported results in the workspace.
    if (!result.payloadSha256.isEmpty()) {
        for (size_t i = 0; i < ghidraAnalyses_.size(); ++i) {
            if (ghidraAnalyses_[i].payloadSha256.compare(result.payloadSha256, Qt::CaseInsensitive) == 0 &&
                ghidraAnalyses_[i].moduleGuid.compare(result.moduleGuid, Qt::CaseInsensitive) == 0 &&
                ghidraAnalyses_[i].nodeSourceKind == result.nodeSourceKind &&
                ghidraAnalyses_[i].nodePhysicalOffset == result.nodePhysicalOffset) {
                ghidraAnalyses_[i] = std::move(result);
                ghidraCurrentAnalysis_ = static_cast<int>(i);
                ghidraState_ = QStringLiteral("done");
                buildGhidraModels();
                if (!ghidraAnalyses_.empty()) {
                    selectGhidraFunction(0);
                }
                emit ghidraChanged();
                return;
            }
        }
    }
    ghidraAnalyses_.push_back(std::move(result));
    ghidraCurrentAnalysis_ = static_cast<int>(ghidraAnalyses_.size()) - 1;
    ghidraState_ = QStringLiteral("done");
    buildGhidraModels();
    if (!ghidraAnalyses_.empty()) {
        selectGhidraFunction(0);
        if (selectedGhidraFunction_ >= 0) {
            // Emit the detail after selection was built.
        }
    }
    emit ghidraChanged();
}

void ImageDocument::selectGhidraFunction(int row)
{
    if (ghidraCurrentAnalysis_ < 0 || ghidraCurrentAnalysis_ >= static_cast<int>(ghidraAnalyses_.size()) || row < 0 || row >= static_cast<int>(ghidraAnalyses_[static_cast<size_t>(ghidraCurrentAnalysis_)].functions.size())) {
        selectedGhidraFunction_ = -1;
        ghidraFunctionDetail_.clear();
        ghidraInstructionsModel_->clear();
        emit ghidraFunctionSelectionChanged();
        return;
    }
    selectedGhidraFunction_ = row;
    const GhidraFunction &f = ghidraAnalyses_[static_cast<size_t>(ghidraCurrentAnalysis_)].functions[static_cast<size_t>(row)];
    QVariantMap d;
    d.insert(QStringLiteral("name"), f.name);
    d.insert(QStringLiteral("entry"), formatOffset(f.entry));
    d.insert(QStringLiteral("rva"), hexOpt(f.rva));
    d.insert(QStringLiteral("fileOffset"), f.fileOffset ? formatOffset(*f.fileOffset) : trDoc("Unmapped (not file-backed by validated section table)"));
    d.insert(QStringLiteral("offsetMapping"), f.offsetMapping);
    d.insert(QStringLiteral("offsetMappingNote"), f.offsetMappingNote);
    d.insert(QStringLiteral("fileOffsetValue"), f.fileOffset ? static_cast<double>(*f.fileOffset) : -1.0);
    d.insert(QStringLiteral("signature"), f.signature);
    d.insert(QStringLiteral("callingConvention"), f.callingConvention);
    d.insert(QStringLiteral("bodySize"), static_cast<double>(f.bodySize));
    d.insert(QStringLiteral("decompiled"), f.decompiled);
    d.insert(QStringLiteral("decompilationAvailable"), f.decompilationAvailable);
    d.insert(QStringLiteral("external"), f.external);
    d.insert(QStringLiteral("thunk"), f.thunk);
    d.insert(QStringLiteral("constants"), f.constants.join(QStringLiteral(", ")));
    d.insert(QStringLiteral("labels"), f.labels.join(QStringLiteral(", ")));
    QStringList callers, callees;
    for (const GhidraReference &ref : f.callers)
        callers << QStringLiteral("%1 @ %2%3").arg(ref.name, formatOffset(ref.address), ref.fileOffset ? QStringLiteral(" (file +%1)").arg(formatOffset(*ref.fileOffset)) : QString());
    for (const GhidraReference &ref : f.callees)
        callees << QStringLiteral("%1 @ %2%3").arg(ref.name, formatOffset(ref.address), ref.fileOffset ? QStringLiteral(" (file +%1)").arg(formatOffset(*ref.fileOffset)) : QString());
    d.insert(QStringLiteral("callers"), callers.join(QLatin1Char('\n')));
    d.insert(QStringLiteral("callees"), callees.join(QLatin1Char('\n')));
    QStringList xrefs;
    for (const GhidraXRef &x : f.xrefs)
        xrefs << QStringLiteral("%1 -> %2  %3").arg(formatOffset(x.from), formatOffset(x.to), x.type);
    d.insert(QStringLiteral("xrefs"), xrefs.join(QLatin1Char('\n')));
    d.insert(QStringLiteral("parameters"), [&]() {
        QStringList ps;
        for (const GhidraParameter &p : f.parameters)
            ps << QStringLiteral("%1 %2").arg(p.type, p.name);
        return ps.join(QStringLiteral(", "));
    }());
    d.insert(QStringLiteral("instructionCount"), static_cast<int>(f.instructions.size()));
    d.insert(QStringLiteral("blockCount"), static_cast<int>(f.basicBlocks.size()));

    QList<QVariantMap> insns;
    int idx = 0;
    for (const GhidraInstruction &ins : f.instructions) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("address"), formatOffset(ins.address));
        m.insert(QStringLiteral("bytes"), QString::fromLatin1(ins.bytes.toHex(' ').toUpper()));
        m.insert(QStringLiteral("mnemonic"), ins.mnemonic);
        m.insert(QStringLiteral("operands"), ins.operands);
        m.insert(QStringLiteral("fileOffset"), ins.fileOffset ? formatOffset(*ins.fileOffset) : trDoc("unmapped"));
        insns.append(m);
    }
    ghidraInstructionsModel_->setRecords(insns);
    ghidraFunctionDetail_ = d;
    emit ghidraFunctionSelectionChanged();
}

void ImageDocument::selectGhidraSymbol(int row)
{
    if (ghidraCurrentAnalysis_ < 0 || ghidraCurrentAnalysis_ >= static_cast<int>(ghidraAnalyses_.size()) || row < 0 ||
        row >= static_cast<int>(ghidraAnalyses_[static_cast<size_t>(ghidraCurrentAnalysis_)].symbols.size())) {
        selectedGhidraSymbol_ = -1;
        ghidraSymbolDetail_.clear();
        emit ghidraSymbolSelectionChanged();
        return;
    }
    selectedGhidraSymbol_ = row;
    const GhidraSymbol &s = ghidraAnalyses_[static_cast<size_t>(ghidraCurrentAnalysis_)].symbols[static_cast<size_t>(row)];
    QVariantMap d;
    d.insert(QStringLiteral("name"), s.name);
    d.insert(QStringLiteral("type"), s.type);
    d.insert(QStringLiteral("namespace"), s.namespaceName);
    d.insert(QStringLiteral("address"), formatOffset(s.address));
    d.insert(QStringLiteral("fileOffset"), s.fileOffset ? formatOffset(*s.fileOffset) : trDoc("Unmapped"));
    d.insert(QStringLiteral("fileOffsetValue"), s.fileOffset ? static_cast<double>(*s.fileOffset) : -1.0);
    d.insert(QStringLiteral("mappingStatus"), s.fileOffset ? QStringLiteral("mapped") : QStringLiteral("unmapped"));
    ghidraSymbolDetail_ = d;
    emit ghidraSymbolSelectionChanged();
}

void ImageDocument::rebuildDependencyGraph()
{
    buildDependencyGraph();
}

void ImageDocument::buildDependencyGraph()
{
    struct NodeInfo {
        QString guid;
        QString name;
        int fileCount = 0;
        bool unresolved = false;
        bool cycle = false;
    };
    std::map<QString, NodeInfo> nodeMap;
    std::map<QString, std::vector<FirmwareNode *>> filesByGuid;
    std::vector<FirmwareNode *> allNodes;
    std::function<void(FirmwareNode *)> collect = [&](FirmwareNode *n) {
        allNodes.push_back(n);
        for (auto &c : n->children)
            collect(c.get());
    };
    collect(image_->root.get());
    for (FirmwareNode *n : allNodes) {
        if (n->type == NodeType::File && n->guid && !n->guid->isNil() && !n->guid->isErased())
            filesByGuid[QString::fromStdString(n->guid->toString())].push_back(n);
    }
    std::map<QString, std::set<QString>> edgeKinds; // "from\nto" -> kinds
    std::set<std::pair<QString, QString>> edgeSet;
    std::set<QString> ownerGuids;
    struct RawEdge {
        QString from;
        QString to;
    };
    std::vector<RawEdge> rawEdges;
    for (FirmwareNode *n : allNodes) {
        if (n->type != NodeType::Section || (n->sectionType != 0x13 && n->sectionType != 0x1C))
            continue;
        FirmwareNode *owner = n->parent;
        while (owner && owner->type != NodeType::File)
            owner = owner->parent;
        if (!owner || !owner->guid || owner->payloadSize() > 1024 * 1024)
            continue;
        const QString ownerGuid = QString::fromStdString(owner->guid->toString());
        const Bytes payload = n->source->read(n->payloadOffset(), n->payloadSize());
        const DepexParseResult parsed = parseDepex(payload);
        if (!parsed.ok || parsed.referencedGuids.empty())
            continue;
        ownerGuids.insert(ownerGuid);
        nodeMap[ownerGuid].guid = ownerGuid;
        if (nodeMap[ownerGuid].name.isEmpty() && !owner->name.isEmpty())
            nodeMap[ownerGuid].name = owner->name;
        for (const Guid &g : parsed.referencedGuids) {
            if (g.isNil() || g.isErased())
                continue;
            const QString refGuid = QString::fromStdString(g.toString());
            ownerGuids.insert(ownerGuid);
            nodeMap[refGuid].guid = refGuid;
            if (edgeSet.insert({ownerGuid, refGuid}).second)
                rawEdges.push_back({ownerGuid, refGuid});
        }
    }
    for (const QString &g : ownerGuids) {
        const auto it = filesByGuid.find(g);
        if (it != filesByGuid.end()) {
            nodeMap[g].fileCount = static_cast<int>(it->second.size());
            nodeMap[g].unresolved = false;
            if (nodeMap[g].name.isEmpty()) {
                for (FirmwareNode *f : it->second) {
                    if (!f->name.isEmpty()) {
                        nodeMap[g].name = f->name;
                        break;
                    }
                }
            }
        } else {
            nodeMap[g].unresolved = true;
            nodeMap[g].fileCount = 0;
        }
    }
    // Bound graph size deterministically.
    bool truncated = false;
    if (nodeMap.size() > 500) {
        truncated = true;
        std::vector<QString> keep;
        for (const auto &[guid, info] : nodeMap) {
            if (info.fileCount > 0)
                keep.push_back(guid);
        }
        for (const auto &[guid, info] : nodeMap) {
            if (static_cast<int>(keep.size()) >= 500)
                break;
            if (info.fileCount == 0)
                keep.push_back(guid);
        }
        if (keep.size() > 500)
            keep.resize(500);
        std::set<QString> keepSet(keep.begin(), keep.end());
        for (auto it = nodeMap.begin(); it != nodeMap.end();) {
            if (!keepSet.count(it->first))
                it = nodeMap.erase(it);
            else
                ++it;
        }
        rawEdges.erase(std::remove_if(rawEdges.begin(), rawEdges.end(), [&](const RawEdge &e) {
                           return !keepSet.count(e.from) || !keepSet.count(e.to);
                       }),
                       rawEdges.end());
    }
    // Tarjan SCC for cycles.
    std::vector<QString> ids;
    std::unordered_map<QString, int> indexOf;
    for (const auto &[guid, info] : nodeMap) {
        indexOf[guid] = static_cast<int>(ids.size());
        ids.push_back(guid);
    }
    std::vector<std::vector<int>> adj(ids.size());
    std::vector<std::pair<int, int>> edgeIdx;
    for (const RawEdge &e : rawEdges) {
        const int a = indexOf[e.from];
        const int b = indexOf[e.to];
        adj[static_cast<size_t>(a)].push_back(b);
        edgeIdx.emplace_back(a, b);
    }
    std::vector<int> disc(ids.size(), -1), low(ids.size(), 0), stack;
    std::vector<bool> onStack(ids.size(), false);
    std::set<int> cycleNodes;
    std::set<std::pair<int, int>> cycleEdges;
    int timer = 0;
    std::function<void(int)> strong = [&](int u) {
        disc[static_cast<size_t>(u)] = low[static_cast<size_t>(u)] = timer++;
        stack.push_back(u);
        onStack[static_cast<size_t>(u)] = true;
        for (int v : adj[static_cast<size_t>(u)]) {
            if (disc[static_cast<size_t>(v)] < 0) {
                strong(v);
                low[static_cast<size_t>(u)] = std::min(low[static_cast<size_t>(u)], low[static_cast<size_t>(v)]);
            } else if (onStack[static_cast<size_t>(v)]) {
                low[static_cast<size_t>(u)] = std::min(low[static_cast<size_t>(u)], disc[static_cast<size_t>(v)]);
            }
        }
        if (low[static_cast<size_t>(u)] == disc[static_cast<size_t>(u)]) {
            std::vector<int> comp;
            while (true) {
                const int v = stack.back();
                stack.pop_back();
                onStack[static_cast<size_t>(v)] = false;
                comp.push_back(v);
                if (v == u)
                    break;
            }
            const bool selfLoop = comp.size() == 1 && std::find(adj[static_cast<size_t>(u)].begin(), adj[static_cast<size_t>(u)].end(), u) != adj[static_cast<size_t>(u)].end();
            if (comp.size() > 1 || selfLoop) {
                for (int v : comp)
                    cycleNodes.insert(v);
            }
        }
    };
    for (int i = 0; i < static_cast<int>(ids.size()); ++i) {
        if (disc[static_cast<size_t>(i)] < 0)
            strong(i);
    }
    for (const auto &[a, b] : edgeIdx) {
        if (cycleNodes.count(a) && cycleNodes.count(b))
            cycleEdges.insert({a, b});
    }
    for (int ci : cycleNodes) {
        if (ci >= 0 && ci < static_cast<int>(ids.size()))
            nodeMap[ids[static_cast<size_t>(ci)]].cycle = true;
    }
    // Layering by longest acyclic path.
    std::vector<int> level(ids.size(), 0);
    for (size_t iter = 0; iter < ids.size(); ++iter) {
        bool changed = false;
        for (const auto &[a, b] : edgeIdx) {
            if (cycleEdges.count({a, b}))
                continue;
            if (level[static_cast<size_t>(b)] < level[static_cast<size_t>(a)] + 1 && level[static_cast<size_t>(a)] + 1 < 32) {
                level[static_cast<size_t>(b)] = level[static_cast<size_t>(a)] + 1;
                changed = true;
            }
        }
        if (!changed)
            break;
    }
    std::map<int, std::vector<int>> layers;
    for (int i = 0; i < static_cast<int>(ids.size()); ++i)
        layers[level[static_cast<size_t>(i)]].push_back(i);
    QVariantList nodesList;
    QVariantList edgesList;
    int unresolvedCount = 0, cycleCount = 0;
    for (auto &[lv, members] : layers) {
        std::sort(members.begin(), members.end(), [&](int a, int b) { return ids[static_cast<size_t>(a)] < ids[static_cast<size_t>(b)]; });
        int row = 0;
        for (int i : members) {
            const NodeInfo &info = nodeMap[ids[static_cast<size_t>(i)]];
            QVariantMap m;
            m.insert(QStringLiteral("id"), info.guid);
            m.insert(QStringLiteral("guid"), info.guid);
            m.insert(QStringLiteral("name"), info.name);
            m.insert(QStringLiteral("x"), 40.0 + lv * 290.0);
            m.insert(QStringLiteral("y"), 40.0 + row * 92.0);
            m.insert(QStringLiteral("w"), 230.0);
            m.insert(QStringLiteral("h"), 62.0);
            m.insert(QStringLiteral("unresolved"), info.unresolved);
            m.insert(QStringLiteral("cycle"), info.cycle);
            m.insert(QStringLiteral("fileCount"), info.fileCount);
            nodesList.append(m);
            if (info.unresolved)
                ++unresolvedCount;
            if (info.cycle)
                ++cycleCount;
            ++row;
        }
    }
    for (const auto &[a, b] : edgeIdx) {
        QVariantMap m;
        m.insert(QStringLiteral("from"), ids[static_cast<size_t>(a)]);
        m.insert(QStringLiteral("to"), ids[static_cast<size_t>(b)]);
        m.insert(QStringLiteral("kind"), cycleEdges.count({a, b}) ? QStringLiteral("cycle") : QStringLiteral("confirmed"));
        edgesList.append(m);
    }
    dependencyGraph_.clear();
    dependencyGraph_.insert(QStringLiteral("nodes"), nodesList);
    dependencyGraph_.insert(QStringLiteral("edges"), edgesList);
    dependencyGraph_.insert(QStringLiteral("nodeCount"), static_cast<int>(nodesList.size()));
    dependencyGraph_.insert(QStringLiteral("edgeCount"), static_cast<int>(edgesList.size()));
    dependencyGraph_.insert(QStringLiteral("cycleCount"), cycleCount);
    dependencyGraph_.insert(QStringLiteral("unresolvedCount"), unresolvedCount);
    dependencyGraph_.insert(QStringLiteral("truncated"), truncated);
    emit dependencyGraphChanged();
}

} // namespace fs
