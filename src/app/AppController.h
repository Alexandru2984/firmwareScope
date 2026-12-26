#pragma once

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "component/ComponentInventory.h"
#include "firmware/DependencyAnalysis.h"
#include "formats/EmbeddedFirmware.h"
#include "formats/EmbeddedResearch.h"
#include "reporting/InvestigationBundle.h"
#include "security/CryptoVerification.h"
#include "security/SecurityInventory.h"
#include "ai/Ai.h"
#include "analysis/Analysis.h"
#include "app/Models.h"
#include "comparison/Compare.h"
#include "comparison/SemanticCompare.h"
#include "comparison/UpdateSummary.h"
#include "core/Cancellation.h"
#include "executables/Disassembler.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "firmware/StructureScanner.h"
#include "ghidra/Ghidra.h"
#include "lab/LabVirtualMachine.h"
#include "projects/ProjectStore.h"
#include "intelligence/FirmwareIntelligenceService.h"

#include <QJsonObject>
#include <QObject>

#include <atomic>
#include <QPointer>
#include <QSettings>
#include <QTranslator>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace fs {

class JobManager;

struct ExecutableRecord {
    FirmwareNode *node = nullptr; // null means the root image itself
    ExecutableInfo info;
};

/// One open firmware image tab, owning its parse tree, analysis results and GUI models.
class ImageDocument : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString name READ name CONSTANT)
    Q_PROPERTY(QString path READ path CONSTANT)
    Q_PROPERTY(QString sha256 READ sha256 CONSTANT)
    Q_PROPERTY(double fileSize READ fileSize CONSTANT)
    Q_PROPERTY(QString detectionDescription READ detectionDescription CONSTANT)
    Q_PROPERTY(QString detectionConfidence READ detectionConfidence CONSTANT)
    Q_PROPERTY(QString detectionId READ detectionId CONSTANT)
    Q_PROPERTY(QString detectionEvidence READ detectionEvidence CONSTANT)
    Q_PROPERTY(QString parserVersion READ parserVersion CONSTANT)
    Q_PROPERTY(double nodeCount READ nodeCount CONSTANT)
    Q_PROPERTY(int warningCount READ warningCount CONSTANT)
    Q_PROPERTY(QVariantMap summary READ summary NOTIFY summaryChanged)
    Q_PROPERTY(FirmwareTreeModel *treeModel READ treeModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *acpiModel READ acpiModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *executableModel READ executableModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *findingsModel READ findingsModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *stringsModel READ stringsModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *signaturesModel READ signaturesModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *statsModel READ statsModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *ghidraFunctionsModel READ ghidraFunctionsModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *ghidraSymbolsModel READ ghidraSymbolsModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *ghidraFunctionsProxy READ ghidraFunctionsProxy CONSTANT)
    Q_PROPERTY(SearchFilterProxy *ghidraSymbolsProxy READ ghidraSymbolsProxy CONSTANT)
    Q_PROPERTY(QAbstractItemModel *ghidraAnalysesModel READ ghidraAnalysesModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *ghidraFunctionInstructionsModel READ ghidraFunctionInstructionsModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *structuresModel READ structuresModel CONSTANT)
    Q_PROPERTY(QString structuresState READ structuresState NOTIFY analysisStateChanged)
    Q_PROPERTY(QVariantMap structuresSummary READ structuresSummary NOTIFY structuresChanged)
    Q_PROPERTY(SearchFilterProxy *findingsProxy READ findingsProxy CONSTANT)
    Q_PROPERTY(SearchFilterProxy *stringsProxy READ stringsProxy CONSTANT)
    Q_PROPERTY(SearchFilterProxy *executableProxy READ executableProxy CONSTANT)
    Q_PROPERTY(QString acpiState READ acpiState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString amlState READ amlState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString executablesState READ executablesState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString findingsState READ findingsState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString stringsState READ stringsState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString entropyState READ entropyState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString signaturesState READ signaturesState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString statsState READ statsState NOTIFY analysisStateChanged)
    Q_PROPERTY(QString analysisError READ analysisError NOTIFY analysisStateChanged)
    Q_PROPERTY(QString stringsError READ stringsError NOTIFY analysisStateChanged)
    Q_PROPERTY(QString entropyError READ entropyError NOTIFY analysisStateChanged)
    Q_PROPERTY(QVariantMap acpiSummary READ acpiSummary NOTIFY acpiChanged)
    Q_PROPERTY(QVariantMap amlSummary READ amlSummary NOTIFY amlChanged)
    Q_PROPERTY(QVariantMap entropySummary READ entropySummary NOTIFY entropyChanged)
    Q_PROPERTY(QVariantList entropyPoints READ entropyPoints NOTIFY entropyChanged)
    Q_PROPERTY(QVariantMap stringsSummary READ stringsSummary NOTIFY stringsChanged)
    Q_PROPERTY(QVariantMap signaturesSummary READ signaturesSummary NOTIFY signaturesChanged)
    Q_PROPERTY(QVariantMap statsSummary READ statsSummary NOTIFY statsChanged)
    Q_PROPERTY(QVariantMap findingsSummary READ findingsSummary NOTIFY findingsChanged)
    Q_PROPERTY(QVariantMap dependencyGraph READ dependencyGraph NOTIFY dependencyGraphChanged)
    Q_PROPERTY(int selectedExecutableIndex READ selectedExecutableIndex NOTIFY executableSelectionChanged)
    Q_PROPERTY(QVariantMap executableDetail READ executableDetail NOTIFY executableSelectionChanged)
    Q_PROPERTY(QString ghidraState READ ghidraState NOTIFY ghidraChanged)
    Q_PROPERTY(QVariantMap ghidraInfo READ ghidraInfo NOTIFY ghidraChanged)
    Q_PROPERTY(QVariantMap ghidraFunctionDetail READ ghidraFunctionDetail NOTIFY ghidraFunctionSelectionChanged)
    Q_PROPERTY(int selectedGhidraFunction READ selectedGhidraFunction NOTIFY ghidraFunctionSelectionChanged)
    Q_PROPERTY(int ghidraCurrentAnalysis READ ghidraCurrentAnalysis NOTIFY ghidraChanged)
    Q_PROPERTY(QVariantMap ghidraSymbolDetail READ ghidraSymbolDetail NOTIFY ghidraSymbolSelectionChanged)
    Q_PROPERTY(int selectedGhidraSymbol READ selectedGhidraSymbol NOTIFY ghidraSymbolSelectionChanged)

    friend class AppController;

public:
    ImageDocument(quint64 docId, const QString &path, std::shared_ptr<FileByteSource> fileSource,
                  std::shared_ptr<FirmwareImage> image, QString sha256, QObject *parent = nullptr);
    ~ImageDocument() override = default;

    // Identity and core data (read by the controller and painted items).
    quint64 docId = 0;
    QString path_;
    QString name_;
    QString sha256_;
    std::shared_ptr<FileByteSource> fileSource_;
    std::shared_ptr<FirmwareImage> image_;
    QString detectionConfidence_;
    bool closed = false;
    qint64 projectImageId = 0; // linked row in the open project database, 0 if not linked
    int projectSessionId = 0; // project tab/session that owns this image association, 0 if unbound

    QString name() const { return name_; }
    QString path() const { return path_; }
    QString sha256() const { return sha256_; }
    double fileSize() const { return image_ ? static_cast<double>(image_->imageSize) : 0.0; }
    QString detectionDescription() const { return image_ ? image_->detection.description : QString(); }
    QString detectionConfidence() const { return detectionConfidence_; }
    QString detectionId() const { return image_ ? image_->detection.id : QString(); }
    QString detectionEvidence() const { return image_ ? image_->detection.evidence : QString(); }
    QString parserVersion() const { return image_ ? image_->parserVersion : QString(); }
    double nodeCount() const { return image_ ? static_cast<double>(image_->stats.nodeCount) : 0.0; }
    int warningCount() const { return imageWarningCount_; }
    QVariantMap summary() const { return summary_; }
    FirmwareTreeModel *treeModel() const { return treeModel_; }
    QAbstractItemModel *acpiModel() const { return acpiModel_; }
    QAbstractItemModel *executableModel() const { return executableModel_; }
    QAbstractItemModel *findingsModel() const { return findingsModel_; }
    QAbstractItemModel *stringsModel() const { return stringsModel_; }
    QAbstractItemModel *signaturesModel() const { return signaturesModel_; }
    QAbstractItemModel *statsModel() const { return statsModel_; }
    QAbstractItemModel *ghidraFunctionsModel() const { return ghidraFunctionsModel_; }
    QAbstractItemModel *ghidraSymbolsModel() const { return ghidraSymbolsModel_; }
    SearchFilterProxy *ghidraFunctionsProxy() const { return ghidraFunctionsProxy_; }
    SearchFilterProxy *ghidraSymbolsProxy() const { return ghidraSymbolsProxy_; }
    QAbstractItemModel *ghidraAnalysesModel() const { return ghidraAnalysesModel_; }
    QAbstractItemModel *ghidraFunctionInstructionsModel() const { return ghidraInstructionsModel_; }
    QAbstractItemModel *structuresModel() const { return structuresModel_; }
    QString structuresState() const { return structuresState_; }
    QVariantMap structuresSummary() const { return structuresSummary_; }
    SearchFilterProxy *findingsProxy() const { return findingsProxy_; }
    SearchFilterProxy *stringsProxy() const { return stringsProxy_; }
    SearchFilterProxy *executableProxy() const { return executableProxy_; }
    QString acpiState() const { return acpiState_; }
    QString amlState() const { return amlState_; }
    QVariantMap amlSummary() const { return amlSummary_; }
    QString executablesState() const { return executablesState_; }
    QString findingsState() const { return findingsState_; }
    QString stringsState() const { return stringsState_; }
    QString entropyState() const { return entropyState_; }
    QString signaturesState() const { return signaturesState_; }
    QString statsState() const { return statsState_; }
    QString analysisError() const { return analysisError_; }
    QString stringsError() const { return stringsError_; }
    QString entropyError() const { return entropyError_; }
    QVariantMap acpiSummary() const { return acpiSummary_; }
    QVariantMap entropySummary() const { return entropySummary_; }
    QVariantList entropyPoints() const { return entropyPoints_; }
    QVariantMap stringsSummary() const { return stringsSummary_; }
    QVariantMap signaturesSummary() const { return signaturesSummary_; }
    QVariantMap statsSummary() const { return statsSummary_; }
    QVariantMap findingsSummary() const { return findingsSummary_; }
    QVariantMap dependencyGraph() const { return dependencyGraph_; }
    int selectedExecutableIndex() const { return selectedExecutableIndex_; }
    QVariantMap executableDetail() const { return executableDetail_; }
    QString ghidraState() const { return ghidraState_; }
    QVariantMap ghidraInfo() const { return ghidraInfo_; }
    QVariantMap ghidraFunctionDetail() const { return ghidraFunctionDetail_; }
    int selectedGhidraFunction() const { return selectedGhidraFunction_; }
    int ghidraCurrentAnalysis() const { return ghidraCurrentAnalysis_; }
    QVariantMap ghidraSymbolDetail() const { return ghidraSymbolDetail_; }
    int selectedGhidraSymbol() const { return selectedGhidraSymbol_; }

    // Baseline results captured when the image is opened.
    AcpiScanResult acpi_;
    std::vector<ExecutableRecord> execRecords_;
    std::vector<Finding> findings_;
    bool acpiReady = false;
    AmlAnalysisResult aml_;
    SecurityInventoryResult securityInventory_;
    QString securityInventoryState_ = QStringLiteral("idle");
    QString securityInventoryError_;
    ComponentInventoryResult componentInventory_;
    QString componentInventoryState_ = QStringLiteral("idle");
    QString componentInventoryError_;
    EmbeddedImageResult embedded_;
    EmbeddedAnalysisResult embeddedAnalysis_;
    ComponentInventoryResult embeddedComponents_;
    EmbeddedResearchResult research_;
    QString researchState_ = QStringLiteral("idle");
    QString researchError_;
    QString embeddedState_ = QStringLiteral("idle");
    QString embeddedAnalysisState_ = QStringLiteral("idle");
    QString embeddedComponentsState_ = QStringLiteral("idle");
    QString embeddedError_;
    QString embeddedAnalysisError_;
    EmbeddedExtractionResult lastEmbeddedExtraction_;
    CryptoImageVerificationResult cryptoVerification_;
    QString cryptoState_ = QStringLiteral("idle");
    QString cryptoError_;
    FirmwareDependencyResult dependencies_;
    QString dependencyState_ = QStringLiteral("idle");
    QString dependencyError_;
    bool execReady = false;
    bool findingsReady = false;

    // Optional analysis results.
    StringScanResult strings_;
    EntropyResult entropy_;
    SignatureScanResult signatures_;
    StatisticsResult statistics_;
    bool stringsReady = false;
    bool entropyReady = false;
    bool signaturesReady = false;
    bool statsReady = false;

    // Hex view state.
    std::shared_ptr<const ByteSource> hexSource_;
    QString hexProvenance_;
    bool hexDerived_ = false;
    uint64_t hexDisplayBase_ = 0;
    uint64_t hexHighlightStart_ = kInvalidOffset;
    uint64_t hexHighlightLength_ = 0;
    QVector<QPair<uint64_t, uint64_t>> hexSearchHits_;
    int hexActiveHit_ = -1;

    // Ghidra state.
    std::vector<GhidraAnalysisResult> ghidraAnalyses_;
    QSet<int> ghidraBatchSelection_; // selected executable rows for multi-module Ghidra batch
    int ghidraCurrentAnalysis_ = -1;
    int selectedGhidraFunction_ = -1;
    int selectedGhidraSymbol_ = -1;
    QVariantMap ghidraInfo_;
    QVariantMap ghidraFunctionDetail_;
    QVariantMap ghidraSymbolDetail_;
    QHash<int, int> ghidraIndexByExecutable_;

    // Assistant history for this image.
    QList<QVariantMap> chatHistory_;

    // Methods used by controller/models/hex view.
    void setHexSource(std::shared_ptr<const ByteSource> source, const QString &provenance, bool derived, uint64_t displayBase);
    void setHexHighlight(uint64_t start, uint64_t length);
    void setHexSearchHits(const QVector<QPair<uint64_t, uint64_t>> &hits, int active = -1);
    void requestHexJump(uint64_t offset, uint64_t length);
    void setStateProperty(const char *name, const QString &value);
    void replaceBaseline(AcpiScanResult acpi, std::vector<ExecutableInfo> infos, std::vector<ExecutableRecord> records,
                         std::vector<Finding> findings);

    // Setters for controller.
    void setAcpiState(const QString &s)
    {
        acpiState_ = s;
        emit analysisStateChanged();
    }
    void setAmlState(const QString &state, const QString &error = QString())
    {
        amlState_ = state;
        if (error.isEmpty())
            amlError_.clear();
        else
            amlError_ = error;
        emit analysisStateChanged();
    }
    void setExecutablesState(const QString &s)
    {
        executablesState_ = s;
        emit analysisStateChanged();
    }
    void setFindingsState(const QString &s)
    {
        findingsState_ = s;
        emit analysisStateChanged();
    }
    void setStringsState(const QString &s)
    {
        stringsState_ = s;
        emit analysisStateChanged();
    }
    void setEntropyState(const QString &s)
    {
        entropyState_ = s;
        emit analysisStateChanged();
    }
    void setSignaturesState(const QString &s)
    {
        signaturesState_ = s;
        emit analysisStateChanged();
    }
    void setStatsState(const QString &s)
    {
        statsState_ = s;
        emit analysisStateChanged();
    }
    void setAnalysisError(const QString &s)
    {
        analysisError_ = s;
        emit analysisStateChanged();
    }
    void setStringsError(const QString &s)
    {
        stringsError_ = s;
        emit analysisStateChanged();
    }
    void setEntropyError(const QString &s)
    {
        entropyError_ = s;
        emit analysisStateChanged();
    }

    void applyAcpiResult(AcpiScanResult result);
    void applyAmlResult(AmlAnalysisResult result);
    void applySecurityInventoryResult(SecurityInventoryResult result);
    void applyComponentInventoryResult(ComponentInventoryResult result);
    void applyExecutablesResult(std::vector<ExecutableRecord> records);
    void applyFindingsResult(std::vector<Finding> findings);
    void applyEntropyResult(EntropyResult result, uint32_t windowSize);
    void applyStringsResult(StringScanResult result);
    void applySignaturesResult(SignatureScanResult result);
    void applyStatisticsResult(StatisticsResult result);
    void applyStructuresResult(StructureScanResult result);
    void selectExecutable(int modelRow);
    void applyGhidraResult(GhidraAnalysisResult result);
    void selectGhidraFunction(int row);
    void selectGhidraSymbol(int row);
    void selectGhidraAnalysis(int index);
    void setGhidraState(const QString &state, const QString &error, const QString &logPath = {});

signals:
    void summaryChanged();
    void analysisStateChanged();
    void acpiChanged();
    void amlChanged();
    void securityInventoryChanged();
    void componentInventoryChanged();
    void findingsChanged();
    void stringsChanged();
    void entropyChanged();
    void signaturesChanged();
    void statsChanged();
    void dependencyGraphChanged();
    void structuresChanged();
    void executableSelectionChanged();
    void ghidraChanged();
    void ghidraFunctionSelectionChanged();
    void ghidraSymbolSelectionChanged();
    void hexViewChanged();
    void hexOverlaysChanged();
    void hexJumpRequested(qulonglong offset, qulonglong length);

private:
    void buildSummary();
    void buildDependencyGraph();
    void buildGhidraModels();

    FirmwareTreeModel *treeModel_ = nullptr;
    RecordListModel *acpiModel_ = nullptr;
    RecordListModel *executableModel_ = nullptr;
    RecordListModel *findingsModel_ = nullptr;
    RecordListModel *stringsModel_ = nullptr;
    RecordListModel *signaturesModel_ = nullptr;
    RecordListModel *statsModel_ = nullptr;
    RecordListModel *ghidraFunctionsModel_ = nullptr;
    RecordListModel *ghidraSymbolsModel_ = nullptr;
    RecordListModel *ghidraAnalysesModel_ = nullptr;
    RecordListModel *ghidraInstructionsModel_ = nullptr;
    SearchFilterProxy *ghidraFunctionsProxy_ = nullptr;
    SearchFilterProxy *ghidraSymbolsProxy_ = nullptr;
    RecordListModel *structuresModel_ = nullptr;
    SearchFilterProxy *findingsProxy_ = nullptr;
    SearchFilterProxy *stringsProxy_ = nullptr;
    SearchFilterProxy *executableProxy_ = nullptr;

    QVariantMap summary_;
    QVariantMap acpiSummary_;
    QVariantMap entropySummary_;
    QVariantList entropyPoints_;
    QVariantMap stringsSummary_;
    QVariantMap signaturesSummary_;
    QVariantMap statsSummary_;
    QVariantMap findingsSummary_;
    QVariantMap structuresSummary_;
    QVariantMap dependencyGraph_;
    QString selectedGraphGuid_;
    StructureScanResult structures_;
    QString structuresState_ = QStringLiteral("idle");
    QVariantMap executableDetail_;
    QString acpiState_ = QStringLiteral("idle");
    QString amlState_ = QStringLiteral("idle");
    QString amlError_;
    QVariantMap amlSummary_;
    QString executablesState_ = QStringLiteral("idle");
    QString findingsState_ = QStringLiteral("idle");
    QString stringsState_ = QStringLiteral("idle");
    QString entropyState_ = QStringLiteral("idle");
    QString signaturesState_ = QStringLiteral("idle");
    QString statsState_ = QStringLiteral("idle");
    QString analysisError_;
    QString stringsError_;
    QString entropyError_;
    QString ghidraState_ = QStringLiteral("idle");
    int selectedExecutableIndex_ = -1;
    int imageWarningCount_ = 0;
    uint32_t entropyWindow_ = 4096;
};

/// Main native application controller exposed to QML. Owns documents, background jobs, project store,
/// comparison state, Ghidra workflow and the local-only AI assistant.
/// One independent open project tab. Each session owns its own SQLite store, jobs for its
/// documents and lifecycle; switching tabs never closes other projects or their workers.
struct ProjectSession {
    int id = 0;
    std::unique_ptr<ProjectStore> store;
    QString statusText;
    int activeDocumentIndex = -1;
};

class AppController : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString appVersion READ appVersion CONSTANT)
    Q_PROPERTY(QVariantList images READ images NOTIFY imagesChanged)
    Q_PROPERTY(int imageCount READ imageCount NOTIFY imagesChanged)
    Q_PROPERTY(int activeImageIndex READ activeImageIndex WRITE setActiveImageIndex NOTIFY activeImageChanged)
    Q_PROPERTY(ImageDocument *activeDocument READ activeDocument NOTIFY activeImageChanged)
    Q_PROPERTY(QVariantMap theme READ theme NOTIFY themeChanged)
    Q_PROPERTY(QString themeMode READ themeMode WRITE setThemeMode NOTIFY themeModeChanged)
    Q_PROPERTY(QString language READ language WRITE setLanguage NOTIFY languageChanged)
    Q_PROPERTY(int bytesPerRow READ bytesPerRow WRITE setBytesPerRow NOTIFY bytesPerRowChanged)
    Q_PROPERTY(int grouping READ grouping WRITE setGrouping NOTIFY groupingChanged)
    Q_PROPERTY(QVariantList jobs READ jobs NOTIFY jobsChanged)
    Q_PROPERTY(QString jobFilterText READ jobFilterText WRITE setJobFilterText NOTIFY jobsChanged)
    Q_PROPERTY(QString jobFilterState READ jobFilterState WRITE setJobFilterState NOTIFY jobsChanged)
    Q_PROPERTY(QVariantList timelineEvents READ timelineEvents NOTIFY timelineChanged)
    Q_PROPERTY(QVariantList messages READ messages NOTIFY messagesChanged)
    Q_PROPERTY(QVariantMap inspector READ inspector NOTIFY inspectorChanged)
    Q_PROPERTY(QString currentPage READ currentPage WRITE setCurrentPage NOTIFY currentPageChanged)
    Q_PROPERTY(QString statusText READ statusText NOTIFY statusTextChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QVariantMap hexInspection READ hexInspection NOTIFY hexInspectionChanged)
    Q_PROPERTY(QVariantList hexSearchHits READ hexSearchHits NOTIFY hexSearchChanged)
    Q_PROPERTY(int hexSearchActive READ hexSearchActive NOTIFY hexSearchChanged)
    Q_PROPERTY(QString hexSearchStatus READ hexSearchStatus NOTIFY hexSearchChanged)
    Q_PROPERTY(QVariantMap relationshipGraph READ relationshipGraph NOTIFY relationshipGraphChanged)
    Q_PROPERTY(QVariantList relationshipList READ relationshipList NOTIFY relationshipGraphChanged)
    Q_PROPERTY(QVariantMap relationshipSelection READ relationshipSelection NOTIFY relationshipSelectionChanged)
    Q_PROPERTY(QVariantMap relationshipSummary READ relationshipSummary NOTIFY relationshipGraphChanged)
    Q_PROPERTY(QVariantMap amlInfo READ amlInfo NOTIFY amlChanged)
    Q_PROPERTY(QAbstractItemModel *amlObjectsModel READ amlObjectsModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *amlObjectsProxy READ amlObjectsProxy CONSTANT)
    Q_PROPERTY(QAbstractItemModel *amlReferencesModel READ amlReferencesModel CONSTANT)
    Q_PROPERTY(QString amlQuery READ amlQuery WRITE setAmlQuery NOTIFY amlChanged)
    Q_PROPERTY(QString acpiAslText READ acpiAslText NOTIFY acpiAslChanged)
    Q_PROPERTY(QVariantMap securityInventoryInfo READ securityInventoryInfo NOTIFY securityInventoryChanged)
    Q_PROPERTY(QAbstractItemModel *securityInventoryModel READ securityInventoryModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *securityInventoryProxy READ securityInventoryProxy CONSTANT)
    Q_PROPERTY(QString securityInventoryFilter READ securityInventoryFilter WRITE setSecurityInventoryFilter NOTIFY securityInventoryChanged)
    Q_PROPERTY(QVariantMap componentInventoryInfo READ componentInventoryInfo NOTIFY componentInventoryChanged)
    Q_PROPERTY(QAbstractItemModel *componentInventoryModel READ componentInventoryModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *componentInventoryProxy READ componentInventoryProxy CONSTANT)
    Q_PROPERTY(QString componentInventoryFilter READ componentInventoryFilter WRITE setComponentInventoryFilter NOTIFY componentInventoryChanged)
    Q_PROPERTY(QVariantMap embeddedInfo READ embeddedInfo NOTIFY embeddedChanged)
    Q_PROPERTY(QAbstractItemModel *embeddedNodeModel READ embeddedNodeModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *embeddedNodeProxy READ embeddedNodeProxy CONSTANT)
    Q_PROPERTY(QString embeddedNodeFilter READ embeddedNodeFilter WRITE setEmbeddedNodeFilter NOTIFY embeddedChanged)
    Q_PROPERTY(QAbstractItemModel *embeddedAnalysisModel READ embeddedAnalysisModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *embeddedAnalysisProxy READ embeddedAnalysisProxy CONSTANT)
    Q_PROPERTY(QString embeddedAnalysisFilter READ embeddedAnalysisFilter WRITE setEmbeddedAnalysisFilter NOTIFY embeddedChanged)
    Q_PROPERTY(QVariantMap embeddedComponentsInfo READ embeddedComponentsInfo NOTIFY embeddedChanged)
    Q_PROPERTY(QAbstractItemModel *embeddedComponentsModel READ embeddedComponentsModel CONSTANT)
    Q_PROPERTY(QVariantMap embeddedExtractionInfo READ embeddedExtractionInfo NOTIFY embeddedChanged)
    Q_PROPERTY(QVariantMap researchWorkspaceInfo READ researchWorkspaceInfo NOTIFY researchWorkspaceChanged)
    Q_PROPERTY(QAbstractItemModel *researchArtifactModel READ researchArtifactModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *researchRangeModel READ researchRangeModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *researchBootModel READ researchBootModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *researchDeviceTreeModel READ researchDeviceTreeModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *researchExecutableModel READ researchExecutableModel CONSTANT)
    Q_PROPERTY(QVariantMap cryptoInfo READ cryptoInfo NOTIFY cryptoChanged)
    Q_PROPERTY(QAbstractItemModel *cryptoModel READ cryptoModel CONSTANT)
    Q_PROPERTY(QVariantMap dependencyInfo READ dependencyInfo NOTIFY dependencyChanged)
    Q_PROPERTY(QAbstractItemModel *dependencyModel READ dependencyModel CONSTANT)
    Q_PROPERTY(QVariantMap investigationBundleInfo READ investigationBundleInfo NOTIFY bundleChanged)
    Q_PROPERTY(QString relationshipSearch READ relationshipSearch WRITE setRelationshipSearch NOTIFY relationshipFilterChanged)
    Q_PROPERTY(QString relationshipFilterKind READ relationshipFilterKind WRITE setRelationshipFilterKind NOTIFY relationshipFilterChanged)
    Q_PROPERTY(bool relationshipShowInferred READ relationshipShowInferred WRITE setRelationshipShowInferred NOTIFY relationshipFilterChanged)
    Q_PROPERTY(QString relationshipStatus READ relationshipStatus NOTIFY relationshipGraphChanged)

    // Comparison workspace.
    Q_PROPERTY(int compareAIndex READ compareAIndex WRITE setCompareAIndex NOTIFY compareSelectionChanged)
    Q_PROPERTY(int compareBIndex READ compareBIndex WRITE setCompareBIndex NOTIFY compareSelectionChanged)
    Q_PROPERTY(QAbstractItemModel *rawDiffModel READ rawDiffModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *structDiffProxy READ structDiffProxy CONSTANT)
    Q_PROPERTY(QVariantMap rawSummary READ rawSummary NOTIFY rawCompareChanged)
    Q_PROPERTY(QVariantMap structSummary READ structSummary NOTIFY structCompareChanged)
    Q_PROPERTY(QVariantMap compareDetail READ compareDetail NOTIFY compareDetailChanged)
    Q_PROPERTY(QString rawCompareState READ rawCompareState NOTIFY rawCompareChanged)
    Q_PROPERTY(QString structCompareState READ structCompareState NOTIFY structCompareChanged)
    Q_PROPERTY(QString rawCompareError READ rawCompareError NOTIFY rawCompareChanged)
    Q_PROPERTY(QString structCompareError READ structCompareError NOTIFY structCompareChanged)
    Q_PROPERTY(QAbstractItemModel *updateModel READ updateModel CONSTANT)
    Q_PROPERTY(QVariantMap updateSummary READ updateSummary NOTIFY structCompareChanged)
    Q_PROPERTY(QAbstractItemModel *semanticModel READ semanticModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *semanticProxy READ semanticProxy CONSTANT)
    Q_PROPERTY(QVariantMap semanticSummary READ semanticSummary NOTIFY structCompareChanged)
    Q_PROPERTY(QString semanticFilter READ semanticFilter WRITE setSemanticFilter NOTIFY semanticFilterChanged)

    // Disassembly workspace.
    Q_PROPERTY(QAbstractItemModel *disasmModel READ disasmModel CONSTANT)
    Q_PROPERTY(QVariantMap disasmSummary READ disasmSummary NOTIFY disasmChanged)
    Q_PROPERTY(QString disasmState READ disasmState NOTIFY disasmChanged)
    Q_PROPERTY(QString disasmError READ disasmError NOTIFY disasmChanged)

    // Ghidra comparison workspace.
    Q_PROPERTY(QAbstractItemModel *ghidraCompareModel READ ghidraCompareModel CONSTANT)
    Q_PROPERTY(SearchFilterProxy *ghidraCompareProxy READ ghidraCompareProxy CONSTANT)
    Q_PROPERTY(QVariantMap ghidraCompareSummary READ ghidraCompareSummary NOTIFY ghidraCompareChanged)
    Q_PROPERTY(QVariantMap ghidraCompareDetail READ ghidraCompareDetail NOTIFY ghidraCompareDetailChanged)
    Q_PROPERTY(QString ghidraCompareState READ ghidraCompareState NOTIFY ghidraCompareChanged)
    Q_PROPERTY(QString ghidraCompareError READ ghidraCompareError NOTIFY ghidraCompareChanged)

    // Local AI assistant.
    Q_PROPERTY(QAbstractItemModel *assistantModel READ assistantModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *assistantEvidenceModel READ assistantEvidenceModel CONSTANT)
    Q_PROPERTY(QVariantMap assistantContextInfo READ assistantContextInfo NOTIFY assistantChanged)
    Q_PROPERTY(QVariantMap assistantStatus READ assistantStatus NOTIFY assistantChanged)
    Q_PROPERTY(QString assistantDraft READ assistantDraft WRITE setAssistantDraft NOTIFY assistantDraftChanged)
    Q_PROPERTY(QString aiProvider READ aiProvider WRITE setAiProvider NOTIFY aiSettingsChanged)
    Q_PROPERTY(QString aiEndpoint READ aiEndpoint WRITE setAiEndpoint NOTIFY aiSettingsChanged)
    Q_PROPERTY(QString aiModel READ aiModel WRITE setAiModel NOTIFY aiSettingsChanged)
    Q_PROPERTY(int aiContextBudget READ aiContextBudget WRITE setAiContextBudget NOTIFY aiSettingsChanged)
    Q_PROPERTY(int aiMaxTokens READ aiMaxTokens WRITE setAiMaxTokens NOTIFY aiSettingsChanged)
    Q_PROPERTY(int sidebarWidth READ sidebarWidth WRITE setSidebarWidth NOTIFY layoutChanged)
    Q_PROPERTY(int inspectorWidth READ inspectorWidth WRITE setInspectorWidth NOTIFY layoutChanged)
    Q_PROPERTY(int dockHeight READ dockHeight WRITE setDockHeight NOTIFY layoutChanged)
    Q_PROPERTY(QStringList layoutPresets READ layoutPresets NOTIFY layoutChanged)
    Q_PROPERTY(QVariantMap reportPreview READ reportPreview NOTIFY reportPreviewChanged)
    Q_PROPERTY(QString reportPreviewState READ reportPreviewState NOTIFY reportPreviewChanged)
    Q_PROPERTY(int aiTimeoutMs READ aiTimeoutMs WRITE setAiTimeoutMs NOTIFY aiSettingsChanged)
    Q_PROPERTY(double aiTemperature READ aiTemperature WRITE setAiTemperature NOTIFY aiSettingsChanged)
    Q_PROPERTY(bool aiStreaming READ aiStreaming WRITE setAiStreaming NOTIFY aiSettingsChanged)
    Q_PROPERTY(bool aiSaveToProject READ aiSaveToProject WRITE setAiSaveToProject NOTIFY aiSettingsChanged)
    Q_PROPERTY(QVariantList aiModels READ aiModels NOTIFY aiModelsChanged)
    Q_PROPERTY(bool aiBusy READ aiBusy NOTIFY aiBusyChanged)

    // Ghidra installation settings.
    Q_PROPERTY(QString ghidraInstallDir READ ghidraInstallDir WRITE setGhidraInstallDir NOTIFY ghidraSettingsChanged)
    Q_PROPERTY(QVariantMap ghidraInstallation READ ghidraInstallation NOTIFY ghidraSettingsChanged)
    Q_PROPERTY(QVariantList managedTools READ managedTools NOTIFY managedToolsChanged)
    Q_PROPERTY(QVariantMap ghidraBatchInfo READ ghidraBatchInfo NOTIFY ghidraBatchChanged)
    Q_PROPERTY(QAbstractItemModel *ghidraBatchModel READ ghidraBatchModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *ghidraBatchHistoryModel READ ghidraBatchHistoryModel CONSTANT)
    Q_PROPERTY(QVariantList ghidraBatchProfiles READ ghidraBatchProfiles NOTIFY ghidraBatchChanged)
    Q_PROPERTY(QVariantList ghidraProjects READ ghidraProjects NOTIFY ghidraBatchChanged)
    Q_PROPERTY(QString ghidraBatchHistorySearch READ ghidraBatchHistorySearch WRITE setGhidraBatchHistorySearch NOTIFY ghidraBatchHistoryChanged)
    Q_PROPERTY(QVariantMap managedToolsSummary READ managedToolsSummary NOTIFY managedToolsChanged)

    // Project workspace.
    Q_PROPERTY(bool projectOpen READ projectOpen NOTIFY projectChanged)
    Q_PROPERTY(QString projectPath READ projectPath NOTIFY projectChanged)
    Q_PROPERTY(QString projectStatusText READ projectStatusText NOTIFY projectStatusChanged)
    Q_PROPERTY(QVariantMap projectInfo READ projectInfo NOTIFY projectChanged)
    Q_PROPERTY(QVariantList projectTabs READ projectTabs NOTIFY projectTabsChanged)
    Q_PROPERTY(int activeProjectTab READ activeProjectTab NOTIFY projectTabsChanged)
    Q_PROPERTY(QVariantMap crossProjectSearchInfo READ crossProjectSearchInfo NOTIFY crossProjectSearchChanged)
    Q_PROPERTY(QAbstractItemModel *crossProjectSearchModel READ crossProjectSearchModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *projectImagesModel READ projectImagesModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *projectBookmarksModel READ projectBookmarksModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *projectNotesModel READ projectNotesModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *projectGuidModel READ projectGuidModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *projectSearchesModel READ projectSearchesModel CONSTANT)
    Q_PROPERTY(QAbstractItemModel *exportHistoryModel READ exportHistoryModel CONSTANT)
    // Unified project knowledge / evidence navigation.
    Q_PROPERTY(QAbstractItemModel *knowledgeModel READ knowledgeModel CONSTANT)
    Q_PROPERTY(QString knowledgeQuery READ knowledgeQuery WRITE setKnowledgeQuery NOTIFY knowledgeChanged)
    Q_PROPERTY(QString knowledgeKind READ knowledgeKind WRITE setKnowledgeKind NOTIFY knowledgeChanged)
    Q_PROPERTY(QVariantList knowledgeHistory READ knowledgeHistory NOTIFY knowledgeChanged)
    Q_PROPERTY(QString knowledgeStatus READ knowledgeStatus NOTIFY knowledgeChanged)
    Q_PROPERTY(QVariantMap knowledgeSummary READ knowledgeSummary NOTIFY knowledgeChanged)

    // Research corpus, comparison, lineage, graph and dossier workspace.
    Q_PROPERTY(QString researchCorpusDir READ researchCorpusDir NOTIFY researchChanged)
    Q_PROPERTY(QVariantMap researchInfo READ researchInfo NOTIFY researchChanged)
    Q_PROPERTY(QVariantList researchFirmwares READ researchFirmwares NOTIFY researchChanged)
    Q_PROPERTY(QVariantList researchQueryRows READ researchQueryRows NOTIFY researchQueryChanged)
    Q_PROPERTY(QVariantMap researchQueryMeta READ researchQueryMeta NOTIFY researchQueryChanged)
    Q_PROPERTY(QVariantMap researchSimilarityInfo READ researchSimilarityInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchSimilarityRows READ researchSimilarityRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchLineageInfo READ researchLineageInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchLineageRows READ researchLineageRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchTimelineRows READ researchTimelineRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchFsDiffInfo READ researchFsDiffInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchFsDiffRows READ researchFsDiffRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchSbomDiffInfo READ researchSbomDiffInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchSbomDiffRows READ researchSbomDiffRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchProvenanceInfo READ researchProvenanceInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchProvenanceRows READ researchProvenanceRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchAdvancedInfo READ researchAdvancedInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QString researchAdvancedJson READ researchAdvancedJson NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchGraphInfo READ researchGraphInfo NOTIFY researchGraphChanged)
    Q_PROPERTY(QVariantMap researchGraphView READ researchGraphView NOTIFY researchGraphChanged)
    Q_PROPERTY(QVariantList researchGraphNodes READ researchGraphNodes NOTIFY researchGraphChanged)
    Q_PROPERTY(QString researchGraphFocus READ researchGraphFocus NOTIFY researchGraphChanged)
    Q_PROPERTY(QString researchGraphSelected READ researchGraphSelected NOTIFY researchGraphSelectionChanged)
    Q_PROPERTY(QVariantMap researchGraphSelection READ researchGraphSelection NOTIFY researchGraphSelectionChanged)
    Q_PROPERTY(QVariantMap researchDossierInfo READ researchDossierInfo NOTIFY researchDossierChanged)
    Q_PROPERTY(QVariantList researchDossierFirmwares READ researchDossierFirmwares NOTIFY researchDossierChanged)
    Q_PROPERTY(QVariantList researchDossierNotes READ researchDossierNotes NOTIFY researchDossierChanged)
    Q_PROPERTY(QVariantList researchDossierFindings READ researchDossierFindings NOTIFY researchDossierChanged)
    Q_PROPERTY(QVariantList researchDossierQuestions READ researchDossierQuestions NOTIFY researchDossierChanged)
    Q_PROPERTY(QVariantMap researchDossierInspection READ researchDossierInspection NOTIFY researchDossierChanged)
    Q_PROPERTY(QVariantMap researchBinaryInfo READ researchBinaryInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchBinaryRows READ researchBinaryRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchFunctionCompareInfo READ researchFunctionCompareInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchFunctionRows READ researchFunctionRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchDependencyInfo READ researchDependencyInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantList researchDependencyRows READ researchDependencyRows NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchDependencyImpactInfo READ researchDependencyImpactInfo NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QVariantMap researchDependencyGraph READ researchDependencyGraph NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QString researchFunctionCompareOldPath READ researchFunctionCompareOldPath NOTIFY researchAnalysisChanged)
    Q_PROPERTY(QString researchFunctionCompareNewPath READ researchFunctionCompareNewPath NOTIFY researchAnalysisChanged)
    Q_PROPERTY(int researchBinaryTab READ researchBinaryTab WRITE setResearchBinaryTab NOTIFY researchAnalysisChanged)

    // 1.3.0 Development Studio state.
    QVariantMap devArchCatalog_;
    QVariantList devArchitectures_;
    QVariantList devVirtualPlatforms_;
    QVariantMap devEdk2Readiness_;
    QVariantList devBuildMatrices_;
    QVariantList devValidationMatrices_;
    QVariantMap devSelectedBuildMatrix_;
    QVariantMap devSelectedValidationMatrix_;
    QVariantMap devMatrixComparison_;
    QString intelWorkspace_;
    QVariantMap intelInfo_;
    QVariantList intelAnalyses_;
    QVariantList intelComparisons_;
    QVariantMap intelSelected_;
    QVariantMap intelComparison_;
    QVariantMap intelPreview_;
    QVariantMap intelGhidraInfo_;
    QVariantList intelGhidraRuns_;
    QVariantList intelInvestigations_;
    QVariantMap intelInvestigation_;
    QVariantList intelAnnotations_;
    QVariantMap intelTimeline_;
    QVariantMap intelGraph_;
    QVariantMap intelGraphSelection_;
    QVariantMap intelForensicsReport_;
    FirmwareAnalysisResult intelSelectedResult_;
    bool intelHasSelected_ = false;
    int intelGeneration_ = 0;
    int intelPreviewGeneration_ = 0;
    QString devWorkspace_;
    QVariantMap devInfo_;
    QVariantList devTemplates_;
    QVariantMap devPreview_;
    QVariantMap devInspection_;
    QVariantMap devToolInspection_;
    QVariantList devToolchains_;
    QVariantList devBuildProfiles_;
    QVariantList devBuilds_;
    QVariantMap devSelectedBuild_;
    QVariantMap devSelectedArtifact_;
    QVariantMap devArtifactInspection_;
    QVariantList devValidations_;
    QVariantList devValidationProfiles_;
    QVariantMap devValidationResult_;
    QVariantMap devComparison_;
    QString devSourcePath_;
    QString devSourceText_;
    QString devSourceSha256_;
    QString devSourceError_;
    QString devSourceLanguage_;
    bool devSourceReadOnly_ = true;
    bool devSourceModified_ = false;
    QVariantList devSearchHits_;
    QVariantMap devSearchInfo_;
    // Virtual UEFI laboratory workspace state.
    // 1.3.0 Development Studio workspace state.
    Q_PROPERTY(QVariantMap devArchCatalog READ devArchCatalog NOTIFY devArchitectureChanged)
    Q_PROPERTY(QVariantList devArchitectures READ devArchitectures NOTIFY devArchitectureChanged)
    Q_PROPERTY(QVariantList devVirtualPlatforms READ devVirtualPlatforms NOTIFY devArchitectureChanged)
    Q_PROPERTY(QVariantMap devEdk2Readiness READ devEdk2Readiness NOTIFY devArchitectureChanged)
    Q_PROPERTY(QVariantList devBuildMatrices READ devBuildMatrices NOTIFY devMatrixChanged)
    Q_PROPERTY(QVariantList devValidationMatrices READ devValidationMatrices NOTIFY devMatrixChanged)
    Q_PROPERTY(QVariantMap devSelectedBuildMatrix READ devSelectedBuildMatrix NOTIFY devMatrixChanged)
    Q_PROPERTY(QVariantMap devSelectedValidationMatrix READ devSelectedValidationMatrix NOTIFY devMatrixChanged)
    Q_PROPERTY(QVariantMap devMatrixComparison READ devMatrixComparison NOTIFY devMatrixChanged)
    Q_PROPERTY(QString intelWorkspace READ intelWorkspace WRITE setIntelWorkspace NOTIFY intelChanged)
    Q_PROPERTY(QVariantMap intelInfo READ intelInfo NOTIFY intelChanged)
    Q_PROPERTY(QVariantList intelAnalyses READ intelAnalyses NOTIFY intelHistoryChanged)
    Q_PROPERTY(QVariantList intelComparisons READ intelComparisons NOTIFY intelHistoryChanged)
    Q_PROPERTY(QVariantMap intelSelected READ intelSelected NOTIFY intelSelectedChanged)
    Q_PROPERTY(QVariantMap intelComparison READ intelComparison NOTIFY intelComparisonChanged)
    Q_PROPERTY(QVariantMap intelPreview READ intelPreview NOTIFY intelPreviewChanged)
    Q_PROPERTY(QVariantMap intelGhidraInfo READ intelGhidraInfo NOTIFY intelGhidraChanged)
    Q_PROPERTY(QVariantList intelGhidraRuns READ intelGhidraRuns NOTIFY intelGhidraChanged)
    Q_PROPERTY(QVariantList intelInvestigations READ intelInvestigations NOTIFY intelForensicsChanged)
    Q_PROPERTY(QVariantMap intelInvestigation READ intelInvestigation NOTIFY intelForensicsChanged)
    Q_PROPERTY(QVariantList intelAnnotations READ intelAnnotations NOTIFY intelForensicsChanged)
    Q_PROPERTY(QVariantMap intelTimeline READ intelTimeline NOTIFY intelForensicsChanged)
    Q_PROPERTY(QVariantMap intelGraph READ intelGraph NOTIFY intelGraphChanged)
    Q_PROPERTY(QVariantMap intelGraphSelection READ intelGraphSelection NOTIFY intelGraphChanged)
    Q_PROPERTY(QVariantMap intelForensicsReport READ intelForensicsReport NOTIFY intelForensicsChanged)
    Q_PROPERTY(QVariantMap devInfo READ devInfo NOTIFY devChanged)
    Q_PROPERTY(QString devWorkspace READ devWorkspace NOTIFY devChanged)
    Q_PROPERTY(QVariantList devTemplates READ devTemplates NOTIFY devTemplatesChanged)
    Q_PROPERTY(QVariantMap devPreview READ devPreview NOTIFY devChanged)
    Q_PROPERTY(QVariantMap devInspection READ devInspection NOTIFY devChanged)
    Q_PROPERTY(QVariantMap devToolInspection READ devToolInspection NOTIFY devChanged)
    Q_PROPERTY(QVariantList devToolchains READ devToolchains NOTIFY devChanged)
    Q_PROPERTY(QVariantList devBuildProfiles READ devBuildProfiles NOTIFY devChanged)
    Q_PROPERTY(QVariantList devBuilds READ devBuilds NOTIFY devChanged)
    Q_PROPERTY(QVariantMap devSelectedBuild READ devSelectedBuild NOTIFY devSelectionChanged)
    Q_PROPERTY(QVariantMap devSelectedArtifact READ devSelectedArtifact NOTIFY devSelectionChanged)
    Q_PROPERTY(QVariantMap devArtifactInspection READ devArtifactInspection NOTIFY devSelectionChanged)
    Q_PROPERTY(QVariantList devValidations READ devValidations NOTIFY devChanged)
    Q_PROPERTY(QVariantList devValidationProfiles READ devValidationProfiles NOTIFY devChanged)
    Q_PROPERTY(QVariantMap devValidationResult READ devValidationResult NOTIFY devSelectionChanged)
    Q_PROPERTY(QVariantMap devComparison READ devComparison NOTIFY devChanged)
    Q_PROPERTY(QString devSourcePath READ devSourcePath NOTIFY devSourceChanged)
    Q_PROPERTY(QString devSourceText READ devSourceText NOTIFY devSourceChanged)
    Q_PROPERTY(QString devSourceSha256 READ devSourceSha256 NOTIFY devSourceChanged)
    Q_PROPERTY(QString devSourceError READ devSourceError NOTIFY devSourceChanged)
    Q_PROPERTY(QString devSourceLanguage READ devSourceLanguage NOTIFY devSourceChanged)
    Q_PROPERTY(bool devSourceReadOnly READ devSourceReadOnly NOTIFY devSourceChanged)
    Q_PROPERTY(QVariantList devSearchHits READ devSearchHits NOTIFY devSearchChanged)
    Q_PROPERTY(QVariantMap devSearchInfo READ devSearchInfo NOTIFY devSearchChanged)

    Q_PROPERTY(QVariantMap labInfo READ labInfo NOTIFY labChanged)
    Q_PROPERTY(QString labWorkspace READ labWorkspace NOTIFY labChanged)
    Q_PROPERTY(QVariantMap labToolsInfo READ labToolsInfo NOTIFY labToolsChanged)
    Q_PROPERTY(QVariantList labOvmfEntries READ labOvmfEntries NOTIFY labToolsChanged)
    Q_PROPERTY(QVariantList labSources READ labSources NOTIFY labToolsChanged)
    Q_PROPERTY(QVariantMap labBuildInfo READ labBuildInfo NOTIFY labBuildChanged)
    Q_PROPERTY(QVariantList labBuildArtifacts READ labBuildArtifacts NOTIFY labBuildChanged)
    Q_PROPERTY(QString labBuildLog READ labBuildLog NOTIFY labBuildChanged)
    Q_PROPERTY(QVariantMap labProfileInfo READ labProfileInfo NOTIFY labProfileChanged)
    Q_PROPERTY(QVariantMap labExperimentInfo READ labExperimentInfo NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantList labConsoleLines READ labConsoleLines NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantList labTimelineEvents READ labTimelineEvents NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantList labAcpiRows READ labAcpiRows NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantList labSmbiosRows READ labSmbiosRows NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantList labMemoryRows READ labMemoryRows NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantList labNvramRows READ labNvramRows NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantList labQmpEvents READ labQmpEvents NOTIFY labExperimentChanged)
    Q_PROPERTY(QVariantMap labComparisonInfo READ labComparisonInfo NOTIFY labComparisonChanged)
    Q_PROPERTY(QVariantMap labCorrelationInfo READ labCorrelationInfo NOTIFY labComparisonChanged)
    Q_PROPERTY(QVariantMap labDossierInfo READ labDossierInfo NOTIFY labDossierChanged)
    Q_PROPERTY(QVariantMap investigationInfo READ investigationInfo NOTIFY investigationChanged)
    Q_PROPERTY(QVariantList investigationCases READ investigationCases NOTIFY investigationChanged)
    Q_PROPERTY(QVariantMap investigationCaseInfo READ investigationCaseInfo NOTIFY investigationChanged)
    Q_PROPERTY(QVariantList investigationObservations READ investigationObservations NOTIFY investigationChanged)
    Q_PROPERTY(QVariantMap investigationComparisonInfo READ investigationComparisonInfo NOTIFY investigationChanged)
    Q_PROPERTY(QVariantMap investigationImpactInfo READ investigationImpactInfo NOTIFY investigationChanged)
    Q_PROPERTY(QVariantMap investigationVerificationInfo READ investigationVerificationInfo NOTIFY investigationChanged)
    Q_PROPERTY(QVariantMap investigationReportInfo READ investigationReportInfo NOTIFY investigationChanged)
    Q_PROPERTY(QVariantMap labCampaignInfo READ labCampaignInfo NOTIFY labCampaignChanged)
    Q_PROPERTY(QVariantList labCampaigns READ labCampaigns NOTIFY labCampaignChanged)
    Q_PROPERTY(QVariantList labCampaignItems READ labCampaignItems NOTIFY labCampaignChanged)
    Q_PROPERTY(QVariantMap labCampaignRegression READ labCampaignRegression NOTIFY labCampaignChanged)
    // 1.0 workspace tools, global search, templates and first-run onboarding.
    Q_PROPERTY(QVariantMap workspaceInfo READ workspaceInfo NOTIFY workspaceChanged)
    Q_PROPERTY(QVariantList globalSearchResults READ globalSearchResults NOTIFY globalSearchChanged)
    Q_PROPERTY(QVariantMap globalSearchInfo READ globalSearchInfo NOTIFY globalSearchChanged)
    Q_PROPERTY(QString globalSearchQuery READ globalSearchQuery NOTIFY globalSearchChanged)
    Q_PROPERTY(QString globalSearchScope READ globalSearchScope NOTIFY globalSearchChanged)
    Q_PROPERTY(QVariantList investigationTemplates READ investigationTemplates NOTIFY investigationChanged)
    Q_PROPERTY(QVariantMap onboardingInfo READ onboardingInfo NOTIFY onboardingChanged)
    Q_PROPERTY(bool onboardingRequired READ onboardingRequired NOTIFY onboardingChanged)
    Q_PROPERTY(QVariantMap lastWorkspaceInfo READ lastWorkspaceInfo NOTIFY onboardingChanged)
    Q_PROPERTY(bool canNavigateBack READ canNavigateBack NOTIFY navigationHistoryChanged)
    Q_PROPERTY(bool canNavigateForward READ canNavigateForward NOTIFY navigationHistoryChanged)

public:
    explicit AppController(QObject *parent = nullptr);
    ~AppController() override;

    QString appVersion() const;
    QVariantList images() const;
    int imageCount() const { return static_cast<int>(documents_.size()); }
    int activeImageIndex() const { return activeIndex_; }
    void setActiveImageIndex(int index);
    ImageDocument *activeDocument() const;
    QVariantMap theme() const { return theme_; }
    QString themeMode() const { return themeMode_; }
    void setThemeMode(const QString &mode);
    QString language() const { return language_; }
    void setLanguage(const QString &language);
    int bytesPerRow() const { return bytesPerRow_; }
    void setBytesPerRow(int value);
    int grouping() const { return grouping_; }
    void setGrouping(int value);
    QVariantList jobs() const;
    QString jobFilterText() const { return jobFilterText_; }
    void setJobFilterText(const QString &text);
    QString jobFilterState() const { return jobFilterState_; }
    void setJobFilterState(const QString &state);
    QVariantList timelineEvents() const { return timeline_; }
    QVariantList messages() const { return messages_; }
    QVariantMap inspector() const { return inspector_; }
    QString currentPage() const { return currentPage_; }
    void setCurrentPage(const QString &page);
    QVariantMap relationshipGraph() const { return relationshipGraph_; }
    QVariantList relationshipList() const { return relationshipList_; }
    QVariantMap relationshipSelection() const { return relationshipSelection_; }
    QVariantMap relationshipSummary() const { return relationshipSummary_; }
    QString relationshipSearch() const { return relationshipSearch_; }
    void setRelationshipSearch(const QString &text);
    QString relationshipFilterKind() const { return relationshipFilterKind_; }
    void setRelationshipFilterKind(const QString &kind);
    bool relationshipShowInferred() const { return relationshipShowInferred_; }
    void setRelationshipShowInferred(bool value);
    QString relationshipStatus() const { return relationshipStatus_; }
    QVariantMap amlInfo() const { return amlInfo_; }
    QAbstractItemModel *amlObjectsModel() const { return amlObjectsModel_; }
    SearchFilterProxy *amlObjectsProxy() const { return amlObjectsProxy_; }
    QAbstractItemModel *amlReferencesModel() const { return amlReferencesModel_; }
    QString amlQuery() const { return amlQuery_; }
    void setAmlQuery(const QString &text);
    QString acpiAslText() const { return acpiAslText_; }
    QVariantMap securityInventoryInfo() const { return securityInventoryInfo_; }
    QAbstractItemModel *securityInventoryModel() const { return securityInventoryModel_; }
    SearchFilterProxy *securityInventoryProxy() const { return securityInventoryProxy_; }
    QString securityInventoryFilter() const { return securityInventoryFilter_; }
    void setSecurityInventoryFilter(const QString &text);
    QVariantMap componentInventoryInfo() const { return componentInventoryInfo_; }
    QAbstractItemModel *componentInventoryModel() const { return componentInventoryModel_; }
    SearchFilterProxy *componentInventoryProxy() const { return componentInventoryProxy_; }
    QString componentInventoryFilter() const { return componentInventoryFilter_; }
    void setComponentInventoryFilter(const QString &text);
    QVariantMap embeddedInfo() const { return embeddedInfo_; }
    QAbstractItemModel *embeddedNodeModel() const { return embeddedNodeModel_; }
    SearchFilterProxy *embeddedNodeProxy() const { return embeddedNodeProxy_; }
    QString embeddedNodeFilter() const { return embeddedNodeFilter_; }
    void setEmbeddedNodeFilter(const QString &text);
    QAbstractItemModel *embeddedAnalysisModel() const { return embeddedAnalysisModel_; }
    SearchFilterProxy *embeddedAnalysisProxy() const { return embeddedAnalysisProxy_; }
    QString embeddedAnalysisFilter() const { return embeddedAnalysisFilter_; }
    void setEmbeddedAnalysisFilter(const QString &text);
    QVariantMap embeddedComponentsInfo() const { return embeddedComponentsInfo_; }
    QAbstractItemModel *embeddedComponentsModel() const { return embeddedComponentsModel_; }
    QVariantMap embeddedExtractionInfo() const { return embeddedExtractionInfo_; }
    QVariantMap researchWorkspaceInfo() const { return researchWorkspaceInfo_; }
    QAbstractItemModel *researchArtifactModel() const { return researchArtifactModel_; }
    QAbstractItemModel *researchRangeModel() const { return researchRangeModel_; }
    QAbstractItemModel *researchBootModel() const { return researchBootModel_; }
    QAbstractItemModel *researchDeviceTreeModel() const { return researchDeviceTreeModel_; }
    QAbstractItemModel *researchExecutableModel() const { return researchExecutableModel_; }
    QVariantMap cryptoInfo() const { return cryptoInfo_; }
    QAbstractItemModel *cryptoModel() const { return cryptoModel_; }
    QVariantMap dependencyInfo() const { return dependencyInfo_; }
    QAbstractItemModel *dependencyModel() const { return dependencyModel_; }
    QVariantMap investigationBundleInfo() const { return investigationBundleInfo_; }
    QString statusText() const { return statusText_; }
    bool busy() const { return busyJobs_ > 0; }
    QVariantMap hexInspection() const { return hexInspection_; }
    QVariantList hexSearchHits() const;
    int hexSearchActive() const { return hexSearchActive_; }
    QString hexSearchStatus() const { return hexSearchStatus_; }

    int compareAIndex() const { return compareAIndex_; }
    int compareBIndex() const { return compareBIndex_; }
    void setCompareAIndex(int index);
    void setCompareBIndex(int index);
    QAbstractItemModel *rawDiffModel() const { return rawDiffModel_; }
    SearchFilterProxy *structDiffProxy() const { return structDiffProxy_; }
    QVariantMap rawSummary() const { return rawSummary_; }
    QVariantMap structSummary() const { return structSummary_; }
    QVariantMap compareDetail() const { return compareDetail_; }
    QString rawCompareState() const { return rawCompareState_; }
    QString structCompareState() const { return structCompareState_; }
    QString rawCompareError() const { return rawCompareError_; }
    QString structCompareError() const { return structCompareError_; }
    QAbstractItemModel *semanticModel() const { return semanticModel_; }
    SearchFilterProxy *semanticProxy() const { return semanticProxy_; }
    QVariantMap semanticSummary() const { return semanticSummary_; }
    QAbstractItemModel *updateModel() const { return updateModel_; }
    QVariantMap updateSummary() const { return updateSummaryInfo_; }
    QString semanticFilter() const { return semanticFilter_; }
    void setSemanticFilter(const QString &text);

    QAbstractItemModel *disasmModel() const { return disasmModel_; }
    QVariantMap disasmSummary() const { return disasmSummary_; }
    QString disasmState() const { return disasmState_; }
    QString disasmError() const { return disasmError_; }

    QAbstractItemModel *ghidraCompareModel() const { return ghidraCompareModel_; }
    SearchFilterProxy *ghidraCompareProxy() const { return ghidraCompareProxy_; }
    QVariantMap ghidraCompareSummary() const { return ghidraCompareSummary_; }
    QVariantMap ghidraCompareDetail() const { return ghidraCompareDetail_; }
    QString ghidraCompareState() const { return ghidraCompareState_; }
    QString ghidraCompareError() const { return ghidraCompareError_; }

    QAbstractItemModel *assistantModel() const { return assistantModel_; }
    QAbstractItemModel *assistantEvidenceModel() const { return assistantEvidenceModel_; }
    QVariantMap assistantContextInfo() const { return assistantContextInfo_; }
    QVariantMap assistantStatus() const { return assistantStatus_; }
    QString assistantDraft() const { return assistantDraft_; }
    void setAssistantDraft(const QString &text);
    QString aiProvider() const { return aiProvider_; }
    void setAiProvider(const QString &provider);
    QString aiEndpoint() const { return aiEndpoint_; }
    void setAiEndpoint(const QString &endpoint);
    QString aiModel() const { return aiModelName_; }
    void setAiModel(const QString &model);
    int aiContextBudget() const { return aiContextBudget_; }
    void setAiContextBudget(int value);
    int aiMaxTokens() const { return aiMaxTokens_; }
    void setAiMaxTokens(int value);
    int sidebarWidth() const { return sidebarWidth_; }
    void setSidebarWidth(int value);
    int inspectorWidth() const { return inspectorWidth_; }
    void setInspectorWidth(int value);
    int dockHeight() const { return dockHeight_; }
    void setDockHeight(int value);
    QStringList layoutPresets() const;
    QVariantMap reportPreview() const { return reportPreview_; }
    QString reportPreviewState() const { return reportPreviewState_; }
    int aiTimeoutMs() const { return aiTimeoutMs_; }
    void setAiTimeoutMs(int value);
    double aiTemperature() const { return aiTemperature_; }
    void setAiTemperature(double value);
    bool aiStreaming() const { return aiStreaming_; }
    void setAiStreaming(bool value);
    bool aiSaveToProject() const { return aiSaveToProject_; }
    void setAiSaveToProject(bool value);
    QVariantList aiModels() const { return aiModels_; }
    bool aiBusy() const { return aiBusy_; }

    QString ghidraInstallDir() const { return ghidraInstallDir_; }
    void setGhidraInstallDir(const QString &dir);
    QVariantMap ghidraInstallation() const { return ghidraInstallation_; }
    QVariantList managedTools() const { return managedTools_; }
    QVariantMap managedToolsSummary() const { return managedToolsSummary_; }
    QVariantMap ghidraBatchInfo() const { return ghidraBatchInfo_; }
    QAbstractItemModel *ghidraBatchModel() const { return ghidraBatchModel_; }
    QAbstractItemModel *ghidraBatchHistoryModel() const { return ghidraBatchHistoryModel_; }
    QVariantList ghidraBatchProfiles() const { return ghidraBatchProfiles_; }
    QVariantList ghidraProjects() const { return ghidraProjects_; }
    QString ghidraBatchHistorySearch() const { return ghidraBatchHistorySearch_; }
    void setGhidraBatchHistorySearch(const QString &text);

    bool projectOpen() const;
    QString projectPath() const;
    QVariantList projectTabs() const { return projectTabs_; }
    int activeProjectTab() const { return activeProjectSession_; }
    QVariantMap crossProjectSearchInfo() const { return crossProjectSearchInfo_; }
    QAbstractItemModel *crossProjectSearchModel() const { return crossProjectSearchModel_; }
    QString projectStatusText() const { return projectStatusText_; }
    QVariantMap projectInfo() const { return projectInfo_; }
    QAbstractItemModel *projectImagesModel() const { return projectImagesModel_; }
    QAbstractItemModel *projectBookmarksModel() const { return projectBookmarksModel_; }
    QAbstractItemModel *projectNotesModel() const { return projectNotesModel_; }
    QAbstractItemModel *projectGuidModel() const { return projectGuidModel_; }
    QAbstractItemModel *projectSearchesModel() const { return projectSearchesModel_; }
    QAbstractItemModel *exportHistoryModel() const { return exportHistoryModel_; }
    QAbstractItemModel *knowledgeModel() const { return knowledgeModel_; }
    QString knowledgeQuery() const { return knowledgeQuery_; }
    void setKnowledgeQuery(const QString &text);
    QString knowledgeKind() const { return knowledgeKind_; }
    void setKnowledgeKind(const QString &kind);
    QVariantList knowledgeHistory() const { return knowledgeHistory_; }
    QString knowledgeStatus() const { return knowledgeStatus_; }
    QVariantMap knowledgeSummary() const { return knowledgeSummary_; }

    QString researchCorpusDir() const { return researchCorpusDir_; }
    QVariantMap researchInfo() const { return researchInfo_; }
    QVariantList researchFirmwares() const { return researchFirmwares_; }
    QVariantList researchQueryRows() const { return researchQueryRows_; }
    QVariantMap researchQueryMeta() const { return researchQueryMeta_; }
    QVariantMap researchSimilarityInfo() const { return researchSimilarityInfo_; }
    QVariantList researchSimilarityRows() const { return researchSimilarityRows_; }
    QVariantMap researchLineageInfo() const { return researchLineageInfo_; }
    QVariantList researchLineageRows() const { return researchLineageRows_; }
    QVariantList researchTimelineRows() const { return researchTimelineRows_; }
    QVariantMap researchFsDiffInfo() const { return researchFsDiffInfo_; }
    QVariantList researchFsDiffRows() const { return researchFsDiffRows_; }
    QVariantMap researchSbomDiffInfo() const { return researchSbomDiffInfo_; }
    QVariantList researchSbomDiffRows() const { return researchSbomDiffRows_; }
    QVariantMap researchProvenanceInfo() const { return researchProvenanceInfo_; }
    QVariantList researchProvenanceRows() const { return researchProvenanceRows_; }
    QVariantMap researchAdvancedInfo() const { return researchAdvancedInfo_; }
    QString researchAdvancedJson() const { return researchAdvancedJson_; }
    QVariantMap researchGraphInfo() const { return researchGraphInfo_; }
    QVariantMap researchGraphView() const { return researchGraphView_; }
    QVariantList researchGraphNodes() const { return researchGraphNodes_; }
    QString researchGraphFocus() const { return researchGraphFocus_; }
    QString researchGraphSelected() const { return researchGraphSelected_; }
    QVariantMap researchGraphSelection() const { return researchGraphSelection_; }
    QVariantMap researchDossierInfo() const { return researchDossierInfo_; }
    QVariantList researchDossierFirmwares() const { return researchDossierFirmwares_; }
    QVariantList researchDossierNotes() const { return researchDossierNotes_; }
    QVariantList researchDossierFindings() const { return researchDossierFindings_; }
    QVariantList researchDossierQuestions() const { return researchDossierQuestions_; }
    QVariantMap researchDossierInspection() const { return researchDossierInspection_; }
    QVariantMap researchBinaryInfo() const { return researchBinaryInfo_; }
    QVariantList researchBinaryRows() const { return researchBinaryRows_; }
    QVariantMap researchFunctionCompareInfo() const { return researchFunctionCompareInfo_; }
    QVariantList researchFunctionRows() const { return researchFunctionRows_; }
    QVariantMap researchDependencyInfo() const { return researchDependencyInfo_; }
    QVariantList researchDependencyRows() const { return researchDependencyRows_; }
    QVariantMap researchDependencyImpactInfo() const { return researchDependencyImpactInfo_; }
    QVariantMap researchDependencyGraph() const { return researchDependencyGraph_; }
    QString researchFunctionCompareOldPath() const { return researchFunctionOldPath_; }
    QString researchFunctionCompareNewPath() const { return researchFunctionNewPath_; }
    int researchBinaryTab() const { return researchBinaryTab_; }
    void setResearchBinaryTab(int tab);

    QVariantMap devArchCatalog() const { return devArchCatalog_; }
    QVariantList devArchitectures() const { return devArchitectures_; }
    QVariantList devArchitectureCapabilities() const { return devArchitectures_; }
    QVariantList devVirtualPlatforms() const { return devVirtualPlatforms_; }
    QVariantMap devEdk2Readiness() const { return devEdk2Readiness_; }
    QVariantList devBuildMatrices() const { return devBuildMatrices_; }
    QVariantList devValidationMatrices() const { return devValidationMatrices_; }
    QVariantMap devSelectedBuildMatrix() const { return devSelectedBuildMatrix_; }
    QVariantMap devSelectedValidationMatrix() const { return devSelectedValidationMatrix_; }
    QVariantMap devMatrixComparison() const { return devMatrixComparison_; }
    QString intelWorkspace() const { return intelWorkspace_; }
    QVariantMap intelInfo() const { return intelInfo_; }
    QVariantList intelAnalyses() const { return intelAnalyses_; }
    QVariantList intelComparisons() const { return intelComparisons_; }
    QVariantMap intelSelected() const { return intelSelected_; }
    QVariantMap intelComparison() const { return intelComparison_; }
    QVariantMap intelPreview() const { return intelPreview_; }
    QVariantMap intelGhidraInfo() const { return intelGhidraInfo_; }
    QVariantList intelGhidraRuns() const { return intelGhidraRuns_; }
    QVariantList intelInvestigations() const { return intelInvestigations_; }
    QVariantMap intelInvestigation() const { return intelInvestigation_; }
    QVariantList intelAnnotations() const { return intelAnnotations_; }
    QVariantMap intelTimeline() const { return intelTimeline_; }
    QVariantMap intelGraph() const { return intelGraph_; }
    QVariantMap intelGraphSelection() const { return intelGraphSelection_; }
    QVariantMap intelForensicsReport() const { return intelForensicsReport_; }
    void setIntelWorkspace(const QString &dir);
    Q_INVOKABLE void intelRefreshHistory();
    Q_INVOKABLE void intelAnalyze(const QString &path);
    Q_INVOKABLE void intelChooseFirmware();
    Q_INVOKABLE void intelCancel();
    Q_INVOKABLE void intelSelectAnalysis(const QString &keyOrSha);
    Q_INVOKABLE void intelCompare(const QString &baseline, const QString &target);
    Q_INVOKABLE void intelPreviewNode(int nodeIndex);
    Q_INVOKABLE void intelExportReport(const QString &format, const QString &path, bool overwrite);
    Q_INVOKABLE void intelExportSbom(const QString &format, const QString &path, bool overwrite);
    Q_INVOKABLE QVariantList intelFilterFindings(const QString &severity, const QString &confidence,
                                                 const QString &category, const QString &query) const;
    Q_INVOKABLE void intelRefreshForensics();
    Q_INVOKABLE void intelCreateInvestigation(const QString &title, const QString &description);
    Q_INVOKABLE void intelSelectInvestigation(const QString &id);
    Q_INVOKABLE void intelLinkSelectedEvidence();
    Q_INVOKABLE void intelUnlinkEvidence(const QString &cacheKey);
    Q_INVOKABLE void intelAddAnnotation(const QString &text, const QString &classification, const QString &targetType,
                                        const QString &targetId, const QString &targetPath, const QString &tagsCsv,
                                        const QString &eventTime);
    Q_INVOKABLE void intelRemoveAnnotation(const QString &id);
    Q_INVOKABLE void intelCheckGhidraEnvironment();
    Q_INVOKABLE void intelRunGhidra(const QString &moduleSelector);
    Q_INVOKABLE void intelBuildGraph(bool includeAnnotations, const QString &query, const QString &kind,
                                     bool showInferred, int maxNodes);
    Q_INVOKABLE void intelSelectGraphNode(const QString &id);
    Q_INVOKABLE void intelExportGraph(const QString &format, const QString &path, bool overwrite);
    Q_INVOKABLE void intelExportForensicReport(const QString &format, const QString &path, bool overwrite);
    QVariantMap devInfo() const { return devInfo_; }
    QString devWorkspace() const { return devWorkspace_; }
    QVariantList devTemplates() const { return devTemplates_; }
    QVariantMap devPreview() const { return devPreview_; }
    QVariantMap devInspection() const { return devInspection_; }
    QVariantMap devToolInspection() const { return devToolInspection_; }
    QVariantList devToolchains() const { return devToolchains_; }
    QVariantList devBuildProfiles() const { return devBuildProfiles_; }
    QVariantList devBuilds() const { return devBuilds_; }
    QVariantMap devSelectedBuild() const { return devSelectedBuild_; }
    QVariantMap devSelectedArtifact() const { return devSelectedArtifact_; }
    QVariantMap devArtifactInspection() const { return devArtifactInspection_; }
    QVariantList devValidations() const { return devValidations_; }
    QVariantList devValidationProfiles() const { return devValidationProfiles_; }
    QVariantMap devValidationResult() const { return devValidationResult_; }
    QVariantMap devComparison() const { return devComparison_; }
    QString devSourcePath() const { return devSourcePath_; }
    QString devSourceText() const { return devSourceText_; }
    QString devSourceSha256() const { return devSourceSha256_; }
    QString devSourceError() const { return devSourceError_; }
    QString devSourceLanguage() const { return devSourceLanguage_; }
    bool devSourceReadOnly() const { return devSourceReadOnly_; }
    QVariantList devSearchHits() const { return devSearchHits_; }
    QVariantMap devSearchInfo() const { return devSearchInfo_; }

    QVariantMap labInfo() const { return labInfo_; }
    QString labWorkspace() const { return labWorkspace_; }
    QVariantMap labToolsInfo() const { return labToolsInfo_; }
    QVariantList labOvmfEntries() const { return labOvmfEntries_; }
    QVariantList labSources() const { return labSources_; }
    QVariantMap labBuildInfo() const { return labBuildInfo_; }
    QVariantList labBuildArtifacts() const { return labBuildArtifacts_; }
    QString labBuildLog() const { return labBuildLog_; }
    QVariantMap labProfileInfo() const { return labProfileInfo_; }
    QVariantMap labExperimentInfo() const { return labExperimentInfo_; }
    QVariantList labConsoleLines() const { return labConsoleLines_; }
    QVariantList labTimelineEvents() const { return labTimelineEvents_; }
    QVariantList labAcpiRows() const { return labAcpiRows_; }
    QVariantList labSmbiosRows() const { return labSmbiosRows_; }
    QVariantList labMemoryRows() const { return labMemoryRows_; }
    QVariantList labNvramRows() const { return labNvramRows_; }
    QVariantList labQmpEvents() const { return labQmpEvents_; }
    QVariantMap labComparisonInfo() const { return labComparisonInfo_; }
    QVariantMap labCorrelationInfo() const { return labCorrelationInfo_; }
    QVariantMap labDossierInfo() const { return labDossierInfo_; }
    QVariantMap investigationInfo() const { return investigationInfo_; }
    QVariantList investigationCases() const { return investigationCases_; }
    QVariantMap investigationCaseInfo() const { return investigationCaseInfo_; }
    QVariantList investigationObservations() const { return investigationObservations_; }
    QVariantMap investigationComparisonInfo() const { return investigationComparisonInfo_; }
    QVariantMap investigationImpactInfo() const { return investigationImpactInfo_; }
    QVariantMap investigationVerificationInfo() const { return investigationVerificationInfo_; }
    QVariantMap investigationReportInfo() const { return investigationReportInfo_; }
    QVariantMap labCampaignInfo() const { return labCampaignInfo_; }
    QVariantList labCampaigns() const { return labCampaigns_; }
    QVariantList labCampaignItems() const { return labCampaignItems_; }
    QVariantMap labCampaignRegression() const { return labCampaignRegression_; }
    QVariantMap workspaceInfo() const { return workspaceInfo_; }
    QVariantList globalSearchResults() const { return globalSearchResults_; }
    QVariantMap globalSearchInfo() const { return globalSearchInfo_; }
    QString globalSearchQuery() const { return globalSearchQuery_; }
    QString globalSearchScope() const { return globalSearchScope_; }
    QVariantList investigationTemplates() const { return investigationTemplates_; }
    QVariantMap onboardingInfo() const { return onboardingInfo_; }
    bool onboardingRequired() const { return !onboardingCompleted_ && !onboardingDismissed_; }
    QVariantMap lastWorkspaceInfo() const { return lastWorkspaceInfo_; }
    bool canNavigateBack() const { return pageHistoryIndex_ > 0; }
    bool canNavigateForward() const { return pageHistoryIndex_ >= 0 && pageHistoryIndex_ + 1 < pageHistory_.size(); }

    // Virtual UEFI laboratory workspace actions.
    Q_INVOKABLE void labSetWorkspace(const QString &path);
    Q_INVOKABLE void labRefreshTools();
    Q_INVOKABLE void labRegisterEdk2Source(const QString &path, const QString &repository);
    Q_INVOKABLE void labBuildLabApp(const QString &variant);
    Q_INVOKABLE void labBuildOvmf(const QString &sourcePath, const QString &profile, bool buildShell);
    Q_INVOKABLE bool labCreateProfile(const QString &profilePath, const QString &codePath, const QString &varsPath,
                                      const QString &appVariant, const QString &name, const QString &profileId,
                                      const QString &machine, const QString &accel, const QString &cpuModel, int cpus,
                                      int memoryMiB, int timeoutMs, const QString &expectedMarkers, bool trustUserFirmware,
                                      const QString &trustReason, const QString &entryMode);
    Q_INVOKABLE bool labLoadProfile(const QString &profilePath);
    Q_INVOKABLE void labRunExperiment(const QString &profilePath, bool trustUserFirmware, const QString &trustReason);
    Q_INVOKABLE void labPauseExperiment();
    Q_INVOKABLE void labResumeExperiment();
    Q_INVOKABLE void labCancel();
    Q_INVOKABLE bool labLoadResult(const QString &resultPath);
    Q_INVOKABLE void labCompareResults(const QString &leftPath, const QString &rightPath);
    Q_INVOKABLE void labCorrelateRuntime(const QString &firmwarePath, const QString &resultPath);
    Q_INVOKABLE void labExportDossier(const QString &leftPath, const QString &rightPath, const QString &firmwarePath,
                                      const QString &outputPath, const QString &title, const QString &note, bool overwrite);
    Q_INVOKABLE void labInspectDossier(const QString &path);
    Q_INVOKABLE void labExportObservation(const QString &resultPath, const QString &outputPath, bool overwrite);
    Q_INVOKABLE void labIndexResultToCorpus(const QString &resultPath, const QString &corpusDir);
    Q_INVOKABLE void labRecoverWorkspace();
    QList<AiContextSection> buildLaboratoryAssistantSections(const QString &scope, QString &scopeTitle, QString &error);
    QList<AiContextSection> buildBinaryResearchAssistantSections(QString &scopeTitle, QString &error);
    QList<AiContextSection> buildInvestigationAssistantSections(QString &scopeTitle, QString &error);
    // 1.3.0 Development Studio workspace actions.
    Q_INVOKABLE void devInitialize();
    Q_INVOKABLE void devPreviewProject(const QString &templateId, const QString &projectId, const QString &projectName, const QString &architecture);
    Q_INVOKABLE void devCreateProject(const QString &workspaceDir, const QString &templateId, const QString &projectId, const QString &projectName, const QString &architecture);
    Q_INVOKABLE void devOpenWorkspace(const QString &workspacePath);
    Q_INVOKABLE void devRefreshWorkspace();
    Q_INVOKABLE void devCloseWorkspace();
    Q_INVOKABLE void devAuthorizeBuild(bool authorize, const QString &reason);
    Q_INVOKABLE void devInspectToolchains(const QString &explicitDir, const QString &edk2SourcePath);
    Q_INVOKABLE void devRegisterToolchain(const QString &id, const QString &name, const QString &explicitDir, const QString &edk2SourcePath);
    Q_INVOKABLE void devValidateToolchain(const QString &id);
    Q_INVOKABLE void devSaveBuildProfile(const QString &id, const QString &name, const QString &toolchainId, const QString &backend,
                                         const QString &target, const QString &optimization, bool reproducibleTimestamp, int timeoutMs, bool includeDebugInfo);
    Q_INVOKABLE void devRunBuild(const QString &profileId);
    Q_INVOKABLE void devCancel();
    Q_INVOKABLE void devSelectBuild(const QString &buildId);
    Q_INVOKABLE void devSelectArtifact(const QString &buildId, const QString &artifactId);
    Q_INVOKABLE bool devOpenSourceFile(const QString &path);
    Q_INVOKABLE bool devSaveSourceFile(const QString &text);
    Q_INVOKABLE bool devCreateSourceFile(const QString &path, const QString &text);
    Q_INVOKABLE bool devReloadSourceFile();
    Q_INVOKABLE void devSetSourceModified(bool modified);
    Q_INVOKABLE void devSearchSources(const QString &query);
    Q_INVOKABLE void devSaveValidationProfile(const QString &id, const QString &name, const QString &projectId, const QString &markersCsv,
                                              const QString &serialContainsCsv, const QString &completionMarker, int timeoutMs);
    Q_INVOKABLE void devRunValidation(const QString &buildId, const QString &validationProfileId);
    Q_INVOKABLE void devSelectValidation(const QString &validationId);
    Q_INVOKABLE void devCompareBuilds(const QString &leftBuildId, const QString &rightBuildId);
    Q_INVOKABLE void devCompareValidations(const QString &leftValidationId, const QString &rightValidationId);
    Q_INVOKABLE void devIndexInCorpus(const QString &corpusDir);
    Q_INVOKABLE void devRecordEvidence(const QString &corpusDir, const QString &caseId, const QString &kind, const QString &title);
    Q_INVOKABLE void devExportReport(const QString &format, const QString &outputPath, bool overwrite);
    Q_INVOKABLE void devOpenArtifactInAnalyzer(const QString &buildId, const QString &artifactId);
    Q_INVOKABLE void devRefreshArchitecture(const QString &edk2SourcePath = {});
    Q_INVOKABLE void devPlanBuildMatrix(const QString &name, const QString &itemsJson, int concurrency, bool allowCache);
    Q_INVOKABLE void devRunBuildMatrix(const QString &matrixId, int concurrency, bool allowCache);
    Q_INVOKABLE void devSelectBuildMatrix(const QString &matrixId);
    Q_INVOKABLE void devReadSelectedBuildMatrixSummary(const QString &matrixId);
    Q_INVOKABLE void devPlanValidationMatrix(const QString &name, const QString &itemsJson, const QString &buildMatrixId, int concurrency);
    Q_INVOKABLE void devRunValidationMatrix(const QString &matrixId, int concurrency);
    Q_INVOKABLE void devSelectValidationMatrix(const QString &matrixId);
    Q_INVOKABLE void devCompareBuildMatrix(const QString &matrixId);
    Q_INVOKABLE void devCompareValidationMatrix(const QString &matrixId);
    Q_INVOKABLE void devRecallArchitectureContext();
    QList<AiContextSection> buildDevelopmentAssistantSections(QString &scopeTitle, QString &error);

    // Persistent investigation workbench and comparative forensics.
    Q_INVOKABLE void investigationSetCorpus(const QString &path);
    Q_INVOKABLE void investigationRefresh(const QString &status = {}, const QString &text = {});
    Q_INVOKABLE bool investigationCreateCase(const QString &id, const QString &title, const QString &description,
                                             const QString &status, const QStringList &firmwareShas, const QStringList &notes);
    Q_INVOKABLE void investigationOpenCase(const QString &id);
    Q_INVOKABLE bool investigationUpdateCaseStatus(const QString &id, const QString &status);
    Q_INVOKABLE void investigationImportObservation(const QString &filePath);
    Q_INVOKABLE bool investigationAddEvidence(const QString &id, const QString &kind, const QString &domain, const QString &title,
                                              const QString &sha256, const QString &sourceRef, const QString &availability);
    Q_INVOKABLE bool investigationAddHypothesis(const QString &id, const QString &title, const QString &statement);
    Q_INVOKABLE bool investigationAddFinding(const QString &id, const QString &hypothesisId, const QString &title,
                                             const QString &statement, const QString &classification);
    Q_INVOKABLE bool investigationLinkEvidence(const QString &subjectKind, const QString &subjectId, const QString &evidenceId,
                                               const QString &relation, const QString &note);
    Q_INVOKABLE void investigationComparePlatform(const QString &leftSpec, const QString &rightSpec);
    Q_INVOKABLE void investigationBuildImpact(const QString &semanticJsonPath);
    Q_INVOKABLE void investigationExportBundle(const QString &caseId, const QString &outputPath, const QString &title,
                                               bool redact, bool redactNotes, const QString &signKeyPath, const QString &signerId,
                                               bool overwrite);
    Q_INVOKABLE void investigationVerifyBundle(const QString &bundlePath, const QString &trustedKeySha256);
    Q_INVOKABLE void investigationGenerateReport(const QString &caseId, const QString &format, const QString &outputPath, bool overwrite);
    Q_INVOKABLE void investigationCampaignRefresh();

    // Experiment campaigns integrated with the Virtual Firmware Lab workspace.
    Q_INVOKABLE bool labCreateCampaign(const QString &profilePath, const QString &id, const QString &name, const QString &variantSpecs,
                                       int maxConcurrency, int memoryBudgetMiB, qint64 timeoutBudgetMs, bool useCache, bool forceRerun);
    Q_INVOKABLE void labRunCampaign(const QString &campaignDir, int concurrency, bool forceRerun, bool dryRun, const QString &corpusDir);
    Q_INVOKABLE void labLoadCampaign(const QString &campaignDir);
    Q_INVOKABLE void labCompareCampaigns(const QString &leftDir, const QString &rightDir);
    Q_INVOKABLE void labReconcileCampaign(const QString &campaignDir);
    Q_INVOKABLE void labRefreshCampaigns();

    // 1.0 global search, workspace backup/restore/health, templates, onboarding and history.
    Q_INVOKABLE void performGlobalSearch(const QString &query, const QString &scope = QStringLiteral("all"), int offset = 0);
    Q_INVOKABLE void openGlobalSearchResult(int row);
    Q_INVOKABLE void clearGlobalSearch();
    Q_INVOKABLE void workspaceInspectHealth(bool verifyDigests = false);
    Q_INVOKABLE void workspaceBackupToPath(const QString &outputDir, bool includeCorpus = true, bool includeSettings = true);
    Q_INVOKABLE void workspaceBackupDialog();
    Q_INVOKABLE void workspaceVerifyBackup(const QString &backupDir);
    Q_INVOKABLE void workspaceVerifyBackupDialog();
    Q_INVOKABLE void workspaceRestoreBackup(const QString &backupDir, const QString &targetDir);
    Q_INVOKABLE void workspaceRestoreBackupDialog();
    Q_INVOKABLE void workspaceCancel();
    Q_INVOKABLE bool investigationCreateCaseWithTemplate(const QString &id, const QString &title, const QString &description,
                                                         const QString &status, const QStringList &firmwareShas, const QStringList &notes,
                                                         const QString &templateId);
    Q_INVOKABLE QVariantMap onboardingCreateDemoAtPath(const QString &path);
    Q_INVOKABLE void onboardingCreateDemoDialog();
    Q_INVOKABLE void onboardingOpenExistingProjectDialog();
    Q_INVOKABLE void completeOnboarding();
    Q_INVOKABLE void dismissOnboarding();
    Q_INVOKABLE void resetOnboarding();
    Q_INVOKABLE bool reopenLastWorkspace();
    Q_INVOKABLE void navigateBack();
    Q_INVOKABLE void navigateForward();

    // Research corpus and dossier workspace.
    Q_INVOKABLE void researchCreateCorpusDialog();
    Q_INVOKABLE bool researchCreateCorpusAtPath(const QString &directory);
    Q_INVOKABLE void researchOpenCorpusDialog();
    Q_INVOKABLE bool researchOpenCorpusAtPath(const QString &directory);
    Q_INVOKABLE void researchRefreshCorpus();
    Q_INVOKABLE void researchAddFirmwareDialog(const QString &manufacturer, const QString &family, const QString &model,
                                               const QString &versionLabel, const QString &releaseDate, const QString &provenance);
    Q_INVOKABLE void researchAddFirmwareToPath(const QString &path, const QString &manufacturer, const QString &family,
                                               const QString &model, const QString &versionLabel, const QString &releaseDate,
                                               const QString &provenance);
    Q_INVOKABLE void researchRemoveFirmware(const QString &sha256);
    Q_INVOKABLE void researchVerifyFirmware(const QString &sha256);
    Q_INVOKABLE void researchRunQuery(const QString &mode, const QString &text, const QString &artifactType,
                                      const QString &firmwareSha, bool unresolvedOnly);
    Q_INVOKABLE void researchRunSimilarity(bool pairs, const QString &targetSha);
    Q_INVOKABLE void researchRunLineage();
    Q_INVOKABLE void researchRunFilesystemDiff(const QString &oldSha256, const QString &newSha256);
    Q_INVOKABLE void researchRunSbomDiff(const QString &oldSha256, const QString &newSha256);
    Q_INVOKABLE void researchRunProvenanceDialog();
    Q_INVOKABLE void researchRunProvenance(const QString &referencesPath);
    Q_INVOKABLE void researchRunAdvancedQuery(const QString &kind, const QString &value);
    Q_INVOKABLE void researchLoadGraph(const QString &focusNode, int depth, const QString &nodeType, const QString &text,
                                       const QString &edgeType, bool onlyAuthoritative, int limit);
    Q_INVOKABLE void researchSelectGraphNode(const QString &nodeId);
    Q_INVOKABLE void researchExpandGraphNode(const QString &nodeId);
    Q_INVOKABLE void researchOpenFirmware(const QString &sha256);
    Q_INVOKABLE void researchCancel();
    Q_INVOKABLE void researchToggleDossierFirmware(const QString &sha256);
    Q_INVOKABLE void researchAddDossierNote(const QString &text);
    Q_INVOKABLE void researchAddDossierQuestion(const QString &text);
    Q_INVOKABLE void researchAddDossierFinding(const QString &title, const QString &statement, const QString &classification,
                                               const QString &evidenceRefs, const QString &contradictions);
    Q_INVOKABLE void researchClearDossierItems();
    Q_INVOKABLE void researchExportDossierDialog(const QString &format, bool includeLineage, bool includeSimilarity,
                                                 bool includeSbomDiff, bool includeGraph);
    Q_INVOKABLE void researchExportDossierToPath(const QString &path, const QString &format, bool includeLineage,
                                                 bool includeSimilarity, bool includeSbomDiff, bool includeGraph);
    Q_INVOKABLE void researchInspectDossierDialog();
    Q_INVOKABLE bool researchInspectDossierPath(const QString &path);
    Q_INVOKABLE void researchRunBinarySearch(const QString &targetSha);
    Q_INVOKABLE void researchRecordCurrentResultInCase(const QString &caseId, const QString &title);
    Q_INVOKABLE void researchRunBinaryExact(const QString &artifactSha);
    Q_INVOKABLE void researchRunFunctionCompare(const QString &oldPath, const QString &newPath);
    Q_INVOKABLE void researchRunDependencyResearch(const QString &firmwareSha);
    Q_INVOKABLE void researchRunDependencyImpact(const QString &firmwareSha, const QString &nodeId, int depth);

    // Image tabs.
    Q_INVOKABLE void openImageDialog();
    Q_INVOKABLE bool openImagePath(const QString &path);
    Q_INVOKABLE void closeImage(int index);
    Q_INVOKABLE void showMessage(const QString &level, const QString &text);

    // Firmware Explorer and inspector actions.
    Q_INVOKABLE void selectTreeNode(int nodeId);
    Q_INVOKABLE void inspectorAction(const QString &actionId);
    Q_INVOKABLE void saveInspectorNote(const QString &text);
    Q_INVOKABLE void copyText(const QString &text);

    // Hex workspace.
    Q_INVOKABLE void updateHexSelection(quint64 start, quint64 length);
    Q_INVOKABLE void searchHex(const QString &query, const QString &mode);
    Q_INVOKABLE void hexNextHit();
    Q_INVOKABLE void hexPrevHit();
    Q_INVOKABLE void saveHexSearch();

    // Analysis triggers.
    Q_INVOKABLE void runStrings();
    Q_INVOKABLE void runEntropy();
    Q_INVOKABLE void runSignatures();
    Q_INVOKABLE void runStatistics();
    Q_INVOKABLE void refreshBaseline();

    // Table selections.
    Q_INVOKABLE void selectAcpiRow(int row);
    Q_INVOKABLE void analyzeAcpiAml(bool useExternal = true);
    Q_INVOKABLE void cancelAcpiAmlAnalysis();
    Q_INVOKABLE void selectAmlTable(int tableIndex);
    Q_INVOKABLE void runSecurityInventory();
    Q_INVOKABLE void cancelSecurityInventoryAnalysis();
    Q_INVOKABLE void runComponentInventory();
    Q_INVOKABLE void cancelComponentInventoryAnalysis();
    Q_INVOKABLE void exportSbomDialog(const QString &format);
    Q_INVOKABLE void exportSbomToPath(const QString &format, const QString &path);
    Q_INVOKABLE void runEmbeddedAnalysis();
    Q_INVOKABLE void runEmbeddedLinuxAnalysis();
    Q_INVOKABLE void cancelEmbeddedAnalysis();
    Q_INVOKABLE void runEmbeddedResearch();
    Q_INVOKABLE void cancelEmbeddedResearch();
    Q_INVOKABLE void extractEmbeddedDialog();
    Q_INVOKABLE bool extractEmbeddedToPath(const QString &parentDir);
    Q_INVOKABLE void navigateEmbeddedNodeToHex(int nodeIndex);
    Q_INVOKABLE void exportEmbeddedSbomDialog(const QString &format);
    Q_INVOKABLE void exportEmbeddedSbomToPath(const QString &format, const QString &path);
    Q_INVOKABLE void verifySecurityCertificatesDialog();
    Q_INVOKABLE void verifySecurityCertificatesWithAnchor(const QString &anchorPath);
    Q_INVOKABLE void cancelCryptoVerification();
    Q_INVOKABLE void runDependencyAnalysis();
    Q_INVOKABLE void cancelDependencyAnalysis();
    Q_INVOKABLE void exportInvestigationBundleDialog();
    Q_INVOKABLE bool exportInvestigationBundleToPath(const QString &path);
    Q_INVOKABLE void inspectInvestigationBundleDialog();
    Q_INVOKABLE bool inspectInvestigationBundlePath(const QString &path);
    Q_INVOKABLE void selectExecutableRow(int row);
    Q_INVOKABLE void selectFindingRow(int row);
    Q_INVOKABLE void selectStringRow(int row);
    Q_INVOKABLE void selectSignatureRow(int row);
    Q_INVOKABLE void selectGraphNode(const QString &guid);
    Q_INVOKABLE void refreshRelationshipGraph();
    Q_INVOKABLE void resetRelationshipGraph();
    Q_INVOKABLE void selectRelationshipNode(const QString &id);
    Q_INVOKABLE void expandRelationshipNode(const QString &id);
    Q_INVOKABLE void toggleRelationshipNode(const QString &id);
    Q_INVOKABLE void navigateRelationshipNodeToTree();
    Q_INVOKABLE void navigateRelationshipNodeToHex();
    Q_INVOKABLE void navigateRelationshipNodeToSource();
    Q_INVOKABLE void explainRelationshipNode();
    Q_INVOKABLE void selectRawDiffRow(int row);
    Q_INVOKABLE void selectStructDiffRow(int row);
    Q_INVOKABLE void selectDisasmRow(int row);
    Q_INVOKABLE void selectGhidraFunctionRow(int row);
    Q_INVOKABLE void selectGhidraSymbolRow(int row);
    Q_INVOKABLE void navigateGhidraFunctionToHex();
    Q_INVOKABLE void navigateGhidraSymbolToHex();
    Q_INVOKABLE void navigateGhidraToExecutableTree();
    Q_INVOKABLE void selectGhidraCompareRow(int row);
    Q_INVOKABLE void selectGhidraAnalysisRow(int row);

    // Comparison.
    Q_INVOKABLE void runRawCompare();
    Q_INVOKABLE void runStructuralCompare();
    Q_INVOKABLE void exportStructuralComparison(const QString &format);
    Q_INVOKABLE void exportSemanticComparisonDialog(const QString &format);
    Q_INVOKABLE void exportUpdateSummary(const QString &format);
    Q_INVOKABLE void navigateSemanticEntry(int row, const QString &side);
    Q_INVOKABLE void navigateComparisonToTree(const QString &side);
    Q_INVOKABLE void navigateComparisonToHex(const QString &side);
    Q_INVOKABLE void gotoNodeFromInspector();

    // Disassembly.
    Q_INVOKABLE void runDisassembly(const QString &arch, const QString &offsetText, const QString &lengthText,
                                    const QString &baseText);
    Q_INVOKABLE void disassembleSelectedExecutable();
    Q_INVOKABLE void showDisasmInstructionInHex();

    // Ghidra.
    Q_INVOKABLE void checkGhidraInstallation();
    Q_INVOKABLE void refreshManagedTools();
    Q_INVOKABLE void runGhidraOnSelectedExecutable();
    Q_INVOKABLE void setGhidraBatchModuleSelected(int execIndex, bool selected);
    Q_INVOKABLE void selectAllGhidraBatchModules(bool selected);
    Q_INVOKABLE void runGhidraBatchOnSelection();
    Q_INVOKABLE void retryFailedGhidraBatch();
    Q_INVOKABLE void pauseGhidraBatch();
    Q_INVOKABLE void resumeGhidraBatch();
    Q_INVOKABLE void cancelGhidraBatch();
    Q_INVOKABLE void setGhidraBatchConcurrency(int concurrency);
    Q_INVOKABLE void setGhidraBatchUseCache(bool enabled);
    Q_INVOKABLE void setGhidraBatchAnalysisParameters(const QString &parameters);
    Q_INVOKABLE void setGhidraBatchTimeoutMs(int timeoutMs);
    Q_INVOKABLE void setGhidraBatchAnalysisTimeoutSec(int seconds);
    Q_INVOKABLE bool saveGhidraBatchProfile(const QString &name);
    Q_INVOKABLE bool applyGhidraBatchProfile(const QString &name);
    Q_INVOKABLE bool removeGhidraBatchProfile(const QString &name);
    Q_INVOKABLE void invalidateSelectedGhidraCache();
    Q_INVOKABLE void clearAllGhidraCache();
    Q_INVOKABLE void refreshGhidraProjects();
    Q_INVOKABLE bool removeGhidraProject(const QString &projectName);
    Q_INVOKABLE void launchGhidraGui();
    Q_INVOKABLE void compareGhidraAcrossImages();
    Q_INVOKABLE void copyGhidraPseudocode();

    // Assistant.
    Q_INVOKABLE void refreshAiModels();
    Q_INVOKABLE void askAssistant(const QString &scope);
    Q_INVOKABLE void sendAssistantMessage(const QString &text);
    Q_INVOKABLE void cancelAiRequest();
    Q_INVOKABLE void clearAssistantConversation();
    Q_INVOKABLE void navigateToEvidence(const QString &id);

    // Project and reports.
    Q_INVOKABLE void newProjectDialog();
    Q_INVOKABLE bool createProjectAtPath(const QString &path);
    Q_INVOKABLE void openProjectDialog();
    Q_INVOKABLE bool openProjectAtPath(const QString &path);
    Q_INVOKABLE void closeProject();
    Q_INVOKABLE bool selectProjectTab(int index);
    Q_INVOKABLE bool closeProjectTab(int index);
    Q_INVOKABLE void searchAcrossProjects(const QString &query);
    Q_INVOKABLE void clearCrossProjectSearch();
    Q_INVOKABLE void openCrossProjectSearchHit(int row);
    Q_INVOKABLE void addActiveImageToProject();
    Q_INVOKABLE void verifyProjectImage(int row);
    Q_INVOKABLE void relinkProjectImage(int row);
    Q_INVOKABLE void removeProjectImage(int row);
    Q_INVOKABLE void addGuidLabelFromUi(const QString &guid, const QString &label);
    Q_INVOKABLE void removeGuidLabelRow(int row);
    Q_INVOKABLE void exportReportDialog(const QString &format);
    Q_INVOKABLE void previewReport(const QString &format);
    Q_INVOKABLE void exportManifestDialog();
    Q_INVOKABLE void importManifestDialog();
    Q_INVOKABLE void backupProjectDialog();
    Q_INVOKABLE void restoreBackupDialog();
    Q_INVOKABLE bool pruneProjectCaches();
    Q_INVOKABLE void exportDependencyGraph(const QString &format);
    Q_INVOKABLE void cancelJob(int id);
    Q_INVOKABLE void goToHexOffset(qint64 offset, int length = 64);

    // Knowledge workspace.
    Q_INVOKABLE void searchKnowledge();
    Q_INVOKABLE void indexActiveImageKnowledge();
    Q_INVOKABLE void navigateKnowledgeRow(int row);
    Q_INVOKABLE void knowledgeNextPage();
    Q_INVOKABLE void knowledgePrevPage();
    Q_INVOKABLE void knowledgeClearFilters();
    Q_INVOKABLE bool saveKnowledgeSearch(const QString &name);
    Q_INVOKABLE void applySavedSearch(int row);
    Q_INVOKABLE void removeSavedSearch(int row);
    Q_INVOKABLE void clearTimeline();
    Q_INVOKABLE void saveLayoutPreset(const QString &name);
    Q_INVOKABLE void applyLayoutPreset(const QString &name);
    Q_INVOKABLE void removeLayoutPreset(const QString &name);
    Q_INVOKABLE void resetLayout();

signals:
    void imagesChanged();
    void activeImageChanged();
    void themeChanged();
    void themeModeChanged();
    void languageChanged();
    void languageChangeRequested();
    void bytesPerRowChanged();
    void groupingChanged();
    void jobsChanged();
    void timelineChanged();
    void reportPreviewChanged();
    void messagesChanged();
    void inspectorChanged();
    void currentPageChanged();
    void statusTextChanged();
    void busyChanged();
    void hexInspectionChanged();
    void hexSearchChanged();
    void compareSelectionChanged();
    void rawCompareChanged();
    void structCompareChanged();
    void semanticFilterChanged();
    void compareDetailChanged();
    void disasmChanged();
    void ghidraCompareChanged();
    void ghidraCompareDetailChanged();
    void assistantChanged();
    void assistantDraftChanged();
    void aiSettingsChanged();
    void aiModelsChanged();
    void aiBusyChanged();
    void layoutChanged();
    void ghidraSettingsChanged();
    void managedToolsChanged();
    void ghidraBatchChanged();
    void ghidraBatchHistoryChanged();
    void projectChanged();
    void projectStatusChanged();
    void projectTabsChanged();
    void crossProjectSearchChanged();
    void knowledgeChanged();
    void relationshipGraphChanged();
    void relationshipSelectionChanged();
    void relationshipFilterChanged();
    void amlChanged();
    void acpiAslChanged();
    void securityInventoryChanged();
    void componentInventoryChanged();
    void embeddedChanged();
    void researchWorkspaceChanged();
    void cryptoChanged();
    void dependencyChanged();
    void bundleChanged();
    void researchChanged();
    void researchQueryChanged();
    void researchAnalysisChanged();
    void researchGraphChanged();
    void researchGraphSelectionChanged();
    void researchDossierChanged();
    void intelChanged();
    void intelHistoryChanged();
    void intelSelectedChanged();
    void intelComparisonChanged();
    void intelPreviewChanged();
    void intelGhidraChanged();
    void intelForensicsChanged();
    void intelGraphChanged();
    void devChanged();
    void devArchitectureChanged();
    void devMatrixChanged();
    void devSelectionChanged();
    void devSourceChanged();
    void devSearchChanged();
    void devTemplatesChanged();
    void labChanged();
    void labToolsChanged();
    void labBuildChanged();
    void labProfileChanged();
    void labExperimentChanged();
    void labComparisonChanged();
    void labDossierChanged();
    void investigationChanged();
    void labCampaignChanged();
    void workspaceChanged();
    void globalSearchChanged();
    void onboardingChanged();
    void navigationHistoryChanged();

private:
    ImageDocument *documentAt(int index) const;
    ImageDocument *documentForSize(int index) const;
    void setActiveIndexInternal(int index);
    void refreshTheme();
    void applyLanguageTranslator();
    void updateInspector();
    QVariantMap baseInspector(const QString &title, const QString &subtitle = {}) const;
    QVariantMap makeNodeInspector(ImageDocument *doc, FirmwareNode *node, int nodeId);
    QVariantMap makeHexInspector() const;
    void refreshHexInspection();
    void attachHexSourceFromNode(ImageDocument *doc, int nodeId, bool jump);
    void loadSettings();
    void saveSetting(const QString &key, const QVariant &value);
    AiSettings currentAiSettings() const;
    void updateAssistantStatus();
    void initializeWorkspaceFeatures();
    QVariantMap workspaceSettingsSnapshot() const;
    void refreshLastWorkspaceInfo();
    void recordPageVisit(const QString &page);
    void appendAssistantMessage(const QString &role, const QString &text, const QString &model, const QString &evidenceJson = {},
                                const QString &invalidJson = {}, const QString &status = QStringLiteral("done"));
    QList<AiContextSection> buildAssistantSections(const QString &scope, QString &scopeTitle, QString &error);
    QVariantMap labSummaryJsonForUi(const LabExperimentResult &r) const;
    void startLoadJob(const QString &path);
    void startJob(const QString &title, const QString &tag, std::function<void(const CancellationToken &, const std::function<void(int, const QString &)> &)> work,
                  std::function<void()> onSuccess, std::function<void(const QString &)> onError);
    void cancelJobsByTag(const QString &tag);
    void refreshProjectModels();
    void refreshProjectInfo();
    void refreshKnowledgeSearch();
    bool indexDocumentKnowledge(ImageDocument *doc, bool announce = false);
    ImageDocument *documentForSha(const QString &sha) const;
    void refreshDocMarks(ImageDocument *doc);
    void setProjectStatus(const QString &text);
    ProjectSession *activeProjectSession() const;
    ProjectSession *projectSessionById(int sessionId) const;
    ProjectStore &projectStore();
    const ProjectStore &projectStore() const;
    ProjectStore *storeForDocument(const ImageDocument *doc) const;
    bool activateProjectSession(int index);
    void refreshProjectTabs();
    void bindUnownedDocumentsToActiveProject();
    void recordTimeline(const QString &category, const QString &title, const QString &detail);
    QString mimeForFormat(const QString &format) const;
    void exportReportToPath(const QString &format, const QString &path);
    void setHexSearchState(const QVector<QPair<uint64_t, uint64_t>> &hits, int active, const QString &status);
    void restoreChatForActiveDocument();
    void writeChatToModel();
    void applyGhidraComparison(const GhidraAnalysisResult &a, const GhidraAnalysisResult &b);
    QVariantMap buildEffectiveInspector() const;
    void handleInspectorAction(const QString &actionId);

    std::vector<ImageDocument *> documents_;
    int activeIndex_ = -1;
    quint64 nextDocId_ = 1;
    std::unique_ptr<JobManager> jobs_;
    QSettings settings_;
    QVariantMap theme_;
    QString themeMode_ = QStringLiteral("dark");
    QString language_ = QStringLiteral("en");
    QTranslator *translator_ = nullptr;
    int bytesPerRow_ = 16;
    int grouping_ = 1;
    int sidebarWidth_ = 214;
    int inspectorWidth_ = 342;
    int dockHeight_ = 164;
    QString jobFilterText_;
    QString jobFilterState_ = QStringLiteral("all");
    QVariantList timeline_;
    QVariantList knowledgeHistory_;
    QVariantMap reportPreview_;
    QString reportPreviewState_ = QStringLiteral("idle");
    QVariantList messages_;
    QVariantMap inspector_;
    QString currentPage_ = QStringLiteral("overview");
    QString statusText_;
    int busyJobs_ = 0;
    QVariantMap hexInspection_;
    QVariantMap pendingInspector_;
    int inspectorNodeId_ = -1;
    QString inspectorKey_;
    QString inspectorScope_;
    QVector<QPair<uint64_t, uint64_t>> hexSearchHits_;
    int hexSearchActive_ = -1;
    QString hexSearchStatus_;
    QString lastHexQuery_;
    QString lastHexMode_;

    // Comparison state.
    int compareAIndex_ = -1;
    int compareBIndex_ = -1;
    RecordListModel *rawDiffModel_ = nullptr;
    RecordListModel *structDiffModel_ = nullptr;
    SearchFilterProxy *structDiffProxy_ = nullptr;
    QVariantMap rawSummary_;
    QVariantMap structSummary_;
    QVariantMap compareDetail_;
    QString rawCompareState_ = QStringLiteral("idle");
    QString structCompareState_ = QStringLiteral("idle");
    QString rawCompareError_;
    QString structCompareError_;
    std::shared_ptr<const ByteSource> rawSourceA_, rawSourceB_;
    QString rawNameA_, rawNameB_, rawShaA_, rawShaB_;
    RawCompareResult rawResult_;
    StructuralCompareResult structResult_;
    RevisionComparisonResult revisionResult_;
    QString structNameA_, structNameB_, structShaA_, structShaB_;
    int selectedRawRow_ = -1;
    int selectedStructRow_ = -1;
    bool rawReady_ = false;
    bool structReady_ = false;

    // Disassembly state.
    RecordListModel *disasmModel_ = nullptr;
    QVariantMap disasmSummary_;
    QString disasmState_ = QStringLiteral("idle");
    QString disasmError_;
    DisasmResult lastDisasm_;
    QString lastDisasmContext_;

    // Ghidra comparison.
    RecordListModel *ghidraCompareModel_ = nullptr;
    SearchFilterProxy *ghidraCompareProxy_ = nullptr;
    QVariantMap ghidraCompareSummary_;
    QVariantMap ghidraCompareDetail_;
    QString ghidraCompareState_ = QStringLiteral("idle");
    QString ghidraCompareError_;
    GhidraComparisonResult ghidraComparison_;
    RecordListModel *semanticModel_ = nullptr;
    SearchFilterProxy *semanticProxy_ = nullptr;
    SemanticComparisonResult semanticResult_;
    UpdateSummary updateSummary_;
    QVariantMap updateSummaryInfo_;
    RecordListModel *updateModel_ = nullptr;
    QVariantMap semanticSummary_;
    QString semanticFilter_;
    QString ghidraCompareNameA_, ghidraCompareNameB_;

    // Assistant.
    AiClient *aiClient_ = nullptr;
    RecordListModel *assistantModel_ = nullptr;
    RecordListModel *assistantEvidenceModel_ = nullptr;
    QVariantMap assistantContextInfo_;
    QVariantMap assistantStatus_;
    QString assistantDraft_;
    QList<AiContextSection> pendingCandidateSections_;
    AiContextBundle pendingBundle_;
    bool hasPendingBundle_ = false;
    QString pendingQuestion_;
    int streamingRow_ = -1;
    bool aiBusy_ = false;
    QString aiProvider_ = QStringLiteral("ollama");
    QString aiEndpoint_ = QStringLiteral("http://127.0.0.1:11434");
    QString aiModelName_;
    int aiContextBudget_ = 4096;
    int aiMaxTokens_ = 512;
    int aiTimeoutMs_ = 180000;
    double aiTemperature_ = 0.2;
    bool aiStreaming_ = true;
    bool aiSaveToProject_ = false;
    QVariantList aiModels_;

    // Ghidra settings.
    QString ghidraInstallDir_;
    QVariantMap ghidraInstallation_;
    QVariantList managedTools_;
    QVariantMap managedToolsSummary_;
    GhidraBatchResult ghidraBatch_;
    QString ghidraBatchState_ = QStringLiteral("idle");
    QString ghidraBatchError_;
    QString ghidraBatchProfileName_ = QStringLiteral("default");
    int ghidraBatchConcurrency_ = 2;
    bool ghidraBatchUseCache_ = true;
    QString ghidraBatchAnalysisParameters_ = QStringLiteral("default");
    int ghidraBatchTimeoutMs_ = 300000;
    int ghidraBatchAnalysisTimeoutSec_ = 180;
    std::shared_ptr<std::atomic_bool> ghidraBatchPause_ = std::make_shared<std::atomic_bool>(false);
    QVariantMap ghidraBatchInfo_;
    RecordListModel *ghidraBatchModel_ = nullptr;
    RecordListModel *ghidraBatchHistoryModel_ = nullptr;
    QVariantList ghidraBatchProfiles_;
    QVariantList ghidraProjects_;
    QVariantList ghidraBatchHistory_;
    QString ghidraBatchHistorySearch_;

    // Project state: multiple simultaneous independent project sessions.
    static constexpr int kMaxProjectSessions = 8;
    ProjectStore fallbackProject_;
    std::vector<std::unique_ptr<ProjectSession>> projectSessions_;
    int activeProjectSession_ = -1;
    int nextProjectSessionId_ = 1;
    QVariantList projectTabs_;
    QVariantMap crossProjectSearchInfo_;
    RecordListModel *crossProjectSearchModel_ = nullptr;
    QString projectStatusText_;
    QVariantMap projectInfo_;
    RecordListModel *projectImagesModel_ = nullptr;
    RecordListModel *projectBookmarksModel_ = nullptr;
    RecordListModel *projectNotesModel_ = nullptr;
    RecordListModel *projectGuidModel_ = nullptr;
    RecordListModel *projectSearchesModel_ = nullptr;
    RecordListModel *exportHistoryModel_ = nullptr;
    RecordListModel *knowledgeModel_ = nullptr;
    QString knowledgeQuery_;
    QString knowledgeKind_;
    QString knowledgeStatus_;
    QVariantMap knowledgeSummary_;
    int knowledgeOffset_ = 0;
    int knowledgeTotal_ = 0;
    QVector<ProjectImage> cachedProjectImages_;

    // Research workspace state.
    QString researchCorpusDir_;
    QVariantMap researchInfo_;
    QVariantList researchFirmwares_;
    QVariantList researchQueryRows_;
    QVariantMap researchQueryMeta_;
    QVariantMap researchSimilarityInfo_;
    QVariantList researchSimilarityRows_;
    QVariantMap researchLineageInfo_;
    QVariantList researchLineageRows_;
    QVariantList researchTimelineRows_;
    QVariantMap researchFsDiffInfo_;
    QVariantList researchFsDiffRows_;
    QVariantMap researchSbomDiffInfo_;
    QVariantList researchSbomDiffRows_;
    QVariantMap researchProvenanceInfo_;
    QVariantList researchProvenanceRows_;
    QVariantMap researchAdvancedInfo_;
    QString researchAdvancedJson_;
    QVariantMap researchGraphInfo_;
    QVariantMap researchGraphView_;
    QVariantList researchGraphNodes_;
    QString researchGraphFocus_;
    QString researchGraphSelected_;
    QVariantMap researchGraphSelection_;
    QVariantMap researchDossierInfo_;
    QVariantList researchDossierFirmwares_;
    QVariantList researchDossierNotes_;
    QVariantList researchDossierFindings_;
    QVariantList researchDossierQuestions_;
    QVariantMap researchDossierInspection_;
    QVariantMap researchBinaryInfo_;
    QVariantList researchBinaryRows_;
    QVariantMap researchFunctionCompareInfo_;
    QVariantList researchFunctionRows_;
    QVariantMap researchDependencyInfo_;
    QVariantList researchDependencyRows_;
    QVariantMap researchDependencyImpactInfo_;
    QVariantMap researchDependencyGraph_;
    QString researchFunctionOldPath_;
    QString researchFunctionNewPath_;
    int researchBinaryTab_ = 0;
    int researchDossierSequence_ = 0;

    // Virtual UEFI laboratory workspace state.
    QString labWorkspace_;
    QVariantMap labInfo_;
    QVariantMap labToolsInfo_;
    QVariantList labOvmfEntries_;
    QVariantList labSources_;
    QVariantMap labBuildInfo_;
    QVariantList labBuildArtifacts_;
    QString labBuildLog_;
    QVariantMap labProfileInfo_;
    QString labProfilePath_;
    QVariantMap labExperimentInfo_;
    QVariantList labConsoleLines_;
    QVariantList labTimelineEvents_;
    QVariantList labAcpiRows_;
    QVariantList labSmbiosRows_;
    QVariantList labMemoryRows_;
    QVariantList labNvramRows_;
    QVariantList labQmpEvents_;
    QVariantMap labComparisonInfo_;
    QVariantMap labCorrelationInfo_;
    QVariantMap labDossierInfo_;
    QString labLastResultPath_;
    QString labLastStaticFirmwarePath_;
    std::shared_ptr<LabRunControl> labControl_;
    QList<QVariantMap> labChatHistory_;
    QString labAssistantLabel_;
    QString labAssistantSha_;
    // Investigation workbench state.
    QString investigationCorpusDir_;
    QVariantMap investigationInfo_;
    QVariantList investigationCases_;
    QVariantMap investigationCaseInfo_;
    QVariantList investigationObservations_;
    QVariantMap investigationComparisonInfo_;
    QVariantMap investigationImpactInfo_;
    QVariantMap investigationVerificationInfo_;
    QVariantMap investigationReportInfo_;
    QString investigationCaseId_;
    QString investigationArtifactSha_;
    QJsonObject investigationComparisonJson_;
    QJsonObject investigationImpactJson_;

    // Experiment campaign workspace state.
    QVariantMap labCampaignInfo_;
    QVariantList labCampaigns_;
    QVariantList labCampaignItems_;
    QVariantMap labCampaignRegression_;
    QString labCampaignDir_;

    // Ephemeral selection / context state.
    int selectedAcpiIndex_ = -1;
    int selectedFindingIndex_ = -1;
    int selectedStringIndex_ = -1;
    int selectedSignatureIndex_ = -1;
    QString selectedGraphGuid_;
    // Relationship graph workspace.
    void refreshRelationshipList();
    void updateRelationshipSelection();
    void refreshSemanticModels();
    void refreshUpdateSummary();
    void refreshAmlModels();
    void updateAcpiAslText();
    void refreshSecurityInventoryModels();
    void refreshComponentInventoryModels();
    void refreshEmbeddedModels();
    void refreshResearchWorkspace();
    void refreshCryptoModels();
    void refreshDependencyModels();
    void setResearchState(const QString &state, const QString &task, const QString &message, const QString &error = {});
    bool refreshResearchCorpusState(bool resetDossier);
    void refreshResearchDossierFirmwareRows();
    QVariantMap researchGraphViewFromInfo(const QVariantMap &info, const QVariantMap &selectedNode = {}) const;
    void applyResearchGraphJson(const QJsonObject &json, const QString &focus);
    void setBundleInspection(const InvestigationBundleInspection &inspection);
    void refreshGhidraBatchModels();
    void refreshGhidraBatchHistoryModel();
    QVariantList ghidraBatchProfilesFromSettings() const;
    void persistGhidraBatchProfiles(const QVariantList &profiles);
    QVariantMap findRelationshipNode(const QString &id) const;
    QVariantMap relationshipGraph_;
    QVariantList relationshipList_;
    QVariantMap relationshipSelection_;
    QVariantMap relationshipSummary_;
    QString relationshipSelectedId_;
    QString relationshipSearch_;
    QString relationshipFilterKind_ = QStringLiteral("all");
    QString relationshipStatus_;
    QString relationshipImageSha_;
    bool relationshipShowInferred_ = true;
    uint64_t relationshipSelectionGeneration_ = 0;
    QSet<QString> relationshipExpanded_;
    QVariantMap amlInfo_;
    RecordListModel *amlObjectsModel_ = nullptr;
    RecordListModel *amlReferencesModel_ = nullptr;
    SearchFilterProxy *amlObjectsProxy_ = nullptr;
    QString amlQuery_;
    QString acpiAslText_;
    int selectedAmlTableIndex_ = -1;
    QVariantMap securityInventoryInfo_;
    RecordListModel *securityInventoryModel_ = nullptr;
    SearchFilterProxy *securityInventoryProxy_ = nullptr;
    QString securityInventoryFilter_;
    QVariantMap componentInventoryInfo_;
    RecordListModel *componentInventoryModel_ = nullptr;
    SearchFilterProxy *componentInventoryProxy_ = nullptr;
    QString componentInventoryFilter_;
    QVariantMap embeddedInfo_;
    RecordListModel *embeddedNodeModel_ = nullptr;
    SearchFilterProxy *embeddedNodeProxy_ = nullptr;
    QString embeddedNodeFilter_;
    RecordListModel *embeddedAnalysisModel_ = nullptr;
    SearchFilterProxy *embeddedAnalysisProxy_ = nullptr;
    QString embeddedAnalysisFilter_;
    QVariantMap embeddedComponentsInfo_;
    RecordListModel *embeddedComponentsModel_ = nullptr;
    QVariantMap embeddedExtractionInfo_;
    QVariantMap researchWorkspaceInfo_;
    RecordListModel *researchArtifactModel_ = nullptr;
    RecordListModel *researchRangeModel_ = nullptr;
    RecordListModel *researchBootModel_ = nullptr;
    RecordListModel *researchDeviceTreeModel_ = nullptr;
    RecordListModel *researchExecutableModel_ = nullptr;
    QVariantMap cryptoInfo_;
    RecordListModel *cryptoModel_ = nullptr;
    QVariantMap dependencyInfo_;
    RecordListModel *dependencyModel_ = nullptr;
    QVariantMap investigationBundleInfo_;
    uint64_t hexSelStart_ = 0;
    uint64_t hexSelLength_ = 0;
    uint64_t compareGeneration_ = 0;
    uint64_t rawCompareGeneration_ = 0;
    int selectedDisasmRow_ = -1;
    QVariantMap selectedDisasmInstruction_;
    FirmwareNode *disasmNode_ = nullptr;
    quint64 disasmDocId_ = 0;
    uint64_t disasmPayloadBase_ = 0;
    QString aiLastError_;
    QString aiLastStats_;
    void activateDocument(int index, bool force);
    void rebuildDocFindings(ImageDocument *doc);
    void setStatusText(const QString &text);
    int selectedGhidraCompareRow_ = -1;

    // 1.0 workspace tools, global search, templates, onboarding and navigation history.
    QVariantList globalSearchResults_;
    QVariantMap globalSearchInfo_;
    QString globalSearchQuery_;
    QString globalSearchScope_ = QStringLiteral("all");
    int globalSearchGeneration_ = 0;
    int workspaceGeneration_ = 0;
    QVariantList investigationTemplates_;
    QVariantMap workspaceInfo_;
    QVariantMap onboardingInfo_;
    bool onboardingCompleted_ = false;
    bool onboardingDismissed_ = false;
    QVariantMap lastWorkspaceInfo_;
    QStringList pageHistory_;
    int pageHistoryIndex_ = -1;
    bool suppressPageHistory_ = false;
};

} // namespace fs
