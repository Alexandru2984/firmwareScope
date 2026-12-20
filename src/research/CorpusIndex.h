#pragma once

#include "core/Cancellation.h"
#include "core/Hash.h"

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QSqlDatabase>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVector>

#include <optional>

namespace fs {

struct CorpusFirmwareRecord {
    QString sha256;
    QString label;
    QString manufacturer;
    QString deviceFamily;
    QString deviceModel;
    QString hardwareRevision;
    QString versionLabel;
    QString releaseDate;
    QString architecture;
    QString formatKey;
    QString formatLabel;
    QString operatingSystem;
    QString provenance;
    QString collection;
    QStringList tags;
    QString sourcePath;
    QString sourceFilename;
    qint64 size = 0;
    qint64 mtimeMs = 0;
    QString parserVersion;
    QString importStatus = QStringLiteral("indexed"); // indexed | partial | failed
    QString analysisState = QStringLiteral("indexed");
    QStringList limitations;
    QJsonObject externalTools;
    QStringList linkedProjects;
    QString parentSha;
    QString importedAt;
    QString indexedAt;
    int nodeCount = 0;
    int fileCount = 0;
    int filesystemCount = 0;
    int executableCount = 0;
    int packageCount = 0;
    int certificateCount = 0;
    int artifactCount = 0;
    int symbolCount = 0;
    int componentCount = 0;
    int matchedReferences = 0;
    bool truncated = false;
};

struct CorpusAddOptions {
    QString label;
    QString manufacturer;
    QString deviceFamily;
    QString deviceModel;
    QString hardwareRevision;
    QString versionLabel; // explicit user/research metadata; never guessed from filename
    QString releaseDate;
    QString architecture;
    QString operatingSystem;
    QString provenance;
    QString collection;
    QStringList tags;
    QString parentSha;
    QStringList linkedProjects;
    QHash<QString, QString> externalTools; // tool id -> observed version/configuration
    bool includeUefi = true;
    bool includeEmbedded = true;
    bool includeComponents = true;
    bool includeSecurity = true;
    bool includeDependencies = true;
    bool forceReindex = false;
    int maxArtifacts = 40000;
    int maxArtifactsPerKind = 20000;
    int maxSymbols = 120000;
    int maxStrings = 24000;
    uint64_t maxArtifactBytes = 32ULL * 1024 * 1024;
    uint64_t maxIndexHashBytes = 384ULL * 1024 * 1024;
    bool deterministicTimestamp = false;
};

struct CorpusArtifactRecord {
    qint64 occurrenceId = 0;
    QString sha256;
    QString firmwareSha;
    uint64_t size = 0;
    QString kind;
    QString scope;
    QString path;
    QString name;
    QString origin; // original | extracted | decompressed | reconstructed | normalized | external_tool_metadata
    uint64_t sourceOffset = kInvalidOffset;
    bool derived = false;
    QString provenance;
    QString toolVersion;
    QJsonObject metadata;
    QString createdAt;
};

struct CorpusBinaryFeatureRecord {
    QString firmwareSha;
    QString artifactSha;
    QString schemaVersion;
    QString algorithm;
    QString formatKey;
    QString architecture;
    int bits = 0;
    QString endianness;
    uint64_t size = 0;
    QString rawSha256;
    QString normalizedSha256;
    QString featureJson;
    QString createdAt;
};

struct CorpusComponentRecord {
    QString firmwareSha;
    QString layer; // uefi | embedded
    QString componentId;
    QString name;
    QString vendor;
    QString componentType;
    QString version;
    QString versionConfidence;
    QString identificationState;
    QString confidence;
    QString source;
    QStringList evidenceIds;
    QStringList sourcePaths;
    QStringList conflicts;
    QString provenanceSummary;
    QString createdAt;
};

struct CorpusPackageRecord {
    QString firmwareSha;
    QString manager;
    QString name;
    QString version;
    QString architecture;
    QString status;
    QString depends;
    QString sourcePath;
    QStringList evidence;
};

struct CorpusSymbolRecord {
    QString firmwareSha;
    QString artifactSha;
    QString name;
    QString direction; // import | export | package | acpi_candidate | string_token
    QString kind; // function_or_symbol | method_candidate | ...
    QString sourcePath;
};

struct CorpusStringRecord {
    QString firmwareSha;
    QString artifactSha;
    QString value;
    QString kind; // text_line | binary_string
    QString sourcePath;
};

struct CorpusGenealogyLink {
    QString parentSha;
    QString childSha;
    QString relation; // explicit_parent | probable_ancestor | shared_content
    QString confidence; // confirmed_user_metadata | probable | heuristic
    double score = 0.0;
    QJsonObject evidence;
    QString createdAt;
};

struct CorpusLabRecord {
    QString id;
    QString kind; // lab_app | lab_firmware | build_manifest | experiment_manifest | experiment_result | serial_trace | qmp_events |
        // instrumentation | acpi_observation | smbios_observation | nvram_diff | experiment_comparison | hardware_scope | lab_dossier
    QString title;
    QString firmwareSha;
    QString sha256;
    QString artifactKind;
    QString path;
    QString labId;
    QString experimentId;
    QString schema;
    QString createdAt;
    QJsonObject metadata;
};

struct CorpusObservationRecord {
    QString sha256; // canonical document digest (dedupe key)
    QString documentId;
    QString documentType;
    QString observationDomain;
    QString schema;
    bool synthetic = false;
    QString sourceId;
    QString manufacturer;
    QString productName;
    QString boardProduct;
    QString firmwareSha;
    QString observedAt;
    QString importedAt;
    QJsonObject metadata;
};

struct CorpusCampaignRecord {
    QString id;
    QString schema;
    QString name;
    QString state;
    QString workspace;
    QString createdAt;
    QString updatedAt;
    QString manifestSha256;
    QJsonObject manifest;
    QJsonObject result;
    QJsonObject metadata;
};

struct InvestigationCaseRecord {
    QString id;
    QString title;
    QString description;
    QString status; // open | active | on_hold | resolved | closed | archived
    QString createdAt;
    QString modifiedAt;
    QJsonObject metadata;
};

struct CaseEvidenceRecord {
    QString id;
    QString caseId;
    QString kind;
    QString domain;
    QString title;
    QString description;
    QString sha256;
    QString sourceRef;
    QString availability; // available | missing | redacted | superseded | unresolved_in_corpus | unverifiable
    QJsonObject metadata;
    QString createdAt;
    bool resolvedInCorpus = false;
    QString resolutionDetail;
};

struct CaseHypothesisRecord {
    QString id;
    QString caseId;
    QString title;
    QString statement;
    QString status; // proposed | supported | contradicted | inconclusive | rejected | open
    QString createdAt;
    QString updatedAt;
    QJsonObject metadata;
};

struct CaseFindingRecord {
    QString id;
    QString caseId;
    QString hypothesisId;
    QString title;
    QString statement;
    QString classification; // analyst_authored | derived_from_evidence | parser_fact | hypothesis_evaluation
    QString createdAt;
    QJsonObject metadata;
};

struct CaseEvidenceLinkRecord {
    QString subjectKind; // hypothesis | finding
    QString subjectId;
    QString evidenceId;
    QString relation; // supporting | contradicting | contextual
    QString note;
    QString caseId;
    QString evidenceTitle;
    QString evidenceDomain;
    QString evidenceAvailability;
    QString evidenceSha256;
    QString createdAt;
};

struct CorpusQuery {
    QString mode; // artifacts (default) | components | symbols | strings | firmwares | lab
    QString text; // case-insensitive substring search across indexed fields
    QString kind; // artifact kind: exact value or prefix when ending with '.'
    QString firmwareSha;
    QString manufacturer;
    QString deviceFamily;
    QString deviceModel;
    QString versionLabel;
    QString architecture;
    QString formatKey;
    QString collection;
    QString tag;
    QString artifactType; // executable | library | kernel_module | certificate | acpi | filesystem | ...
    QString componentId;
    QString componentLayer;
    QString componentName;
    QString evidenceClass;
    QString direction;
    QString sha256;
    QString experimentId;
    QString path;
    QString guid;
    QString libraryName;
    QString acpiMethod;
    QString symbol;
    QString caseId;
    QString subjectKind;
    QString subjectId;
    QString relation;
    QString status;
    QString documentType;
    QString observationDomain;
    QString campaignId;
    bool unresolvedOnly = false;
    bool includeReferences = false;
    int limit = 200;
    int offset = 0;
};

struct CorpusQueryResult {
    bool ok = false;
    QString error;
    QString mode; // artifacts | components | symbols | strings | firmwares
    int total = 0;
    int limit = 200;
    int offset = 0;
    bool hasMore = false;
    QVector<CorpusFirmwareRecord> firmwares;
    QVector<CorpusArtifactRecord> artifacts;
    QVector<CorpusComponentRecord> components;
    QVector<CorpusSymbolRecord> symbols;
    QVector<CorpusStringRecord> strings;
    QVector<CorpusLabRecord> labRecords;
    QVector<CorpusObservationRecord> observations;
    QVector<CorpusCampaignRecord> campaigns;
    QVector<InvestigationCaseRecord> cases;
    QVector<CaseEvidenceRecord> caseEvidence;
    QVector<CaseHypothesisRecord> caseHypotheses;
    QVector<CaseFindingRecord> caseFindings;
    QVector<CaseEvidenceLinkRecord> caseEvidenceLinks;
};

struct CorpusCaseSearchRecord {
    QString kind; // investigation_case | case_evidence | case_hypothesis | case_finding | case_evidence_link
    QString caseId;
    QString id;
    QString title;
    QString snippet;
};

struct CorpusSummary {
    bool ok = false;
    QString error;
    QString rootPath;
    QString databasePath;
    QString schemaVersion;
    int firmwareCount = 0;
    int artifactOccurrenceCount = 0;
    int uniqueArtifactCount = 0;
    int sharedArtifactCount = 0;
    int sharedArtifactOccurrences = 0;
    int componentCount = 0;
    int packageCount = 0;
    int symbolCount = 0;
    int stringCount = 0;
    int genealogyLinkCount = 0;
    int observationCount = 0;
    int caseCount = 0;
    int campaignCount = 0;
    int bundleVerificationCount = 0;
    int binaryFeatureCount = 0;
    qint64 artifactMetadataBytes = 0;
    qint64 databaseSizeBytes = 0;
    bool truncated = false;
};

struct CorpusVerifyResult {
    bool ok = false;
    QString error;
    QString sha256;
    QString path;
    QString status; // ok | modified | missing | error
    QString expectedSha256;
    QString actualSha256;
    qint64 expectedSize = 0;
    qint64 actualSize = -1;
    QString detail;
};

/// Persistent local multi-firmware research corpus backed by one SQLite database inside an
/// explicitly chosen directory. Firmware bytes are never copied into SQLite; derived artifacts
/// are represented by SHA-256 content identity, bounded metadata and full provenance. A single
/// CorpusIndex instance is intended for one thread, matching ProjectStore; callers may open
/// separate instances sequentially from workers.
class CorpusIndex {
public:
    static constexpr int kSchemaVersion = 4;
    static constexpr const char *kDatabaseFileName = "corpus.sqlite";
    static constexpr const char *kSchemaId = "firmwarescope.research-corpus.v1";

    CorpusIndex();
    ~CorpusIndex();
    CorpusIndex(const CorpusIndex &) = delete;
    CorpusIndex &operator=(const CorpusIndex &) = delete;

    /// Create a new corpus directory/database. Refuses an existing non-empty directory, symlink or
    /// existing database; never overwrites.
    bool createNew(const QString &rootDirectory, QString *error = nullptr);
    bool open(const QString &rootDirectory, QString *error = nullptr);
    /// Open an existing current-schema corpus without migrations, cleanup or writes. Used by
    /// read-only global search, health inspection and backup verification. Rejects older schemas
    /// with an explicit migration-required error rather than modifying the database.
    bool openReadOnly(const QString &rootDirectory, QString *error = nullptr);
    /// Consistent SQLite snapshot of the open corpus database to a new destination file (0600).
    bool backupDatabase(const QString &destinationPath, QString *error = nullptr) const;
    void close();
    [[nodiscard]] bool isOpen() const noexcept { return open_; }
    [[nodiscard]] QString rootPath() const { return rootPath_; }
    [[nodiscard]] QString databasePath() const { return databasePath_; }
    [[nodiscard]] int schemaVersion() const noexcept { return schemaVersion_; }

    /// Register/index one firmware file. Duplicate full-image SHA-256 returns the existing record
    /// (insertedOut=false) and only updates explicit metadata unless forceReindex is set.
    bool addFirmware(const QString &imagePath, const CorpusAddOptions &options, CorpusFirmwareRecord *out = nullptr,
                     bool *insertedOut = nullptr, QString *error = nullptr, const CancellationToken &token = {},
                     const ProgressFn &progress = {});
    bool updateFirmwareMetadata(const QString &sha256, const CorpusAddOptions &options, QString *error = nullptr);
    bool removeFirmware(const QString &sha256, QString *error = nullptr);
    bool rebuildFirmware(const QString &sha256, const CorpusAddOptions &options, QString *error = nullptr,
                         const CancellationToken &token = {}, const ProgressFn &progress = {});
    [[nodiscard]] CorpusVerifyResult verifyFirmware(const QString &sha256, const CancellationToken &token = {}) const;
    [[nodiscard]] int verifyAll(QVector<CorpusVerifyResult> *out = nullptr, const CancellationToken &token = {}) const;

    [[nodiscard]] QVector<CorpusFirmwareRecord> firmwares(QString *error = nullptr) const;
    [[nodiscard]] std::optional<CorpusFirmwareRecord> firmware(const QString &sha256, QString *error = nullptr) const;
    [[nodiscard]] CorpusSummary summary(QString *error = nullptr) const;

    [[nodiscard]] QVector<CorpusArtifactRecord> artifactsForFirmware(const QString &sha256, int maxResults = 50000,
                                                                     QString *error = nullptr) const;
    [[nodiscard]] QVector<CorpusArtifactRecord> occurrencesForHash(const QString &artifactSha256, QString *error = nullptr) const;
    [[nodiscard]] std::optional<CorpusArtifactRecord> artifactByOccurrenceId(qint64 occurrenceId, QString *error = nullptr) const;
    [[nodiscard]] QVector<CorpusComponentRecord> componentsForFirmware(const QString &sha256, QString *error = nullptr) const;
    [[nodiscard]] QVector<CorpusPackageRecord> packagesForFirmware(const QString &sha256, QString *error = nullptr) const;
    [[nodiscard]] QVector<CorpusSymbolRecord> symbolsForFirmware(const QString &sha256, int maxResults = 120000,
                                                                 QString *error = nullptr) const;
    [[nodiscard]] QVector<CorpusStringRecord> stringsForFirmware(const QString &sha256, int maxResults = 24000,
                                                                 QString *error = nullptr) const;
    [[nodiscard]] QJsonObject analysesForFirmware(const QString &sha256, QString *error = nullptr) const;
    /// Additive schema v4: versioned normalized executable feature records (metadata-only JSON, no bytes).
    [[nodiscard]] QVector<CorpusBinaryFeatureRecord> binaryFeaturesForFirmware(const QString &sha256, QString *error = nullptr) const;
    [[nodiscard]] QVector<CorpusBinaryFeatureRecord> allBinaryFeatures(int maxResults = 50000, QString *error = nullptr) const;
    bool replaceBinaryFeatures(const QString &firmwareSha, const QVector<CorpusBinaryFeatureRecord> &records, QString *error = nullptr);
    [[nodiscard]] QVector<CorpusGenealogyLink> genealogyLinks(QString *error = nullptr) const;
    bool addGenealogyLink(const CorpusGenealogyLink &link, QString *error = nullptr);
    bool clearGenealogyLinks(QString *error = nullptr);
    [[nodiscard]] QHash<QString, int> sharedArtifactCounts(QString *error = nullptr) const;

    /// Bounded metadata-only laboratory observation records attached to the corpus. Laboratory
    /// records never store firmware bytes, variable values, private keys or raw serial logs.
    bool addLabRecord(const CorpusLabRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<CorpusLabRecord> labRecords(const QString &kind = QString(), const QString &text = QString(),
                                                      int limit = 200, int offset = 0, QString *error = nullptr) const;

    /// Structured bounded query over indexed metadata, components, symbols, strings and firmwares.
    [[nodiscard]] CorpusQueryResult query(const CorpusQuery &query, QString *error = nullptr,
                                          const CancellationToken &token = {}) const;

    /// Bounded exact artifact match: every firmware occurrence with this SHA-256.
    [[nodiscard]] QVector<CorpusArtifactRecord> findExactArtifact(const QString &artifactSha256, QString *error = nullptr) const;
    /// Bounded list of indexed executable artifacts for similarity/lineage analysis.
    [[nodiscard]] QVector<CorpusArtifactRecord> executableArtifacts(int maxResults = 20000, QString *error = nullptr) const;

    /// Verify SQLite structural/foreign-key integrity and remove unreferenced artifact content rows.
    bool integrityCheck(QString *error = nullptr) const;
    int cleanupOrphanedContents(QString *error = nullptr);

    // 0.9.0: metadata-only external observations, portable cases, experiment campaigns and bundle verifications.
    bool importObservationBytes(const QByteArray &exchangeBytes, bool *inserted = nullptr, QString *error = nullptr,
                                const CancellationToken &token = {});
    [[nodiscard]] QVector<CorpusObservationRecord> observations(const QString &documentType = QString(), const QString &domain = QString(),
                                                                const QString &text = QString(), int limit = 200, int offset = 0,
                                                                QString *error = nullptr) const;
    [[nodiscard]] std::optional<CorpusObservationRecord> observation(const QString &sha256, QString *error = nullptr) const;
    [[nodiscard]] QByteArray observationDocumentBytes(const QString &sha256, QString *error = nullptr) const;
    bool deleteObservation(const QString &sha256, QString *error = nullptr);

    bool upsertCampaign(const CorpusCampaignRecord &record, QString *error = nullptr);
    [[nodiscard]] std::optional<CorpusCampaignRecord> campaign(const QString &id, QString *error = nullptr) const;
    [[nodiscard]] QVector<CorpusCampaignRecord> campaigns(const QString &state = QString(), const QString &text = QString(), int limit = 200,
                                                          int offset = 0, QString *error = nullptr) const;
    /// Bounded text search across investigation case metadata, evidence, hypotheses, findings and
    /// evidence links. Returns metadata/snippets only, never executes or interprets text.
    [[nodiscard]] QVector<CorpusCaseSearchRecord> searchCaseRecords(const QString &text, const QString &kind = QString(),
                                                                    int limit = 100, int offset = 0, QString *error = nullptr) const;

    bool addInvestigationCase(const InvestigationCaseRecord &record, QString *error = nullptr);
    bool updateInvestigationCase(const QString &id, const QString &title, const QString &description, const QString &status,
                                 const QJsonObject &metadata, QString *error = nullptr);
    [[nodiscard]] std::optional<InvestigationCaseRecord> investigationCase(const QString &id, QString *error = nullptr) const;
    [[nodiscard]] QVector<InvestigationCaseRecord> investigationCases(const QString &status = QString(), const QString &text = QString(),
                                                                      int limit = 200, int offset = 0, QString *error = nullptr) const;
    bool deleteInvestigationCase(const QString &id, QString *error = nullptr);

    bool addCaseEvidence(const CaseEvidenceRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<CaseEvidenceRecord> caseEvidence(const QString &caseId, QString *error = nullptr) const;
    [[nodiscard]] std::optional<CaseEvidenceRecord> caseEvidenceItem(const QString &evidenceId, QString *error = nullptr) const;
    bool deleteCaseEvidence(const QString &evidenceId, QString *error = nullptr);

    bool addCaseHypothesis(const CaseHypothesisRecord &record, QString *error = nullptr);
    bool updateCaseHypothesisStatus(const QString &id, const QString &status, QString *error = nullptr);
    [[nodiscard]] QVector<CaseHypothesisRecord> caseHypotheses(const QString &caseId, QString *error = nullptr) const;
    bool deleteCaseHypothesis(const QString &id, QString *error = nullptr);

    bool addCaseFinding(const CaseFindingRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<CaseFindingRecord> caseFindings(const QString &caseId, QString *error = nullptr) const;
    bool deleteCaseFinding(const QString &id, QString *error = nullptr);

    bool addCaseEvidenceLink(const CaseEvidenceLinkRecord &link, QString *error = nullptr);
    bool removeCaseEvidenceLink(const QString &subjectKind, const QString &subjectId, const QString &evidenceId, const QString &relation,
                                QString *error = nullptr);
    [[nodiscard]] QVector<CaseEvidenceLinkRecord> caseEvidenceLinks(const QString &caseId, const QString &subjectId = QString(),
                                                                    QString *error = nullptr) const;

    bool importCaseBundleTransaction(const QJsonObject &bundle, const QJsonObject &verification, const QString &bundleSha256,
                                     QJsonObject *importedOut = nullptr, QString *error = nullptr);

    bool recordBundleVerification(const QString &id, const QString &caseId, const QString &bundleSha256, const QString &schemaName,
                                  const QString &integrityStatus, const QString &signatureStatus, const QString &signerStatus,
                                  const QString &verifiedAt, const QJsonObject &verificationJson, QString *error = nullptr);
    [[nodiscard]] QJsonObject bundleVerifications(const QString &caseId = QString(), int limit = 200, QString *error = nullptr) const;
    bool deleteBundleVerification(const QString &id, QString *error = nullptr);

private:
    bool openConnection(const QString &databasePath, bool create, QString *error, bool readOnly = false);
    bool exec(const QString &sql, QString *error, const QVariantList &binds = {}) const;
    bool createSchema(QString *error);
    bool applyMetadataUpdate(const QString &sha256, const CorpusAddOptions &options, bool replaceFields, QString *error);
    bool insertIndexedData(CorpusFirmwareRecord &record, const QVector<CorpusArtifactRecord> &artifacts,
                           const QVector<CorpusComponentRecord> &components, const QVector<CorpusPackageRecord> &packages,
                           const QVector<CorpusSymbolRecord> &symbols, const QVector<CorpusStringRecord> &strings,
                           const QJsonObject &analyses, const QVector<CorpusBinaryFeatureRecord> &binaryFeatures,
                           QString *error, const CancellationToken &token);
    bool deleteFirmwareData(const QString &sha256, QString *error) const;

    QString connectionName_;
    QSqlDatabase db_;
    QString rootPath_;
    QString databasePath_;
    bool open_ = false;
    bool readOnly_ = false;
    int schemaVersion_ = 0;
};

[[nodiscard]] QJsonObject corpusFirmwareToJson(const CorpusFirmwareRecord &record);
[[nodiscard]] QJsonObject corpusArtifactToJson(const CorpusArtifactRecord &record);
[[nodiscard]] QJsonObject corpusBinaryFeatureToJson(const CorpusBinaryFeatureRecord &record);
[[nodiscard]] QJsonObject corpusComponentToJson(const CorpusComponentRecord &record);
[[nodiscard]] QJsonObject corpusPackageToJson(const CorpusPackageRecord &record);
[[nodiscard]] QJsonObject corpusSymbolToJson(const CorpusSymbolRecord &record);
[[nodiscard]] QJsonObject corpusStringToJson(const CorpusStringRecord &record);
[[nodiscard]] QJsonObject corpusGenealogyLinkToJson(const CorpusGenealogyLink &link);
[[nodiscard]] QJsonObject corpusLabRecordToJson(const CorpusLabRecord &record);
[[nodiscard]] QJsonObject corpusSummaryToJson(const CorpusSummary &summary);
[[nodiscard]] QJsonObject corpusVerifyToJson(const CorpusVerifyResult &verify);
[[nodiscard]] QJsonObject corpusQueryResultToJson(const CorpusQueryResult &result);
[[nodiscard]] QJsonObject corpusObservationToJson(const CorpusObservationRecord &record);
[[nodiscard]] QJsonObject corpusCampaignToJson(const CorpusCampaignRecord &record);
[[nodiscard]] QJsonObject investigationCaseToJson(const InvestigationCaseRecord &record);
[[nodiscard]] QJsonObject caseEvidenceToJson(const CaseEvidenceRecord &record);
[[nodiscard]] QJsonObject caseHypothesisToJson(const CaseHypothesisRecord &record);
[[nodiscard]] QJsonObject caseFindingToJson(const CaseFindingRecord &record);
[[nodiscard]] QJsonObject caseEvidenceLinkToJson(const CaseEvidenceLinkRecord &record);

} // namespace fs
