#pragma once

#include <QDateTime>
#include <QHash>
#include <QSqlDatabase>
#include <QString>
#include <QVariantList>
#include <QVector>

#include <optional>

namespace fs {

struct ProjectImage {
    qint64 id = 0;
    QString path;
    QString sha256;
    qint64 size = 0;
    qint64 mtimeMs = 0;
    QString label;
    QString status = QStringLiteral("unverified"); // unverified | ok | modified | missing | relinked
    QString addedAt;
};

struct ProjectBookmark {
    qint64 id = 0;
    qint64 imageId = 0;
    QString nodeKey;
    QString label;
    QString createdAt;
};

struct ProjectNote {
    qint64 id = 0;
    qint64 imageId = 0;
    QString nodeKey;
    QString text;
    QString createdAt;
    QString updatedAt;
};

struct ProjectGuidLabel {
    qint64 id = 0;
    QString guid;
    QString label;
    QString source;
    QString createdAt;
};

struct ProjectSavedSearch {
    qint64 id = 0;
    QString name;
    QString query;
    QString mode;
    QString createdAt;
};

struct ProjectExportRecord {
    qint64 id = 0;
    QString imageSha;
    QString format;
    QString path;
    QString exportedAt;
};

struct ProjectAiMessage {
    qint64 id = 0;
    QString imageSha;
    QString role;
    QString content;
    QString model;
    QString createdAt;
};

/// Persistent, bounded index entity for unified firmware knowledge navigation. Binary payloads are
/// never stored here; only identifiers, names, bounded metadata JSON and searchable text.
struct ProjectKnowledgeEntity {
    qint64 id = 0;
    QString imageSha;
    QString kind;
    QString stableKey;
    QString name;
    QString searchText;
    QString payloadJson;
    QString createdAt;
};

struct ProjectKnowledgeQuery {
    QString text;
    QString kind;
    QString imageSha;
    int limit = 100;
    int offset = 0;
};

struct ProjectKnowledgePage {
    QVector<ProjectKnowledgeEntity> items;
    qint64 total = 0;
    int limit = 100;
    int offset = 0;
    bool hasMore = false;
};

struct ProjectAnnotationHit {
    QString kind; // image | note | bookmark | guid_label | saved_search | profile | artifact_version | comparison
    QString id;
    QString imageSha;
    QString title;
    QString snippet;
};

struct ProjectAnalysisHistory {
    qint64 id = 0;
    QString imageSha;
    QString analysisKind;
    QString status;
    QString detailsJson;
    QString provenance;
    QString createdAt;
};

struct ProjectArtifactVersion {
    qint64 id = 0;
    QString artifactName;
    QString sha256;
    qint64 size = 0;
    QString note;
    QString createdAt;
};

struct ProjectComparisonRecord {
    qint64 id = 0;
    QString oldSha256;
    QString newSha256;
    QString mode;
    QString summaryJson;
    QString createdAt;
};

struct ProjectProfile {
    qint64 id = 0;
    QString name;
    QString kind;
    QString payloadJson;
    QString createdAt;
    QString updatedAt;
};

struct ProjectCacheStats {
    qint64 analysisEntries = 0;
    qint64 analysisBytes = 0;
    qint64 historyEntries = 0;
    qint64 comparisonEntries = 0;
    qint64 exportEntries = 0;
    qint64 profileEntries = 0;
    qint64 artifactVersionEntries = 0;
};

/// SQLite-backed local project store. All methods are intended for one thread (the owning GUI thread
/// or a single test thread). Connections are isolated per instance and closed in the destructor.
class ProjectStore {
public:
    static constexpr int kSchemaVersion = 4;
    static constexpr int kMaxKnowledgeBatch = 4096;
    static constexpr int kMaxKnowledgePage = 500;

    ProjectStore();
    ~ProjectStore();
    ProjectStore(const ProjectStore &) = delete;
    ProjectStore &operator=(const ProjectStore &) = delete;

    /// Create a brand-new project. Never overwrites an existing path.
    bool createNew(const QString &path, QString *error = nullptr);
    /// Create a database at a specific schema version (used by migration tests/tools).
    bool createDatabase(const QString &path, int schemaVersion, QString *error = nullptr);
    bool open(const QString &path, QString *error = nullptr);
    /// Open an existing current-schema project without migrations or writes. Used by read-only
    /// inspection/search/backup. Older schemas require a writable open to migrate.
    bool openReadOnly(const QString &path, QString *error = nullptr);
    void close();
    [[nodiscard]] bool isOpen() const noexcept { return open_; }
    [[nodiscard]] QString path() const { return path_; }
    [[nodiscard]] int schemaVersion() const noexcept { return schemaVersion_; }

    bool addImage(const QString &imagePath, const QString &sha256, qint64 size, qint64 mtimeMs,
                  const QString &label, QString *error = nullptr, qint64 *idOut = nullptr);
    [[nodiscard]] QVector<ProjectImage> images(QString *error = nullptr) const;
    bool removeImage(qint64 imageId, QString *error = nullptr);
    bool relinkImage(qint64 imageId, const QString &newPath, QString *error = nullptr);
    /// Check existence and re-hash the file. Returns status: ok | modified | missing | error.
    [[nodiscard]] QString verifyImage(qint64 imageId, QString *error = nullptr);

    bool addBookmark(qint64 imageId, const QString &nodeKey, const QString &label, QString *error = nullptr);
    bool removeBookmark(qint64 bookmarkId, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectBookmark> bookmarks(qint64 imageId, QString *error = nullptr) const;

    bool addNote(qint64 imageId, const QString &nodeKey, const QString &text, QString *error = nullptr);
    bool removeNote(qint64 noteId, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectNote> notes(qint64 imageId, QString *error = nullptr) const;

    bool addGuidLabel(const QString &guid, const QString &label, const QString &source, QString *error = nullptr);
    bool removeGuidLabel(qint64 labelId, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectGuidLabel> guidLabels(QString *error = nullptr) const;

    bool addSavedSearch(const QString &name, const QString &query, const QString &mode, QString *error = nullptr);
    bool removeSavedSearch(qint64 searchId, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectSavedSearch> savedSearches(QString *error = nullptr) const;

    bool addExportRecord(const QString &imageSha, const QString &format, const QString &path, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectExportRecord> exportHistory(QString *error = nullptr) const;

    bool addAiMessage(const QString &imageSha, const QString &role, const QString &content, const QString &model,
                      QString *error = nullptr);
    bool clearAiMessages(const QString &imageSha, QString *error = nullptr);
    QVector<ProjectAiMessage> aiMessages(const QString &imageSha, QString *error = nullptr) const;

    /// Insert or update bounded knowledge entities in one transaction.
    bool upsertKnowledgeEntities(const QVector<ProjectKnowledgeEntity> &entities, QString *error = nullptr);
    /// Unified, paginated search across artifacts, modules, sections, strings, architectures,
    /// imported functions/symbols/references, annotations and findings.
    [[nodiscard]] ProjectKnowledgePage searchKnowledge(const ProjectKnowledgeQuery &query,
                                                       QString *error = nullptr) const;
    /// Bounded SQL search across project images, notes, bookmarks, GUID labels, saved searches,
    /// profiles, artifact versions and comparison history. Metadata/annotations only.
    [[nodiscard]] QVector<ProjectAnnotationHit> searchAnnotations(const QString &text, int limit = 100, int offset = 0,
                                                                  QString *error = nullptr) const;
    [[nodiscard]] QHash<QString, qint64> knowledgeCounts(const QString &imageSha = {}, QString *error = nullptr) const;
    bool clearKnowledge(const QString &imageSha, QString *error = nullptr);

    bool addAnalysisHistory(const QString &imageSha, const QString &analysisKind, const QString &status,
                            const QString &detailsJson, const QString &provenance, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectAnalysisHistory> analysisHistory(const QString &imageSha = {},
                                                                  int limit = 100, QString *error = nullptr) const;

    // Multiple artifact revisions and reusable workspace/parse profiles.
    bool addArtifactVersion(const QString &artifactName, const QString &sha256, qint64 size,
                            const QString &note, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectArtifactVersion> artifactVersions(const QString &artifactName = {},
                                                                   QString *error = nullptr) const;

    bool saveProfile(const QString &name, const QString &kind, const QString &payloadJson,
                     QString *error = nullptr);
    [[nodiscard]] QVector<ProjectProfile> profiles(QString *error = nullptr) const;
    bool profile(const QString &name, ProjectProfile *out, QString *error = nullptr) const;
    bool removeProfile(const QString &name, QString *error = nullptr);

    // Bounded analysis result cache and comparison history.
    bool putAnalysisCache(const QString &cacheKey, const QString &imageSha, const QString &analysisKind,
                          const QString &parametersJson, const QString &resultJson, QString *error = nullptr);
    bool getAnalysisCache(const QString &cacheKey, QString *resultJson, QString *error = nullptr) const;
    bool removeAnalysisCache(const QString &cacheKey, QString *error = nullptr);
    [[nodiscard]] ProjectCacheStats cacheStats(QString *error = nullptr) const;
    bool pruneCaches(int maxCacheEntries, qint64 maxCacheBytes, int maxHistoryEntries,
                     qint64 *removedCount = nullptr, QString *error = nullptr);

    bool addComparisonRecord(const QString &oldSha256, const QString &newSha256, const QString &mode,
                             const QString &summaryJson, QString *error = nullptr);
    [[nodiscard]] QVector<ProjectComparisonRecord> comparisonHistory(int limit = 100,
                                                                     QString *error = nullptr) const;

    /// Consistent single-file SQLite snapshot; refuses overwrite/symlink, sets 0600.
    bool backupProject(const QString &destinationPath, QString *error = nullptr) const;
    /// Validate and restore a backup into a brand-new project path; migrations run on restore.
    static bool restoreBackup(const QString &backupPath, const QString &newProjectPath, QString *error = nullptr);

    /// Export project metadata and annotations (not firmware bytes) as bounded JSON.
    bool exportManifest(const QString &destinationPath, QString *error = nullptr) const;
    /// Import a manifest into a new project path. Refuses to overwrite; rolls back on failure.
    bool importManifest(const QString &manifestPath, const QString &newProjectPath, QString *error = nullptr);

private:
    bool openConnection(const QString &path, QString *error, bool readOnly = false);
    bool applyMigrations(QString *error, int targetVersion = kSchemaVersion);
    bool exec(const QString &sql, QString *error, const QVariantList &binds = {}) const;
    bool insertImageInternal(const ProjectImage &image, QString *error, qint64 *idOut);
    bool insertBookmarkInternal(qint64 imageId, const QString &nodeKey, const QString &label, const QString &createdAt, QString *error);
    bool insertNoteInternal(qint64 imageId, const QString &nodeKey, const QString &text, const QString &createdAt, QString *error);
    bool insertGuidLabelInternal(const QString &guid, const QString &label, const QString &source, const QString &createdAt, QString *error);

    QString connectionName_;
    QSqlDatabase db_;
    QString path_;
    bool open_ = false;
    int schemaVersion_ = 0;
};

} // namespace fs
