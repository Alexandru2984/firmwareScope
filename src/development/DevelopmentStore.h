#pragma once

#include "core/Cancellation.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr int kDevelopmentStoreSchemaVersion = 3;

struct DevelopmentWorkspaceRecord {
    QString id;
    QString projectName;
    QString sourceRoot;
    QString revisionLabel;
    QString architecture;
    QString templateId;
    QString trustClass;
    bool buildAuthorized = false;
    QString manifestJson;
    QString metadataJson;
    QString createdAt;
    QString updatedAt;
};

struct DevelopmentToolchainRecord {
    QString id;
    QString name;
    QString kind; // trusted_local_freestanding_uefi | registered_edk2_build | edk2_source_reference
    QString sourceRoot;
    QString toolsJson;
    QString validationJson;
    QString registeredAt;
    QString validatedAt;
};

struct DevelopmentBuildProfileRecord {
    QString id;
    QString name;
    QString projectId;
    QString profileJson;
    QString createdAt;
    QString updatedAt;
};

struct DevelopmentBuildRecord {
    QString id;
    QString profileId;
    QString state; // running | completed | failed | cancelled | timed_out
    QString backend;
    QString startedAt;
    QString finishedAt;
    qint64 durationMs = 0;
    QString sourceDigest;
    QString profileHash;
    QString manifestJson;
    QString logExcerpt;
    QString error;
    QString createdAt;
};

struct DevelopmentBuildArtifactRecord {
    QString buildId;
    QString id;
    QString kind; // uefi_application | object_metadata | link_map | build_manifest
    QString path;
    QString sha256;
    qint64 size = 0;
    QString metadataJson;
};

struct DevelopmentValidationRecord {
    QString id;
    QString buildId;
    QString profileId;
    QString state; // passed | failed | incomplete | cancelled | error
    QString resultJson;
    QString createdAt;
};

struct DevelopmentComparisonRecord {
    QString id;
    QString kind;
    QString leftId;
    QString rightId;
    QString resultJson;
    QString createdAt;
};

struct DevelopmentSourceRevisionRecord {
    QString id;
    QString revisionLabel;
    QString sourceDigest;
    QString capturedAt;
    QString fileManifestJson;
};

struct DevelopmentBuildMatrixRecord {
    QString id;
    QString projectId;
    QString name;
    QString state; // planned | completed | failed | cancelled | partial
    QString matrixJson;
    QString createdAt;
    QString updatedAt;
};

struct DevelopmentValidationMatrixRecord {
    QString id;
    QString projectId;
    QString buildMatrixId;
    QString name;
    QString state; // planned | completed | failed | cancelled | partial
    QString matrixJson;
    QString createdAt;
    QString updatedAt;
};

[[nodiscard]] QString developmentStorePath(const QString &workspaceRoot);
[[nodiscard]] bool createDevelopmentDatabaseV1(const QString &path, QString *error = nullptr);

/// Transaction-safe migration from schema v1 to v2. failAfterStep is a fault-injection hook for
/// tests; production callers pass -1. Any failure rolls back all migration statements.
[[nodiscard]] bool migrateDevelopmentDatabase(const QString &path, int failAfterStep = -1, QString *error = nullptr);

/// SQLite-backed persistent development workspace store (own connection per instance).
class DevelopmentStore {
public:
    DevelopmentStore();
    ~DevelopmentStore();
    DevelopmentStore(const DevelopmentStore &) = delete;
    DevelopmentStore &operator=(const DevelopmentStore &) = delete;

    [[nodiscard]] bool createNew(const QString &path, QString *error = nullptr);
    [[nodiscard]] bool open(const QString &path, QString *error = nullptr);
    [[nodiscard]] bool openReadOnly(const QString &path, QString *error = nullptr);
    void close();
    [[nodiscard]] bool isOpen() const noexcept { return open_; }
    [[nodiscard]] bool isReadOnly() const noexcept { return readOnly_; }
    [[nodiscard]] QString path() const { return path_; }
    [[nodiscard]] int schemaVersion() const noexcept { return schemaVersion_; }

    bool upsertWorkspace(const DevelopmentWorkspaceRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentWorkspaceRecord> listWorkspaces(QString *error = nullptr) const;
    [[nodiscard]] bool workspace(const QString &id, DevelopmentWorkspaceRecord &out, QString *error = nullptr) const;

    bool setPreference(const QString &key, const QJsonObject &value, QString *error = nullptr);
    [[nodiscard]] bool preference(const QString &key, QJsonObject &out, QString *error = nullptr) const;
    [[nodiscard]] QJsonObject preferences(QString *error = nullptr) const;

    bool upsertToolchain(const DevelopmentToolchainRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentToolchainRecord> listToolchains(QString *error = nullptr) const;
    [[nodiscard]] bool toolchain(const QString &id, DevelopmentToolchainRecord &out, QString *error = nullptr) const;
    bool deleteToolchain(const QString &id, QString *error = nullptr);

    bool upsertBuildProfile(const DevelopmentBuildProfileRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentBuildProfileRecord> listBuildProfiles(const QString &projectId = QString(), QString *error = nullptr) const;
    [[nodiscard]] bool buildProfile(const QString &id, DevelopmentBuildProfileRecord &out, QString *error = nullptr) const;

    bool insertBuild(const DevelopmentBuildRecord &record, QString *error = nullptr);
    bool updateBuild(const DevelopmentBuildRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentBuildRecord> listBuilds(int limit = 200, QString *error = nullptr) const;
    [[nodiscard]] bool build(const QString &id, DevelopmentBuildRecord &out, QString *error = nullptr) const;
    bool replaceBuildArtifacts(const QString &buildId, const QVector<DevelopmentBuildArtifactRecord> &artifacts, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentBuildArtifactRecord> buildArtifacts(const QString &buildId, QString *error = nullptr) const;

    bool insertValidation(const DevelopmentValidationRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentValidationRecord> listValidations(const QString &buildId = QString(), QString *error = nullptr) const;
    [[nodiscard]] bool validation(const QString &id, DevelopmentValidationRecord &out, QString *error = nullptr) const;

    bool insertComparison(const DevelopmentComparisonRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentComparisonRecord> listComparisons(const QString &kind = QString(), QString *error = nullptr) const;
    [[nodiscard]] bool comparison(const QString &id, DevelopmentComparisonRecord &out, QString *error = nullptr) const;

    bool insertSourceRevision(const DevelopmentSourceRevisionRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentSourceRevisionRecord> listSourceRevisions(int limit = 200, QString *error = nullptr) const;

    bool upsertBuildMatrix(const DevelopmentBuildMatrixRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentBuildMatrixRecord> listBuildMatrices(int limit = 100, QString *error = nullptr) const;
    [[nodiscard]] bool buildMatrix(const QString &id, DevelopmentBuildMatrixRecord &out, QString *error = nullptr) const;
    bool upsertValidationMatrix(const DevelopmentValidationMatrixRecord &record, QString *error = nullptr);
    [[nodiscard]] QVector<DevelopmentValidationMatrixRecord> listValidationMatrices(int limit = 100, QString *error = nullptr) const;
    [[nodiscard]] bool validationMatrix(const QString &id, DevelopmentValidationMatrixRecord &out, QString *error = nullptr) const;

private:
    bool openInternal(const QString &path, bool readOnly, QString *error);
    bool exec(const QString &sql, QString *error = nullptr);
    QString connectionName_;
    QString path_;
    bool open_ = false;
    bool readOnly_ = false;
    int schemaVersion_ = 0;
};

} // namespace fs
