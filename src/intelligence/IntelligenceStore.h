#pragma once

#include "intelligence/IntelligenceTypes.h"

#include <QJsonObject>
#include <QSqlDatabase>
#include <QString>
#include <QVector>

namespace fs {

/// SQLite-backed repository for deterministic intelligence analysis snapshots and comparisons.
/// Stores metadata/analytical snapshots only (never raw firmware bytes or extracted payloads).
/// One instance is intended for one thread; open a local instance per worker/controller call.
class IntelligenceStore {
public:
    static constexpr int kSchemaVersion = 1;
    static constexpr int kMaxResultJsonBytes = 64 * 1024 * 1024;

    IntelligenceStore();
    ~IntelligenceStore();
    IntelligenceStore(const IntelligenceStore &) = delete;
    IntelligenceStore &operator=(const IntelligenceStore &) = delete;

    /// Open or create a store at `path`, creating schema v1 transactionally. Existing future/newer
    /// schemas are refused without modification. Parent directory must already exist or be creatable.
    bool open(const QString &path, QString *error = nullptr);
    void close();
    [[nodiscard]] bool isOpen() const noexcept { return open_; }
    [[nodiscard]] QString path() const { return path_; }
    [[nodiscard]] int schemaVersion() const noexcept { return schemaVersion_; }

    bool putAnalysis(const FirmwareAnalysisResult &analysis, const QString &snapshotDigest, QString *error = nullptr);
    /// Retrieves by cache key and verifies stored analytical digest. Sets cacheHit=true on success.
    bool getAnalysis(const QString &cacheKey, FirmwareAnalysisResult *out, QString *error = nullptr) const;
    bool getAnalysisBySha(const QString &sha256, FirmwareAnalysisResult *out, QString *error = nullptr) const;
    [[nodiscard]] QVector<QJsonObject> listAnalyses(int maxRows = 100, QString *error = nullptr) const;
    [[nodiscard]] bool hasAnalysis(const QString &cacheKey) const;

    bool putComparison(const QString &id, const FirmwareComparisonResult &comparison,
                       const FirmwareAnalysisResult &baseline, const FirmwareAnalysisResult &target,
                       const QString &createdAt, QString *error = nullptr);
    bool getComparison(const QString &id, FirmwareComparisonResult *out, QString *error = nullptr) const;
    [[nodiscard]] QVector<QJsonObject> listComparisons(int maxRows = 100, QString *error = nullptr) const;

private:
    bool ensureSchema(QString *error);
    QSqlDatabase db_;
    QString connectionName_;
    QString path_;
    int schemaVersion_ = 0;
    bool open_ = false;
};

} // namespace fs
