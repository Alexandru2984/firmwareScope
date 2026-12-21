#pragma once

#include "core/Cancellation.h"
#include "intelligence/IntelligenceTypes.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct ForensicEvidenceIdentity {
    QString cacheKey;
    QString sha256;
    QString snapshotDigest;
    QString label;
    QString role = QStringLiteral("firmware_evidence");
    QString sourceFilename;
    uint64_t size = 0;
    QString addedAt;
    QJsonObject metadata;

    QJsonObject toJson() const;
    static ForensicEvidenceIdentity fromJson(const QJsonObject &o);
};

struct ForensicInvestigation {
    QString id;
    QString title;
    QString description;
    QString createdAt;
    QString updatedAt;
    QJsonObject metadata;
    QVector<ForensicEvidenceIdentity> evidence;

    QJsonObject toJson() const;
    static ForensicInvestigation fromJson(const QJsonObject &o);
};

struct ForensicAnnotation {
    QString id;
    QString investigationId;
    QString targetType; // investigation | firmware | module | section | component | finding | certificate | artifact | graph_node | comparison
    QString targetId;
    QString targetPath;
    QString author;
    QString classification = QStringLiteral("note"); // note | observation | hypothesis | conclusion | todo
    QString text;
    QStringList tags;
    QString eventTimestamp; // optional analyst-supplied event date/time (never treated as verified evidence metadata)
    QString createdAt;
    QString updatedAt;
    QJsonObject metadata;

    QJsonObject toJson() const;
    static ForensicAnnotation fromJson(const QJsonObject &o);
};

struct ForensicGhidraRun {
    QString id;
    QString analysisKey;
    QString snapshotDigest;
    QString imageSha256;
    QString moduleId;
    QString modulePath;
    QString moduleGuid;
    QString payloadSha256;
    QString architecture;
    QString format;
    QString ghidraVersion;
    QString javaVersion;
    QString languageId;
    QString compilerSpec;
    QString state; // completed | cached | unavailable | unsupported | cancelled | timed_out | failed
    QString error;
    QString provenance;
    QString projectName;
    QString projectDir;
    qint64 durationMs = 0;
    bool sourceHashVerified = false;
    bool architectureMatch = true;
    bool truncated = false;
    bool cacheHit = false;
    QStringList warnings;
    QStringList errors;
    QStringList limitations;
    QJsonObject resultJson; // structured tool output summary; labels origin/interpretation explicitly
    QString createdAt;

    QJsonObject toJson() const;
    static ForensicGhidraRun fromJson(const QJsonObject &o);
};

struct ForensicTimelineEvent {
    QString id;
    QString timestamp; // ISO-8601 UTC from parsed metadata or analyst-supplied date
    QString timestampSource; // filesystem_mtime_metadata | pe_coff_timestamp | certificate_not_before | certificate_not_after | analyst_supplied
    QString origin; // immutable_scan_metadata | analyst_annotation
    QString targetType;
    QString targetId;
    QString targetPath;
    QString description;
    QString confidence; // parsed_metadata | declared_metadata | analyst_supplied
    QString provenance;
    QString limitation;
    QJsonObject metadata;

    QJsonObject toJson() const;
    static ForensicTimelineEvent fromJson(const QJsonObject &o);
};

struct ForensicTimelineOptions {
    int maxEvents = 512;
};

struct ForensicTimelineResult {
    bool ok = false;
    QString schema = QStringLiteral("firmwarescope.forensics.timeline.v1");
    QVector<ForensicTimelineEvent> metadataEvents;
    QVector<ForensicTimelineEvent> analystEvents;
    bool truncated = false;
    QStringList warnings;
    QStringList limitations;

    QJsonObject toJson() const;
};

/// Build timeline events strictly from verified/parsed metadata present in an immutable snapshot.
/// Never invents timestamps; sources without timestamp values produce no events and explicit limits.
[[nodiscard]] ForensicTimelineResult buildForensicTimeline(const FirmwareAnalysisSnapshot &snapshot,
                                                           const QVector<ForensicAnnotation> &annotations = {},
                                                           const ForensicTimelineOptions &options = {},
                                                           const CancellationToken &token = {});

/// Build timeline events derived from parsed certificate validity periods in the snapshot.
[[nodiscard]] QStringList forensicTimelineTimestampSources();

struct ForensicReportOptions {
    QString timestamp; // empty = SOURCE_DATE_EPOCH or current UTC (volatile execution metadata only)
    QString toolVersion = QString::fromLatin1(kIntelligenceReportVersion);
    int maxHtmlRows = 1500;
};

struct ForensicReportRequest {
    ForensicInvestigation investigation;
    QVector<FirmwareAnalysisResult> analyses;
    QVector<ForensicAnnotation> annotations;
    QVector<ForensicGhidraRun> ghidraRuns;
    QVector<FirmwareComparisonResult> comparisons;
    QVector<QJsonObject> semanticDiffs; // firmwarescope.semantic.intelligence-diff.v1 JSON objects
    QVector<QJsonObject> graphs; // deterministic graph exports (built without mutable annotations)
};

/// Deterministic forensic JSON report. Mutable analyst annotations are kept in a separate section
/// outside analyticalDigest; volatile execution metadata is separate as well.
[[nodiscard]] QJsonObject buildForensicReportJson(const ForensicReportRequest &request,
                                                  const ForensicReportOptions &options = {},
                                                  QString *error = nullptr);

[[nodiscard]] QByteArray renderForensicReportJson(const ForensicReportRequest &request,
                                                  const ForensicReportOptions &options = {},
                                                  QString *error = nullptr);

[[nodiscard]] QByteArray renderForensicReportHtml(const ForensicReportRequest &request,
                                                  const ForensicReportOptions &options = {},
                                                  QString *error = nullptr);

/// Build a report request from an investigation, its linked immutable snapshot results, annotations,
/// Ghidra provenance runs and optional comparison/semantic JSON. Construction is deterministic.
[[nodiscard]] ForensicReportRequest buildForensicReportRequest(const ForensicInvestigation &investigation,
                                                               const QVector<FirmwareAnalysisResult> &analyses,
                                                               const QVector<ForensicAnnotation> &annotations,
                                                               const QVector<ForensicGhidraRun> &ghidraRuns = {},
                                                               const QVector<FirmwareComparisonResult> &comparisons = {},
                                                               const QVector<QJsonObject> &semanticDiffs = {});

} // namespace fs
