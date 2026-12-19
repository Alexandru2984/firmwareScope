#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct LabQmpEvent {
    QString timestampUtc;
    qint64 elapsedMs = 0;
    QString event;
    QJsonObject data;
    QString raw;
    bool malformed = false;
    QString error;
};

struct LabSerialLine {
    int index = 0;
    qint64 elapsedMs = 0;
    QString timestampUtc;
    QString text;
    QString severity; // info | warning | error | debug
};

struct LabSerialEvent {
    int lineIndex = 0;
    qint64 elapsedMs = 0;
    QString timestampUtc;
    QString kind; // marker | instrumentation | app | acpi | smbios | memory | protocol | event | warning | error | summary | console
    QString marker; // e.g. FSLAB:PHASE:entry
    QString severity; // info | warning | error
    QString text;
    QJsonObject data;
};

struct LabMemoryDescriptor {
    int index = 0;
    quint32 type = 0;
    QString typeName;
    quint64 physicalStart = 0;
    quint64 pages = 0;
    quint64 attributes = 0;
    quint64 bytes = 0;
    bool malformed = false;
    QString malformedReason;
};

struct LabAcpiObservation {
    QString signature;
    QString oemId;
    QString oemTableId;
    quint32 length = 0;
    quint8 revision = 0;
    bool checksumValid = false;
    bool checksumKnown = false;
    quint64 physicalAddress = 0;
    quint32 oemRevision = 0;
    bool rootTable = false;
    bool derived = false;
    QString source; // static_firmware | guest_acpi_table_protocol_observation
    QString provenance;
    int namespaceObjects = 0;
    bool namespaceTruncated = false;
};

struct LabSmbiosStructure {
    int index = 0;
    quint8 type = 0;
    quint16 handle = 0;
    quint16 length = 0;
    QString typeName;
    QStringList strings;
};

struct LabSmbiosObservation {
    bool entryFound = false;
    int major = 0;
    int minor = 0;
    quint32 maxStructureSize = 0;
    quint64 tableAddress = 0;
    QVector<LabSmbiosStructure> structures;
    QStringList warnings;
};

struct LabNvramVariable {
    QString name;
    QString guid;
    quint32 attributes = 0;
    QByteArray data;
    QString dataSha256;
    int dataLength = 0;
    qint64 recordOffset = 0;
    QString state;
    bool deleted = false;
};

struct LabNvramStore {
    bool ok = false;
    QString path;
    QString sha256;
    qint64 size = 0;
    QVector<LabNvramVariable> variables;
    int invalidRecords = 0;
    int deletedVariables = 0;
    QStringList warnings;
    QString formatNote;
    QString error;
};

struct LabNvramVariableDiff {
    QString name;
    QString guid;
    QString change; // added | removed | modified | unchanged
    QString beforeSha256;
    QString afterSha256;
    int beforeLength = 0;
    int afterLength = 0;
    quint32 beforeAttributes = 0;
    quint32 afterAttributes = 0;
};

struct LabNvramDiff {
    bool ok = false;
    QString beforeSha256;
    QString afterSha256;
    int beforeCount = 0;
    int afterCount = 0;
    int added = 0;
    int removed = 0;
    int modified = 0;
    int unchanged = 0;
    QStringList addedNames;
    QStringList removedNames;
    QStringList modifiedNames;
    QVector<LabNvramVariableDiff> variables;
    QString limitation;
};

struct LabSerialTrace {
    bool ok = true;
    QString error;
    QVector<LabSerialLine> lines;
    QVector<LabSerialEvent> events;
    QStringList markers;
    QStringList phases;
    QStringList warnings;
    QVector<LabMemoryDescriptor> memoryMap;
    int memoryOverlapCount = 0;
    int memoryMalformedCount = 0;
    quint64 memoryCoveredPages = 0;
    QVector<LabAcpiObservation> acpiTables;
    LabSmbiosObservation smbios;
    QStringList protocols;
    QJsonObject systemInfo;
    bool truncated = false;
    int warningCount = 0;
    int errorCount = 0;
    int rawBytes = 0;
};

struct LabExperimentProfile {
    QString schema = QStringLiteral("firmwarescope.lab.experiment-profile.v1");
    int formatVersion = 1;
    QString id;
    QString name;
    QString description;
    QString firmwareCodePath;
    QString firmwareCodeSha256;
    QString firmwareVarsPath;
    QString firmwareVarsSha256;
    QString firmwareTrustClass;
    QString firmwareProvenance;
    QString trustReason;
    QString applicationPath;
    QString applicationSha256;
    QString applicationId;
    QString entryMode = QStringLiteral("direct_efi"); // direct_efi | shell_lab_app
    QString shellPath;
    QString shellSha256;
    QString machine = QStringLiteral("q35");
    QString acceleration = QStringLiteral("tcg");
    QString cpuModel = QStringLiteral("qemu64");
    int cpuCount = 1;
    int memoryMiB = 256;
    QString display = QStringLiteral("none");
    int timeoutMs = 60000;
    int maxSerialBytes = 4 * 1024 * 1024;
    bool sandbox = true;
    QStringList expectedMarkers = {QStringLiteral("FSLAB:DONE:0")};
    QStringList requiredCapabilities;
    QJsonObject analysisOptions;
};

struct LabExperimentResult {
    bool ok = false;
    QString schema = QStringLiteral("firmwarescope.lab.experiment-result.v1");
    QString state; // created | validating | preparing | starting | running | paused | completed | stopping | cancelled | timed_out | failed
    QString error;
    QString experimentId;
    QString profileId;
    QString profileName;
    QString workspacePath;
    QString workDir;
    QString startedAt;
    QString finishedAt;
    qint64 durationMs = 0;
    qint64 preparationMs = 0;
    qint64 qemuStartupMs = 0;
    qint64 timeToFirstMarkerMs = 0;
    int qemuExitCode = -1;
    bool timedOut = false;
    bool cancelled = false;
    bool markersComplete = false;
    bool serialTruncated = false;
    bool processCleanedUp = false;
    QString cleanupDetail;
    QString firmwareCodePath;
    QString firmwareCodeSha256;
    QString firmwareVarsPath;
    QString firmwareVarsSha256;
    QString applicationPath;
    QString applicationSha256;
    QString applicationId;
    QString entryMode;
    QString qemuExecutable;
    QString qemuVersion;
    QStringList qemuArguments;
    QJsonObject effectiveConfig;
    QJsonObject profileSnapshot;
    QString serialLogPath;
    QString qemuStdoutPath;
    QString qemuStderrPath;
    QString qmpSocketPath;
    QString manifestPath;
    qint64 serialBytes = 0;
    QStringList expectedMarkers;
    QStringList markersFound;
    QStringList markersMissing;
    QJsonObject hardwareScope;
    LabSerialTrace trace;
    QVector<LabQmpEvent> qmpEvents;
    LabNvramStore nvramBefore;
    LabNvramStore nvramAfter;
    LabNvramDiff nvramDiff;
    QVector<LabSerialLine> serialLines;
    QStringList exportedEvidenceIds;
    QStringList limitations;
    QStringList warnings;
};

struct LabAcpiCorrelation {
    QString signature;
    QString oemId;
    QString oemTableId;
    QString staticSha256;
    QString runtimeStatus; // matched_header_plausible | signature_only | runtime_only | static_only | metadata_mismatch
    int staticLength = 0;
    int runtimeLength = 0;
    quint8 staticRevision = 0;
    quint8 runtimeRevision = 0;
    bool staticChecksumValid = false;
    bool runtimeChecksumValid = false;
    QString note;
};

struct LabRuntimeCorrelation {
    QString schema = QStringLiteral("firmwarescope.lab.correlation.v1");
    bool ok = false;
    QString error;
    QString firmwarePath;
    QString firmwareSha256;
    QString experimentId;
    QString buildArtifactSha256;
    QString sourceCommit;
    QVector<LabAcpiCorrelation> acpi;
    int acpiStaticCount = 0;
    int acpiRuntimeCount = 0;
    int acpiMatched = 0;
    QJsonArray smbiosObservations;
    QJsonArray memorySummary;
    QJsonArray nvramChanges;
    QVector<QJsonObject> evidenceEdges;
    QStringList limitations;
    QJsonObject toJson() const;
};

struct LabStaticObservations {
    bool ok = false;
    QString error;
    QString firmwarePath;
    QString firmwareSha256;
    qint64 size = 0;
    QString formatKey;
    QString parserVersion;
    int nodeCount = 0;
    int firmwareVolumeCount = 0;
    bool truncated = false;
    QVector<LabAcpiObservation> acpiTables;
    QString acpiBackend;
    int acpiNamespaceObjects = 0;
    bool acpiTruncated = false;
    QStringList warnings;
    QStringList limitations;
};

struct LabExperimentComparison {
    bool ok = false;
    QString error;
    QString schema = QStringLiteral("firmwarescope.lab.comparison.v1");
    QString leftExperimentId;
    QString rightExperimentId;
    int leftDurationMs = 0;
    int rightDurationMs = 0;
    QString leftFirmwareSha;
    QString rightFirmwareSha;
    QString leftApplicationSha;
    QString rightApplicationSha;
    QString leftQemuVersion;
    QString rightQemuVersion;
    QStringList firmwareChanged;
    QStringList configurationChanged;
    QStringList markersAdded;
    QStringList markersRemoved;
    QStringList markersCommon;
    QStringList phasesAdded;
    QStringList phasesRemoved;
    int serialLinesLeft = 0;
    int serialLinesRight = 0;
    int serialLinesDifferent = 0;
    int qmpEventsLeft = 0;
    int qmpEventsRight = 0;
    int acpiAdded = 0;
    int acpiRemoved = 0;
    int acpiChanged = 0;
    int acpiUnchanged = 0;
    int smbiosStructureDelta = 0;
    QStringList smbiosDifferences;
    LabNvramDiff nvramDiff;
    QStringList environmentalDifferences;
    QStringList behavioralDifferences;
    QStringList conclusions;
    QString limitation;
    QJsonObject toJson() const;
};

} // namespace fs
