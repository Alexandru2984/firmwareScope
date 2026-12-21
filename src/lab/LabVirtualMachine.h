#pragma once

#include "core/Cancellation.h"
#include "lab/LabTooling.h"
#include "lab/LabTypes.h"

#include <QJsonObject>
#include <QLocalSocket>
#include <QString>
#include <QStringList>
#include <QVector>

#include <atomic>
#include <functional>

namespace fs {

struct LabQmpMessage {
    bool isGreeting = false;
    bool isReturn = false;
    bool isError = false;
    bool isEvent = false;
    QJsonObject returnValue;
    QString errorClass;
    QString errorDesc;
    LabQmpEvent event;
    QString raw;
    bool malformed = false;
    QString parseError;
};

/// Parse one QMP JSON line (bounded by caller). Event timestamps are normalized to UTC ISO text
/// and relative elapsed milliseconds; unknown event names are retained as generic structured
/// events and malformed records are marked without executing anything.
[[nodiscard]] LabQmpMessage parseLabQmpLine(const QByteArray &line, qint64 elapsedMs, const QString &nowUtc);

/// Bounded QMP client over a local Unix-domain socket. Only explicitly supported laboratory
/// commands are permitted; it is not an arbitrary monitor command bridge.
class LabQmpClient {
public:
    static constexpr int kMaxLineBytes = 1024 * 1024;
    static constexpr qint64 kMaxTotalBytes = 8 * 1024 * 1024;

    explicit LabQmpClient(int timeoutMs = 3000);
    ~LabQmpClient();

    bool connectToSocket(const QString &socketPath, QString *error = nullptr);
    void disconnect();
    [[nodiscard]] bool connected() const;
    bool handshake(QString *error = nullptr);
    bool executeSupported(const QString &command, const QJsonObject &arguments, QJsonObject *returnValue = nullptr,
                          QString *error = nullptr);
    /// Read available bytes and append events. Returns false only on fatal protocol/socket error
    /// when failOnMalformed is true; malformed lines are otherwise captured as events.
    bool pollEvents(QVector<LabQmpEvent> &events, QStringList *protocolErrors = nullptr, bool readAtLeastOne = false,
                    QString *error = nullptr);
    [[nodiscard]] const QStringList &protocolErrors() const { return protocolErrors_; }
    [[nodiscard]] qint64 receivedBytes() const { return receivedBytes_; }

private:
    bool readLine(QByteArray &line, QString *error, bool waitForData);
    bool sendCommand(const QString &command, const QJsonObject &arguments, QString *error);
    bool waitForResponse(const QString &command, QJsonObject *returnValue, QVector<LabQmpEvent> *eventsOut, QString *error);
    QLocalSocket socket_;
    QByteArray buffer_;
    int timeoutMs_ = 3000;
    qint64 receivedBytes_ = 0;
    QStringList protocolErrors_;
};

struct LabRunControl {
    std::atomic<bool> pauseRequested{false};
    std::atomic<bool> resumeRequested{false};
    std::atomic<bool> stopRequested{false};
};

struct LabRunProgress {
    QString state;
    QString message;
    int serialLines = 0;
    int markerCount = 0;
    int qmpEventCount = 0;
    qint64 elapsedMs = 0;
    QString serialLogPath;
    QStringList tailLines;
};
using LabRunProgressFn = std::function<void(const LabRunProgress &)>;

struct LabRunOptions {
    QString workspaceDir;
    QString qemuExecutable; // optional override; otherwise validated from discovery
    bool recoverOrphansBeforeRun = false;
    bool writeResult = true;
    bool allowExplicitUserFirmware = false;
    QString explicitUserTrustReason;
    int startupTimeoutMs = 12000;
    int maxSerialLines = 8000;
    LabRunControl *control = nullptr;
    LabQmpClient *externalQmp = nullptr; // for unit integration tests only
    QString qmpSocketPath; // optional caller-owned short socket path for deep workspaces
};

/// Validate a profile against discovered capabilities and optional OVMF catalog/trust state.
[[nodiscard]] bool validateLabExperimentProfile(const LabExperimentProfile &profile, const LabQemuCapabilities *qemu,
                                                const LabOvmfCatalog *catalog, QString *error = nullptr,
                                                bool checkFiles = true);
[[nodiscard]] QJsonObject labExperimentProfileToJson(const LabExperimentProfile &profile);
[[nodiscard]] LabExperimentProfile labExperimentProfileFromJson(const QJsonObject &object, QString *error = nullptr);
[[nodiscard]] QString labDefaultExperimentProfileJson(const QString &name = {});

[[nodiscard]] bool loadLabExperimentProfileFile(const QString &path, LabExperimentProfile &profile, QString *error = nullptr);
[[nodiscard]] bool saveLabExperimentProfileFile(const QString &path, const LabExperimentProfile &profile, bool overwrite,
                                                QString *error = nullptr);
[[nodiscard]] QStringList validateLabExperimentProfileFields(const LabExperimentProfile &profile);

[[nodiscard]] bool validateLabApplicationImageFile(const QString &path, QString *error = nullptr, QString *sha256Out = nullptr,
                                                   bool *isShellCandidate = nullptr);

/// Run one isolated virtual machine experiment. Constructs QEMU arguments from validated profile
/// fields only (never a shell), copies firmware/variable templates read-only into a private
/// per-experiment directory, uses no network/USB/passthrough/host sharing, captures serial/QMP
/// and always attempts process cleanup. Missing expected markers produce failed/incomplete status.
[[nodiscard]] LabExperimentResult runLabExperiment(const LabExperimentProfile &profile, const LabRunOptions &options = {},
                                                   const CancellationToken &token = {}, const LabRunProgressFn &progress = {});

[[nodiscard]] QJsonObject labExperimentResultToJson(const LabExperimentResult &result);
[[nodiscard]] LabExperimentResult labExperimentResultFromJson(const QJsonObject &object, QString *error = nullptr);
[[nodiscard]] bool loadLabExperimentResultFile(const QString &path, LabExperimentResult &result, QString *error = nullptr);
[[nodiscard]] bool saveLabExperimentResultFile(const QString &path, const LabExperimentResult &result, QString *error = nullptr);
[[nodiscard]] QVector<LabExperimentResult> listLabExperimentResults(const QString &workspaceDir, QString *error = nullptr);
[[nodiscard]] QStringList listLabExperimentIds(const QString &workspaceDir);
[[nodiscard]] bool cancelLabExperiment(const QString &workspaceDir, const QString &experimentId, QString *error = nullptr);
[[nodiscard]] QJsonObject recoverLabWorkspace(const QString &workspaceDir, bool terminateOrphans = true, QString *error = nullptr);

} // namespace fs
