#include "lab/LabVirtualMachine.h"

#include "binary/Binary.h"
#include "core/FormatDetection.h"
#include "core/Hash.h"
#include "core/ProcessRunner.h"
#include "lab/LabCommon.h"
#include "lab/LabEdk2.h"
#include "lab/LabEvidence.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QProcess>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <QScopeGuard>
#include <QUuid>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

QString vmUtcNow()
{
    const QString epoch = qEnvironmentVariable("SOURCE_DATE_EPOCH").trimmed();
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.toLongLong(&ok);
        if (ok && secs > 0)
            return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

QJsonArray strArray(const QStringList &list)
{
    QJsonArray a;
    for (const QString &s : list)
        a.append(s);
    return a;
}

QStringList readStringList(const QJsonValue &v)
{
    QStringList out;
    if (v.isArray()) {
        const QJsonArray a = v.toArray();
        for (int i = 0; i < a.size() && i < 128; ++i)
            out.append(a.at(i).toString().left(500));
    }
    return out;
}

bool isHexSha256(const QString &s)
{
    if (s.size() != 64)
        return false;
    for (const QChar c : s) {
        const ushort u = c.toLower().unicode();
        if (!((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f')))
            return false;
    }
    return true;
}

bool pathHasUnsafeQemuChars(const QString &path)
{
    if (path.isEmpty() || path.size() > 4000)
        return true;
    for (const QChar c : path) {
        if (c.unicode() < 0x20 || c == QLatin1Char(',') || c == QLatin1Char('\n') || c == QLatin1Char('\r'))
            return true;
    }
    return false;
}

bool systemTrustedOvmfPath(const QString &path)
{
    const QFileInfo fi(path);
    const QString canonical = fi.canonicalFilePath().isEmpty() ? fi.absoluteFilePath() : fi.canonicalFilePath();
    return canonical.startsWith(QStringLiteral("/usr/share/OVMF/")) || canonical.startsWith(QStringLiteral("/usr/share/ovmf/")) || canonical.startsWith(QStringLiteral("/usr/share/qemu/")) || canonical.startsWith(QStringLiteral("/usr/lib/ovmf/"));
}

QString newExperimentId()
{
    const QString ts = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString rand = QUuid::createUuid().toString(QUuid::Id128).left(8);
    return QStringLiteral("exp-%1-%2").arg(ts, rand);
}

QJsonObject qmpTimestampInfo(const QJsonValue &ts)
{
    if (!ts.isObject())
        return {};
    const QJsonObject o = ts.toObject();
    const qint64 secs = static_cast<qint64>(o.value(QStringLiteral("seconds")).toDouble(0));
    const int usec = o.value(QStringLiteral("microseconds")).toInt(0);
    if (secs <= 0)
        return {};
    return QJsonObject{{QStringLiteral("utc"), QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).addMSecs(usec / 1000).toString(Qt::ISODateWithMs)}};
}

} // namespace

LabQmpMessage parseLabQmpLine(const QByteArray &line, qint64 elapsedMs, const QString &nowUtc)
{
    LabQmpMessage out;
    out.raw = QString::fromUtf8(line.left(4096));
    if (line.isEmpty() || line.size() > LabQmpClient::kMaxLineBytes) {
        out.malformed = true;
        out.parseError = trLab("QMP line is empty or exceeds the 1 MiB protocol bound.");
        return out;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(line, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        out.malformed = true;
        out.parseError = trLab("Malformed QMP JSON: %1").arg(pe.errorString());
        return out;
    }
    const QJsonObject obj = doc.object();
    if (obj.contains(QStringLiteral("QMP"))) {
        out.isGreeting = true;
        return out;
    }
    if (obj.contains(QStringLiteral("event"))) {
        out.isEvent = true;
        const QString event = obj.value(QStringLiteral("event")).toString();
        if (event.isEmpty() || event.size() > 96) {
            out.malformed = true;
            out.parseError = trLab("QMP event name is empty or oversized.");
            return out;
        }
        for (const QChar c : event) {
            const ushort u = c.unicode();
            if (!((u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') || u == '_')) {
                out.malformed = true;
                out.parseError = trLab("QMP event name contains unsupported characters.");
                return out;
            }
        }
        out.event.event = event;
        out.event.elapsedMs = elapsedMs;
        out.event.raw = out.raw;
        out.event.data = obj.value(QStringLiteral("data")).toObject();
        const QJsonObject ts = qmpTimestampInfo(obj.value(QStringLiteral("timestamp")));
        out.event.timestampUtc = ts.value(QStringLiteral("utc")).toString();
        if (out.event.timestampUtc.isEmpty())
            out.event.timestampUtc = nowUtc;
        return out;
    }
    if (obj.contains(QStringLiteral("return"))) {
        out.isReturn = true;
        out.returnValue = obj.value(QStringLiteral("return")).toObject();
        if (!obj.value(QStringLiteral("return")).isObject() && !obj.value(QStringLiteral("return")).isNull())
            out.returnValue.insert(QStringLiteral("value"), obj.value(QStringLiteral("return")));
        return out;
    }
    if (obj.contains(QStringLiteral("error"))) {
        out.isError = true;
        const QJsonObject err = obj.value(QStringLiteral("error")).toObject();
        out.errorClass = err.value(QStringLiteral("class")).toString().left(80);
        out.errorDesc = err.value(QStringLiteral("desc")).toString().left(300);
        return out;
    }
    out.malformed = true;
    out.parseError = trLab("QMP object does not match greeting, return, error or event structure.");
    return out;
}

LabQmpClient::LabQmpClient(int timeoutMs)
    : timeoutMs_(std::clamp(timeoutMs, 100, 30000))
{
}

LabQmpClient::~LabQmpClient()
{
    disconnect();
}

bool LabQmpClient::connectToSocket(const QString &socketPath, QString *error)
{
    disconnect();
    if (socketPath.isEmpty() || pathHasUnsafeQemuChars(socketPath)) {
        if (error)
            *error = trLab("QMP socket path is empty or contains unsupported control/comma characters.");
        return false;
    }
    const QFileInfo fi(socketPath);
    if (!fi.exists()) {
        if (error)
            *error = trLab("QMP socket does not exist yet: %1").arg(socketPath.left(240));
        return false;
    }
    socket_.connectToServer(socketPath, QIODevice::ReadWrite);
    if (!socket_.waitForConnected(timeoutMs_)) {
        if (error)
            *error = trLab("Cannot connect to QMP socket '%1': %2").arg(socketPath.left(240), socket_.errorString().left(200));
        return false;
    }
    buffer_.clear();
    protocolErrors_.clear();
    receivedBytes_ = 0;
    if (error)
        error->clear();
    return true;
}

void LabQmpClient::disconnect()
{
    if (socket_.state() == QLocalSocket::ConnectedState) {
        socket_.disconnectFromServer();
        if (socket_.state() != QLocalSocket::UnconnectedState)
            socket_.waitForDisconnected(100);
    }
    if (socket_.state() != QLocalSocket::UnconnectedState)
        socket_.abort();
    buffer_.clear();
}

bool LabQmpClient::connected() const
{
    return socket_.state() == QLocalSocket::ConnectedState;
}

bool LabQmpClient::readLine(QByteArray &line, QString *error, bool waitForData)
{
    line.clear();
    for (;;) {
        const qsizetype nl = buffer_.indexOf('\n');
        if (nl >= 0) {
            line = buffer_.left(nl).trimmed();
            buffer_.remove(0, nl + 1);
            if (line.size() > kMaxLineBytes) {
                if (error)
                    *error = trLab("QMP line exceeded the 1 MiB bound.");
                return false;
            }
            return true;
        }
        if (buffer_.size() > kMaxLineBytes) {
            if (error)
                *error = trLab("QMP receive buffer exceeded the 1 MiB bound without a newline.");
            return false;
        }
        if (!waitForData) {
            if (!socket_.bytesAvailable())
                return false;
        }
        if (socket_.bytesAvailable() == 0 && !waitForData)
            return false;
        if (!socket_.waitForReadyRead(waitForData ? timeoutMs_ : 5)) {
            if (!waitForData)
                return false;
            if (socket_.state() != QLocalSocket::ConnectedState) {
                if (error)
                    *error = trLab("QMP socket disconnected while waiting for data.");
                return false;
            }
            if (socket_.bytesAvailable() == 0) {
                if (error)
                    *error = trLab("Timed out waiting for QMP response.");
                return false;
            }
        }
        const QByteArray chunk = socket_.readAll();
        if (chunk.isEmpty() && !waitForData)
            return false;
        receivedBytes_ += chunk.size();
        if (receivedBytes_ > kMaxTotalBytes) {
            if (error)
                *error = trLab("QMP session exceeded the bounded receive limit.");
            return false;
        }
        buffer_.append(chunk);
    }
}

bool LabQmpClient::sendCommand(const QString &command, const QJsonObject &arguments, QString *error)
{
    if (!connected()) {
        if (error)
            *error = trLab("QMP client is not connected.");
        return false;
    }
    QJsonObject cmd{{QStringLiteral("execute"), command}};
    if (!arguments.isEmpty())
        cmd.insert(QStringLiteral("arguments"), arguments);
    const QByteArray line = QJsonDocument(cmd).toJson(QJsonDocument::Compact) + '\n';
    if (line.size() > kMaxLineBytes) {
        if (error)
            *error = trLab("QMP command exceeds the 1 MiB bound.");
        return false;
    }
    if (socket_.write(line) != line.size()) {
        if (error)
            *error = trLab("Cannot write QMP command: %1").arg(socket_.errorString().left(200));
        return false;
    }
    if (!socket_.waitForBytesWritten(timeoutMs_)) {
        if (error)
            *error = trLab("Timed out writing QMP command.");
        return false;
    }
    return true;
}

bool LabQmpClient::waitForResponse(const QString &command, QJsonObject *returnValue, QVector<LabQmpEvent> *eventsOut, QString *error)
{
    QElapsedTimer timer;
    timer.start();
    for (;;) {
        if (timer.elapsed() > timeoutMs_) {
            if (error)
                *error = trLab("Timed out waiting for QMP response to '%1'.").arg(command);
            return false;
        }
        QByteArray line;
        QString readErr;
        if (!readLine(line, &readErr, true)) {
            if (error)
                *error = readErr;
            return false;
        }
        const LabQmpMessage msg = parseLabQmpLine(line, timer.elapsed(), vmUtcNow());
        if (msg.malformed) {
            protocolErrors_.append(msg.parseError.left(240));
            if (error)
                *error = msg.parseError;
            return false;
        }
        if (msg.isEvent) {
            if (eventsOut)
                eventsOut->append(msg.event);
            continue;
        }
        if (msg.isError) {
            if (error)
                *error = trLab("QMP '%1' failed (%2): %3").arg(command, msg.errorClass, msg.errorDesc);
            return false;
        }
        if (msg.isReturn) {
            if (returnValue)
                *returnValue = msg.returnValue;
            return true;
        }
    }
}

bool LabQmpClient::handshake(QString *error)
{
    QByteArray line;
    QElapsedTimer timer;
    timer.start();
    QString readErr;
    if (!readLine(line, &readErr, true)) {
        if (error)
            *error = trLab("Cannot read QMP greeting: %1").arg(readErr);
        return false;
    }
    const LabQmpMessage greeting = parseLabQmpLine(line, timer.elapsed(), vmUtcNow());
    if (!greeting.isGreeting) {
        if (error)
            *error = greeting.malformed ? greeting.parseError : trLab("Unexpected QMP greeting.");
        return false;
    }
    if (!sendCommand(QStringLiteral("qmp_capabilities"), {}, error))
        return false;
    return waitForResponse(QStringLiteral("qmp_capabilities"), nullptr, nullptr, error);
}

bool LabQmpClient::executeSupported(const QString &command, const QJsonObject &arguments, QJsonObject *returnValue, QString *error)
{
    static const QSet<QString> allowed = {QStringLiteral("qmp_capabilities"), QStringLiteral("query-status"), QStringLiteral("stop"),
                                          QStringLiteral("cont"), QStringLiteral("quit")};
    if (!allowed.contains(command)) {
        if (error)
            *error = trLab("QMP command '%1' is not in the supported laboratory whitelist.").arg(command.left(80));
        return false;
    }
    if (!arguments.isEmpty()) {
        if (error)
            *error = trLab("Supported QMP laboratory commands do not accept arguments.");
        return false;
    }
    if (!sendCommand(command, {}, error))
        return false;
    return waitForResponse(command, returnValue, nullptr, error);
}

bool LabQmpClient::pollEvents(QVector<LabQmpEvent> &events, QStringList *protocolErrors, bool readAtLeastOne, QString *error)
{
    if (readAtLeastOne && socket_.bytesAvailable() == 0)
        socket_.waitForReadyRead(5);
    const QByteArray chunk = socket_.readAll();
    if (!chunk.isEmpty()) {
        receivedBytes_ += chunk.size();
        if (receivedBytes_ > kMaxTotalBytes) {
            if (error)
                *error = trLab("QMP session exceeded the bounded receive limit.");
            return false;
        }
        buffer_.append(chunk);
    }
    const qint64 elapsed = QDateTime::currentMSecsSinceEpoch() % 100000000LL;
    const QString now = vmUtcNow();
    for (;;) {
        const qsizetype nl = buffer_.indexOf('\n');
        if (nl < 0)
            break;
        QByteArray line = buffer_.left(nl).trimmed();
        buffer_.remove(0, nl + 1);
        if (line.isEmpty())
            continue;
        const LabQmpMessage msg = parseLabQmpLine(line, elapsed, now);
        if (msg.malformed) {
            protocolErrors_.append(msg.parseError.left(240));
            if (protocolErrors)
                protocolErrors->append(msg.parseError.left(240));
            LabQmpEvent bad;
            bad.malformed = true;
            bad.error = msg.parseError.left(240);
            bad.raw = msg.raw.left(400);
            bad.elapsedMs = elapsed;
            bad.timestampUtc = now;
            events.append(bad);
        } else if (msg.isEvent) {
            events.append(msg.event);
        } else {
            // Stray returns/errors not associated with an active request are retained as protocol
            // diagnostics rather than silently discarded.
            protocolErrors_.append(msg.isError ? (msg.errorClass + QLatin1Char(':') + msg.errorDesc) : QStringLiteral("unexpected QMP return message"));
        }
    }
    return true;
}

bool validateLabApplicationImageFile(const QString &path, QString *error, QString *sha256Out, bool *isShellCandidate)
{
    if (isShellCandidate)
        *isShellCandidate = false;
    QByteArray bytes;
    if (!labReadRegularFile(path, 16 * 1024 * 1024, bytes, error))
        return false;
    if (bytes.size() < 512 || bytes.size() > 16 * 1024 * 1024) {
        if (error)
            *error = trLab("Lab application image size is outside the 512-byte to 16 MiB bound.");
        return false;
    }
    const uchar *p = reinterpret_cast<const uchar *>(bytes.constData());
    if (bytes.size() < 0x40 || p[0] != 'M' || p[1] != 'Z') {
        if (error)
            *error = trLab("Lab application '%1' is not a PE/COFF EFI image.").arg(path.left(240));
        return false;
    }
    const quint32 peOff = static_cast<quint32>(p[0x3c]) | (static_cast<quint32>(p[0x3d]) << 8) | (static_cast<quint32>(p[0x3e]) << 16) | (static_cast<quint32>(p[0x3f]) << 24);
    if (peOff + 24 > static_cast<quint32>(bytes.size()) || p[peOff] != 'P' || p[peOff + 1] != 'E' || p[peOff + 2] != 0 || p[peOff + 3] != 0) {
        if (error)
            *error = trLab("Lab application '%1' has no valid PE header.").arg(path.left(240));
        return false;
    }
    const quint16 machine = static_cast<quint16>(p[peOff + 4]) | static_cast<quint16>(p[peOff + 5] << 8);
    const quint16 magic = static_cast<quint16>(p[peOff + 24]) | static_cast<quint16>(p[peOff + 25] << 8);
    const quint16 subsystem = static_cast<quint16>(p[peOff + 92]) | static_cast<quint16>(p[peOff + 93] << 8);
    if (machine != 0x8664 || magic != 0x20b || subsystem != 10) {
        if (error)
            *error = trLab("Lab application '%1' must be a 64-bit PE32+ EFI application (subsystem 10); machine=0x%2 subsystem=%3.").arg(path.left(200)).arg(machine, 4, 16, QLatin1Char('0')).arg(subsystem);
        return false;
    }
    if (sha256Out)
        *sha256Out = labSha256Bytes(bytes);
    if (isShellCandidate)
        *isShellCandidate = true;
    if (error)
        error->clear();
    return true;
}

QJsonObject labExperimentProfileToJson(const LabExperimentProfile &p)
{
    return QJsonObject{
        {QStringLiteral("schema"), p.schema},
        {QStringLiteral("formatVersion"), p.formatVersion},
        {QStringLiteral("id"), p.id},
        {QStringLiteral("name"), p.name},
        {QStringLiteral("description"), p.description},
        {QStringLiteral("firmwareCodePath"), p.firmwareCodePath},
        {QStringLiteral("firmwareCodeSha256"), p.firmwareCodeSha256},
        {QStringLiteral("firmwareVarsPath"), p.firmwareVarsPath},
        {QStringLiteral("firmwareVarsSha256"), p.firmwareVarsSha256},
        {QStringLiteral("firmwareTrustClass"), p.firmwareTrustClass},
        {QStringLiteral("firmwareProvenance"), p.firmwareProvenance},
        {QStringLiteral("trustReason"), p.trustReason},
        {QStringLiteral("applicationPath"), p.applicationPath},
        {QStringLiteral("applicationSha256"), p.applicationSha256},
        {QStringLiteral("applicationId"), p.applicationId},
        {QStringLiteral("entryMode"), p.entryMode},
        {QStringLiteral("shellPath"), p.shellPath},
        {QStringLiteral("shellSha256"), p.shellSha256},
        {QStringLiteral("machine"), p.machine},
        {QStringLiteral("acceleration"), p.acceleration},
        {QStringLiteral("cpuModel"), p.cpuModel},
        {QStringLiteral("cpuCount"), p.cpuCount},
        {QStringLiteral("memoryMiB"), p.memoryMiB},
        {QStringLiteral("display"), p.display},
        {QStringLiteral("timeoutMs"), p.timeoutMs},
        {QStringLiteral("maxSerialBytes"), p.maxSerialBytes},
        {QStringLiteral("sandbox"), p.sandbox},
        {QStringLiteral("expectedMarkers"), strArray(p.expectedMarkers)},
        {QStringLiteral("requiredCapabilities"), strArray(p.requiredCapabilities)},
        {QStringLiteral("analysisOptions"), p.analysisOptions},
    };
}

LabExperimentProfile labExperimentProfileFromJson(const QJsonObject &o, QString *error)
{
    LabExperimentProfile p;
    p.schema = o.value(QStringLiteral("schema")).toString();
    p.formatVersion = o.value(QStringLiteral("formatVersion")).toInt();
    p.id = o.value(QStringLiteral("id")).toString();
    p.name = o.value(QStringLiteral("name")).toString();
    p.description = o.value(QStringLiteral("description")).toString();
    p.firmwareCodePath = o.value(QStringLiteral("firmwareCodePath")).toString();
    p.firmwareCodeSha256 = o.value(QStringLiteral("firmwareCodeSha256")).toString().toLower();
    p.firmwareVarsPath = o.value(QStringLiteral("firmwareVarsPath")).toString();
    p.firmwareVarsSha256 = o.value(QStringLiteral("firmwareVarsSha256")).toString().toLower();
    p.firmwareTrustClass = o.value(QStringLiteral("firmwareTrustClass")).toString();
    p.firmwareProvenance = o.value(QStringLiteral("firmwareProvenance")).toString();
    p.trustReason = o.value(QStringLiteral("trustReason")).toString();
    p.applicationPath = o.value(QStringLiteral("applicationPath")).toString();
    p.applicationSha256 = o.value(QStringLiteral("applicationSha256")).toString().toLower();
    p.applicationId = o.value(QStringLiteral("applicationId")).toString();
    p.entryMode = o.value(QStringLiteral("entryMode")).toString(QStringLiteral("direct_efi"));
    p.shellPath = o.value(QStringLiteral("shellPath")).toString();
    p.shellSha256 = o.value(QStringLiteral("shellSha256")).toString().toLower();
    p.machine = o.value(QStringLiteral("machine")).toString(QStringLiteral("q35"));
    p.acceleration = o.value(QStringLiteral("acceleration")).toString(QStringLiteral("tcg"));
    p.cpuModel = o.value(QStringLiteral("cpuModel")).toString(QStringLiteral("qemu64"));
    p.cpuCount = o.value(QStringLiteral("cpuCount")).toInt(1);
    p.memoryMiB = o.value(QStringLiteral("memoryMiB")).toInt(256);
    p.display = o.value(QStringLiteral("display")).toString(QStringLiteral("none"));
    p.timeoutMs = o.value(QStringLiteral("timeoutMs")).toInt(60000);
    p.maxSerialBytes = o.value(QStringLiteral("maxSerialBytes")).toInt(4 * 1024 * 1024);
    p.sandbox = o.value(QStringLiteral("sandbox")).toBool(true);
    p.expectedMarkers = readStringList(o.value(QStringLiteral("expectedMarkers")));
    p.requiredCapabilities = readStringList(o.value(QStringLiteral("requiredCapabilities")));
    p.analysisOptions = o.value(QStringLiteral("analysisOptions")).toObject();
    if (error) {
        const QStringList issues = validateLabExperimentProfileFields(p);
        if (issues.isEmpty())
            error->clear();
        else
            *error = issues.join(QStringLiteral("; "));
    }
    return p;
}

QStringList validateLabExperimentProfileFields(const LabExperimentProfile &p)
{
    QStringList issues;
    if (p.schema != QStringLiteral("firmwarescope.lab.experiment-profile.v1"))
        issues.append(trLab("Unsupported experiment profile schema '%1'.").arg(p.schema.left(80)));
    if (p.formatVersion != 1)
        issues.append(trLab("Unsupported experiment profile format version %1.").arg(p.formatVersion));
    if (!p.id.isEmpty() && !labPlainToken(p.id, 96))
        issues.append(trLab("Profile id must contain only letters, digits, dot, dash or underscore."));
    if (p.name.trimmed().isEmpty() || p.name.size() > 160)
        issues.append(trLab("Profile name is empty or exceeds 160 characters."));
    if (p.description.size() > 2000)
        issues.append(trLab("Profile description exceeds 2000 characters."));
    if (pathHasUnsafeQemuChars(p.firmwareCodePath))
        issues.append(trLab("Firmware code path is empty, too long or contains unsupported comma/control characters."));
    if (pathHasUnsafeQemuChars(p.firmwareVarsPath))
        issues.append(trLab("Variable-store template path is empty, too long or contains unsupported comma/control characters."));
    if (!isHexSha256(p.firmwareCodeSha256) || !isHexSha256(p.firmwareVarsSha256))
        issues.append(trLab("Firmware code and variable-store template SHA-256 hashes must be 64 hexadecimal characters."));
    if (p.firmwareTrustClass != QStringLiteral("trusted_system_ovmf") && p.firmwareTrustClass != QStringLiteral("trusted_local_build") && p.firmwareTrustClass != QStringLiteral("trusted_user_supplied") && p.firmwareTrustClass != QStringLiteral("known_lab_fixture"))
        issues.append(trLab("Firmware trust class '%1' is not accepted for execution.").arg(p.firmwareTrustClass.left(60)));
    if (pathHasUnsafeQemuChars(p.applicationPath))
        issues.append(trLab("Application path is empty, too long or contains unsupported comma/control characters."));
    if (!isHexSha256(p.applicationSha256))
        issues.append(trLab("Laboratory application SHA-256 is missing or invalid."));
    if (p.applicationId.trimmed().isEmpty() || p.applicationId.size() > 120 || !labPlainToken(p.applicationId, 120))
        issues.append(trLab("Laboratory application id is missing or contains unsupported characters."));
    if (p.entryMode != QStringLiteral("direct_efi") && p.entryMode != QStringLiteral("shell_lab_app"))
        issues.append(trLab("Unsupported experiment entry mode '%1'.").arg(p.entryMode.left(40)));
    if (p.entryMode == QStringLiteral("shell_lab_app")) {
        if (pathHasUnsafeQemuChars(p.shellPath) || !isHexSha256(p.shellSha256))
            issues.append(trLab("Shell entry mode requires a validated local shell artifact path and SHA-256."));
    }
    if (!labPlainToken(p.machine, 64))
        issues.append(trLab("QEMU machine type token is invalid."));
    if (p.acceleration != QStringLiteral("tcg") && p.acceleration != QStringLiteral("kvm"))
        issues.append(trLab("Only explicit tcg and kvm acceleration modes are supported."));
    if (!labPlainToken(p.cpuModel, 64))
        issues.append(trLab("QEMU CPU model token is invalid."));
    if (p.cpuCount < 1 || p.cpuCount > 8)
        issues.append(trLab("Virtual CPU count must be between 1 and 8."));
    if (p.memoryMiB < 64 || p.memoryMiB > 2048)
        issues.append(trLab("Virtual memory must be between 64 and 2048 MiB."));
    if (p.display != QStringLiteral("none") && p.display != QStringLiteral("virtual_vga"))
        issues.append(trLab("Virtual display must be 'none' or 'virtual_vga'."));
    if (p.timeoutMs < 1000 || p.timeoutMs > 600000)
        issues.append(trLab("Experiment timeout must be between 1,000 and 600,000 ms."));
    if (p.maxSerialBytes < 64 * 1024 || p.maxSerialBytes > 16 * 1024 * 1024)
        issues.append(trLab("Serial output bound must be between 64 KiB and 16 MiB."));
    if (p.expectedMarkers.isEmpty() || p.expectedMarkers.size() > 16)
        issues.append(trLab("Experiment profile requires 1 to 16 expected typed output markers."));
    for (const QString &m : p.expectedMarkers) {
        if ((!m.startsWith(QStringLiteral("FSLAB:")) && !m.startsWith(QStringLiteral("FSDEV:"))) || m.size() > 160) {
            issues.append(trLab("Expected marker '%1' must start with FSLAB: or FSDEV: and be at most 160 characters.").arg(m.left(80)));
            break;
        }
        for (const QChar c : m) {
            if (c.unicode() < 0x20 || c.unicode() > 0x7e) {
                issues.append(trLab("Expected marker contains non-printable characters."));
                break;
            }
        }
    }
    static const QSet<QString> knownCaps = {QStringLiteral("qmp"), QStringLiteral("tcg"), QStringLiteral("kvm"), QStringLiteral("sandbox"),
                                            QStringLiteral("ovmf_code"), QStringLiteral("ovmf_vars"), QStringLiteral("mingw_uefi_toolchain"),
                                            QStringLiteral("edk2_source")};
    for (const QString &cap : p.requiredCapabilities) {
        if (!knownCaps.contains(cap)) {
            issues.append(trLab("Unknown required capability '%1'.").arg(cap.left(60)));
            break;
        }
    }
    if (!pathHasUnsafeQemuChars(p.firmwareCodePath) && !p.firmwareCodePath.startsWith(QLatin1Char('/')))
        issues.append(trLab("Firmware paths in experiment profiles must be absolute."));
    if (!pathHasUnsafeQemuChars(p.firmwareVarsPath) && !p.firmwareVarsPath.startsWith(QLatin1Char('/')))
        issues.append(trLab("Variable-store template paths must be absolute."));
    if (!pathHasUnsafeQemuChars(p.applicationPath) && !p.applicationPath.startsWith(QLatin1Char('/')))
        issues.append(trLab("Application paths must be absolute."));
    return issues;
}

bool validateLabExperimentProfile(const LabExperimentProfile &p, const LabQemuCapabilities *qemu, const LabOvmfCatalog *catalog,
                                  QString *error, bool checkFiles)
{
    const QStringList issues = validateLabExperimentProfileFields(p);
    if (!issues.isEmpty()) {
        if (error)
            *error = issues.join(QStringLiteral("; "));
        return false;
    }
    if (qemu) {
        if (!qemu->found) {
            if (error)
                *error = qemu->error.isEmpty() ? trLab("QEMU is not available.") : qemu->error;
            return false;
        }
        if (!qemu->machines.contains(p.machine)) {
            if (error)
                *error = trLab("Machine type '%1' is not advertised by the detected QEMU.").arg(p.machine);
            return false;
        }
        if (!qemu->accelerators.contains(p.acceleration)) {
            if (error)
                *error = trLab("Acceleration backend '%1' is not advertised by the detected QEMU.").arg(p.acceleration);
            return false;
        }
        if (p.acceleration == QStringLiteral("kvm") && !qemu->kvmDevicePresent) {
            if (error)
                *error = trLab("Profile requests kvm acceleration but /dev/kvm is not accessible; use software emulation (tcg).");
            return false;
        }
        if (!qemu->cpus.contains(p.cpuModel) && p.cpuModel != QStringLiteral("host")) {
            if (error)
                *error = trLab("CPU model '%1' is not advertised by the detected QEMU.").arg(p.cpuModel);
            return false;
        }
        if (!qemu->qmpSupported) {
            if (error)
                *error = trLab("Detected QEMU does not advertise the required QMP interface.");
            return false;
        }
        if (p.requiredCapabilities.contains(QStringLiteral("sandbox")) && !qemu->sandboxSupported) {
            if (error)
                *error = trLab("Profile requires sandbox support but this QEMU build did not accept seccomp sandbox flags.");
            return false;
        }
    }
    if (!checkFiles)
        return true;
    if (!qemu && !catalog)
        return true;
    if (catalog) {
        bool trustedCode = false;
        bool trustedVars = false;
        for (const LabOvmfEntry &e : catalog->entries) {
            if (!e.trusted)
                continue;
            if (e.role == QStringLiteral("code") && e.sha256 == p.firmwareCodeSha256 && QFileInfo(e.path).absoluteFilePath() == QFileInfo(p.firmwareCodePath).absoluteFilePath())
                trustedCode = true;
            if (e.role == QStringLiteral("vars") && e.sha256 == p.firmwareVarsSha256 && QFileInfo(e.path).absoluteFilePath() == QFileInfo(p.firmwareVarsPath).absoluteFilePath())
                trustedVars = true;
        }
        if (!trustedCode) {
            if (error)
                *error = trLab("Firmware code artifact is not present in the trusted OVMF catalog with matching path and SHA-256.");
            return false;
        }
        if (!trustedVars) {
            if (error)
                *error = trLab("Variable-store template is not present in the trusted OVMF catalog with matching path and SHA-256.");
            return false;
        }
    }
    return true;
}

QString labDefaultExperimentProfileJson(const QString &name)
{
    LabExperimentProfile p;
    p.id = QStringLiteral("lab-default-ovmf");
    p.name = name.isEmpty() ? QStringLiteral("OVMF isolated lab experiment") : name;
    p.description = QStringLiteral("Trusted system OVMF isolated QEMU laboratory experiment (no network, no passthrough, software emulation).");
    p.firmwareCodePath = QStringLiteral("/usr/share/OVMF/OVMF_CODE_4M.fd");
    p.firmwareVarsPath = QStringLiteral("/usr/share/OVMF/OVMF_VARS_4M.fd");
    p.firmwareTrustClass = QStringLiteral("trusted_system_ovmf");
    p.firmwareProvenance = QStringLiteral("system-installed OVMF template; hashes filled by lab profile builder");
    return QString::fromUtf8(QJsonDocument(labExperimentProfileToJson(p)).toJson(QJsonDocument::Indented));
}

bool loadLabExperimentProfileFile(const QString &path, LabExperimentProfile &profile, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 256 * 1024, bytes, error))
        return false;
    QJsonObject obj;
    if (!labParseJsonObject(bytes, 256 * 1024, obj, error))
        return false;
    profile = labExperimentProfileFromJson(obj, error);
    return error->isEmpty();
}

bool saveLabExperimentProfileFile(const QString &path, const LabExperimentProfile &profile, bool overwrite, QString *error)
{
    const QStringList issues = validateLabExperimentProfileFields(profile);
    if (!issues.isEmpty()) {
        if (error)
            *error = issues.join(QStringLiteral("; "));
        return false;
    }
    return labWriteFileAtomic(path, QJsonDocument(labExperimentProfileToJson(profile)).toJson(QJsonDocument::Indented), overwrite, false, error);
}

QJsonObject labExperimentResultToJson(const LabExperimentResult &r)
{
    QJsonArray args;
    for (const QString &a : r.qemuArguments)
        args.append(a);
    QJsonArray qmp;
    for (const LabQmpEvent &e : r.qmpEvents) {
        qmp.append(QJsonObject{{QStringLiteral("timestampUtc"), e.timestampUtc},
                               {QStringLiteral("elapsedMs"), static_cast<double>(e.elapsedMs)},
                               {QStringLiteral("event"), e.event},
                               {QStringLiteral("data"), e.data},
                               {QStringLiteral("malformed"), e.malformed},
                               {QStringLiteral("error"), e.error}});
    }
    return QJsonObject{
        {QStringLiteral("schema"), r.schema},
        {QStringLiteral("ok"), r.ok},
        {QStringLiteral("state"), r.state},
        {QStringLiteral("error"), r.error},
        {QStringLiteral("experimentId"), r.experimentId},
        {QStringLiteral("profileId"), r.profileId},
        {QStringLiteral("profileName"), r.profileName},
        {QStringLiteral("workspacePath"), r.workspacePath},
        {QStringLiteral("workDir"), r.workDir},
        {QStringLiteral("startedAt"), r.startedAt},
        {QStringLiteral("finishedAt"), r.finishedAt},
        {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
        {QStringLiteral("preparationMs"), static_cast<double>(r.preparationMs)},
        {QStringLiteral("qemuStartupMs"), static_cast<double>(r.qemuStartupMs)},
        {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(r.timeToFirstMarkerMs)},
        {QStringLiteral("qemuExitCode"), r.qemuExitCode},
        {QStringLiteral("timedOut"), r.timedOut},
        {QStringLiteral("cancelled"), r.cancelled},
        {QStringLiteral("markersComplete"), r.markersComplete},
        {QStringLiteral("serialTruncated"), r.serialTruncated},
        {QStringLiteral("processCleanedUp"), r.processCleanedUp},
        {QStringLiteral("cleanupDetail"), r.cleanupDetail},
        {QStringLiteral("firmwareCodePath"), r.firmwareCodePath},
        {QStringLiteral("firmwareCodeSha256"), r.firmwareCodeSha256},
        {QStringLiteral("firmwareVarsPath"), r.firmwareVarsPath},
        {QStringLiteral("firmwareVarsSha256"), r.firmwareVarsSha256},
        {QStringLiteral("applicationPath"), r.applicationPath},
        {QStringLiteral("applicationSha256"), r.applicationSha256},
        {QStringLiteral("applicationId"), r.applicationId},
        {QStringLiteral("entryMode"), r.entryMode},
        {QStringLiteral("qemuExecutable"), r.qemuExecutable},
        {QStringLiteral("qemuVersion"), r.qemuVersion},
        {QStringLiteral("qemuArguments"), args},
        {QStringLiteral("effectiveConfig"), r.effectiveConfig},
        {QStringLiteral("profileSnapshot"), r.profileSnapshot},
        {QStringLiteral("serialLogPath"), r.serialLogPath},
        {QStringLiteral("qemuStdoutPath"), r.qemuStdoutPath},
        {QStringLiteral("qemuStderrPath"), r.qemuStderrPath},
        {QStringLiteral("qmpSocketPath"), r.qmpSocketPath},
        {QStringLiteral("manifestPath"), r.manifestPath},
        {QStringLiteral("serialBytes"), static_cast<double>(r.serialBytes)},
        {QStringLiteral("expectedMarkers"), strArray(r.expectedMarkers)},
        {QStringLiteral("markersFound"), strArray(r.markersFound)},
        {QStringLiteral("markersMissing"), strArray(r.markersMissing)},
        {QStringLiteral("hardwareScope"), r.hardwareScope},
        {QStringLiteral("trace"), labSerialTraceToJson(r.trace)},
        {QStringLiteral("qmpEvents"), qmp},
        {QStringLiteral("nvramBefore"), labNvramStoreToJson(r.nvramBefore)},
        {QStringLiteral("nvramAfter"), labNvramStoreToJson(r.nvramAfter)},
        {QStringLiteral("nvramDiff"), labNvramDiffToJson(r.nvramDiff)},
        {QStringLiteral("limitations"), strArray(r.limitations)},
        {QStringLiteral("warnings"), strArray(r.warnings)},
    };
}

LabExperimentResult labExperimentResultFromJson(const QJsonObject &o, QString *error)
{
    LabExperimentResult r;
    r.schema = o.value(QStringLiteral("schema")).toString();
    if (r.schema != QStringLiteral("firmwarescope.lab.experiment-result.v1")) {
        if (error)
            *error = trLab("Unsupported laboratory experiment result schema '%1'.").arg(r.schema.left(80));
        return r;
    }
    r.ok = o.value(QStringLiteral("ok")).toBool(false);
    r.state = o.value(QStringLiteral("state")).toString();
    r.error = o.value(QStringLiteral("error")).toString();
    r.experimentId = o.value(QStringLiteral("experimentId")).toString();
    r.profileId = o.value(QStringLiteral("profileId")).toString();
    r.profileName = o.value(QStringLiteral("profileName")).toString();
    r.workspacePath = o.value(QStringLiteral("workspacePath")).toString();
    r.workDir = o.value(QStringLiteral("workDir")).toString();
    r.startedAt = o.value(QStringLiteral("startedAt")).toString();
    r.finishedAt = o.value(QStringLiteral("finishedAt")).toString();
    r.durationMs = static_cast<qint64>(o.value(QStringLiteral("durationMs")).toDouble(0));
    r.preparationMs = static_cast<qint64>(o.value(QStringLiteral("preparationMs")).toDouble(0));
    r.qemuStartupMs = static_cast<qint64>(o.value(QStringLiteral("qemuStartupMs")).toDouble(0));
    r.timeToFirstMarkerMs = static_cast<qint64>(o.value(QStringLiteral("timeToFirstMarkerMs")).toDouble(0));
    r.qemuExitCode = o.value(QStringLiteral("qemuExitCode")).toInt(-1);
    r.timedOut = o.value(QStringLiteral("timedOut")).toBool(false);
    r.cancelled = o.value(QStringLiteral("cancelled")).toBool(false);
    r.markersComplete = o.value(QStringLiteral("markersComplete")).toBool(false);
    r.serialTruncated = o.value(QStringLiteral("serialTruncated")).toBool(false);
    r.processCleanedUp = o.value(QStringLiteral("processCleanedUp")).toBool(false);
    r.cleanupDetail = o.value(QStringLiteral("cleanupDetail")).toString();
    r.firmwareCodePath = o.value(QStringLiteral("firmwareCodePath")).toString();
    r.firmwareCodeSha256 = o.value(QStringLiteral("firmwareCodeSha256")).toString();
    r.firmwareVarsPath = o.value(QStringLiteral("firmwareVarsPath")).toString();
    r.firmwareVarsSha256 = o.value(QStringLiteral("firmwareVarsSha256")).toString();
    r.applicationPath = o.value(QStringLiteral("applicationPath")).toString();
    r.applicationSha256 = o.value(QStringLiteral("applicationSha256")).toString();
    r.applicationId = o.value(QStringLiteral("applicationId")).toString();
    r.entryMode = o.value(QStringLiteral("entryMode")).toString();
    r.qemuExecutable = o.value(QStringLiteral("qemuExecutable")).toString();
    r.qemuVersion = o.value(QStringLiteral("qemuVersion")).toString();
    for (const QJsonValue &v : o.value(QStringLiteral("qemuArguments")).toArray())
        r.qemuArguments.append(v.toString());
    r.effectiveConfig = o.value(QStringLiteral("effectiveConfig")).toObject();
    r.profileSnapshot = o.value(QStringLiteral("profileSnapshot")).toObject();
    r.serialLogPath = o.value(QStringLiteral("serialLogPath")).toString();
    r.qemuStdoutPath = o.value(QStringLiteral("qemuStdoutPath")).toString();
    r.qemuStderrPath = o.value(QStringLiteral("qemuStderrPath")).toString();
    r.qmpSocketPath = o.value(QStringLiteral("qmpSocketPath")).toString();
    r.manifestPath = o.value(QStringLiteral("manifestPath")).toString();
    r.serialBytes = static_cast<qint64>(o.value(QStringLiteral("serialBytes")).toDouble(0));
    r.expectedMarkers = readStringList(o.value(QStringLiteral("expectedMarkers")));
    r.markersFound = readStringList(o.value(QStringLiteral("markersFound")));
    r.markersMissing = readStringList(o.value(QStringLiteral("markersMissing")));
    r.hardwareScope = o.value(QStringLiteral("hardwareScope")).toObject();
    for (const QJsonValue &v : o.value(QStringLiteral("qmpEvents")).toArray()) {
        const QJsonObject e = v.toObject();
        LabQmpEvent ev;
        ev.timestampUtc = e.value(QStringLiteral("timestampUtc")).toString();
        ev.elapsedMs = static_cast<qint64>(e.value(QStringLiteral("elapsedMs")).toDouble(0));
        ev.event = e.value(QStringLiteral("event")).toString();
        ev.data = e.value(QStringLiteral("data")).toObject();
        ev.malformed = e.value(QStringLiteral("malformed")).toBool(false);
        ev.error = e.value(QStringLiteral("error")).toString();
        r.qmpEvents.append(ev);
    }
    if (o.value(QStringLiteral("trace")).isObject()) {
        const QJsonObject t = o.value(QStringLiteral("trace")).toObject();
        r.trace.truncated = t.value(QStringLiteral("truncated")).toBool(false);
        r.trace.rawBytes = t.value(QStringLiteral("rawBytes")).toInt();
        r.trace.warningCount = t.value(QStringLiteral("warningCount")).toInt();
        r.trace.errorCount = t.value(QStringLiteral("errorCount")).toInt();
        r.trace.markers = readStringList(t.value(QStringLiteral("markers")));
        r.trace.phases = readStringList(t.value(QStringLiteral("phases")));
        r.trace.protocols = readStringList(t.value(QStringLiteral("protocols")));
        r.trace.systemInfo = t.value(QStringLiteral("systemInfo")).toObject();
        r.trace.memoryOverlapCount = t.value(QStringLiteral("memoryOverlapCount")).toInt();
        r.trace.memoryMalformedCount = t.value(QStringLiteral("memoryMalformedCount")).toInt();
        r.trace.memoryCoveredPages = static_cast<quint64>(t.value(QStringLiteral("memoryCoveredPages")).toDouble(0));
        for (const QJsonValue &v : t.value(QStringLiteral("lines")).toArray()) {
            const QJsonObject l = v.toObject();
            LabSerialLine line;
            line.index = l.value(QStringLiteral("index")).toInt();
            line.elapsedMs = static_cast<qint64>(l.value(QStringLiteral("elapsedMs")).toDouble(0));
            line.timestampUtc = l.value(QStringLiteral("timestampUtc")).toString();
            line.severity = l.value(QStringLiteral("severity")).toString(QStringLiteral("info"));
            line.text = l.value(QStringLiteral("text")).toString();
            r.trace.lines.append(line);
        }
        for (const QJsonValue &v : t.value(QStringLiteral("events")).toArray()) {
            const QJsonObject e = v.toObject();
            LabSerialEvent ev;
            ev.lineIndex = e.value(QStringLiteral("lineIndex")).toInt();
            ev.elapsedMs = static_cast<qint64>(e.value(QStringLiteral("elapsedMs")).toDouble(0));
            ev.timestampUtc = e.value(QStringLiteral("timestampUtc")).toString();
            ev.kind = e.value(QStringLiteral("kind")).toString();
            ev.marker = e.value(QStringLiteral("marker")).toString();
            ev.severity = e.value(QStringLiteral("severity")).toString();
            ev.text = e.value(QStringLiteral("text")).toString();
            ev.data = e.value(QStringLiteral("data")).toObject();
            r.trace.events.append(ev);
        }
        for (const QJsonValue &v : t.value(QStringLiteral("memoryMap")).toArray()) {
            const QJsonObject d = v.toObject();
            LabMemoryDescriptor md;
            md.index = d.value(QStringLiteral("index")).toInt();
            md.type = static_cast<quint32>(d.value(QStringLiteral("type")).toInt());
            md.typeName = d.value(QStringLiteral("typeName")).toString();
            md.pages = static_cast<quint64>(d.value(QStringLiteral("pages")).toDouble(0));
            md.bytes = static_cast<quint64>(d.value(QStringLiteral("bytes")).toDouble(0));
            md.attributes = d.value(QStringLiteral("attributes")).toString().mid(2).toULongLong(nullptr, 16);
            md.malformed = d.value(QStringLiteral("malformed")).toBool(false);
            md.malformedReason = d.value(QStringLiteral("malformedReason")).toString();
            QString phys = d.value(QStringLiteral("physicalStart")).toString();
            if (phys.startsWith(QStringLiteral("0x")))
                phys = phys.mid(2);
            md.physicalStart = phys.toULongLong(nullptr, 16);
            r.trace.memoryMap.append(md);
        }
        for (const QJsonValue &v : t.value(QStringLiteral("acpiTables")).toArray()) {
            const QJsonObject a = v.toObject();
            LabAcpiObservation ac;
            ac.signature = a.value(QStringLiteral("signature")).toString();
            ac.oemId = a.value(QStringLiteral("oemId")).toString();
            ac.oemTableId = a.value(QStringLiteral("oemTableId")).toString();
            ac.length = static_cast<quint32>(a.value(QStringLiteral("length")).toDouble(0));
            ac.revision = static_cast<quint8>(a.value(QStringLiteral("revision")).toInt());
            ac.checksumValid = a.value(QStringLiteral("checksumValid")).toBool(false);
            ac.checksumKnown = a.value(QStringLiteral("checksumKnown")).toBool(false);
            ac.rootTable = a.value(QStringLiteral("rootTable")).toBool(false);
            ac.oemRevision = static_cast<quint32>(a.value(QStringLiteral("oemRevision")).toDouble(0));
            ac.physicalAddress = a.value(QStringLiteral("physicalAddress")).toString().mid(2).toULongLong(nullptr, 16);
            ac.source = a.value(QStringLiteral("source")).toString();
            ac.provenance = a.value(QStringLiteral("provenance")).toString();
            r.trace.acpiTables.append(ac);
        }
        const QJsonObject smb = t.value(QStringLiteral("smbios")).toObject();
        r.trace.smbios.entryFound = smb.value(QStringLiteral("entryFound")).toBool(false);
        r.trace.smbios.major = smb.value(QStringLiteral("major")).toInt();
        r.trace.smbios.minor = smb.value(QStringLiteral("minor")).toInt();
        r.trace.smbios.maxStructureSize = static_cast<quint32>(smb.value(QStringLiteral("maxStructureSize")).toDouble(0));
        for (const QJsonValue &v : smb.value(QStringLiteral("structures")).toArray()) {
            const QJsonObject s = v.toObject();
            LabSmbiosStructure st;
            st.index = s.value(QStringLiteral("index")).toInt();
            st.type = static_cast<quint8>(s.value(QStringLiteral("type")).toInt());
            st.handle = static_cast<quint16>(s.value(QStringLiteral("handle")).toInt());
            st.length = static_cast<quint16>(s.value(QStringLiteral("length")).toInt());
            st.typeName = s.value(QStringLiteral("typeName")).toString();
            for (const QJsonValue &sv : s.value(QStringLiteral("strings")).toArray())
                st.strings.append(sv.toString());
            r.trace.smbios.structures.append(st);
        }
    }
    auto parseStore = [](const QJsonObject &so) {
        LabNvramStore st;
        if (so.isEmpty())
            return st;
        st.ok = so.value(QStringLiteral("ok")).toBool(false);
        st.sha256 = so.value(QStringLiteral("sha256")).toString();
        st.size = static_cast<qint64>(so.value(QStringLiteral("size")).toDouble(0));
        st.warnings = readStringList(so.value(QStringLiteral("warnings")));
        for (const QJsonValue &v : so.value(QStringLiteral("variables")).toArray()) {
            const QJsonObject nv = v.toObject();
            LabNvramVariable var;
            var.name = nv.value(QStringLiteral("name")).toString();
            var.guid = nv.value(QStringLiteral("guid")).toString();
            var.attributes = nv.value(QStringLiteral("attributes")).toString().mid(2).toUInt(nullptr, 16);
            var.dataLength = nv.value(QStringLiteral("dataLength")).toInt();
            var.dataSha256 = nv.value(QStringLiteral("dataSha256")).toString();
            var.deleted = nv.value(QStringLiteral("deleted")).toBool(false);
            var.state = nv.value(QStringLiteral("state")).toString();
            st.variables.append(var);
        }
        return st;
    };
    r.nvramBefore = parseStore(o.value(QStringLiteral("nvramBefore")).toObject());
    r.nvramAfter = parseStore(o.value(QStringLiteral("nvramAfter")).toObject());
    r.nvramDiff.ok = o.value(QStringLiteral("nvramDiff")).toObject().value(QStringLiteral("ok")).toBool(false);
    const QJsonObject nd = o.value(QStringLiteral("nvramDiff")).toObject();
    r.nvramDiff.beforeSha256 = nd.value(QStringLiteral("beforeSha256")).toString();
    r.nvramDiff.afterSha256 = nd.value(QStringLiteral("afterSha256")).toString();
    r.nvramDiff.added = nd.value(QStringLiteral("added")).toInt();
    r.nvramDiff.removed = nd.value(QStringLiteral("removed")).toInt();
    r.nvramDiff.modified = nd.value(QStringLiteral("modified")).toInt();
    r.nvramDiff.unchanged = nd.value(QStringLiteral("unchanged")).toInt();
    r.nvramDiff.addedNames = readStringList(nd.value(QStringLiteral("addedNames")));
    r.nvramDiff.removedNames = readStringList(nd.value(QStringLiteral("removedNames")));
    r.nvramDiff.modifiedNames = readStringList(nd.value(QStringLiteral("modifiedNames")));
    r.nvramDiff.limitation = nd.value(QStringLiteral("limitation")).toString();
    for (const QJsonValue &v : nd.value(QStringLiteral("variables")).toArray()) {
        const QJsonObject vo = v.toObject();
        LabNvramVariableDiff vd;
        vd.name = vo.value(QStringLiteral("name")).toString();
        vd.guid = vo.value(QStringLiteral("guid")).toString();
        vd.change = vo.value(QStringLiteral("change")).toString();
        vd.beforeSha256 = vo.value(QStringLiteral("beforeSha256")).toString();
        vd.afterSha256 = vo.value(QStringLiteral("afterSha256")).toString();
        vd.beforeLength = vo.value(QStringLiteral("beforeLength")).toInt();
        vd.afterLength = vo.value(QStringLiteral("afterLength")).toInt();
        vd.beforeAttributes = vo.value(QStringLiteral("beforeAttributes")).toString().mid(2).toUInt(nullptr, 16);
        vd.afterAttributes = vo.value(QStringLiteral("afterAttributes")).toString().mid(2).toUInt(nullptr, 16);
        r.nvramDiff.variables.append(vd);
    }
    r.limitations = readStringList(o.value(QStringLiteral("limitations")));
    r.warnings = readStringList(o.value(QStringLiteral("warnings")));
    if (error)
        error->clear();
    return r;
}

bool loadLabExperimentResultFile(const QString &path, LabExperimentResult &result, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 64 * 1024 * 1024, bytes, error))
        return false;
    QJsonObject o;
    if (!labParseJsonObject(bytes, 64 * 1024 * 1024, o, error))
        return false;
    QString parseError;
    result = labExperimentResultFromJson(o, &parseError);
    if (error)
        *error = parseError;
    return parseError.isEmpty();
}

bool saveLabExperimentResultFile(const QString &path, const LabExperimentResult &result, QString *error)
{
    return labWriteFileAtomic(path, QJsonDocument(labExperimentResultToJson(result)).toJson(QJsonDocument::Indented), true, false, error);
}

QVector<LabExperimentResult> listLabExperimentResults(const QString &workspaceDir, QString *error)
{
    QVector<LabExperimentResult> out;
    QDir dir(workspaceDir + QStringLiteral("/experiments"));
    if (!dir.exists()) {
        if (error)
            error->clear();
        return out;
    }
    const QStringList dirs = dir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QString &sub : dirs.mid(0, 256)) {
        const QString file = dir.absoluteFilePath(sub + QStringLiteral("/experiment-result.json"));
        if (!QFileInfo::exists(file))
            continue;
        LabExperimentResult r;
        if (loadLabExperimentResultFile(file, r))
            out.append(r);
    }
    if (error)
        error->clear();
    return out;
}

QStringList listLabExperimentIds(const QString &workspaceDir)
{
    QStringList out;
    for (const LabExperimentResult &r : listLabExperimentResults(workspaceDir))
        out.append(r.experimentId);
    return out;
}

namespace {

bool pidLooksLikeOurQemu(qint64 pid, const QString &workspaceDir)
{
    if (pid <= 1 || workspaceDir.isEmpty())
        return false;
    QByteArray cmdline;
    const QString proc = QStringLiteral("/proc/%1/cmdline").arg(pid);
    if (!labReadRegularFile(proc, 256 * 1024, cmdline))
        return false;
    if (cmdline.contains('\0'))
        cmdline.replace('\0', ' ');
    const QString text = QString::fromUtf8(cmdline);
    if (!text.contains(QStringLiteral("qemu-system-x86_64")))
        return false;
    const QString root = QDir(workspaceDir).absolutePath();
    return text.contains(root + QStringLiteral("/experiments/"));
}

bool terminateVerifiedProcess(qint64 pid, const QString &workspaceDir, QString *detail)
{
    if (!pidLooksLikeOurQemu(pid, workspaceDir)) {
        if (detail)
            *detail = trLab("Recorded PID does not belong to a laboratory QEMU process under this workspace; nothing was terminated.");
        return false;
    }
    ::kill(static_cast<pid_t>(pid), SIGTERM);
    for (int i = 0; i < 50; ++i) {
        if (::kill(static_cast<pid_t>(pid), 0) != 0 && errno == ESRCH) {
            if (detail)
                *detail = trLab("Recorded laboratory QEMU process was already stopped after SIGTERM.");
            return true;
        }
        ::usleep(50 * 1000);
    }
    ::kill(static_cast<pid_t>(pid), SIGKILL);
    ::usleep(100 * 1000);
    if (detail)
        *detail = trLab("Recorded laboratory QEMU process did not exit after SIGTERM and was sent SIGKILL.");
    return true;
}

} // namespace

bool cancelLabExperiment(const QString &workspaceDir, const QString &experimentId, QString *error)
{
    if (!labPlainToken(experimentId, 160) || pathHasUnsafeQemuChars(workspaceDir)) {
        if (error)
            *error = trLab("Invalid experiment id or workspace path.");
        return false;
    }
    const QString dir = workspaceDir + QStringLiteral("/experiments/") + experimentId;
    QByteArray bytes;
    if (!labReadRegularFile(dir + QStringLiteral("/experiment-state.json"), 1024 * 1024, bytes, error))
        return false;
    QJsonObject state;
    if (!labParseJsonObject(bytes, 1024 * 1024, state, error))
        return false;
    const qint64 pid = static_cast<qint64>(state.value(QStringLiteral("pid")).toDouble(0));
    QString detail;
    const bool killed = terminateVerifiedProcess(pid, workspaceDir, &detail);
    if (!killed) {
        if (error)
            *error = detail;
        return false;
    }
    ::unlink(QFile::encodeName(dir + QStringLiteral("/qemu.pid")).constData());
    if (error)
        error->clear();
    return true;
}

QJsonObject recoverLabWorkspace(const QString &workspaceDir, bool terminateOrphans, QString *error)
{
    QJsonObject out{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.recovery.v1")},
                    {QStringLiteral("workspace"), QDir(workspaceDir).absolutePath()},
                    {QStringLiteral("checked"), 0},
                    {QStringLiteral("orphansFound"), 0},
                    {QStringLiteral("stopped"), 0},
                    {QStringLiteral("skippedUnrelated"), 0}};
    QJsonArray entries;
    QDir dir(workspaceDir + QStringLiteral("/experiments"));
    if (!dir.exists()) {
        if (error)
            error->clear();
        return out;
    }
    const QStringList dirs = dir.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    int checked = 0, found = 0, stopped = 0, skipped = 0;
    for (const QString &sub : dirs.mid(0, 512)) {
        const QString expDir = dir.absoluteFilePath(sub);
        const QString pidFile = expDir + QStringLiteral("/qemu.pid");
        QByteArray pidBytes;
        if (!labReadRegularFile(pidFile, 64, pidBytes))
            continue;
        checked++;
        bool ok = false;
        const qint64 pid = QString::fromLatin1(pidBytes).trimmed().toLongLong(&ok);
        if (!ok || pid <= 1)
            continue;
        const bool alive = ::kill(static_cast<pid_t>(pid), 0) == 0 || errno == EPERM;
        QJsonObject e{{QStringLiteral("experimentId"), sub}, {QStringLiteral("pid"), static_cast<double>(pid)}, {QStringLiteral("processAlive"), alive}};
        if (alive) {
            found++;
            if (!pidLooksLikeOurQemu(pid, workspaceDir)) {
                skipped++;
                e.insert(QStringLiteral("action"), QStringLiteral("skipped_unrelated_process"));
                e.insert(QStringLiteral("detail"), trLab("PID is not a verified laboratory QEMU process for this workspace; left untouched."));
            } else if (!terminateOrphans) {
                e.insert(QStringLiteral("action"), QStringLiteral("detected_only"));
            } else {
                QString detail;
                const bool did = terminateVerifiedProcess(pid, workspaceDir, &detail);
                if (did) {
                    stopped++;
                    ::unlink(QFile::encodeName(pidFile).constData());
                    e.insert(QStringLiteral("action"), QStringLiteral("terminated_orphan_qemu"));
                } else {
                    skipped++;
                    e.insert(QStringLiteral("action"), QStringLiteral("skipped_unrelated_process"));
                }
                e.insert(QStringLiteral("detail"), detail);
            }
        } else {
            ::unlink(QFile::encodeName(pidFile).constData());
            e.insert(QStringLiteral("action"), QStringLiteral("cleared_stale_pidfile"));
        }
        entries.append(e);
    }
    out.insert(QStringLiteral("checked"), checked);
    out.insert(QStringLiteral("orphansFound"), found);
    out.insert(QStringLiteral("stopped"), stopped);
    out.insert(QStringLiteral("skippedUnrelated"), skipped);
    out.insert(QStringLiteral("entries"), entries);
    if (error)
        error->clear();
    return out;
}

namespace {

void setStateFile(const QString &workDir, const QString &experimentId, const QString &state, qint64 pid, const QString &startedAt,
                  const QString &serialPath, const QString &socketPath)
{
    const QJsonObject o{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.experiment-state.v1")},
                        {QStringLiteral("experimentId"), experimentId},
                        {QStringLiteral("state"), state},
                        {QStringLiteral("pid"), static_cast<double>(pid)},
                        {QStringLiteral("startedAt"), startedAt},
                        {QStringLiteral("updatedAt"), vmUtcNow()},
                        {QStringLiteral("serialLogPath"), serialPath},
                        {QStringLiteral("qmpSocketPath"), socketPath}};
    labWriteFileAtomic(workDir + QStringLiteral("/experiment-state.json"), QJsonDocument(o).toJson(QJsonDocument::Compact), true, false, nullptr);
}

} // namespace

LabExperimentResult runLabExperiment(const LabExperimentProfile &profile, const LabRunOptions &options, const CancellationToken &token,
                                     const LabRunProgressFn &progress)
{
    LabExperimentResult r;
    const qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    r.startedAt = vmUtcNow();
    r.experimentId = newExperimentId();
    r.profileId = profile.id;
    r.profileName = profile.name;
    r.profileSnapshot = labExperimentProfileToJson(profile);
    r.firmwareCodePath = profile.firmwareCodePath;
    r.firmwareCodeSha256 = profile.firmwareCodeSha256;
    r.firmwareVarsPath = profile.firmwareVarsPath;
    r.firmwareVarsSha256 = profile.firmwareVarsSha256;
    r.applicationPath = profile.applicationPath;
    r.applicationSha256 = profile.applicationSha256;
    r.applicationId = profile.applicationId;
    r.entryMode = profile.entryMode;
    r.expectedMarkers = profile.expectedMarkers;
    r.state = QStringLiteral("created");
    const auto report = [&](const QString &state, const QString &message, const LabSerialTrace *trace = nullptr, int qmpCount = 0) {
        r.state = state;
        if (progress) {
            LabRunProgress p;
            p.state = state;
            p.message = message;
            p.serialLines = trace ? trace->lines.size() : r.trace.lines.size();
            p.markerCount = trace ? trace->markers.size() : r.trace.markers.size();
            p.qmpEventCount = qmpCount;
            p.elapsedMs = QDateTime::currentMSecsSinceEpoch() - startMs;
            p.serialLogPath = r.serialLogPath;
            const LabSerialTrace *tr = trace;
            if (tr) {
                const int start = std::max<int>(0, tr->lines.size() - 40);
                for (int i = start; i < tr->lines.size(); ++i)
                    p.tailLines.append(tr->lines.at(i).text);
            }
            progress(p);
        }
    };
    const auto fail = [&](const QString &state, const QString &message) {
        r.ok = false;
        r.state = state;
        r.error = message.left(600);
        r.finishedAt = vmUtcNow();
        r.durationMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        report(state, message);
        return r;
    };
    if (::geteuid() == 0)
        return fail(QStringLiteral("failed"), trLab("Refusing to run QEMU as root; the laboratory must never run privileged QEMU."));
    if (options.workspaceDir.trimmed().isEmpty())
        return fail(QStringLiteral("failed"), trLab("A laboratory workspace directory is required."));
    const QString ws = QDir(options.workspaceDir).absolutePath();
    if (pathHasUnsafeQemuChars(ws) || QFileInfo(ws).isSymLink())
        return fail(QStringLiteral("failed"), trLab("Laboratory workspace path is unsafe or a symbolic link."));
    if (!QDir().mkpath(ws + QStringLiteral("/experiments")))
        return fail(QStringLiteral("failed"), trLab("Cannot create laboratory workspace experiment directory."));
    r.workspacePath = ws;

    report(QStringLiteral("validating"), trLab("Validating laboratory profile and trusted artifacts."));
    const LabQemuCapabilities qemu = discoverLabQemu(options.qemuExecutable, token);
    if (!qemu.found)
        return fail(QStringLiteral("failed"), qemu.error);
    r.qemuExecutable = qemu.executable;
    r.qemuVersion = qemu.version;
    QString err;
    const LabOvmfCatalog catalog = discoverLabOvmf({}, {}, {}, false, {}, token);
    if (!validateLabExperimentProfile(profile, &qemu, nullptr, &err, false))
        return fail(QStringLiteral("failed"), err);

    // Validate firmware trust independently of the profile's self-declared label.
    const QString codeCanon = QFileInfo(profile.firmwareCodePath).canonicalFilePath();
    LabOvmfEntry codeMeta;
    if (codeCanon.isEmpty() || !validateLabOvmfCodeFile(codeCanon, &codeMeta, &err))
        return fail(QStringLiteral("failed"), err);
    if (codeMeta.sha256 != profile.firmwareCodeSha256)
        return fail(QStringLiteral("failed"), trLab("Firmware code artifact SHA-256 does not match the validated experiment profile."));
    // Reject proprietary vendor containers such as capsule/TRX images even if they contain FV bytes.
    try {
        const auto src = FileByteSource::open(codeCanon);
        const FormatDetection det = detectFormat(*src, token);
        if (det.kind != FormatKind::FirmwareVolume && det.kind != FormatKind::RawFirmware)
            return fail(QStringLiteral("failed"), trLab("Firmware artifact format '%1' is not accepted as a trusted laboratory firmware volume.").arg(det.id.left(80)));
    } catch (const std::exception &) {
        return fail(QStringLiteral("failed"), trLab("Cannot validate static firmware container format."));
    }
    bool userTrustExplicit = false;
    if (profile.firmwareTrustClass == QStringLiteral("trusted_system_ovmf")) {
        if (!systemTrustedOvmfPath(codeCanon))
            return fail(QStringLiteral("failed"), trLab("Profile claims trusted system OVMF but the path is not a standard system OVMF location."));
    } else if (profile.firmwareTrustClass == QStringLiteral("trusted_local_build")) {
        if (!labWorkspaceArtifactTrusted(ws, codeCanon, codeMeta.sha256, QStringLiteral("ovmf_code"), &err))
            return fail(QStringLiteral("failed"), err);
    } else if (profile.firmwareTrustClass == QStringLiteral("trusted_user_supplied")) {
        if (!options.allowExplicitUserFirmware)
            return fail(QStringLiteral("failed"), trLab("User-supplied OVMF is not authorized for execution by an imported profile; pass explicit CLI trust confirmation and a reason."));
        if (profile.trustReason.trimmed().isEmpty() || options.explicitUserTrustReason.trimmed().isEmpty())
            return fail(QStringLiteral("failed"), trLab("Explicitly trusted user OVMF requires a non-empty recorded trust reason."));
        userTrustExplicit = true;
    } else {
        return fail(QStringLiteral("failed"), trLab("Firmware trust class is not eligible for laboratory execution."));
    }
    const QString varsCanon = QFileInfo(profile.firmwareVarsPath).canonicalFilePath();
    LabOvmfEntry varsMeta;
    if (varsCanon.isEmpty() || !validateLabOvmfVarsFile(varsCanon, &varsMeta, &err))
        return fail(QStringLiteral("failed"), err);
    if (varsMeta.sha256 != profile.firmwareVarsSha256)
        return fail(QStringLiteral("failed"), trLab("Variable-store template SHA-256 does not match the validated experiment profile."));
    if (profile.firmwareTrustClass == QStringLiteral("trusted_system_ovmf")) {
        if (!systemTrustedOvmfPath(varsCanon))
            return fail(QStringLiteral("failed"), trLab("Profile claims trusted system OVMF variables but the template is not in a standard system location."));
    } else if (profile.firmwareTrustClass == QStringLiteral("trusted_local_build")) {
        if (!labWorkspaceArtifactTrusted(ws, varsCanon, varsMeta.sha256, QStringLiteral("ovmf_vars"), &err))
            return fail(QStringLiteral("failed"), err);
    } else if (!userTrustExplicit) {
        return fail(QStringLiteral("failed"), trLab("User-supplied variable-store template requires explicit trust confirmation."));
    }
    // Application must be an owner-authored lab artifact from a recorded workspace build manifest.
    QString appSha;
    bool shellCandidate = false;
    const QString appCanon = QFileInfo(profile.applicationPath).canonicalFilePath();
    if (appCanon.isEmpty() || !validateLabApplicationImageFile(appCanon, &err, &appSha, &shellCandidate))
        return fail(QStringLiteral("failed"), err);
    if (appSha != profile.applicationSha256)
        return fail(QStringLiteral("failed"), trLab("Application image SHA-256 does not match the experiment profile."));
    if (!labWorkspaceArtifactTrusted(ws, appCanon, appSha, QStringLiteral("lab_app"), &err))
        return fail(QStringLiteral("failed"), trLab("Laboratory application is not backed by a trusted local laboratory build manifest: %1").arg(err.left(300)));
    QByteArray appBytes;
    if (!labReadRegularFile(appCanon, 16 * 1024 * 1024, appBytes, &err))
        return fail(QStringLiteral("failed"), err);
    QByteArray shellBytes;
    QString shellSha;
    if (profile.entryMode == QStringLiteral("shell_lab_app")) {
        const QString shellCanon = QFileInfo(profile.shellPath).canonicalFilePath();
        if (shellCanon.isEmpty() || !validateLabApplicationImageFile(shellCanon, &err, &shellSha, &shellCandidate))
            return fail(QStringLiteral("failed"), err);
        if (shellSha != profile.shellSha256)
            return fail(QStringLiteral("failed"), trLab("Shell image SHA-256 does not match the experiment profile."));
        if (!labWorkspaceArtifactTrusted(ws, shellCanon, shellSha, QStringLiteral("shell"), &err))
            return fail(QStringLiteral("failed"), trLab("Shell artifact is not backed by a trusted local build/source manifest: %1").arg(err.left(300)));
        if (!labReadRegularFile(shellCanon, 16 * 1024 * 1024, shellBytes, &err))
            return fail(QStringLiteral("failed"), err);
    }
    for (const QString &cap : profile.requiredCapabilities) {
        if (cap == QStringLiteral("qmp") && !qemu.qmpSupported)
            return fail(QStringLiteral("failed"), trLab("Required capability qmp is unavailable."));
        if (cap == QStringLiteral("tcg") && !qemu.softwareEmulationAvailable)
            return fail(QStringLiteral("failed"), trLab("Required capability tcg is unavailable."));
        if (cap == QStringLiteral("sandbox") && !qemu.sandboxSupported)
            return fail(QStringLiteral("failed"), trLab("Required capability sandbox is unavailable."));
    }

    const qint64 prepStart = QDateTime::currentMSecsSinceEpoch();
    report(QStringLiteral("preparing"), trLab("Preparing isolated experiment workspace and virtual media."));
    const QString workDir = ws + QStringLiteral("/experiments/") + r.experimentId;
    if (!QDir().mkdir(workDir)) {
        return fail(QStringLiteral("failed"), trLab("Cannot create isolated experiment directory: %1").arg(workDir.left(240)));
    }
    ::chmod(QFile::encodeName(workDir).constData(), 0700);
    for (const QString &d : {QStringLiteral("/home"), QStringLiteral("/tmp"), QStringLiteral("/run"), QStringLiteral("/media")}) {
        QDir().mkpath(workDir + d);
        ::chmod(QFile::encodeName(workDir + d).constData(), 0700);
    }
    r.workDir = workDir;
    const QString serialPath = workDir + QStringLiteral("/serial.log");
    const QString stdoutPath = workDir + QStringLiteral("/qemu-stdout.log");
    const QString stderrPath = workDir + QStringLiteral("/qemu-stderr.log");
    QString qmpPath = workDir + QStringLiteral("/qmp.sock");
    QString shortQmpDir;
    if (qmpPath.toUtf8().size() > 100) {
        // Unix-domain socket paths are bounded to ~107 bytes; deep owned workspaces use a
        // tiny single-use short socket directory cleaned automatically after this run.
        shortQmpDir = QDir::tempPath() + QStringLiteral("/fslq-") + r.experimentId;
        // The temp directory is shared and QMP controls the VM: create the directory exclusively
        // and private to this user so nobody else can pre-create it or reach the socket.
        if (pathHasUnsafeQemuChars(shortQmpDir) || ::mkdir(QFile::encodeName(shortQmpDir).constData(), 0700) != 0)
            return fail(QStringLiteral("failed"), trLab("Cannot prepare bounded short QMP socket directory."));
        qmpPath = shortQmpDir + QStringLiteral("/q.sock");
    }
    const auto shortQmpGuard = qScopeGuard([shortQmpDir]() {
        if (!shortQmpDir.isEmpty())
            QDir(shortQmpDir).removeRecursively();
    });
    const QString codeCopy = workDir + QStringLiteral("/firmware-code.fd");
    const QString varsCopy = workDir + QStringLiteral("/firmware-vars.fd");
    const QString espPath = workDir + QStringLiteral("/lab-esp.img");
    r.serialLogPath = serialPath;
    r.qemuStdoutPath = stdoutPath;
    r.qemuStderrPath = stderrPath;
    r.qmpSocketPath = qmpPath;
    QByteArray codeBytes, varsBytes;
    if (!labReadRegularFile(codeCanon, 16 * 1024 * 1024, codeBytes, &err))
        return fail(QStringLiteral("failed"), err);
    if (labSha256Bytes(codeBytes) != codeMeta.sha256)
        return fail(QStringLiteral("failed"), trLab("Firmware code changed while preparing the experiment."));
    if (!labWriteFileAtomic(codeCopy, codeBytes, false, false, &err))
        return fail(QStringLiteral("failed"), err);
    ::chmod(QFile::encodeName(codeCopy).constData(), 0444);
    if (!labReadRegularFile(varsCanon, 16 * 1024 * 1024, varsBytes, &err))
        return fail(QStringLiteral("failed"), err);
    if (labSha256Bytes(varsBytes) != varsMeta.sha256)
        return fail(QStringLiteral("failed"), trLab("Variable-store template changed while preparing the experiment."));
    if (!labWriteFileAtomic(varsCopy, varsBytes, false, false, &err))
        return fail(QStringLiteral("failed"), err);
    ::chmod(QFile::encodeName(varsCopy).constData(), 0600);
    r.nvramBefore = parseLabNvramStore(varsBytes, QStringLiteral("vmem-template"));
    QByteArray espImage;
    if (!buildLabEspImage(appBytes, profile.applicationId, shellBytes, profile.applicationId, &espImage, &err))
        return fail(QStringLiteral("failed"), err);
    if (!labWriteFileAtomic(espPath, espImage, false, false, &err))
        return fail(QStringLiteral("failed"), err);
    ::chmod(QFile::encodeName(espPath).constData(), 0444);
    {
        QFile f(serialPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::NewOnly))
            return fail(QStringLiteral("failed"), trLab("Cannot create isolated serial log file."));
        f.close();
        ::chmod(QFile::encodeName(serialPath).constData(), 0600);
    }
    r.preparationMs = QDateTime::currentMSecsSinceEpoch() - prepStart;

    QStringList args;
    args << QStringLiteral("-machine") << QStringLiteral("%1,accel=%2").arg(profile.machine, profile.acceleration)
         << QStringLiteral("-cpu") << profile.cpuModel << QStringLiteral("-smp") << QString::number(profile.cpuCount) << QStringLiteral("-m") << QString::number(profile.memoryMiB)
         << QStringLiteral("-display") << QStringLiteral("none") << QStringLiteral("-nodefaults") << QStringLiteral("-no-user-config") << QStringLiteral("-no-reboot")
         << QStringLiteral("-monitor") << QStringLiteral("none") << QStringLiteral("-parallel") << QStringLiteral("none") << QStringLiteral("-nic") << QStringLiteral("none")
         << QStringLiteral("-drive") << QStringLiteral("if=pflash,format=raw,unit=0,readonly=on,file=%1").arg(codeCopy)
         << QStringLiteral("-drive") << QStringLiteral("if=pflash,format=raw,unit=1,file=%1").arg(varsCopy)
         << QStringLiteral("-drive") << QStringLiteral("if=none,id=labesp,format=raw,readonly=on,file=%1").arg(espPath)
         << QStringLiteral("-device") << QStringLiteral("virtio-blk-pci,drive=labesp")
         << QStringLiteral("-chardev") << QStringLiteral("file,id=labserial,path=%1").arg(serialPath)
         << QStringLiteral("-serial") << QStringLiteral("chardev:labserial")
         << QStringLiteral("-qmp") << QStringLiteral("unix:%1,server=on,wait=off").arg(qmpPath)
         << QStringLiteral("-pidfile") << (workDir + QStringLiteral("/qemu.pid"))
         << QStringLiteral("-name") << QStringLiteral("fslab-%1").arg(r.experimentId);
    if (profile.display == QStringLiteral("virtual_vga"))
        args << QStringLiteral("-device") << QStringLiteral("VGA");
    if (profile.sandbox && qemu.sandboxSupported)
        args << QStringLiteral("-sandbox") << qemu.sandboxArgument;
    r.qemuArguments = args;
    r.effectiveConfig = QJsonObject{{QStringLiteral("machine"), profile.machine},
                                    {QStringLiteral("acceleration"), profile.acceleration},
                                    {QStringLiteral("cpuModel"), profile.cpuModel},
                                    {QStringLiteral("cpuCount"), profile.cpuCount},
                                    {QStringLiteral("memoryMiB"), profile.memoryMiB},
                                    {QStringLiteral("display"), profile.display},
                                    {QStringLiteral("entryMode"), profile.entryMode},
                                    {QStringLiteral("timeoutMs"), profile.timeoutMs},
                                    {QStringLiteral("maxSerialBytes"), profile.maxSerialBytes},
                                    {QStringLiteral("sandbox"), profile.sandbox && qemu.sandboxSupported},
                                    {QStringLiteral("networkDevices"), QStringLiteral("none")},
                                    {QStringLiteral("usbDevices"), QStringLiteral("none")},
                                    {QStringLiteral("hostShares"), QStringLiteral("none")},
                                    {QStringLiteral("physicalPassthrough"), QStringLiteral("none")},
                                    {QStringLiteral("firmwareCodeTrustClass"), profile.firmwareTrustClass},
                                    {QStringLiteral("userTrustExplicit"), userTrustExplicit},
                                    {QStringLiteral("userTrustReason"), userTrustExplicit ? options.explicitUserTrustReason.left(240) : QString()},
                                    {QStringLiteral("applicationTrust"), QStringLiteral("workspace_build_manifest")},
                                    {QStringLiteral("qemuVersion"), qemu.version}};
    if (!labWriteFileAtomic(workDir + QStringLiteral("/effective-config.json"), QJsonDocument(r.effectiveConfig).toJson(QJsonDocument::Indented), false, false, &err))
        return fail(QStringLiteral("failed"), err);

    if (token.cancelled())
        return fail(QStringLiteral("cancelled"), trLab("Experiment cancelled before QEMU start."));
    report(QStringLiteral("starting"), trLab("Starting isolated QEMU process with explicit argument vector."));
    QProcess proc;
    proc.setProgram(qemu.executable);
    proc.setArguments(args);
    proc.setWorkingDirectory(workDir);
    QProcessEnvironment env;
    env.insert(QStringLiteral("PATH"), QStringLiteral("/usr/bin:/bin"));
    env.insert(QStringLiteral("HOME"), workDir + QStringLiteral("/home"));
    env.insert(QStringLiteral("XDG_CONFIG_HOME"), workDir + QStringLiteral("/home/.config"));
    env.insert(QStringLiteral("XDG_CACHE_HOME"), workDir + QStringLiteral("/home/.cache"));
    env.insert(QStringLiteral("XDG_DATA_HOME"), workDir + QStringLiteral("/home/.local/share"));
    env.insert(QStringLiteral("TMPDIR"), workDir + QStringLiteral("/tmp"));
    env.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    env.insert(QStringLiteral("LANG"), QStringLiteral("C"));
    proc.setProcessEnvironment(env);
    proc.setStandardOutputFile(stdoutPath, QIODevice::WriteOnly | QIODevice::NewOnly);
    proc.setStandardErrorFile(stderrPath, QIODevice::WriteOnly | QIODevice::NewOnly);
    QElapsedTimer runTimer;
    runTimer.start();
    proc.start();
    if (!proc.waitForStarted(std::min(options.startupTimeoutMs, 8000))) {
        r.qemuExitCode = -1;
        return fail(QStringLiteral("failed"), trLab("QEMU did not start: %1").arg(proc.errorString().left(200)));
    }
    const qint64 pid = proc.processId();
    setStateFile(workDir, r.experimentId, QStringLiteral("starting"), pid, r.startedAt, serialPath, qmpPath);
    report(QStringLiteral("running"), trLab("QEMU process started; waiting for QMP and console observations."));

    LabQmpClient qmp;
    bool qmpReady = false;
    QElapsedTimer startupTimer;
    startupTimer.start();
    while (!qmpReady && startupTimer.elapsed() < options.startupTimeoutMs && proc.state() != QProcess::NotRunning && !token.cancelled()) {
        QString qerr;
        if (qmp.connectToSocket(qmpPath, &qerr)) {
            if (qmp.handshake(&qerr)) {
                QJsonObject status;
                if (qmp.executeSupported(QStringLiteral("query-status"), {}, &status, &qerr)) {
                    r.qmpEvents.append(LabQmpEvent{vmUtcNow(), runTimer.elapsed(), QStringLiteral("QUERY_STATUS_BASELINE"), status, {}, false, {}});
                    qmpReady = true;
                    break;
                }
            }
            qmp.disconnect();
        }
        proc.waitForFinished(20);
    }
    r.qemuStartupMs = runTimer.elapsed();
    if (!qmpReady) {
        if (proc.state() != QProcess::NotRunning) {
            proc.terminate();
            if (!proc.waitForFinished(1000))
                proc.kill();
            proc.waitForFinished(1000);
            r.qemuExitCode = proc.exitCode();
        }
        r.processCleanedUp = proc.state() == QProcess::NotRunning;
        r.cleanupDetail = trLab("QEMU was stopped after QMP startup failure.");
        return fail(QStringLiteral("failed"), trLab("QMP connection or capability negotiation failed within %1 ms; QEMU process was cleaned up.").arg(options.startupTimeoutMs));
    }
    QFile serialFile(serialPath);
    if (!serialFile.open(QIODevice::ReadOnly)) {
        qmp.executeSupported(QStringLiteral("quit"), {});
        proc.waitForFinished(1000);
        if (proc.state() != QProcess::NotRunning)
            proc.kill();
        proc.waitForFinished(1000);
        return fail(QStringLiteral("failed"), trLab("Cannot open isolated serial log for reading."));
    }
    QByteArray rawSerial;
    LabSerialTrace liveTrace;
    QVector<qint64> eventElapsed;
    QVector<QString> eventTime;
    QHash<int, qint64> lineElapsed;
    QHash<int, QString> lineTime;
    bool sawFirstMarker = false;
    bool markersComplete = false;
    bool stopSent = false;
    bool paused = false;
    QString lastProtocolError;
    const auto ingestSerial = [&]() {
        const QByteArray chunk = serialFile.readAll();
        if (chunk.isEmpty())
            return true;
        if (rawSerial.size() + chunk.size() > profile.maxSerialBytes) {
            const qsizetype allowed = std::max<qsizetype>(0, profile.maxSerialBytes - rawSerial.size());
            rawSerial.append(chunk.left(allowed));
            r.serialTruncated = true;
            return false;
        }
        rawSerial.append(chunk);
        if (rawSerial.size() > 256 * 1024 && (rawSerial.size() % 4096) > 20)
            return true; // throttle expensive reparse between line-ish boundaries
        liveTrace = parseLabSerialTrace(rawSerial, options.maxSerialLines);
        const qint64 el = runTimer.elapsed();
        const QString now = vmUtcNow();
        while (eventElapsed.size() < liveTrace.events.size()) {
            eventElapsed.append(el);
            eventTime.append(now);
        }
        while (lineElapsed.size() < liveTrace.lines.size()) {
            lineElapsed.insert(lineElapsed.size(), el);
            lineTime.insert(lineTime.size(), now);
        }
        for (const QString &m : profile.expectedMarkers) {
            if (labMarkerPresent(liveTrace, m) && !r.markersFound.contains(m)) {
                r.markersFound.append(m);
                if (!sawFirstMarker) {
                    sawFirstMarker = true;
                    r.timeToFirstMarkerMs = el;
                }
            }
        }
        bool all = !profile.expectedMarkers.isEmpty();
        for (const QString &m : profile.expectedMarkers)
            all = all && r.markersFound.contains(m);
        markersComplete = all;
        return true;
    };
    int lastReportLines = -1;
    bool serialLimitExceeded = false;
    QString failureError;
    while (proc.state() != QProcess::NotRunning) {
        if (token.cancelled() || (options.control && options.control->stopRequested.exchange(false))) {
            r.cancelled = true;
            setStateFile(workDir, r.experimentId, QStringLiteral("stopping"), pid, r.startedAt, serialPath, qmpPath);
            if (qmp.connected() && !stopSent) {
                qmp.executeSupported(QStringLiteral("quit"), {});
                stopSent = true;
            }
            break;
        }
        if (options.control && options.control->pauseRequested.exchange(false) && !paused) {
            QString qerr;
            if (qmp.executeSupported(QStringLiteral("stop"), {}, nullptr, &qerr))
                paused = true;
        }
        if (options.control && options.control->resumeRequested.exchange(false) && paused) {
            QString qerr;
            if (qmp.executeSupported(QStringLiteral("cont"), {}, nullptr, &qerr))
                paused = false;
        }
        if (qmp.connected() && qmp.pollEvents(r.qmpEvents, nullptr, false, &lastProtocolError)) {
            if (r.qmpEvents.size() > 2048)
                r.qmpEvents = r.qmpEvents.mid(r.qmpEvents.size() - 2048);
        }
        if (!ingestSerial()) {
            serialLimitExceeded = true;
            failureError = trLab("Serial output exceeded the configured %1-byte bound; QEMU was stopped.").arg(profile.maxSerialBytes);
            if (qmp.connected() && !stopSent) {
                qmp.executeSupported(QStringLiteral("quit"), {});
                stopSent = true;
            }
            break;
        }
        if (markersComplete && !stopSent) {
            setStateFile(workDir, r.experimentId, QStringLiteral("stopping"), pid, r.startedAt, serialPath, qmpPath);
            QString qerr;
            if (!qmp.executeSupported(QStringLiteral("quit"), {}, nullptr, &qerr)) {
                // Continue to bounded process termination below; marker completion is still recorded.
                r.warnings.append(trLab("QMP quit failed after markers completed: %1").arg(qerr.left(200)));
            }
            stopSent = true;
        }
        const qint64 elapsed = runTimer.elapsed();
        if (!stopSent && elapsed >= profile.timeoutMs) {
            r.timedOut = true;
            failureError = trLab("Experiment timed out after %1 ms before all expected markers were observed.").arg(profile.timeoutMs);
            if (qmp.connected())
                qmp.executeSupported(QStringLiteral("quit"), {});
            stopSent = true;
            break;
        }
        if (liveTrace.lines.size() != lastReportLines) {
            lastReportLines = liveTrace.lines.size();
            report(markersComplete ? QStringLiteral("stopping") : (paused ? QStringLiteral("paused") : QStringLiteral("running")),
                   paused ? trLab("Laboratory experiment paused via QMP.") : trLab("Capturing isolated laboratory console and QMP events."), &liveTrace, r.qmpEvents.size());
        }
        proc.waitForFinished(10);
        QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents, 5);
    }
    // Final bounded wait for graceful exit, then terminate/kill only our QProcess child.
    if (proc.state() != QProcess::NotRunning) {
        if (!proc.waitForFinished(1200)) {
            proc.terminate();
            if (!proc.waitForFinished(800)) {
                proc.kill();
                proc.waitForFinished(1200);
            }
        }
    }
    r.processCleanedUp = proc.state() == QProcess::NotRunning;
    r.qemuExitCode = proc.exitCode();
    // Drain any final bytes and parse once more.
    ingestSerial();
    const QByteArray tail = serialFile.readAll();
    if (!tail.isEmpty() && rawSerial.size() + tail.size() <= profile.maxSerialBytes)
        rawSerial.append(tail);
    serialFile.close();
    if (r.processCleanedUp)
        ::unlink(QFile::encodeName(workDir + QStringLiteral("/qemu.pid")).constData());
    if (qmp.connected())
        qmp.disconnect();
    liveTrace = parseLabSerialTrace(rawSerial, options.maxSerialLines);
    for (int i = 0; i < liveTrace.events.size(); ++i) {
        liveTrace.events[i].elapsedMs = eventElapsed.value(i, 0);
        liveTrace.events[i].timestampUtc = eventTime.value(i, vmUtcNow());
    }
    for (int i = 0; i < liveTrace.lines.size(); ++i) {
        liveTrace.lines[i].elapsedMs = lineElapsed.value(i, 0);
        liveTrace.lines[i].timestampUtc = lineTime.value(i, vmUtcNow());
    }
    r.trace = liveTrace;
    r.serialBytes = rawSerial.size();
    r.markersFound.clear();
    for (const QString &m : profile.expectedMarkers) {
        if (labMarkerPresent(r.trace, m))
            r.markersFound.append(m);
        else
            r.markersMissing.append(m);
    }
    r.markersComplete = r.markersMissing.isEmpty();
    if (!r.markersComplete && failureError.isEmpty())
        failureError = trLab("Expected laboratory marker(s) were not observed: %1").arg(r.markersMissing.join(QStringLiteral(", ")).left(300));
    if (!r.processCleanedUp)
        r.warnings.append(trLab("QEMU process did not confirm clean exit; manual orphan recovery may be required."));
    r.cleanupDetail = r.processCleanedUp ? trLab("QEMU child process exited and was reaped; the experiment directory remains isolated.") : trLab("QEMU process cleanup could not be confirmed.");
    if (lastProtocolError.isEmpty() && !qmp.protocolErrors().isEmpty())
        lastProtocolError = qmp.protocolErrors().last();
    if (!lastProtocolError.isEmpty())
        r.warnings.append(trLab("QMP protocol diagnostic: %1").arg(lastProtocolError.left(200)));

    // Post-run isolated NVRAM copy inspection.
    QByteArray afterVars;
    if (labReadRegularFile(varsCopy, 16 * 1024 * 1024, afterVars, &err)) {
        r.nvramAfter = parseLabNvramStore(afterVars, QStringLiteral("isolated-vars-copy"));
        r.nvramDiff = compareLabNvramStores(r.nvramBefore, r.nvramAfter);
    } else {
        r.warnings.append(trLab("Post-run variable-store copy could not be read: %1").arg(err.left(200)));
    }
    // Confirm immutable template and sources were not altered by QEMU.
    QString codeAfter, varsTemplateAfter;
    if (labSha256File(codeCanon, 16 * 1024 * 1024, codeAfter) && codeAfter != codeMeta.sha256) {
        r.warnings.append(trLab("Source firmware code artifact changed outside the experiment; laboratory copy was read-only."));
    }
    if (labSha256File(varsCanon, 16 * 1024 * 1024, varsTemplateAfter) && varsTemplateAfter != varsMeta.sha256) {
        r.warnings.append(trLab("Variable-store template changed outside the experiment; isolated copy was used."));
    }
    r.finishedAt = vmUtcNow();
    r.durationMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    r.limitations = {
        trLab("Single isolated QEMU virtual machine observation; it does not represent physical hardware or proprietary firmware behavior."),
        trLab("Serial/QMP capture is bounded; absence of an event is not proof that code did not execute."),
        trLab("Runtime ACPI/SMBIOS/memory-map data is guest-reported metadata from the controlled lab application and virtual hardware."),
        trLab("Virtual NVRAM analysis covers parseable isolated variable-store records only; host EFI variables were never accessed or modified."),
        trLab("QEMU virtualization is not presented as an absolute security boundary; the laboratory combines argument validation, read-only media, no network/passthrough/sharing and optional seccomp restrictions."),
    };
    if (serialLimitExceeded)
        r.limitations.append(trLab("Serial output exceeded the configured bound; later console content was not captured."));
    if (r.timedOut)
        r.limitations.append(trLab("The configured timeout elapsed before expected markers were all observed."));
    if (r.cancelled)
        r.limitations.append(trLab("The experiment was cancelled by the user before normal marker completion."));
    if (r.entryMode == QStringLiteral("shell_lab_app"))
        r.limitations.append(trLab("Shell scenario execution uses only preconfigured trusted lab application filenames; no remote command interface exists."));

    if (r.cancelled)
        r.state = QStringLiteral("cancelled");
    else if (r.timedOut)
        r.state = QStringLiteral("timed_out");
    else if (serialLimitExceeded)
        r.state = QStringLiteral("failed");
    else if (!r.markersComplete)
        r.state = QStringLiteral("failed");
    else
        r.state = QStringLiteral("completed");
    r.ok = r.state == QStringLiteral("completed") && r.markersComplete && r.processCleanedUp;
    if (!r.ok && r.error.isEmpty())
        r.error = failureError.isEmpty() ? (r.cancelled ? trLab("Experiment cancelled.") : (r.timedOut ? trLab("Experiment timed out.") : trLab("Experiment did not satisfy completion criteria."))) : failureError.left(600);
    r.error = r.error.left(600);
    r.hardwareScope = buildHardwareScopeObservationExport(r);
    if (r.state == QStringLiteral("completed")) {
        // Keep result metadata JSON reasonably bounded.
    }
    r.manifestPath = workDir + QStringLiteral("/experiment-result.json");
    if (options.writeResult) {
        if (!saveLabExperimentResultFile(r.manifestPath, r, &err))
            r.warnings.append(trLab("Cannot persist experiment result file: %1").arg(err.left(200)));
    }
    report(r.state, r.ok ? trLab("Laboratory experiment completed with all expected markers observed.") : trLab("Laboratory experiment ended in state '%1'.").arg(r.state), &r.trace, r.qmpEvents.size());
    return r;
}

} // namespace fs
