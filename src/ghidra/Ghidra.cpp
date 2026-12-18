#include "ghidra/Ghidra.h"

#include "acpi/Acpi.h"
#include "extraction/Extraction.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QUuid>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <poll.h>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

extern char **environ;

static void ensureGhidraScriptResource()
{
    Q_INIT_RESOURCE(firmwareScope_ghidra);
}

namespace fs {
namespace {

struct ChildProcessResult {
    bool started = false;
    bool normalExit = false;
    bool cancelled = false;
    bool timedOut = false;
    int exitCode = -1;
    QString error;
    QByteArray stdoutBytes;
    QByteArray stderrBytes;
    qint64 durationMs = 0;
};

// POSIX posix_spawn-based bounded child process runner. Used by the Ghidra path instead of
// QProcess so concurrent batch workers do not trip Qt's process-global forkfd table (which is not
// TSan race-free when several QProcess objects start/wait simultaneously in worker threads).
// Arguments and environment are passed without a shell; the child is placed in its own process
// group so cancellation/timeout terminates the analyzer and descendants.
ChildProcessResult runChildProcess(const QString &program, const QStringList &arguments,
                                   const QString &workingDirectory,
                                   const QHash<QString, QString> &envOverrides,
                                   const CancellationToken &token, int timeoutMs,
                                   const std::function<void(uint64_t, uint64_t)> &progress,
                                   bool collectOutput)
{
    ChildProcessResult result;
    QElapsedTimer timer;
    timer.start();
    if (token.cancelled()) {
        result.cancelled = true;
        result.error = QCoreApplication::translate("Ghidra", "Process was cancelled before start.");
        return result;
    }
    const QByteArray programEncoded = QFile::encodeName(program);
    if (programEncoded.isEmpty()) {
        result.error = QCoreApplication::translate("Ghidra", "empty program path");
        return result;
    }
    int outPipe[2] = {-1, -1};
    int errPipe[2] = {-1, -1};
    if (::pipe2(outPipe, O_CLOEXEC) != 0 || ::pipe2(errPipe, O_CLOEXEC) != 0) {
        const int saved = errno;
        if (outPipe[0] >= 0) {
            ::close(outPipe[0]);
            ::close(outPipe[1]);
        }
        if (errPipe[0] >= 0) {
            ::close(errPipe[0]);
            ::close(errPipe[1]);
        }
        result.error = QString::fromLocal8Bit(std::strerror(saved));
        return result;
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, outPipe[0]);
    posix_spawn_file_actions_addclose(&actions, outPipe[1]);
    posix_spawn_file_actions_addclose(&actions, errPipe[0]);
    posix_spawn_file_actions_addclose(&actions, errPipe[1]);
    const QByteArray workingDirEncoded = QFile::encodeName(workingDirectory);
    if (!workingDirEncoded.isEmpty())
        posix_spawn_file_actions_addchdir_np(&actions, workingDirEncoded.constData());

    QList<QByteArray> argStorage;
    argStorage.reserve(arguments.size() + 1);
    argStorage.append(programEncoded);
    for (const QString &a : arguments)
        argStorage.append(a.toLocal8Bit());
    std::vector<char *> argv;
    argv.reserve(static_cast<size_t>(argStorage.size()) + 1);
    for (QByteArray &a : argStorage)
        argv.push_back(a.data());
    argv.push_back(nullptr);

    QList<QByteArray> envStorage;
    const QSet<QString> overriddenKeys = [&]() {
        QSet<QString> keys;
        for (auto it = envOverrides.constBegin(); it != envOverrides.constEnd(); ++it)
            keys.insert(it.key());
        return keys;
    }();
    for (char **e = environ; e && *e; ++e) {
        const QByteArray entry(*e);
        const int eq = entry.indexOf('=');
        if (eq <= 0)
            continue;
        const QString key = QString::fromLocal8Bit(entry.left(eq));
        if (overriddenKeys.contains(key))
            continue;
        envStorage.append(entry);
    }
    for (auto it = envOverrides.constBegin(); it != envOverrides.constEnd(); ++it)
        envStorage.append(it.key().toLocal8Bit() + '=' + it.value().toLocal8Bit());
    std::vector<char *> envp;
    envp.reserve(static_cast<size_t>(envStorage.size()) + 1);
    for (QByteArray &e : envStorage)
        envp.push_back(e.data());
    envp.push_back(nullptr);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attr, 0);
    pid_t pid = -1;
    const int spawnErr = ::posix_spawn(&pid, programEncoded.constData(), &actions, &attr, argv.data(), envp.data());
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    ::close(outPipe[1]);
    ::close(errPipe[1]);
    if (spawnErr != 0) {
        ::close(outPipe[0]);
        ::close(errPipe[0]);
        result.error = QString::fromLocal8Bit(std::strerror(spawnErr));
        return result;
    }
    result.started = true;
    ::fcntl(outPipe[0], F_SETFL, ::fcntl(outPipe[0], F_GETFL) | O_NONBLOCK);
    ::fcntl(errPipe[0], F_SETFL, ::fcntl(errPipe[0], F_GETFL) | O_NONBLOCK);
    constexpr qsizetype kLogCap = 128 * 1024;
    bool outOpen = true, errOpen = true;
    bool reaped = false;
    qint64 reapedAt = -1;
    int waitStatus = 0;
    auto appendTail = [&](QByteArray &dest, const char *data, size_t n) {
        if (!collectOutput || n == 0)
            return;
        dest.append(data, static_cast<qsizetype>(std::min<size_t>(n, static_cast<size_t>(kLogCap))));
        if (dest.size() > kLogCap)
            dest = dest.right(kLogCap);
    };
    auto drainOne = [&](int fd, bool &openFlag, QByteArray &dest) {
        if (!openFlag || fd < 0)
            return;
        char buf[64 * 1024];
        for (;;) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n > 0) {
                appendTail(dest, buf, static_cast<size_t>(n));
                continue;
            }
            if (n == 0) {
                openFlag = false;
                ::close(fd);
                return;
            }
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            openFlag = false;
            ::close(fd);
            return;
        }
    };
    bool killed = false;
    auto killTree = [&]() {
        if (!killed) {
            killed = true;
            if (pid > 0)
                ::kill(-pid, SIGKILL);
        }
    };
    const qint64 startedAt = timer.elapsed();
    for (;;) {
        if (!reaped) {
            const pid_t wr = ::waitpid(pid, &waitStatus, WNOHANG);
            if (wr == pid) {
                reaped = true;
                reapedAt = timer.elapsed();
            } else if (wr < 0 && errno != EINTR) {
                reaped = true;
                reapedAt = timer.elapsed();
            }
        }
        drainOne(outPipe[0], outOpen, result.stdoutBytes);
        drainOne(errPipe[0], errOpen, result.stderrBytes);
        if (reaped && (outOpen || errOpen) && reapedAt >= 0 && timer.elapsed() - reapedAt > 250) {
            if (outOpen) {
                outOpen = false;
                ::close(outPipe[0]);
            }
            if (errOpen) {
                errOpen = false;
                ::close(errPipe[0]);
            }
        }
        if (reaped && !outOpen && !errOpen)
            break;
        if (!reaped && !killed) {
            if (token.cancelled()) {
                result.cancelled = true;
                killTree();
            } else if (timer.elapsed() - startedAt > timeoutMs) {
                result.timedOut = true;
                killTree();
            }
        }
        if (reaped && (outOpen || errOpen)) {
            // Give pipe readers a short bounded drain after exit before closing them.
            struct pollfd pfds[2] = {{
                                         outOpen ? outPipe[0] : -1,
                                         POLLIN | POLLHUP,
                                         0,
                                     },
                                     {
                                         errOpen ? errPipe[0] : -1,
                                         POLLIN | POLLHUP,
                                         0,
                                     }};
            if (::poll(pfds, 2, 20) < 0 && errno == EINTR)
                continue;
            continue;
        }
        if (killed) {
            struct timespec ts {
                0, 1000000
            };
            ::nanosleep(&ts, nullptr);
        } else {
            if (progress) {
                const qint64 elapsed = timer.elapsed();
                progress(static_cast<uint64_t>(std::min<qint64>(elapsed, timeoutMs)), static_cast<uint64_t>(timeoutMs));
            }
            struct pollfd pfds[2] = {{
                                         outOpen ? outPipe[0] : -1,
                                         POLLIN | POLLHUP,
                                         0,
                                     },
                                     {
                                         errOpen ? errPipe[0] : -1,
                                         POLLIN | POLLHUP,
                                         0,
                                     }};
            if (::poll(pfds, 2, 25) < 0 && errno != EINTR) {
                // continue and rely on waitpid/token checks
            }
        }
    }
    if (outOpen)
        ::close(outPipe[0]);
    if (errOpen)
        ::close(errPipe[0]);
    if (!reaped) {
        while (::waitpid(pid, &waitStatus, 0) < 0 && errno == EINTR) {
        }
    }
    result.durationMs = timer.elapsed();
    if (WIFEXITED(waitStatus)) {
        result.normalExit = true;
        result.exitCode = WEXITSTATUS(waitStatus);
    } else if (WIFSIGNALED(waitStatus)) {
        result.normalExit = false;
        result.exitCode = 128 + WTERMSIG(waitStatus);
    }
    return result;
}

int parseVersionMajor(const QString &version)
{
    static const QRegularExpression re(QStringLiteral("(\\d+)(?:\\.(\\d+))?"));
    const QRegularExpressionMatch m = re.match(version.trimmed());
    if (!m.hasMatch())
        return -1;
    bool ok = false;
    const int major = m.captured(1).toInt(&ok);
    return ok ? major : -1;
}

int parseVersionMinor(const QString &version)
{
    static const QRegularExpression re(QStringLiteral("(\\d+)\\.(\\d+)"));
    const QRegularExpressionMatch m = re.match(version.trimmed());
    if (!m.hasMatch())
        return 0;
    bool ok = false;
    const int minor = m.captured(2).toInt(&ok);
    return ok ? minor : 0;
}

QString tr(const char *text)
{
    return QCoreApplication::translate("Ghidra", text);
}

QString hexAddr(uint64_t v)
{
    return QStringLiteral("0x%1").arg(v, 0, 16).toUpper();
}

QString capText(const QString &s, int max)
{
    return s.size() <= max ? s : s.left(max);
}

QString listTail(const QByteArray &bytes, int max = 4000)
{
    if (bytes.size() <= max)
        return QString::fromUtf8(bytes);
    return QString::fromUtf8(bytes.right(max));
}

struct GhidraMappedAddress {
    std::optional<uint64_t> offset;
    QString status = QStringLiteral("unmapped");
    QString note;
};

GhidraMappedAddress mapAddressDetailed(const ExecutableInfo &exe, uint64_t address)
{
    GhidraMappedAddress out;
    if (!exe.valid) {
        out.note = QStringLiteral("executable header was not validated");
        return out;
    }
    ExecutableMapping mapping;
    if (exe.hasImageBase) {
        if (address < exe.imageBase) {
            out.note = QStringLiteral("address is below the declared image base");
            return out;
        }
        mapping = exe.mapVa(address);
    } else {
        mapping = exe.mapRva(address);
    }
    out.note = mapping.note;
    if (mapping.mapped) {
        out.offset = mapping.offset;
        out.status = QStringLiteral("mapped");
    } else if (mapping.ambiguous) {
        out.status = QStringLiteral("ambiguous");
    } else if (mapping.virtualTail) {
        out.status = QStringLiteral("virtual-tail");
    }
    return out;
}

std::optional<uint64_t> mapAddress(const ExecutableInfo &exe, uint64_t address)
{
    return mapAddressDetailed(exe, address).offset;
}

std::optional<uint64_t> rvaFor(const ExecutableInfo &exe, uint64_t address)
{
    if (exe.hasImageBase && address >= exe.imageBase)
        return address - exe.imageBase;
    return address;
}

bool parseAddressValue(const QJsonValue &v, uint64_t &out)
{
    if (v.isString()) {
        QString s = v.toString().trimmed();
        if (s.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
            s = s.mid(2);
        if (s.isEmpty())
            return false;
        bool ok = false;
        const qulonglong x = s.toULongLong(&ok, 16);
        if (!ok)
            return false;
        out = static_cast<uint64_t>(x);
        return true;
    }
    if (v.isDouble()) {
        const double d = v.toDouble();
        if (!std::isfinite(d) || d < 0 || d > 9007199254740991.0 || std::floor(d) != d)
            return false;
        out = static_cast<uint64_t>(d);
        return true;
    }
    return false;
}

QString boundedString(const QJsonObject &o, const QString &key, int maxLen, bool *ok = nullptr)
{
    const QJsonValue v = o.value(key);
    if (v.isUndefined() || v.isNull()) {
        if (ok)
            *ok = true;
        return {};
    }
    if (!v.isString() || v.toString().size() > maxLen) {
        if (ok)
            *ok = false;
        return {};
    }
    if (ok)
        *ok = true;
    return v.toString();
}

bool parseStringList(const QJsonObject &o, const QString &key, int maxCount, int maxLen, QStringList &out, QStringList &warnings,
                     const QString &context)
{
    const QJsonValue v = o.value(key);
    if (v.isUndefined() || v.isNull())
        return true;
    if (!v.isArray()) {
        warnings.append(tr("%1: field '%2' is not an array and was ignored.").arg(context, key));
        return false;
    }
    const QJsonArray arr = v.toArray();
    if (arr.size() > maxCount) {
        warnings.append(tr("%1: field '%2' exceeded %3 entries and was truncated.").arg(context, key).arg(maxCount));
    }
    for (int i = 0; i < arr.size() && i < maxCount; ++i) {
        if (!arr[i].isString() || arr[i].toString().size() > maxLen) {
            warnings.append(tr("%1: entry %2 in '%3' is invalid or oversized and was skipped.").arg(context).arg(i).arg(key));
            continue;
        }
        out.append(arr[i].toString());
    }
    return true;
}

GhidraFunction parseFunction(const QJsonObject &o, const ExecutableInfo &exe, QStringList &warnings, int index, bool &truncated)
{
    GhidraFunction f;
    const QString ctx = tr("Function %1").arg(index);
    bool ok = true;
    f.name = boundedString(o, QStringLiteral("name"), 512, &ok);
    if (!ok || f.name.isEmpty()) {
        warnings.append(tr("%1 has an invalid or empty name.").arg(ctx));
        f.name = tr("unnamed_%1").arg(index);
    }
    f.signature = boundedString(o, QStringLiteral("signature"), 2048);
    f.callingConvention = boundedString(o, QStringLiteral("callingConvention"), 128);
    f.external = o.value(QStringLiteral("external")).toBool(false);
    f.thunk = o.value(QStringLiteral("thunk")).toBool(false);
    bool entryValid = true;
    if (!parseAddressValue(o.value(QStringLiteral("entry")), f.entry)) {
        warnings.append(tr("%1 has an invalid entry address and was skipped.").arg(ctx));
        f.entry = 0;
        f.fileOffset = std::nullopt;
        entryValid = false;
        f.name = QStringLiteral("__invalid_entry_%1").arg(index);
    } else {
        const GhidraMappedAddress mapped = mapAddressDetailed(exe, f.entry);
        f.fileOffset = mapped.offset;
        f.offsetMapping = mapped.status;
        f.offsetMappingNote = mapped.note;
        f.rva = rvaFor(exe, f.entry);
    }
    if (o.value(QStringLiteral("bodySize")).isDouble()) {
        const double bs = o.value(QStringLiteral("bodySize")).toDouble();
        if (bs >= 0 && bs < 1e12)
            f.bodySize = static_cast<uint64_t>(bs);
    }
    if (o.value(QStringLiteral("decompiled")).isString()) {
        QString dec = o.value(QStringLiteral("decompiled")).toString();
        if (dec.size() > 256 * 1024) {
            dec = dec.left(256 * 1024);
            truncated = true;
            warnings.append(tr("%1 decompiled text exceeded 256 KiB and was truncated.").arg(ctx));
        }
        f.decompiled = dec;
        f.decompilationAvailable = !f.decompiled.isEmpty();
    }

    const QJsonArray params = o.value(QStringLiteral("parameters")).toArray();
    for (int i = 0; i < params.size() && i < 128; ++i) {
        if (!params[i].isObject())
            continue;
        const QJsonObject po = params[i].toObject();
        GhidraParameter p;
        p.name = capText(boundedString(po, QStringLiteral("name"), 256), 256);
        p.type = capText(boundedString(po, QStringLiteral("type"), 512), 512);
        f.parameters.push_back(std::move(p));
    }

    const QJsonArray insns = o.value(QStringLiteral("instructions")).toArray();
    if (insns.size() > 5000) {
        truncated = true;
        warnings.append(tr("%1: instructions exceeded 5000 entries and were truncated.").arg(ctx));
    }
    for (int i = 0; i < insns.size() && i < 5000; ++i) {
        if (!insns[i].isObject())
            continue;
        const QJsonObject io = insns[i].toObject();
        GhidraInstruction ins;
        if (!parseAddressValue(io.value(QStringLiteral("address")), ins.address))
            continue;
        ins.fileOffset = mapAddress(exe, ins.address);
        ins.mnemonic = capText(boundedString(io, QStringLiteral("mnemonic"), 128), 128);
        ins.operands = capText(boundedString(io, QStringLiteral("operands"), 512), 512);
        const QString bytesHex = boundedString(io, QStringLiteral("bytes"), 512);
        bool hexOk = false;
        const QByteArray raw = hexToBytes(bytesHex, &hexOk);
        if (hexOk && raw.size() <= 64)
            ins.bytes = raw;
        f.instructions.push_back(std::move(ins));
    }

    const QJsonArray blocks = o.value(QStringLiteral("basicBlocks")).toArray();
    if (blocks.size() > 2000) {
        truncated = true;
        warnings.append(tr("%1: basic blocks exceeded 2000 entries and were truncated.").arg(ctx));
    }
    for (int i = 0; i < blocks.size() && i < 2000; ++i) {
        if (!blocks[i].isObject())
            continue;
        const QJsonObject bo = blocks[i].toObject();
        GhidraBasicBlock bb;
        if (!parseAddressValue(bo.value(QStringLiteral("start")), bb.start) || !parseAddressValue(bo.value(QStringLiteral("end")), bb.end))
            continue;
        bb.startOffset = mapAddress(exe, bb.start);
        bb.endOffset = mapAddress(exe, bb.end);
        for (const QJsonValue &sv : bo.value(QStringLiteral("successors")).toArray()) {
            uint64_t s = 0;
            if (parseAddressValue(sv, s) && bb.successors.size() < 64)
                bb.successors.append(s);
        }
        f.basicBlocks.push_back(std::move(bb));
    }

    auto parseRefs = [&](const QString &key, QVector<GhidraReference> &out) {
        const QJsonArray arr = o.value(key).toArray();
        for (int i = 0; i < arr.size() && i < 500; ++i) {
            if (!arr[i].isObject())
                continue;
            const QJsonObject ro = arr[i].toObject();
            GhidraReference ref;
            if (!parseAddressValue(ro.value(QStringLiteral("address")), ref.address))
                continue;
            ref.fileOffset = mapAddress(exe, ref.address);
            ref.name = capText(boundedString(ro, QStringLiteral("name"), 512), 512);
            out.push_back(std::move(ref));
        }
        if (arr.size() > 500) {
            truncated = true;
            warnings.append(tr("%1: '%2' exceeded 500 entries and was truncated.").arg(ctx, key));
        }
    };
    parseRefs(QStringLiteral("callers"), f.callers);
    parseRefs(QStringLiteral("callees"), f.callees);

    const QJsonArray xrefs = o.value(QStringLiteral("xrefs")).toArray();
    for (int i = 0; i < xrefs.size() && i < 1000; ++i) {
        if (!xrefs[i].isObject())
            continue;
        const QJsonObject xo = xrefs[i].toObject();
        GhidraXRef xr;
        if (!parseAddressValue(xo.value(QStringLiteral("from")), xr.from) || !parseAddressValue(xo.value(QStringLiteral("to")), xr.to))
            continue;
        xr.fromOffset = mapAddress(exe, xr.from);
        xr.toOffset = mapAddress(exe, xr.to);
        xr.type = capText(boundedString(xo, QStringLiteral("type"), 128), 128);
        f.xrefs.push_back(std::move(xr));
    }
    parseStringList(o, QStringLiteral("constants"), 256, 256, f.constants, warnings, ctx);
    parseStringList(o, QStringLiteral("labels"), 64, 512, f.labels, warnings, ctx);
    if (!entryValid)
        f.name = QStringLiteral("__invalid_entry_%1").arg(index);
    return f;
}

QString normalizeOperandPattern(const QString &operands)
{
    QString s = operands.toLower();
    static const QRegularExpression hexRe(QStringLiteral("0x[0-9a-f]+"));
    s.replace(hexRe, QStringLiteral("#"));
    static const QRegularExpression decRe(QStringLiteral("(?<![a-z0-9_])[0-9]+(?![a-z0-9_])"));
    s.replace(decRe, QStringLiteral("#"));
    static const QRegularExpression autoSym(QStringLiteral("\\b(fun|sub|lab|unk|dat)_[0-9a-f]+\\b"));
    s.replace(autoSym, QStringLiteral("?"));
    s = s.simplified();
    return s;
}

bool isAutoGeneratedName(const QString &name)
{
    static const QRegularExpression re(QStringLiteral("^(FUN|SUB|LAB|UNK|DAT|EXT|thunk_FUN|stop)_[0-9a-fA-F]+$"));
    return re.match(name).hasMatch();
}

QString comparableName(const QString &name)
{
    return isAutoGeneratedName(name) ? QString() : name;
}

QString sequenceFingerprint(const GhidraFunction &f)
{
    QCryptographicHash hash(QCryptographicHash::Sha1);
    for (const GhidraInstruction &ins : f.instructions) {
        const QByteArray line = (ins.mnemonic.toLower() + QLatin1Char(' ') + normalizeOperandPattern(ins.operands) + QLatin1Char('\n')).toUtf8();
        hash.addData(line);
    }
    return QString::fromLatin1(hash.result().toHex());
}

std::map<QString, int> mnemonicHistogram(const GhidraFunction &f)
{
    std::map<QString, int> hist;
    for (const GhidraInstruction &ins : f.instructions)
        ++hist[ins.mnemonic.toLower()];
    return hist;
}

double histogramSimilarity(const std::map<QString, int> &a, const std::map<QString, int> &b)
{
    if (a.empty() && b.empty())
        return 1.0;
    if (a.empty() || b.empty())
        return 0.0;
    int intersection = 0, unionCount = 0;
    auto ia = a.begin();
    auto ib = b.begin();
    while (ia != a.end() || ib != b.end()) {
        if (ib == b.end() || (ia != a.end() && ia->first < ib->first)) {
            unionCount += ia->second;
            ++ia;
        } else if (ia == a.end() || ib->first < ia->first) {
            unionCount += ib->second;
            ++ib;
        } else {
            intersection += std::min(ia->second, ib->second);
            unionCount += std::max(ia->second, ib->second);
            ++ia;
            ++ib;
        }
    }
    return unionCount == 0 ? 0.0 : static_cast<double>(intersection) / static_cast<double>(unionCount);
}

double nameSetSimilarity(const QVector<GhidraReference> &a, const QVector<GhidraReference> &b)
{
    QSet<QString> sa, sb;
    for (const auto &r : a) {
        const QString n = comparableName(r.name);
        if (!n.isEmpty())
            sa.insert(n);
    }
    for (const auto &r : b) {
        const QString n = comparableName(r.name);
        if (!n.isEmpty())
            sb.insert(n);
    }
    if (sa.isEmpty() && sb.isEmpty())
        return 0.0;
    const QSet<QString> inter = sa & sb;
    const QSet<QString> uni = sa | sb;
    return uni.isEmpty() ? 0.0 : static_cast<double>(inter.size()) / static_cast<double>(uni.size());
}

bool functionExportEqual(const GhidraFunction &a, const GhidraFunction &b)
{
    if (a.entry != b.entry || a.name != b.name || a.decompiled != b.decompiled || a.external != b.external || a.thunk != b.thunk)
        return false;
    if (a.instructions.size() != b.instructions.size())
        return false;
    for (int i = 0; i < a.instructions.size(); ++i) {
        const GhidraInstruction &x = a.instructions[i];
        const GhidraInstruction &y = b.instructions[i];
        if (x.address != y.address || x.mnemonic != y.mnemonic || x.operands != y.operands || x.bytes != y.bytes)
            return false;
    }
    return a.constants == b.constants && a.callers.size() == b.callers.size() && a.callees.size() == b.callees.size();
}

} // namespace

QString ghidraMatchKey(GhidraMatchKind kind)
{
    switch (kind) {
    case GhidraMatchKind::SymbolIdentity: return QStringLiteral("symbol");
    case GhidraMatchKind::NormalizedSequence: return QStringLiteral("normalized-sequence");
    case GhidraMatchKind::StructuralApprox: return QStringLiteral("structural-approx");
    case GhidraMatchKind::Ambiguous: return QStringLiteral("ambiguous");
    case GhidraMatchKind::OnlyOld: return QStringLiteral("only-old");
    case GhidraMatchKind::OnlyNew: return QStringLiteral("only-new");
    }
    return QStringLiteral("only-old");
}

QString ghidraMatchLabel(GhidraMatchKind kind)
{
    switch (kind) {
    case GhidraMatchKind::SymbolIdentity: return tr("Symbol identity");
    case GhidraMatchKind::NormalizedSequence: return tr("Normalized instruction sequence");
    case GhidraMatchKind::StructuralApprox: return tr("Approximate structural match");
    case GhidraMatchKind::Ambiguous: return tr("Ambiguous match");
    case GhidraMatchKind::OnlyOld: return tr("Only in A");
    case GhidraMatchKind::OnlyNew: return tr("Only in B");
    }
    return tr("Unknown");
}

GhidraInstallationInfo discoverGhidra(const QString &explicitDir)
{
    GhidraInstallationInfo info;
    QStringList candidates;
    if (!explicitDir.trimmed().isEmpty()) {
        // An explicitly configured installation must not silently fall back to another copy.
        candidates << explicitDir.trimmed();
    } else {
        const QString envDir = qEnvironmentVariable("GHIDRA_INSTALL_DIR").trimmed();
        if (!envDir.isEmpty())
            candidates << envDir;
        const QString appEnvDir = qEnvironmentVariable("FIRMWARESCOPE_GHIDRA_DIR").trimmed();
        if (!appEnvDir.isEmpty())
            candidates << appEnvDir;
        const QString home = QDir::homePath();
        candidates << QStringLiteral("/opt/ghidra") << QStringLiteral("/usr/share/ghidra")
                   << home + QStringLiteral("/ghidra") << home + QStringLiteral("/opt/ghidra")
                   << home + QStringLiteral("/.local/share/ghidra") << home + QStringLiteral("/.local/opt/ghidra");
        const QString portable = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        if (!portable.isEmpty())
            candidates << QDir(portable).absoluteFilePath(QStringLiteral("ghidra/install"));
        for (const QString &parent : {QStringLiteral("/opt"), home + QStringLiteral("/Applications"), home + QStringLiteral("/.local/share")}) {
            QDir dir(parent);
            if (!dir.exists())
                continue;
            const QStringList entries = dir.entryList(QStringList() << QStringLiteral("ghidra*") << QStringLiteral("Ghidra*"), QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
            for (const QString &e : entries)
                candidates << dir.absoluteFilePath(e);
        }
    }
    candidates.removeDuplicates();

    const QString javaPath = []() {
        const QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        QStringList candidates;
        const QString explicitHome = qEnvironmentVariable("FIRMWARESCOPE_JAVA_HOME").trimmed();
        if (!explicitHome.isEmpty())
            candidates << QDir(explicitHome).absoluteFilePath(QStringLiteral("bin/java"));
        const QString javaHome = qEnvironmentVariable("JAVA_HOME").trimmed();
        if (!javaHome.isEmpty())
            candidates << QDir(javaHome).absoluteFilePath(QStringLiteral("bin/java"));
        if (!appData.isEmpty())
            candidates << QDir(appData).absoluteFilePath(QStringLiteral("jdk/bin/java"));
        candidates << QStandardPaths::findExecutable(QStringLiteral("java"));
        for (const QString &candidate : candidates) {
            const QFileInfo fi(candidate);
            if (!candidate.isEmpty() && fi.exists() && fi.isFile() && fi.isExecutable())
                return fi.absoluteFilePath();
        }
        return QString();
    }();
    QString lastError;
    for (const QString &raw : candidates) {
        const QDir dir(raw);
        if (!dir.exists()) {
            lastError = tr("Directory does not exist: %1").arg(raw);
            continue;
        }
        const QString headless = dir.absoluteFilePath(QStringLiteral("support/analyzeHeadless"));
        const QString gui = dir.absoluteFilePath(QStringLiteral("ghidraRun"));
        const QFileInfo hi(headless);
        if (!hi.exists() || !hi.isFile() || !hi.isExecutable()) {
            lastError = tr("Ghidra headless launcher was not found or is not executable: %1").arg(headless);
            continue;
        }
        if (javaPath.isEmpty()) {
            lastError = tr("Java was not found in PATH. Install a compatible JDK separately; FirmwareScope never installs Java automatically.");
            break;
        }
        // Validate the Java runtime with an explicit argument list and bounded timeout.
        const ChildProcessResult javaRun = runChildProcess(javaPath, {QStringLiteral("-version")}, QString(), {}, CancellationToken{}, 5000, {}, true);
        if (!javaRun.started || javaRun.cancelled || javaRun.timedOut) {
            lastError = tr("Java version validation failed or timed out.");
            continue;
        }
        const QString versionText = QString::fromUtf8(javaRun.stderrBytes + javaRun.stdoutBytes);
        static const QRegularExpression vr(QStringLiteral("version\\s+\"([^\"]+)\""));
        const QRegularExpressionMatch m = vr.match(versionText);
        if (!m.hasMatch()) {
            lastError = tr("Could not determine the installed Java version.");
            continue;
        }
        const QString javaVersion = m.captured(1);
        const QStringList parts = javaVersion.split(QRegularExpression(QStringLiteral("[._-]")));
        int major = 0;
        if (!parts.isEmpty()) {
            bool ok = false;
            major = parts[0].toInt(&ok);
            if (ok && major == 1 && parts.size() > 1)
                major = parts[1].toInt();
        }
        if (major < 11) {
            lastError = tr("Java %1 is too old for modern Ghidra versions (Java 11 or newer is required; 17 or 21 recommended).").arg(javaVersion);
            continue;
        }
        QString ghidraVersion;
        QFile props(dir.absoluteFilePath(QStringLiteral("Ghidra/application.properties")));
        if (props.open(QIODevice::ReadOnly | QIODevice::Text)) {
            while (!props.atEnd()) {
                const QByteArray line = props.readLine().trimmed();
                if (line.startsWith("application.version="))
                    ghidraVersion = QString::fromUtf8(line.mid(int(std::strlen("application.version=")))).trimmed();
            }
        }
        const int ghidraMajor = parseVersionMajor(ghidraVersion);
        const int ghidraMinor = parseVersionMinor(ghidraVersion);
        if (ghidraMajor < 0) {
            lastError = tr("Could not determine the Ghidra release from Ghidra/application.properties; compatibility cannot be verified.");
            continue;
        }
        if (ghidraMajor < 10 || (ghidraMajor == 10 && ghidraMinor < 4)) {
            lastError = tr("Ghidra %1 is older than the supported minimum (Ghidra 10.4 or newer is required by the packaged export script).").arg(ghidraVersion);
            continue;
        }
        const int requiredJava = ghidraMajor >= 12 ? 25 : (ghidraMajor >= 11 ? 21 : 17);
        if (major < requiredJava) {
            lastError = tr("Ghidra %1 requires Java %2 or newer for compatibility; found Java %3. Install/select a compatible JDK or use a Ghidra release matching this Java runtime.")
                            .arg(ghidraVersion)
                            .arg(requiredJava)
                            .arg(javaVersion);
            continue;
        }
        info.valid = true;
        info.compatible = true;
        info.installDir = dir.absolutePath();
        info.headlessScript = headless;
        info.guiLauncher = gui;
        info.javaPath = javaPath;
        info.ghidraVersion = ghidraVersion;
        info.javaVersion = javaVersion;
        info.requiredJavaMajor = requiredJava;
        info.compatibilityNote = tr("Ghidra %1 with Java %2 (required minimum Java %3).").arg(ghidraVersion, javaVersion).arg(requiredJava);
        info.error.clear();
        return info;
    }
    info.valid = false;
    info.error = explicitDir.trimmed().isEmpty()
                     ? (lastError.isEmpty() ? tr("No Ghidra installation was found. Set GHIDRA_INSTALL_DIR or choose an installation directory in Settings.") : lastError)
                     : tr("The configured Ghidra installation is not usable: %1").arg(lastError);
    return info;
}

GhidraAnalysisResult parseGhidraExport(const QByteArray &json, const GhidraImportContext &context, QString *error)
{
    GhidraAnalysisResult result;
    auto fail = [&](const QString &message) {
        result.ok = false;
        result.error = message;
        if (error)
            *error = message;
        return result;
    };
    if (json.isEmpty())
        return fail(tr("The Ghidra export is empty."));
    if (json.size() > 64 * 1024 * 1024)
        return fail(tr("The Ghidra export exceeds the 64 MiB import bound."));
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return fail(tr("The Ghidra export is not valid JSON: %1").arg(pe.errorString()));
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.ghidra.export.v1"))
        return fail(tr("Unsupported Ghidra export schema (expected firmwarescope.ghidra.export.v1)."));
    result.generator = boundedString(root, QStringLiteral("generator"), 128);
    if (!result.generator.isEmpty() && result.generator != QStringLiteral("FirmwareScopeExport.java"))
        return fail(tr("Unsupported Ghidra export generator: %1.").arg(result.generator));

    result.executableName = context.executableName;
    result.payloadSha256 = context.payloadSha256;
    result.imageSha256 = context.imageSha256;
    result.imageLabel = context.imageLabel;
    result.moduleGuid = context.moduleGuid;
    result.provenance = context.provenance;
    result.nodeSourceKind = context.nodeSourceKind;
    result.nodePhysicalOffset = context.nodePhysicalOffset;
    result.nodeLogicalOffset = context.nodeLogicalOffset;
    result.nodeSize = context.nodeSize;
    result.architecture = context.executable.arch;
    result.format = context.executable.format;

    const QJsonObject program = root.value(QStringLiteral("program")).toObject();
    result.programName = boundedString(program, QStringLiteral("name"), 512);
    result.languageId = boundedString(program, QStringLiteral("language"), 256);
    result.compilerSpec = boundedString(program, QStringLiteral("compiler"), 128);
    result.executableFormat = boundedString(program, QStringLiteral("executableFormat"), 128);
    result.programSha256 = boundedString(program, QStringLiteral("sha256"), 64);
    result.programMd5 = boundedString(program, QStringLiteral("md5"), 32);
    static const QRegularExpression shaRe(QStringLiteral("^[0-9a-fA-F]{64}$"));
    if (!result.programSha256.isEmpty()) {
        if (!shaRe.match(result.programSha256).hasMatch())
            return fail(tr("Ghidra export program.sha256 is not a 64-character hexadecimal SHA-256 digest."));
        if (context.payloadSha256.isEmpty()) {
            result.warnings.append(tr("Ghidra export program.sha256 could not be verified because the adapter context has no payload digest."));
        } else if (result.programSha256.compare(context.payloadSha256, Qt::CaseInsensitive) != 0) {
            return fail(tr("Ghidra export provenance mismatch: program.sha256 does not match the selected executable payload."));
        } else {
            result.sourceHashVerified = true;
        }
    } else if (!context.payloadSha256.isEmpty()) {
        result.warnings.append(tr("Ghidra export did not include program.sha256; payload identity relies on the adapter context only."));
    }
    if (!result.programMd5.isEmpty()) {
        static const QRegularExpression md5Re(QStringLiteral("^[0-9a-fA-F]{32}$"));
        if (!md5Re.match(result.programMd5).hasMatch()) {
            result.warnings.append(tr("Ghidra export program.md5 is malformed and was ignored."));
            result.programMd5.clear();
        }
    }
    const QJsonValue entryValue = program.value(QStringLiteral("entryPoint"));
    if (entryValue.isString() && !entryValue.toString().isEmpty()) {
        uint64_t entry = 0;
        if (parseAddressValue(entryValue, entry))
            result.programEntryPoint = entry;
        else
            result.warnings.append(tr("Ghidra export program.entryPoint is invalid and was ignored."));
    } else if (!entryValue.isUndefined() && !entryValue.isNull() && !entryValue.isString()) {
        uint64_t entry = 0;
        if (parseAddressValue(entryValue, entry))
            result.programEntryPoint = entry;
        else
            result.warnings.append(tr("Ghidra export program.entryPoint is invalid and was ignored."));
    }
    if (!parseAddressValue(program.value(QStringLiteral("imageBase")), result.imageBase))
        result.imageBase = context.executable.imageBase;

    parseStringList(root, QStringLiteral("warnings"), 128, 1024, result.warnings, result.warnings, tr("Export warnings"));
    parseStringList(root, QStringLiteral("errors"), 128, 1024, result.errors, result.warnings, tr("Export errors"));

    const QJsonArray sections = root.value(QStringLiteral("sections")).toArray();
    if (sections.size() > 4096) {
        result.truncated = true;
        result.warnings.append(tr("Section array exceeded 4096 entries and was truncated."));
    }
    for (int i = 0; i < sections.size() && i < 4096; ++i) {
        if (!sections[i].isObject())
            continue;
        const QJsonObject so = sections[i].toObject();
        GhidraSection sec;
        sec.name = capText(boundedString(so, QStringLiteral("name"), 128), 128);
        if (!parseAddressValue(so.value(QStringLiteral("start")), sec.start) || !parseAddressValue(so.value(QStringLiteral("end")), sec.end)) {
            result.warnings.append(tr("Section entry %1 has invalid bounds and was skipped.").arg(i));
            continue;
        }
        if (sec.end < sec.start) {
            result.warnings.append(tr("Section entry %1 has end before start and was skipped.").arg(i));
            continue;
        }
        sec.initialized = so.value(QStringLiteral("initialized")).toBool(false);
        sec.readable = so.value(QStringLiteral("readable")).toBool(false);
        sec.writable = so.value(QStringLiteral("writable")).toBool(false);
        sec.executable = so.value(QStringLiteral("executable")).toBool(false);
        sec.fileOffset = mapAddress(context.executable, sec.start);
        result.sections.push_back(std::move(sec));
    }

    const QJsonArray functions = root.value(QStringLiteral("functions")).toArray();
    if (functions.size() > 10000) {
        result.truncated = true;
        result.warnings.append(tr("Function array exceeded 10000 entries and was truncated."));
    }
    int idx = 0;
    for (int i = 0; i < functions.size() && i < 10000; ++i) {
        ++idx;
        if (!functions[i].isObject()) {
            result.warnings.append(tr("Function entry %1 is not an object and was skipped.").arg(i));
            continue;
        }
        GhidraFunction f = parseFunction(functions[i].toObject(), context.executable, result.warnings, idx, result.truncated);
        if (f.name.startsWith(QStringLiteral("__invalid_entry_")))
            continue;
        result.functions.push_back(std::move(f));
    }
    std::stable_sort(result.functions.begin(), result.functions.end(), [](const GhidraFunction &a, const GhidraFunction &b) { return a.entry < b.entry; });

    const QJsonArray symbols = root.value(QStringLiteral("symbols")).toArray();
    int invalidSymbols = 0;
    for (int i = 0; i < symbols.size() && i < 20000; ++i) {
        if (!symbols[i].isObject()) {
            ++invalidSymbols;
            continue;
        }
        const QJsonObject so = symbols[i].toObject();
        GhidraSymbol s;
        if (!parseAddressValue(so.value(QStringLiteral("address")), s.address)) {
            ++invalidSymbols;
            continue;
        }
        s.name = capText(boundedString(so, QStringLiteral("name"), 512), 512);
        s.type = capText(boundedString(so, QStringLiteral("type"), 128), 128);
        s.namespaceName = capText(boundedString(so, QStringLiteral("namespace"), 512), 512);
        s.fileOffset = mapAddress(context.executable, s.address);
        result.symbols.push_back(std::move(s));
    }
    if (invalidSymbols > 0)
        result.warnings.append(tr("%1 symbol entries were malformed and skipped.").arg(invalidSymbols));
    if (symbols.size() > 20000) {
        result.truncated = true;
        result.warnings.append(tr("Symbol array exceeded 20000 entries and was truncated."));
    }
    const QJsonArray datatypes = root.value(QStringLiteral("dataTypes")).toArray();
    if (datatypes.size() > 5000) {
        result.truncated = true;
        result.warnings.append(tr("Data type array exceeded 5000 entries and was truncated."));
    }
    for (int i = 0; i < datatypes.size() && i < 5000; ++i) {
        if (!datatypes[i].isObject())
            continue;
        const QJsonObject d = datatypes[i].toObject();
        GhidraDataType dt;
        dt.name = capText(boundedString(d, QStringLiteral("name"), 512), 512);
        dt.path = capText(boundedString(d, QStringLiteral("path"), 1024), 1024);
        if (!dt.name.isEmpty() || !dt.path.isEmpty())
            result.dataTypes.push_back(std::move(dt));
    }
    result.ok = true;
    if (error)
        error->clear();
    return result;
}

QString ghidraCacheKey(const QString &payloadSha256, const QString &ghidraVersion, const QString &analysisParameters)
{
    const QString material = QStringLiteral("firmwarescope.ghidra.cache.v1\n") + payloadSha256.toLower() + QLatin1Char('\n') +
                             ghidraVersion + QLatin1Char('\n') + analysisParameters;
    const QByteArray bytes = material.toUtf8();
    return sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
}

namespace {

bool readBoundedRegularFile(const QString &path, qint64 maxBytes, QByteArray &out, QString *error)
{
    const QFileInfo fi(path);
    if (fi.isSymLink() || !fi.exists() || !fi.isFile()) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Cache/evidence file is missing, not a regular file or is a symlink: %1").arg(path);
        return false;
    }
    if (fi.size() < 0 || fi.size() > maxBytes) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Cache/evidence file exceeds the %1-byte bound: %2").arg(maxBytes).arg(path);
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = f.errorString();
        return false;
    }
    out = f.read(maxBytes + 1);
    if (out.size() > maxBytes) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Cache/evidence file exceeded the %1-byte bound while reading.").arg(maxBytes);
        return false;
    }
    return true;
}

bool safeCacheDirectory(const QString &dir, QString *error)
{
    const QFileInfo fi(dir);
    if (fi.exists() && (fi.isSymLink() || !fi.isDir())) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Ghidra cache path is not a safe directory: %1").arg(dir);
        return false;
    }
    return true;
}

bool loadGhidraCached(const QString &baseDir, const QString &key, const QString &payloadSha, const QString &ghidraVersion,
                      const GhidraImportContext &context, GhidraAnalysisResult &result, QString *cacheNote)
{
    const QString appRoot = QDir(baseDir).absoluteFilePath(QStringLiteral("ghidra"));
    const QString cacheRoot = QDir(appRoot).absoluteFilePath(QStringLiteral("cache"));
    const QString cacheDir = QDir(cacheRoot).absoluteFilePath(key);
    if (!safeCacheDirectory(appRoot, cacheNote) || !safeCacheDirectory(cacheRoot, cacheNote) || !safeCacheDirectory(cacheDir, cacheNote))
        return false;
    const QString metaPath = QDir(cacheDir).absoluteFilePath(QStringLiteral("metadata.json"));
    const QString exportPath = QDir(cacheDir).absoluteFilePath(QStringLiteral("export.json"));
    if (!QFileInfo::exists(metaPath) || !QFileInfo::exists(exportPath))
        return false;
    QByteArray metaBytes;
    QString err;
    if (!readBoundedRegularFile(metaPath, 64 * 1024, metaBytes, &err)) {
        if (cacheNote)
            *cacheNote = err;
        return false;
    }
    const QJsonObject meta = QJsonDocument::fromJson(metaBytes).object();
    if (meta.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.ghidra.cache.v1") ||
        meta.value(QStringLiteral("cacheKey")).toString() != key ||
        meta.value(QStringLiteral("payloadSha256")).toString().compare(payloadSha, Qt::CaseInsensitive) != 0 ||
        meta.value(QStringLiteral("ghidraVersion")).toString() != ghidraVersion) {
        if (cacheNote)
            *cacheNote = QCoreApplication::translate("Ghidra", "Ghidra cache metadata does not match the selected artifact, version or analysis parameters.");
        return false;
    }
    QByteArray exportBytes;
    if (!readBoundedRegularFile(exportPath, 64 * 1024 * 1024, exportBytes, &err)) {
        if (cacheNote)
            *cacheNote = err;
        return false;
    }
    GhidraAnalysisResult parsed = parseGhidraExport(exportBytes, context);
    if (!parsed.ok) {
        if (cacheNote)
            *cacheNote = parsed.error;
        return false;
    }
    parsed.cacheHit = true;
    parsed.cacheKey = key;
    parsed.installDir = meta.value(QStringLiteral("installDir")).toString();
    parsed.headlessScript = meta.value(QStringLiteral("headlessScript")).toString();
    parsed.javaPath = meta.value(QStringLiteral("javaPath")).toString();
    parsed.ghidraVersion = ghidraVersion;
    const QString expectedProjectsRoot = QDir(baseDir).absoluteFilePath(QStringLiteral("ghidra/projects"));
    const QString cachedProjectDir = meta.value(QStringLiteral("projectDir")).toString();
    if (!cachedProjectDir.isEmpty()) {
        const QFileInfo pdi(cachedProjectDir);
        const QString canonicalRoot = QFileInfo(expectedProjectsRoot).canonicalFilePath();
        const QString canonicalProject = pdi.canonicalFilePath();
        if (pdi.exists() && pdi.isDir() && !pdi.isSymLink() && !canonicalRoot.isEmpty() &&
            canonicalProject.startsWith(canonicalRoot + QLatin1Char('/'))) {
            parsed.projectDir = cachedProjectDir;
            parsed.projectName = meta.value(QStringLiteral("projectName")).toString();
            parsed.projectPath = meta.value(QStringLiteral("projectPath")).toString();
            parsed.payloadPath = meta.value(QStringLiteral("payloadPath")).toString();
            parsed.scriptPath = meta.value(QStringLiteral("scriptPath")).toString();
            parsed.exportJsonPath = meta.value(QStringLiteral("exportJsonPath")).toString();
            parsed.logPath = meta.value(QStringLiteral("logPath")).toString();
        }
    }
    parsed.durationMs = meta.value(QStringLiteral("durationMs")).toVariant().toLongLong();
    result = std::move(parsed);
    return true;
}

bool storeGhidraCache(const QString &baseDir, const QString &key, const QString &payloadSha, const QString &ghidraVersion,
                      const QString &analysisParameters, const GhidraAnalysisResult &result, const QByteArray &exportBytes,
                      QString *cacheNote)
{
    const QString appRoot = QDir(baseDir).absoluteFilePath(QStringLiteral("ghidra"));
    const QString cacheRoot = QDir(appRoot).absoluteFilePath(QStringLiteral("cache"));
    const QString cacheDir = QDir(cacheRoot).absoluteFilePath(key);
    if (!safeCacheDirectory(appRoot, cacheNote) || !safeCacheDirectory(cacheRoot, cacheNote) || !safeCacheDirectory(cacheDir, cacheNote))
        return false;
    if (!QDir().mkpath(cacheDir)) {
        if (cacheNote)
            *cacheNote = QCoreApplication::translate("Ghidra", "Cannot create the application-owned Ghidra cache directory.");
        return false;
    }
    const QString exportPath = QDir(cacheDir).absoluteFilePath(QStringLiteral("export.json"));
    const QString metaPath = QDir(cacheDir).absoluteFilePath(QStringLiteral("metadata.json"));
    {
        QSaveFile sf(exportPath);
        if (!sf.open(QIODevice::WriteOnly) || sf.write(exportBytes) != exportBytes.size() || !sf.commit()) {
            if (cacheNote)
                *cacheNote = QCoreApplication::translate("Ghidra", "Could not write the Ghidra cache export.");
            return false;
        }
    }
    QJsonObject meta;
    meta.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.ghidra.cache.v1"));
    meta.insert(QStringLiteral("cacheKey"), key);
    meta.insert(QStringLiteral("payloadSha256"), payloadSha);
    meta.insert(QStringLiteral("ghidraVersion"), ghidraVersion);
    meta.insert(QStringLiteral("analysisParameters"), analysisParameters);
    meta.insert(QStringLiteral("createdAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    meta.insert(QStringLiteral("installDir"), result.installDir);
    meta.insert(QStringLiteral("headlessScript"), result.headlessScript);
    meta.insert(QStringLiteral("javaPath"), result.javaPath);
    meta.insert(QStringLiteral("projectDir"), result.projectDir);
    meta.insert(QStringLiteral("projectName"), result.projectName);
    meta.insert(QStringLiteral("projectPath"), result.projectPath);
    meta.insert(QStringLiteral("payloadPath"), result.payloadPath);
    meta.insert(QStringLiteral("scriptPath"), result.scriptPath);
    meta.insert(QStringLiteral("exportJsonPath"), result.exportJsonPath);
    meta.insert(QStringLiteral("logPath"), result.logPath);
    meta.insert(QStringLiteral("durationMs"), static_cast<double>(result.durationMs));
    QSaveFile sf(metaPath);
    const QByteArray metaBytes = QJsonDocument(meta).toJson(QJsonDocument::Compact);
    if (!sf.open(QIODevice::WriteOnly) || sf.write(metaBytes) != metaBytes.size() || !sf.commit()) {
        if (cacheNote)
            *cacheNote = QCoreApplication::translate("Ghidra", "Could not write the Ghidra cache metadata.");
        return false;
    }
    return true;
}

} // namespace

namespace {

QString resolvedGhidraBase(const QString &baseDataDir)
{
    QString base = baseDataDir.trimmed();
    if (base.isEmpty())
        base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return base;
}

bool safeCacheEntryName(const QString &name)
{
    static const QRegularExpression keyRe(QStringLiteral("^[0-9a-f]{64}$"));
    return keyRe.match(name).hasMatch();
}

QStringList listCacheEntries(const QString &baseDir, QString *error)
{
    QStringList entries;
    const QString cacheRoot = QDir(resolvedGhidraBase(baseDir)).absoluteFilePath(QStringLiteral("ghidra/cache"));
    const QFileInfo rootInfo(cacheRoot);
    if (!rootInfo.exists())
        return entries;
    if (rootInfo.isSymLink() || !rootInfo.isDir()) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Ghidra cache path is not a safe directory: %1").arg(cacheRoot);
        return entries;
    }
    const QFileInfoList dirs = QDir(cacheRoot).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QFileInfo &di : dirs) {
        if (entries.size() >= 4096)
            break;
        if (!di.isSymLink() && safeCacheEntryName(di.fileName()))
            entries.append(di.absoluteFilePath());
    }
    return entries;
}

} // namespace

bool invalidateGhidraCache(const QString &baseDataDir, const QString &payloadSha256, const QString &ghidraVersion,
                           const QString &analysisParameters, QString *error)
{
    const QString sha = payloadSha256.trimmed().toLower();
    static const QRegularExpression shaRe(QStringLiteral("^[0-9a-f]{64}$"));
    if (!shaRe.match(sha).hasMatch()) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Cache invalidation requires a valid 64-hex-character payload SHA-256.");
        return false;
    }
    const QString cacheRoot = QDir(resolvedGhidraBase(baseDataDir)).absoluteFilePath(QStringLiteral("ghidra/cache"));
    const QString canonicalRoot = QFileInfo(cacheRoot).canonicalFilePath();
    bool removedAny = false;
    for (const QString &entryPath : listCacheEntries(baseDataDir, error)) {
        QByteArray metaBytes;
        QString readErr;
        if (!readBoundedRegularFile(QDir(entryPath).absoluteFilePath(QStringLiteral("metadata.json")), 64 * 1024, metaBytes, &readErr))
            continue;
        const QJsonObject meta = QJsonDocument::fromJson(metaBytes).object();
        if (meta.value(QStringLiteral("payloadSha256")).toString().compare(sha, Qt::CaseInsensitive) != 0)
            continue;
        if (!ghidraVersion.isEmpty() && meta.value(QStringLiteral("ghidraVersion")).toString() != ghidraVersion)
            continue;
        if (!analysisParameters.isEmpty()) {
            const QString stored = meta.value(QStringLiteral("analysisParameters")).toString();
            if (stored != analysisParameters && !stored.startsWith(analysisParameters + QLatin1Char('|')))
                continue;
        }
        const QString canonicalEntry = QFileInfo(entryPath).canonicalFilePath();
        if (canonicalRoot.isEmpty() || canonicalEntry.isEmpty() ||
            !canonicalEntry.startsWith(canonicalRoot + QLatin1Char('/')) || QFileInfo(entryPath).isSymLink())
            continue;
        if (!QDir(entryPath).removeRecursively()) {
            if (error)
                *error = QCoreApplication::translate("Ghidra", "Could not remove the selected Ghidra cache entry.");
            return false;
        }
        removedAny = true;
    }
    if (!removedAny && error)
        error->clear();
    return true;
}

int clearGhidraCache(const QString &baseDataDir, QString *error)
{
    const QString cacheRoot = QDir(resolvedGhidraBase(baseDataDir)).absoluteFilePath(QStringLiteral("ghidra/cache"));
    const QString canonicalRoot = QFileInfo(cacheRoot).canonicalFilePath();
    int removed = 0;
    for (const QString &entryPath : listCacheEntries(baseDataDir, error)) {
        const QString canonicalEntry = QFileInfo(entryPath).canonicalFilePath();
        if (canonicalRoot.isEmpty() || canonicalEntry.isEmpty() ||
            !canonicalEntry.startsWith(canonicalRoot + QLatin1Char('/')) || QFileInfo(entryPath).isSymLink()) {
            if (error)
                *error = QCoreApplication::translate("Ghidra", "Refusing to remove an unsafe Ghidra cache entry.");
            return removed;
        }
        if (QDir(entryPath).removeRecursively())
            ++removed;
        else {
            if (error)
                *error = QCoreApplication::translate("Ghidra", "Could not remove a Ghidra cache entry.");
            return removed;
        }
    }
    return removed;
}

GhidraBatchResult runGhidraBatch(const GhidraBatchRequest &request, const CancellationToken &token,
                                 const std::shared_ptr<std::atomic_bool> &pauseGate, const ProgressFn &progress)
{
    GhidraBatchResult batch;
    QElapsedTimer timer;
    timer.start();
    batch.profileName = request.profile.name.trimmed().isEmpty() ? QStringLiteral("default") : request.profile.name.trimmed().left(64);
    batch.profile = request.profile;
    batch.profile.analysisParameters = request.profile.analysisParameters.trimmed().isEmpty() ? QStringLiteral("default") : request.profile.analysisParameters.trimmed().left(128);
    batch.profile.maxConcurrency = std::clamp(request.profile.maxConcurrency <= 0 ? 1 : request.profile.maxConcurrency, 1, 4);
    batch.profile.timeoutMs = std::clamp(request.profile.timeoutMs <= 0 ? 300000 : request.profile.timeoutMs, 1000, 3600000);
    batch.profile.analysisTimeoutSec = std::clamp(request.profile.analysisTimeoutSec <= 0 ? 180 : request.profile.analysisTimeoutSec, 5, 3600);

    if (request.items.size() > 512) {
        batch.error = QCoreApplication::translate("Ghidra", "A Ghidra batch may analyze at most 512 explicit modules at once.");
        batch.durationMs = timer.elapsed();
        return batch;
    }
    const GhidraInstallationInfo install = discoverGhidra(request.installDir);
    if (!install.valid && !request.items.isEmpty()) {
        batch.error = install.error;
        batch.durationMs = timer.elapsed();
        return batch;
    }
    if (token.cancelled()) {
        batch.cancelled = true;
        batch.error = QCoreApplication::translate("Ghidra", "Ghidra batch analysis was cancelled before it started.");
        batch.durationMs = timer.elapsed();
        return batch;
    }

    const QString baseDir = resolvedGhidraBase(request.baseDataDir);
    const int total = request.items.size();
    std::vector<GhidraBatchItemResult> results(static_cast<size_t>(std::max(0, total)));
    std::atomic<int> nextIndex{0};
    std::atomic<int> completed{0};
    std::mutex progressMutex;
    auto emitProgress = [&]() {
        if (!progress)
            return;
        std::lock_guard<std::mutex> lock(progressMutex);
        progress(static_cast<uint64_t>(completed.load(std::memory_order_relaxed)), static_cast<uint64_t>(std::max(1, total)));
    };
    emitProgress();

    auto worker = [&]() {
        for (;;) {
            const int index = nextIndex.fetch_add(1, std::memory_order_relaxed);
            if (index >= total)
                return;
            const GhidraBatchItem &item = request.items[static_cast<qsizetype>(index)];
            GhidraBatchItemResult slot;
            slot.executableName = item.executableName;
            slot.moduleGuid = item.moduleGuid;
            if (token.cancelled()) {
                slot.state = QStringLiteral("cancelled");
                slot.stateDetail = QCoreApplication::translate("Ghidra", "Cancelled before this module started.");
                results[static_cast<size_t>(index)] = std::move(slot);
                ++completed;
                emitProgress();
                continue;
            }
            while (pauseGate && pauseGate->load(std::memory_order_relaxed) && !token.cancelled())
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
            if (token.cancelled()) {
                slot.state = QStringLiteral("cancelled");
                slot.stateDetail = QCoreApplication::translate("Ghidra", "Cancelled while paused before this module started.");
                results[static_cast<size_t>(index)] = std::move(slot);
                ++completed;
                emitProgress();
                continue;
            }
            const QString fk = item.executable.formatKey;
            const bool supportedFormat = fk == QStringLiteral("pe32") || fk == QStringLiteral("pe32plus") ||
                                         fk == QStringLiteral("elf32") || fk == QStringLiteral("elf64");
            if (item.payload.isEmpty() || item.payload.size() > 64 * 1024 * 1024 || !item.executable.valid || !supportedFormat) {
                slot.state = QStringLiteral("unsupported");
                slot.result.ok = false;
                if (item.payload.isEmpty())
                    slot.stateDetail = QCoreApplication::translate("Ghidra", "No executable payload bytes were supplied.");
                else if (item.payload.size() > 64 * 1024 * 1024)
                    slot.stateDetail = QCoreApplication::translate("Ghidra", "Payload exceeds the 64 MiB Ghidra import bound.");
                else if (!item.executable.valid)
                    slot.stateDetail = QCoreApplication::translate("Ghidra", "Payload is not a validated PE32, PE32+ or ELF executable image.");
                else
                    slot.stateDetail = QCoreApplication::translate("Ghidra", "Unsupported executable format for headless Ghidra import: %1").arg(item.executable.format);
                slot.result.error = slot.stateDetail;
                results[static_cast<size_t>(index)] = std::move(slot);
                ++completed;
                emitProgress();
                continue;
            }
            GhidraAnalyzeRequest req;
            req.installDir = request.installDir;
            req.executableName = item.executableName;
            req.payload = item.payload;
            req.executable = item.executable;
            req.imageSha256 = request.imageSha256;
            req.imageLabel = request.imageLabel;
            req.moduleGuid = item.moduleGuid;
            req.provenance = item.provenance;
            req.nodeSourceKind = item.nodeSourceKind;
            req.nodePhysicalOffset = item.nodePhysicalOffset;
            req.nodeLogicalOffset = item.nodeLogicalOffset;
            req.nodeSize = item.nodeSize;
            req.baseDataDir = baseDir;
            req.timeoutMs = batch.profile.timeoutMs;
            req.analysisTimeoutSec = batch.profile.analysisTimeoutSec;
            req.useCache = batch.profile.useCache;
            req.analysisParameters = batch.profile.analysisParameters;
            GhidraAnalysisResult res = runGhidraHeadless(req, token);
            slot.result = std::move(res);
            if (token.cancelled() || slot.result.cancelled) {
                slot.state = QStringLiteral("cancelled");
                slot.stateDetail = slot.result.error.isEmpty() ? QCoreApplication::translate("Ghidra", "Cancelled.") : slot.result.error;
            } else if (slot.result.ok && slot.result.cacheHit) {
                slot.state = QStringLiteral("cached");
                slot.stateDetail = QCoreApplication::translate("Ghidra", "Reused validated cache entry for payload hash, Ghidra version and profile parameters.");
            } else if (slot.result.ok) {
                slot.state = QStringLiteral("done");
                slot.stateDetail = QCoreApplication::translate("Ghidra", "Completed and cached.");
            } else {
                slot.state = QStringLiteral("failed");
                slot.stateDetail = slot.result.error.isEmpty() ? QCoreApplication::translate("Ghidra", "Ghidra headless analysis failed.") : slot.result.error;
            }
            results[static_cast<size_t>(index)] = std::move(slot);
            ++completed;
            emitProgress();
        }
    };

    const int workerCount = std::min(batch.profile.maxConcurrency, std::max(1, total));
    if (total <= 1 || workerCount <= 1) {
        worker();
    } else {
        std::vector<std::thread> threads;
        threads.reserve(static_cast<size_t>(workerCount));
        for (int i = 0; i < workerCount; ++i)
            threads.emplace_back(worker);
        for (std::thread &t : threads)
            t.join();
    }

    batch.items.reserve(total);
    bool anyFailed = false;
    for (const GhidraBatchItemResult &slot : results) {
        if (slot.state == QStringLiteral("done"))
            ++batch.succeeded;
        else if (slot.state == QStringLiteral("cached"))
            ++batch.cached;
        else if (slot.state == QStringLiteral("failed"))
            ++batch.failed;
        else if (slot.state == QStringLiteral("unsupported"))
            ++batch.unsupported;
        else if (slot.state == QStringLiteral("cancelled"))
            ++batch.cancelledCount;
        if (slot.state == QStringLiteral("failed") || slot.state == QStringLiteral("unsupported"))
            anyFailed = true;
        batch.items.push_back(slot);
    }
    batch.cancelled = token.cancelled() || batch.cancelledCount > 0;
    if (batch.cancelled)
        batch.error = QCoreApplication::translate("Ghidra", "Ghidra batch analysis was cancelled; completed results are retained and incomplete modules are marked cancelled.");
    else if (anyFailed)
        batch.error = QCoreApplication::translate("Ghidra", "Some modules failed or were unsupported; inspect per-module states.");
    batch.ok = batch.error.isEmpty() && batch.items.size() == total;
    batch.durationMs = timer.elapsed();
    return batch;
}

QVector<GhidraProjectRecord> listGhidraProjects(const QString &baseDataDir, QString *error)
{
    QVector<GhidraProjectRecord> records;
    QString base = baseDataDir.trimmed();
    if (base.isEmpty())
        base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    const QString projectsRoot = QDir(base).absoluteFilePath(QStringLiteral("ghidra/projects"));
    const QFileInfo rootInfo(projectsRoot);
    if (!rootInfo.exists())
        return records;
    if (rootInfo.isSymLink() || !rootInfo.isDir()) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Ghidra projects root is not a safe directory: %1").arg(projectsRoot);
        return records;
    }
    const QString payloadsRoot = QDir(base).absoluteFilePath(QStringLiteral("ghidra/payloads"));
    QDir root(projectsRoot);
    const QStringList names = root.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QString &name : names) {
        if (records.size() >= 500)
            break;
        const QFileInfo di(root.absoluteFilePath(name));
        if (di.isSymLink() || !di.isDir())
            continue;
        GhidraProjectRecord r;
        r.projectName = name;
        r.projectDir = di.absoluteFilePath();
        r.projectPath = QDir(r.projectDir).absoluteFilePath(name + QStringLiteral(".gpr"));
        r.exportJsonPath = QDir(r.projectDir).absoluteFilePath(QStringLiteral("ghidra-export.json"));
        r.logPath = QDir(r.projectDir).absoluteFilePath(QStringLiteral("analysis.log"));
        r.hasExport = QFileInfo::exists(r.exportJsonPath);
        r.hasLog = QFileInfo::exists(r.logPath);
        r.modifiedAt = QFileInfo(r.projectDir).lastModified().toUTC().toString(Qt::ISODate);
        const QDir payloadDir(QDir(payloadsRoot).absoluteFilePath(name));
        if (payloadDir.exists() && !QFileInfo(payloadDir.absolutePath()).isSymLink()) {
            const QStringList payloadFiles = payloadDir.entryList(QDir::Files | QDir::NoDotAndDotDot, QDir::Name);
            if (!payloadFiles.isEmpty())
                r.payloadPath = payloadDir.absoluteFilePath(payloadFiles.front());
        }
        records.push_back(std::move(r));
    }
    return records;
}

bool removeGhidraProject(const QString &baseDataDir, const QString &projectName, QString *error)
{
    static const QRegularExpression nameRe(QStringLiteral("^[A-Za-z0-9._-]{1,128}$"));
    if (!nameRe.match(projectName).hasMatch() || projectName == QStringLiteral(".") || projectName == QStringLiteral("..")) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Invalid Ghidra project name.");
        return false;
    }
    QString base = baseDataDir.trimmed();
    if (base.isEmpty())
        base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    const QString projectsRoot = QDir(base).absoluteFilePath(QStringLiteral("ghidra/projects"));
    const QFileInfo rootInfo(projectsRoot);
    if (!rootInfo.exists() || rootInfo.isSymLink() || !rootInfo.isDir()) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Ghidra projects root is missing or unsafe.");
        return false;
    }
    const QString projectDir = QDir(projectsRoot).absoluteFilePath(projectName);
    const QFileInfo pdi(projectDir);
    const QString canonicalRoot = rootInfo.canonicalFilePath();
    const QString canonicalProject = pdi.canonicalFilePath();
    if (!pdi.exists() || pdi.isSymLink() || !pdi.isDir() || canonicalProject.isEmpty() ||
        !canonicalProject.startsWith(canonicalRoot + QLatin1Char('/'))) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Ghidra project is missing or outside the application-owned projects root.");
        return false;
    }
    if (!QDir(projectDir).removeRecursively()) {
        if (error)
            *error = QCoreApplication::translate("Ghidra", "Could not remove the isolated Ghidra project directory.");
        return false;
    }
    const QString payloadDir = QDir(base).absoluteFilePath(QStringLiteral("ghidra/payloads/") + projectName);
    const QFileInfo pldi(payloadDir);
    if (pldi.exists() && !pldi.isSymLink() && pldi.isDir())
        QDir(payloadDir).removeRecursively();
    return true;
}

bool launchGhidraProject(const GhidraAnalysisResult &analysis, QString *error)
{
    if (!analysis.ok || analysis.projectDir.isEmpty() || analysis.projectName.isEmpty()) {
        if (error)
            *error = tr("There is no completed Ghidra analysis project to open.");
        return false;
    }
    const QString gui = QDir(analysis.installDir).absoluteFilePath(QStringLiteral("ghidraRun"));
    const QFileInfo gi(gui);
    if (!gi.exists() || !gi.isFile() || !gi.isExecutable()) {
        if (error)
            *error = tr("The Ghidra launcher was not found or is not executable: %1").arg(gui);
        return false;
    }
    if (!QDir(analysis.projectDir).exists()) {
        if (error)
            *error = tr("The isolated Ghidra project directory no longer exists.");
        return false;
    }
    const QStringList args = {analysis.projectDir, analysis.projectName};
    if (!QProcess::startDetached(gui, args, analysis.projectDir)) {
        if (error)
            *error = tr("Could not launch the Ghidra GUI process.");
        return false;
    }
    return true;
}

GhidraAnalysisResult runGhidraHeadless(const GhidraAnalyzeRequest &request, const CancellationToken &token, const ProgressFn &progress)
{
    GhidraAnalysisResult op;
    auto finishError = [&](const QString &message) {
        op.ok = false;
        op.error = message;
        return op;
    };
    const GhidraInstallationInfo install = discoverGhidra(request.installDir);
    if (!install.valid)
        return finishError(install.error);
    op.installDir = install.installDir;
    op.headlessScript = install.headlessScript;
    op.javaPath = install.javaPath;
    op.ghidraVersion = install.ghidraVersion;

    if (request.payload.isEmpty())
        return finishError(tr("No executable payload bytes were supplied to Ghidra."));
    if (request.payload.size() > 64 * 1024 * 1024)
        return finishError(tr("The selected executable payload exceeds the 64 MiB Ghidra import bound."));
    const QString payloadSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(request.payload.constData()),
                                                  static_cast<size_t>(request.payload.size())));
    if (!request.executable.valid)
        return finishError(tr("Ghidra analysis requires a validated PE32, PE32+ or ELF executable image."));
    const QString fk = request.executable.formatKey;
    if (fk != QStringLiteral("pe32") && fk != QStringLiteral("pe32plus") && fk != QStringLiteral("elf32") && fk != QStringLiteral("elf64")) {
        return finishError(tr("The Ghidra adapter does not implement headless import for %1 images. UEFI TE images remain available in the Capstone disassembly workspace.").arg(request.executable.format));
    }
    if (token.cancelled()) {
        op.cancelled = true;
        op.error = tr("Ghidra analysis was cancelled before it started.");
        return op;
    }

    QElapsedTimer timer;
    timer.start();
    ensureGhidraScriptResource();
    QFile scriptRes(QStringLiteral(":/ghidra/FirmwareScopeExport.java"));
    if (!scriptRes.open(QIODevice::ReadOnly)) {
        return finishError(tr("The packaged Ghidra export script resource is missing from this build."));
    }
    const QByteArray scriptBytes = scriptRes.readAll();
    scriptRes.close();
    if (scriptBytes.isEmpty())
        return finishError(tr("The packaged Ghidra export script is empty."));

    QString baseDir = request.baseDataDir.trimmed();
    if (baseDir.isEmpty())
        baseDir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (baseDir.isEmpty())
        return finishError(tr("No application data directory is available for isolated Ghidra projects."));

    GhidraImportContext context;
    context.executableName = request.executableName;
    context.payloadSha256 = payloadSha256;
    context.imageSha256 = request.imageSha256;
    context.imageLabel = request.imageLabel;
    context.moduleGuid = request.moduleGuid;
    context.provenance = request.provenance;
    context.nodeSourceKind = request.nodeSourceKind;
    context.nodePhysicalOffset = request.nodePhysicalOffset;
    context.nodeLogicalOffset = request.nodeLogicalOffset;
    context.nodeSize = request.nodeSize;
    context.executable = request.executable;

    const int resolvedAnalysisTimeout = std::clamp(request.analysisTimeoutSec > 0 ? request.analysisTimeoutSec : 180, 5, 3600);
    const QString scriptSha = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(scriptBytes.constData()), static_cast<size_t>(scriptBytes.size())));
    const QString cacheParams = QStringLiteral("%1|analysisTimeoutSec=%2|script=%3")
                                    .arg(request.analysisParameters.trimmed(), QString::number(resolvedAnalysisTimeout), scriptSha);
    const QString cacheKey = ghidraCacheKey(payloadSha256, install.ghidraVersion, cacheParams);
    if (request.useCache) {
        GhidraAnalysisResult cached;
        QString cacheNote;
        if (loadGhidraCached(baseDir, cacheKey, payloadSha256, install.ghidraVersion, context, cached, &cacheNote)) {
            cached.installDir = install.installDir;
            cached.headlessScript = install.headlessScript;
            cached.javaPath = install.javaPath;
            cached.ghidraVersion = install.ghidraVersion;
            if (cached.projectDir.isEmpty()) {
                cached.projectDir = QString();
                cached.projectName = QString();
                cached.projectPath = QString();
            }
            cached.cacheKey = cacheKey;
            cached.durationMs = 0;
            if (progress)
                progress(100, 100);
            if (!cached.warnings.contains(tr("Loaded from validated application-owned Ghidra cache (artifact hash, Ghidra version and analysis parameters matched).")))
                cached.warnings.append(tr("Loaded from validated application-owned Ghidra cache (artifact hash, Ghidra version and analysis parameters matched)."));
            return cached;
        }
    }

    const QString analysisId = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")) + QLatin1Char('-') + payloadSha256.left(12) + QLatin1Char('-') + QUuid::createUuid().toString(QUuid::Id128).left(8);
    const QString projectsRoot = QDir(baseDir).absoluteFilePath(QStringLiteral("ghidra/projects"));
    const QString payloadsRoot = QDir(baseDir).absoluteFilePath(QStringLiteral("ghidra/payloads"));
    const QString scriptsRoot = QDir(baseDir).absoluteFilePath(QStringLiteral("ghidra/scripts"));
    const QString runtimeRoot = QDir(baseDir).absoluteFilePath(QStringLiteral("ghidra/runtime"));
    const QString runtimeHome = QDir(runtimeRoot).absoluteFilePath(QStringLiteral("home"));
    const QString runtimeConfig = QDir(runtimeRoot).absoluteFilePath(QStringLiteral("config"));
    const QString runtimeCache = QDir(runtimeRoot).absoluteFilePath(QStringLiteral("cache"));
    const QString runtimeData = QDir(runtimeRoot).absoluteFilePath(QStringLiteral("data"));
    const QString runtimeTmp = QDir(runtimeRoot).absoluteFilePath(QStringLiteral("tmp"));
    for (const QString &d : {projectsRoot, payloadsRoot, scriptsRoot, runtimeRoot, runtimeHome, runtimeConfig, runtimeCache, runtimeData, runtimeTmp}) {
        if (!QDir().mkpath(d))
            return finishError(tr("Cannot create application-owned Ghidra directory: %1").arg(d));
        const QFileInfo di(d);
        if (di.isSymLink() || !di.isDir())
            return finishError(tr("Application-owned Ghidra path is not a safe directory: %1").arg(d));
    }
    const QString projectDir = QDir(projectsRoot).absoluteFilePath(analysisId);
    const QString payloadDir = QDir(payloadsRoot).absoluteFilePath(analysisId);
    if (!QDir().mkpath(projectDir) || !QDir().mkpath(payloadDir))
        return finishError(tr("Cannot create isolated Ghidra project directories."));
    const QString projectName = QStringLiteral("FirmwareScope_") + payloadSha256.left(12);
    const QString scriptPath = QDir(scriptsRoot).absoluteFilePath(QStringLiteral("FirmwareScopeExport.java"));
    const QString exportPath = QDir(projectDir).absoluteFilePath(QStringLiteral("ghidra-export.json"));
    const QString logPath = QDir(projectDir).absoluteFilePath(QStringLiteral("analysis.log"));

    op.projectDir = projectDir;
    op.projectName = projectName;
    op.projectPath = QDir(projectDir).absoluteFilePath(projectName + QStringLiteral(".gpr"));
    op.exportJsonPath = exportPath;
    op.scriptPath = scriptPath;
    op.logPath = logPath;

    // Write the trusted packaged script into the application-owned scripts directory.
    {
        QSaveFile sf(scriptPath);
        if (!sf.open(QIODevice::WriteOnly) || sf.write(scriptBytes) != scriptBytes.size() || !sf.commit())
            return finishError(tr("Cannot write the trusted Ghidra export script to the application data directory."));
    }

    const QString ext = fk.startsWith(QStringLiteral("elf")) ? QStringLiteral(".elf") : QStringLiteral(".efi");
    QString baseName = sanitizeFileName(request.executableName, QStringLiteral("executable"));
    if (baseName.size() > 80)
        baseName = baseName.left(80);
    const QString payloadPath = QDir(payloadDir).absoluteFilePath(baseName + ext);
    {
        const QByteArray encoded = QFile::encodeName(payloadPath);
        const int fd = ::open(encoded.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0)
            return finishError(tr("Cannot create isolated executable payload file: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        size_t done = 0;
        bool writeOk = true;
        while (done < static_cast<size_t>(request.payload.size())) {
            const ssize_t n = ::write(fd, request.payload.constData() + done, static_cast<size_t>(request.payload.size()) - done);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                writeOk = false;
                break;
            }
            done += static_cast<size_t>(n);
        }
        if (writeOk && ::fsync(fd) != 0)
            writeOk = false;
        ::close(fd);
        if (!writeOk) {
            ::unlink(encoded.constData());
            return finishError(tr("Writing the isolated executable payload failed."));
        }
    }
    op.payloadPath = payloadPath;

    const int analysisTimeout = resolvedAnalysisTimeout;
    const QStringList args = {
        projectDir,
        projectName,
        QStringLiteral("-import"),
        payloadPath,
        QStringLiteral("-scriptPath"),
        scriptsRoot,
        QStringLiteral("-postScript"),
        QStringLiteral("FirmwareScopeExport.java"),
        exportPath,
        QStringLiteral("-analysisTimeoutPerFile"),
        QString::number(analysisTimeout),
        QStringLiteral("-max-cpu"),
        QStringLiteral("1"),
    };
    QStringList redactedArgs;
    for (const QString &a : args)
        redactedArgs << (a == payloadPath ? QStringLiteral("<isolated-payload>") : a);
    const QString commandLine = install.headlessScript + QLatin1Char(' ') + redactedArgs.join(QLatin1Char(' '));

    QHash<QString, QString> childEnv;
    childEnv.insert(QStringLiteral("HOME"), runtimeHome);
    childEnv.insert(QStringLiteral("XDG_CONFIG_HOME"), runtimeConfig);
    childEnv.insert(QStringLiteral("XDG_CACHE_HOME"), runtimeCache);
    childEnv.insert(QStringLiteral("XDG_DATA_HOME"), runtimeData);
    childEnv.insert(QStringLiteral("TMPDIR"), runtimeTmp);
    const QString javaTmpOption = QStringLiteral("-Djava.io.tmpdir=%1").arg(runtimeTmp);
    QString existingJavaOptions;
    if (const char *cur = ::getenv("JAVA_TOOL_OPTIONS"))
        existingJavaOptions = QString::fromLocal8Bit(cur);
    childEnv.insert(QStringLiteral("JAVA_TOOL_OPTIONS"), existingJavaOptions.isEmpty() ? javaTmpOption : javaTmpOption + QLatin1Char(' ') + existingJavaOptions);
    const int timeoutMs = std::clamp(request.timeoutMs > 0 ? request.timeoutMs : 300000, 1000, 3600000);
    const ChildProcessResult child = runChildProcess(install.headlessScript, args, projectDir, childEnv, token,
                                                     timeoutMs, progress, true);
    const bool processCancelled = child.cancelled || token.cancelled();
    const bool processTimedOut = child.timedOut;
    op.durationMs = child.durationMs;
    op.stdoutTail = listTail(child.stdoutBytes, 8000);
    op.stderrTail = listTail(child.stderrBytes, 8000);

    // Persist a bounded analysis log in the isolated project directory.
    {
        QFile logFile(logPath);
        if (logFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            QString text = tr("Ghidra headless invocation\nTime (UTC): %1\nCommand: %2\nExit code: %3\nExit status: %4\n\n--- stdout (tail) ---\n%5\n\n--- stderr (tail) ---\n%6\n")
                               .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate), commandLine)
                               .arg(child.exitCode)
                               .arg(child.normalExit ? 0 : 1)
                               .arg(QString::fromUtf8(child.stdoutBytes), QString::fromUtf8(child.stderrBytes));
            logFile.write(text.toUtf8());
        }
    }

    if (processCancelled) {
        op.cancelled = true;
        op.error = tr("Ghidra analysis was cancelled and the headless process was terminated.");
        return op;
    }
    if (processTimedOut) {
        return finishError(tr("Ghidra headless analysis exceeded the %1 ms timeout and was terminated.").arg(timeoutMs));
    }
    if (!child.started) {
        return finishError(tr("Ghidra headless process could not start: %1").arg(child.error));
    }
    if (!child.normalExit || child.exitCode != 0) {
        const QString tail = listTail(child.stderrBytes + child.stdoutBytes, 1200).trimmed();
        return finishError(tr("Ghidra headless analysis failed (exit code %1). %2").arg(child.exitCode).arg(tail));
    }
    QFile exportFile(exportPath);
    if (!exportFile.exists())
        return finishError(tr("Ghidra finished without producing the expected structured export."));
    if (exportFile.size() > 64 * 1024 * 1024)
        return finishError(tr("The Ghidra structured export exceeds the 64 MiB import bound."));
    if (!exportFile.open(QIODevice::ReadOnly))
        return finishError(tr("Cannot open the Ghidra structured export: %1").arg(exportFile.errorString()));
    const QByteArray exportBytes = exportFile.read(64 * 1024 * 1024 + 1);
    exportFile.close();
    if (exportBytes.size() > 64 * 1024 * 1024)
        return finishError(tr("The Ghidra structured export exceeds the 64 MiB import bound."));

    GhidraAnalysisResult parsed = parseGhidraExport(exportBytes, context);
    if (!parsed.ok)
        return parsed;
    parsed.installDir = install.installDir;
    parsed.headlessScript = install.headlessScript;
    parsed.javaPath = install.javaPath;
    parsed.ghidraVersion = install.ghidraVersion;
    parsed.projectDir = projectDir;
    parsed.projectName = projectName;
    parsed.projectPath = op.projectPath;
    parsed.payloadPath = payloadPath;
    parsed.scriptPath = scriptPath;
    parsed.exportJsonPath = exportPath;
    parsed.logPath = logPath;
    parsed.durationMs = op.durationMs;
    parsed.stdoutTail = op.stdoutTail;
    parsed.stderrTail = op.stderrTail;
    parsed.cacheKey = cacheKey;
    if (request.useCache) {
        QString cacheNote;
        if (!storeGhidraCache(baseDir, cacheKey, payloadSha256, install.ghidraVersion, cacheParams, parsed, exportBytes, &cacheNote)) {
            if (parsed.warnings.size() < 128)
                parsed.warnings.append(tr("Ghidra analysis succeeded, but its cache entry could not be stored: %1").arg(cacheNote));
        }
    }
    return parsed;
}

GhidraComparisonResult compareGhidraAnalyses(const GhidraAnalysisResult &oldAnalysis, const GhidraAnalysisResult &newAnalysis)
{
    GhidraComparisonResult result;
    if (!oldAnalysis.ok || !newAnalysis.ok) {
        result.warnings.append(tr("Both executable analyses must be complete before comparison."));
        return result;
    }
    if (oldAnalysis.functions.empty() && newAnalysis.functions.empty()) {
        result.warnings.append(tr("Neither analysis contains functions."));
        return result;
    }
    const auto &oldFns = oldAnalysis.functions;
    const auto &newFns = newAnalysis.functions;
    const size_t nOld = oldFns.size();
    const size_t nNew = newFns.size();
    std::vector<bool> oldUsed(nOld, false), newUsed(nNew, false);
    std::vector<GhidraFunctionMatch> matches;
    std::vector<size_t> matchOld;
    std::vector<size_t> matchNew;
    constexpr size_t kMaxEntries = 20000;

    auto baseMatch = [&](GhidraMatchKind kind, const GhidraFunction &o, const GhidraFunction *n) {
        GhidraFunctionMatch m;
        m.kind = kind;
        m.oldName = o.name;
        m.oldEntry = o.entry;
        m.oldFileOffset = o.fileOffset;
        m.oldPseudocode = o.decompiled;
        if (n) {
            m.newName = n->name;
            m.newEntry = n->entry;
            m.newFileOffset = n->fileOffset;
            m.newPseudocode = n->decompiled;
        }
        return m;
    };

    // 1. Symbol identity: unique, non-auto-generated names.
    std::map<QString, std::vector<size_t>> oldByName, newByName;
    for (size_t i = 0; i < nOld; ++i) {
        const QString n = comparableName(oldFns[i].name);
        if (!n.isEmpty())
            oldByName[n].push_back(i);
    }
    for (size_t i = 0; i < nNew; ++i) {
        const QString n = comparableName(newFns[i].name);
        if (!n.isEmpty())
            newByName[n].push_back(i);
    }
    for (const auto &[name, oldIdx] : oldByName) {
        const auto it = newByName.find(name);
        if (it == newByName.end() || oldIdx.size() != 1 || it->second.size() != 1)
            continue;
        const size_t oi = oldIdx.front();
        const size_t ni = it->second.front();
        if (oldUsed[oi] || newUsed[ni])
            continue;
        GhidraFunctionMatch m = baseMatch(GhidraMatchKind::SymbolIdentity, oldFns[oi], &newFns[ni]);
        m.confidence = QStringLiteral("confirmed");
        m.similarity = 1.0;
        m.details = tr("Matched by unique non-generated symbol name '%1'.").arg(name);
        oldUsed[oi] = true;
        newUsed[ni] = true;
        matches.push_back(std::move(m));
        matchOld.push_back(oi);
        matchNew.push_back(ni);
    }

    // 1b. Disambiguate duplicate symbol names using exact entry address + identical exported
    // function content (e.g., two thunks with the same name where one is a real body and one is an
    // external stub). This makes self-comparison complete without guessing among differing bodies.
    std::map<QString, std::vector<size_t>> newByEntryName;
    for (size_t i = 0; i < nNew; ++i) {
        if (!newUsed[i])
            newByEntryName[QStringLiteral("%1|%2").arg(newFns[i].entry).arg(newFns[i].name)].push_back(i);
    }
    for (size_t oi = 0; oi < nOld; ++oi) {
        if (oldUsed[oi])
            continue;
        const auto it = newByEntryName.find(QStringLiteral("%1|%2").arg(oldFns[oi].entry).arg(oldFns[oi].name));
        if (it == newByEntryName.end())
            continue;
        for (size_t ni : it->second) {
            if (newUsed[ni] || !functionExportEqual(oldFns[oi], newFns[ni]))
                continue;
            GhidraFunctionMatch m = baseMatch(GhidraMatchKind::SymbolIdentity, oldFns[oi], &newFns[ni]);
            m.confidence = QStringLiteral("confirmed");
            m.similarity = 1.0;
            m.details = tr("Matched by identical entry address and symbol name with identical exported function content (disambiguates duplicate symbol names).");
            oldUsed[oi] = true;
            newUsed[ni] = true;
            matches.push_back(std::move(m));
            matchOld.push_back(oi);
            matchNew.push_back(ni);
            break;
        }
    }

    // 2. Normalized instruction-sequence fingerprint.
    std::map<QString, std::vector<size_t>> oldBySeq, newBySeq;
    for (size_t i = 0; i < nOld; ++i) {
        if (!oldUsed[i] && !oldFns[i].instructions.isEmpty())
            oldBySeq[sequenceFingerprint(oldFns[i])].push_back(i);
    }
    for (size_t i = 0; i < nNew; ++i) {
        if (!newUsed[i] && !newFns[i].instructions.isEmpty())
            newBySeq[sequenceFingerprint(newFns[i])].push_back(i);
    }
    for (const auto &[fp, oldIdx] : oldBySeq) {
        const auto it = newBySeq.find(fp);
        if (it == newBySeq.end())
            continue;
        // Only unique fingerprints are matched in this phase; ambiguous duplicates remain for structural scoring.
        if (oldIdx.size() != 1 || it->second.size() != 1)
            continue;
        const size_t oi = oldIdx.front();
        const size_t ni = it->second.front();
        if (oldUsed[oi] || newUsed[ni])
            continue;
        GhidraFunctionMatch m = baseMatch(GhidraMatchKind::NormalizedSequence, oldFns[oi], &newFns[ni]);
        m.confidence = QStringLiteral("probable");
        m.similarity = 1.0;
        m.details = tr("Unique normalized instruction-sequence fingerprint match (hex immediates and auto-generated symbols normalized).");
        oldUsed[oi] = true;
        newUsed[ni] = true;
        matches.push_back(std::move(m));
        matchOld.push_back(oi);
        matchNew.push_back(ni);
    }

    // 3. Approximate structural matching for remaining functions.
    struct Features {
        std::map<QString, int> hist;
        QStringList mnemonics;
        double size = 0.0;
    };
    std::vector<Features> oldFeat(nOld), newFeat(nNew);
    std::map<QString, std::vector<size_t>> mnemonicIndex;
    for (size_t i = 0; i < nNew; ++i) {
        if (newUsed[i])
            continue;
        newFeat[i].hist = mnemonicHistogram(newFns[i]);
        for (const auto &h : newFeat[i].hist)
            newFeat[i].mnemonics << h.first;
        newFeat[i].size = static_cast<double>(std::max<size_t>(1, newFns[i].instructions.size()));
        for (const QString &mn : newFeat[i].mnemonics)
            mnemonicIndex[mn].push_back(i);
    }
    for (size_t oi = 0; oi < nOld; ++oi) {
        oldFeat[oi].hist = mnemonicHistogram(oldFns[oi]);
        oldFeat[oi].size = static_cast<double>(std::max<size_t>(1, oldFns[oi].instructions.size()));
    }
    struct Candidate {
        size_t oi;
        size_t ni;
        double score;
        double secondGap;
        double secondScore;
    };
    std::vector<Candidate> candidates;
    for (size_t oi = 0; oi < nOld && matches.size() + candidates.size() < kMaxEntries * 2; ++oi) {
        if (oldUsed[oi] || oldFeat[oi].hist.empty())
            continue;
        // Choose the rarest mnemonic to gather candidates.
        QString rare;
        size_t rareCount = std::numeric_limits<size_t>::max();
        for (const auto &h : oldFeat[oi].hist) {
            const auto it = mnemonicIndex.find(h.first);
            const size_t count = it == mnemonicIndex.end() ? 0 : it->second.size();
            if (count < rareCount) {
                rareCount = count;
                rare = h.first;
            }
        }
        std::set<size_t> candidateSet;
        if (!rare.isEmpty() && rareCount > 0) {
            for (size_t ni : mnemonicIndex[rare])
                candidateSet.insert(ni);
        }
        if (candidateSet.size() > 400) {
            // Deterministically bound very common mnemonic buckets.
            std::set<size_t> trimmed;
            size_t k = 0;
            for (size_t ni : candidateSet) {
                if (k++ >= 400)
                    break;
                trimmed.insert(ni);
            }
            candidateSet.swap(trimmed);
        }
        double bestScore = -1.0;
        size_t bestNi = 0;
        int bestCount = 0;
        double secondScore = -1.0;
        for (size_t ni : candidateSet) {
            if (newUsed[ni] || newFeat[ni].hist.empty())
                continue;
            const double histSim = histogramSimilarity(oldFeat[oi].hist, newFeat[ni].hist);
            const double sizeRatio = std::min(oldFeat[oi].size, newFeat[ni].size) / std::max(oldFeat[oi].size, newFeat[ni].size);
            const double calleeSim = nameSetSimilarity(oldFns[oi].callees, newFns[ni].callees);
            const double callerSim = nameSetSimilarity(oldFns[oi].callers, newFns[ni].callers);
            const double constSim = histogramSimilarity([&]() {
                std::map<QString, int> h;
                for (const QString &c : oldFns[oi].constants)
                    ++h[c];
                return h; }(), [&]() {
                std::map<QString, int> h;
                for (const QString &c : newFns[ni].constants)
                    ++h[c];
                return h; }());
            const double score = 0.52 * histSim + 0.18 * sizeRatio + 0.14 * calleeSim + 0.08 * callerSim + 0.08 * constSim;
            if (score > bestScore + 1e-9) {
                secondScore = bestScore;
                bestScore = score;
                bestNi = ni;
                bestCount = 1;
            } else if (std::abs(score - bestScore) <= 1e-9) {
                ++bestCount;
                secondScore = std::max(secondScore, score);
            } else if (score > secondScore) {
                secondScore = score;
            }
        }
        if (bestScore >= 0.62 && bestCount == 1) {
            candidates.push_back({oi, bestNi, bestScore, bestScore - std::max(0.0, secondScore), secondScore});
        }
    }
    std::stable_sort(candidates.begin(), candidates.end(), [](const Candidate &a, const Candidate &b) { return a.score > b.score; });
    for (const Candidate &cand : candidates) {
        if (matches.size() >= kMaxEntries) {
            result.warnings.append(tr("Comparison entry limit (%1) reached; remaining functions were not paired.").arg(kMaxEntries));
            break;
        }
        if (oldUsed[cand.oi] || newUsed[cand.ni])
            continue;
        const bool ambiguous = cand.score >= 0.65 && cand.secondScore >= cand.score - 0.08;
        const GhidraMatchKind kind = ambiguous ? GhidraMatchKind::Ambiguous : GhidraMatchKind::StructuralApprox;
        GhidraFunctionMatch m = baseMatch(kind, oldFns[cand.oi], &newFns[cand.ni]);
        m.similarity = cand.score;
        m.confidence = ambiguous ? QStringLiteral("ambiguous") : QStringLiteral("heuristic");
        m.details = ambiguous
                        ? tr("Approximate structural similarity %1; another candidate scored %2 (gap %3), so this pairing is ambiguous and is not a confirmed identity match.")
                              .arg(cand.score, 0, 'f', 3)
                              .arg(cand.secondScore, 0, 'f', 3)
                              .arg(cand.secondGap, 0, 'f', 3)
                        : tr("Best structural similarity %1 (mnemonic histogram, size, call relationships and constants); heuristic pairing, second-best score %2.")
                              .arg(cand.score, 0, 'f', 3)
                              .arg(std::max(0.0, cand.secondScore), 0, 'f', 3);
        oldUsed[cand.oi] = true;
        newUsed[cand.ni] = true;
        matches.push_back(std::move(m));
        matchOld.push_back(cand.oi);
        matchNew.push_back(cand.ni);
    }

    // Fill in differences for matched functions and emit unmatched entries.
    for (size_t mi = 0; mi < matches.size() && mi < matchOld.size() && mi < matchNew.size(); ++mi) {
        GhidraFunctionMatch &m = matches[mi];
        const GhidraFunction *o = &oldFns[matchOld[mi]];
        const GhidraFunction *n = &newFns[matchNew[mi]];
        m.pseudocodeChanged = (o->decompiled != n->decompiled);
        m.constantsChanged = (o->constants != n->constants);
        m.callRelationshipsChanged = [&]() {
            const auto refNames = [](const QVector<GhidraReference> &refs) {
                QStringList out;
                for (const auto &r : refs)
                    out << r.name + QLatin1Char('@') + hexAddr(r.address);
                out.sort();
                return out;
            };
            return refNames(o->callees) != refNames(n->callees) || refNames(o->callers) != refNames(n->callers);
        }();
        m.instructionsChanged = o->instructions.size() != n->instructions.size();
        if (!m.instructionsChanged) {
            for (size_t i = 0; i < o->instructions.size(); ++i) {
                if (o->instructions[i].mnemonic != n->instructions[i].mnemonic || o->instructions[i].operands != n->instructions[i].operands) {
                    m.instructionsChanged = true;
                    break;
                }
            }
        }
        QStringList changes;
        if (m.pseudocodeChanged)
            changes << tr("decompiled text differs");
        if (m.instructionsChanged)
            changes << tr("instructions differ");
        if (m.constantsChanged)
            changes << tr("referenced constants differ");
        if (m.callRelationshipsChanged)
            changes << tr("call relationships differ");
        QStringList evidence;
        if (m.kind == GhidraMatchKind::SymbolIdentity)
            evidence << tr("symbol identity");
        else if (m.kind == GhidraMatchKind::NormalizedSequence)
            evidence << tr("normalized sequence hash");
        else
            evidence << tr("structural similarity %1").arg(m.similarity, 0, 'f', 3);
        m.details += QLatin1Char(' ') + tr("Evidence: %1.").arg(evidence.join(QStringLiteral(", ")));
        if (changes.isEmpty())
            m.details += QLatin1Char(' ') + tr("No differences were detected in the exported text, instructions, constants or call relationships.");
        else
            m.details += QLatin1Char(' ') + tr("Observed differences: %1.").arg(changes.join(QStringLiteral(", ")));
    }
    for (size_t oi = 0; oi < nOld && matches.size() < kMaxEntries; ++oi) {
        if (oldUsed[oi])
            continue;
        GhidraFunctionMatch m = baseMatch(GhidraMatchKind::OnlyOld, oldFns[oi], nullptr);
        m.confidence = QStringLiteral("confirmed");
        m.details = tr("No matching function was identified in image B.");
        matches.push_back(std::move(m));
    }
    for (size_t ni = 0; ni < nNew && matches.size() < kMaxEntries; ++ni) {
        if (newUsed[ni])
            continue;
        GhidraFunctionMatch m;
        m.kind = GhidraMatchKind::OnlyNew;
        m.newName = newFns[ni].name;
        m.newEntry = newFns[ni].entry;
        m.newFileOffset = newFns[ni].fileOffset;
        m.newPseudocode = newFns[ni].decompiled;
        m.confidence = QStringLiteral("confirmed");
        m.details = tr("No matching function was identified in image A.");
        matches.push_back(std::move(m));
    }

    const auto rank = [](GhidraMatchKind k) {
        switch (k) {
        case GhidraMatchKind::SymbolIdentity: return 0;
        case GhidraMatchKind::NormalizedSequence: return 1;
        case GhidraMatchKind::StructuralApprox: return 2;
        case GhidraMatchKind::Ambiguous: return 3;
        case GhidraMatchKind::OnlyOld: return 4;
        case GhidraMatchKind::OnlyNew: return 5;
        }
        return 6;
    };
    std::stable_sort(matches.begin(), matches.end(), [&](const GhidraFunctionMatch &a, const GhidraFunctionMatch &b) {
        if (rank(a.kind) != rank(b.kind))
            return rank(a.kind) < rank(b.kind);
        return a.oldEntry ? a.oldEntry < b.oldEntry : a.newEntry < b.newEntry;
    });
    for (const auto &m : matches) {
        switch (m.kind) {
        case GhidraMatchKind::SymbolIdentity: ++result.symbolMatches; break;
        case GhidraMatchKind::NormalizedSequence: ++result.normalizedMatches; break;
        case GhidraMatchKind::StructuralApprox: ++result.structuralMatches; break;
        case GhidraMatchKind::Ambiguous: ++result.ambiguousMatches; break;
        case GhidraMatchKind::OnlyOld: ++result.onlyOld; break;
        case GhidraMatchKind::OnlyNew: ++result.onlyNew; break;
        }
    }
    result.entries = std::move(matches);
    return result;
}

} // namespace fs
