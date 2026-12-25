#include "core/ProcessRunner.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QSet>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

namespace fs {

// POSIX posix_spawn-based bounded child process runner. Used by the Ghidra path instead of
// QProcess so concurrent batch workers do not trip Qt's process-global forkfd table (which is not
// TSan race-free when several QProcess objects start/wait simultaneously in worker threads).
// Arguments and environment are passed without a shell; the child is placed in its own process
// group so cancellation, timeout and normal exit all end the analyzer's descendants.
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
        result.error = QCoreApplication::translate("ProcessRunner", "Process was cancelled before start.");
        return result;
    }
    const QByteArray programEncoded = QFile::encodeName(program);
    if (programEncoded.isEmpty()) {
        result.error = QCoreApplication::translate("ProcessRunner", "empty program path");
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
    bool exited = false;
    bool reapable = false; // false when the exit status was collected elsewhere
    qint64 exitedAt = -1;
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
        if (!exited) {
            // Leave the exited leader unreaped: it reserves the process group id until the end.
            siginfo_t info{};
            const int peek = ::waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOHANG | WNOWAIT);
            if ((peek == 0 && info.si_pid == pid) || (peek < 0 && errno != EINTR)) {
                exited = true;
                exitedAt = timer.elapsed();
                reapable = peek == 0;
            }
        }
        drainOne(outPipe[0], outOpen, result.stdoutBytes);
        drainOne(errPipe[0], errOpen, result.stderrBytes);
        if (exited && (outOpen || errOpen) && exitedAt >= 0 && timer.elapsed() - exitedAt > 250) {
            if (outOpen) {
                outOpen = false;
                ::close(outPipe[0]);
            }
            if (errOpen) {
                errOpen = false;
                ::close(errPipe[0]);
            }
        }
        if (exited && !outOpen && !errOpen)
            break;
        if (!exited && !killed) {
            if (token.cancelled()) {
                result.cancelled = true;
                killTree();
            } else if (timer.elapsed() - startedAt > timeoutMs) {
                result.timedOut = true;
                killTree();
            }
        }
        if (exited && (outOpen || errOpen)) {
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
    if (reapable) {
        // Processes left behind by the leader must not outlive the run.
        ::kill(-pid, SIGKILL);
        pid_t waited = -1;
        do {
            waited = ::waitpid(pid, &waitStatus, 0);
        } while (waited < 0 && errno == EINTR);
        reapable = waited == pid;
    }
    result.durationMs = timer.elapsed();
    if (!reapable) {
        result.error = QCoreApplication::translate("ProcessRunner", "The exit status of the process is not available.");
    } else if (WIFEXITED(waitStatus)) {
        result.normalExit = true;
        result.exitCode = WEXITSTATUS(waitStatus);
    } else if (WIFSIGNALED(waitStatus)) {
        result.normalExit = false;
        result.exitCode = 128 + WTERMSIG(waitStatus);
    }
    return result;
}

QString processStartTicks(qint64 pid)
{
    QFile f(QStringLiteral("/proc/%1/stat").arg(pid));
    if (!f.open(QIODevice::ReadOnly))
        return {};
    const QByteArray data = f.readAll();
    const qsizetype close = data.lastIndexOf(')');
    if (close < 0 || close + 2 >= data.size())
        return {};
    const QList<QByteArray> fields = data.mid(close + 2).split(' ');
    if (fields.size() <= 19)
        return {};
    return QString::fromLatin1(fields.at(19));
}

QString currentBootId()
{
    QFile f(QStringLiteral("/proc/sys/kernel/random/boot_id"));
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromLatin1(f.readAll().trimmed());
}

} // namespace fs
