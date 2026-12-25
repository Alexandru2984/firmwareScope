#pragma once

#include "core/Cancellation.h"

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QStringList>

#include <functional>

namespace fs {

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

/// Bounded POSIX child process runner using posix_spawn (no shell). The child is placed in its
/// own process group, which gets SIGKILL on cancellation, on timeout and after the child exits, so
/// no descendant in the group outlives the call. Output capture is bounded and tail-retained.
/// Arguments/environment are passed as explicit arrays.
[[nodiscard]] ChildProcessResult runChildProcess(
    const QString &program, const QStringList &arguments, const QString &workingDirectory,
    const QHash<QString, QString> &envOverrides, const CancellationToken &token, int timeoutMs,
    const std::function<void(uint64_t, uint64_t)> &progress = {}, bool collectOutput = true);

/// Kernel start time of a process, which together with the boot id tells a live owner from a reused pid.
[[nodiscard]] QString processStartTicks(qint64 pid);
[[nodiscard]] QString currentBootId();

} // namespace fs
