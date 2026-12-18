#pragma once

#include <QString>
#include <QVector>

namespace fs {

struct DiagnosticCheck {
    QString id;
    QString status; // ok | optional-missing | warning | error
    QString detail;
};

struct DiagnosticsResult {
    bool ok = true;
    QString appName;
    QString appVersion;
    QString parserVersion;
    int schemaVersion = 0;
    QString platform;
    QVector<DiagnosticCheck> checks;
};

/// Read-only runtime and optional-tool diagnostics. Never downloads, installs or probes remote hosts.
[[nodiscard]] DiagnosticsResult diagnoseRuntime();

} // namespace fs
