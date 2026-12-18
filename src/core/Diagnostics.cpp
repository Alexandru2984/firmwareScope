#include "core/Diagnostics.h"

#include "ai/Ai.h"
#include "core/Version.h"
#include "firmware/FirmwareParser.h"
#include "ghidra/Ghidra.h"
#include "projects/ProjectStore.h"

#include <QCoreApplication>
#include <QSqlDatabase>
#include <QStandardPaths>
#include <QSysInfo>
#include <QtGlobal>

#include <capstone/capstone.h>
#include <lzma.h>

namespace fs {

DiagnosticsResult diagnoseRuntime()
{
    DiagnosticsResult r;
    r.appName = QString::fromLatin1(kAppName);
    r.appVersion = QString::fromLatin1(kAppVersion);
    r.parserVersion = QString::fromLatin1(kParserVersion);
    r.schemaVersion = ProjectStore::kSchemaVersion;
    r.platform = QSysInfo::prettyProductName();

    auto add = [&](const QString &id, const QString &status, const QString &detail, bool required = false) {
        r.checks.push_back({id, status, detail});
        if (required && status == QStringLiteral("error"))
            r.ok = false;
    };

    add(QStringLiteral("qt-runtime"), QStringLiteral("ok"),
        QStringLiteral("Qt %1 (%2)").arg(QString::fromLatin1(qVersion()), QSysInfo::currentCpuArchitecture()), true);
    const QStringList sqlDrivers = QSqlDatabase::drivers();
    if (sqlDrivers.contains(QStringLiteral("QSQLITE")))
        add(QStringLiteral("qt-sqlite"), QStringLiteral("ok"), QStringLiteral("QSQLITE driver available"), true);
    else
        add(QStringLiteral("qt-sqlite"), QStringLiteral("error"),
            QStringLiteral("QSQLITE driver is missing; project persistence is unavailable. Drivers: %1").arg(sqlDrivers.join(QStringLiteral(", "))), true);

    int capMajor = 0, capMinor = 0;
    const unsigned int capCombined = cs_version(&capMajor, &capMinor);
    if (capMajor > 0)
        add(QStringLiteral("capstone"), QStringLiteral("ok"),
            QStringLiteral("Capstone %1.%2 (combined 0x%3)").arg(capMajor).arg(capMinor).arg(capCombined, 0, 16), true);
    else
        add(QStringLiteral("capstone"), QStringLiteral("error"), QStringLiteral("Capstone version query failed (%1)").arg(capCombined), true);

    add(QStringLiteral("liblzma"), QStringLiteral("ok"),
        QStringLiteral("liblzma %1 (runtime %2)").arg(QString::fromLatin1(lzma_version_string())).arg(quint64(lzma_version_number())), true);
    add(QStringLiteral("version-metadata"), QStringLiteral("ok"),
        QStringLiteral("application %1; parser %2; project schema v%3").arg(r.appVersion, r.parserVersion).arg(r.schemaVersion));

    const QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    if (!appData.isEmpty())
        add(QStringLiteral("app-data"), QStringLiteral("ok"), QStringLiteral("Application data location: %1").arg(appData));
    else
        add(QStringLiteral("app-data"), QStringLiteral("warning"), QStringLiteral("Application data location is unavailable in this environment."));

    const GhidraInstallationInfo ghidra = discoverGhidra();
    if (ghidra.valid)
        add(QStringLiteral("ghidra"), QStringLiteral("ok"),
            QStringLiteral("Ghidra %1 with Java %2 at %3").arg(ghidra.ghidraVersion, ghidra.javaVersion, ghidra.installDir));
    else
        add(QStringLiteral("ghidra"), QStringLiteral("optional-missing"), ghidra.error);

    add(QStringLiteral("ai-protocol"), QStringLiteral("ok"),
        QStringLiteral("Local loopback providers supported: Ollama and OpenAI-compatible llama.cpp; remote endpoints rejected"));
    return r;
}

} // namespace fs
