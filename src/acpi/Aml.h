#pragma once

#include "acpi/Acpi.h"
#include "core/Cancellation.h"
#include "core/Hash.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

struct IaslInfo {
    bool valid = false;
    QString path;
    QString version;
    QString sha256;
    QString provenance;
    QString error;
};

/// Discover the official ACPICA iasl disassembler. Checks explicit path, FIRMWARESCOPE_IASL,
/// FIRMWARESCOPE_IASL_DIR/IASL_DIR, managed app-data tool paths and PATH. Never downloads,
/// installs or executes firmware AML; validation only runs `iasl -v` with a bounded timeout.
[[nodiscard]] IaslInfo discoverIasl(const QString &explicitPath = QString());

struct AmlObject {
    QString kind; // Device, Method, Scope, Name, Field, FieldUnit, OperationRegion, Processor, ...
    QString name; // fully qualified namespace path when parsed from ASL
    QString simpleName;
    QString tableSignature;
    int tableIndex = -1;
    uint64_t amlOffset = 0; // offset relative to AML payload (table header excluded)
    bool offsetApproximate = false;
    QString detail;
    QString sourceLine;
    QStringList references;
    bool powerRelated = false;
    bool securityRelated = false;
    bool external = false;
    bool fromExternalTool = false;
    QString confidence; // tool_interpretation | heuristic
};

struct AmlCrossReference {
    QString fromName;
    QString toName;
    int fromTable = -1;
    int toTable = -1;
    QString kind; // uses | calls
    bool resolved = false;
};

struct AcpiTableDisassembly {
    int tableIndex = -1;
    QString signature;
    QString oemTableId;
    QString backend; // acpica-iasl | internal-heuristic | skipped
    QString status; // ok | fallback | failed | skipped
    QString error;
    QString aslText; // bounded ASL text from iasl, never executed
    QString aslSha256;
    int objectCount = 0;
    bool truncated = false;
    bool checksumValid = false;
    bool derived = false;
};

struct AmlAnalysisResult {
    bool ok = false;
    QString backend; // acpica-iasl | internal-heuristic | acpica-iasl+fallback | none
    QString iaslVersion;
    QString iaslPath;
    QString iaslSha256;
    bool iaslAvailable = false;
    bool usedExternal = false;
    QString error;
    QStringList warnings;
    QVector<AmlObject> objects;
    QVector<AmlCrossReference> crossReferences;
    QVector<AcpiTableDisassembly> disassemblies;
    QStringList powerManagementObjects;
    QStringList securityRelatedObjects;
    uint64_t totalAmlBytes = 0;
    int tablesEligible = 0;
    int disassembledCount = 0;
    int fallbackCount = 0;
    int failedCount = 0;
    bool truncated = false;
    QString summary;
};

struct AmlAnalysisOptions {
    QString iaslPath; // empty = discover automatically
    bool useExternal = true;
    int maxTables = 128;
    uint64_t maxTableBytes = 4ULL * 1024 * 1024;
    uint64_t maxAslBytesPerTable = 4ULL * 1024 * 1024;
    uint64_t maxTotalAslBytes = 16ULL * 1024 * 1024;
    int maxObjects = 12000;
    int maxReferences = 60000;
    int timeoutPerTableMs = 15000;
    QString tempDir; // app-owned scratch root; default QDir::tempPath()
};

/// Extract the validated bytes for one discovered ACPI table from its owning snapshot source.
[[nodiscard]] bool extractAcpiTableBytes(const AcpiTable &table, QByteArray &out, QString *error = nullptr);

/// Analyze discovered ACPI tables with optional ACPICA iasl disassembly and bounded internal
/// fallback. AML is treated as hostile data and is never executed; iasl runs in an isolated temp
/// directory with time/output bounds and only outputs ASL text for static parsing.
[[nodiscard]] AmlAnalysisResult analyzeAml(const AcpiScanResult &acpi, const AmlAnalysisOptions &options = {},
                                           const CancellationToken &token = {},
                                           const ProgressFn &progress = {});

} // namespace fs
