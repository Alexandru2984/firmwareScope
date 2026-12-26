#pragma once

#include "core/Cancellation.h"
#include "core/Hash.h"
#include "executables/Executable.h"

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>

#include <optional>
#include <vector>

namespace fs {

struct GhidraInstallationInfo {
    bool valid = false;
    bool compatible = false;
    QString installDir;
    QString headlessScript;
    QString guiLauncher;
    QString javaPath;
    QString ghidraVersion;
    QString javaVersion;
    int requiredJavaMajor = 17;
    QString compatibilityNote;
    QString error; // translated; use the flags below to tell the causes apart
    bool notFound = false; // no candidate directory exists
    bool javaNotFound = false; // an installation exists, but there is no Java runtime
};

/// Discover a Ghidra installation. Explicit directory wins, then GHIDRA_INSTALL_DIR, then common paths.
/// Never downloads or installs anything; Java is discovered with QStandardPaths only.
[[nodiscard]] GhidraInstallationInfo discoverGhidra(const QString &explicitDir = QString());

struct GhidraParameter {
    QString name;
    QString type;
};

struct GhidraInstruction {
    uint64_t address = 0;
    std::optional<uint64_t> fileOffset;
    QString mnemonic;
    QString operands;
    QByteArray bytes;
};

struct GhidraBasicBlock {
    uint64_t start = 0;
    uint64_t end = 0;
    std::optional<uint64_t> startOffset;
    std::optional<uint64_t> endOffset;
    QVector<uint64_t> successors;
};

struct GhidraReference {
    uint64_t address = 0;
    std::optional<uint64_t> fileOffset;
    QString name;
};

struct GhidraXRef {
    uint64_t from = 0;
    uint64_t to = 0;
    std::optional<uint64_t> fromOffset;
    std::optional<uint64_t> toOffset;
    QString type;
};

struct GhidraFunction {
    QString name;
    QString signature;
    QString callingConvention;
    uint64_t entry = 0;
    std::optional<uint64_t> rva;
    std::optional<uint64_t> fileOffset;
    uint64_t bodySize = 0;
    QString offsetMapping = QStringLiteral("unmapped"); // mapped | unmapped | ambiguous | virtual-tail
    QString offsetMappingNote;
    QString decompiled;
    bool decompilationAvailable = false;
    QVector<GhidraParameter> parameters;
    QVector<GhidraInstruction> instructions;
    QVector<GhidraBasicBlock> basicBlocks;
    QVector<GhidraReference> callers;
    QVector<GhidraReference> callees;
    QVector<GhidraXRef> xrefs;
    QStringList constants;
    QStringList labels;
    bool external = false;
    bool thunk = false;
};

struct GhidraSymbol {
    QString name;
    QString type;
    QString namespaceName;
    uint64_t address = 0;
    std::optional<uint64_t> fileOffset;
};

struct GhidraDataType {
    QString name;
    QString path;
};

struct GhidraSection {
    QString name;
    uint64_t start = 0;
    uint64_t end = 0;
    bool initialized = false;
    bool readable = false;
    bool writable = false;
    bool executable = false;
    std::optional<uint64_t> fileOffset;
};

struct GhidraAnalysisResult {
    bool ok = false;
    bool cancelled = false;
    bool timedOut = false;
    QString error;
    QString generator;
    QString executableName;
    QString payloadSha256;
    QString imageSha256;
    QString imageLabel;
    QString moduleGuid;
    QString provenance;
    QString architecture;
    QString format;
    QString nodeSourceKind = QStringLiteral("original");
    uint64_t nodePhysicalOffset = 0;
    uint64_t nodeLogicalOffset = 0;
    uint64_t nodeSize = 0;

    QString installDir;
    QString headlessScript;
    QString javaPath;
    QString ghidraVersion;
    QString projectDir;
    QString projectName;
    QString projectPath;
    QString payloadPath;
    QString scriptPath;
    QString exportJsonPath;
    QString logPath;
    qint64 durationMs = 0;
    QString stdoutTail;
    QString stderrTail;

    QString programName;
    QString languageId;
    QString compilerSpec;
    QString executableFormat;
    QString programSha256;
    QString programMd5;
    bool sourceHashVerified = false;
    std::optional<uint64_t> programEntryPoint;
    uint64_t imageBase = 0;

    std::vector<GhidraFunction> functions;
    std::vector<GhidraSymbol> symbols;
    std::vector<GhidraDataType> dataTypes;
    std::vector<GhidraSection> sections;
    QStringList warnings;
    QStringList errors;
    bool truncated = false;
    bool cacheHit = false;
    QString cacheKey;
    QString backend = QStringLiteral("ghidra-headless");
};

struct GhidraImportContext {
    QString executableName;
    QString payloadSha256;
    QString imageSha256;
    QString imageLabel;
    QString moduleGuid;
    QString provenance;
    QString nodeSourceKind;
    uint64_t nodePhysicalOffset = 0;
    uint64_t nodeLogicalOffset = 0;
    uint64_t nodeSize = 0;
    ExecutableInfo executable;
};

/// Parse and validate a structured export produced by the trusted FirmwareScopeExport.java script.
[[nodiscard]] GhidraAnalysisResult parseGhidraExport(const QByteArray &json, const GhidraImportContext &context,
                                                     QString *error = nullptr);

struct GhidraAnalyzeRequest {
    QString installDir; // empty = discover automatically
    QString executableName;
    QByteArray payload;
    ExecutableInfo executable;
    QString imageSha256;
    QString imageLabel;
    QString moduleGuid;
    QString provenance;
    QString nodeSourceKind = QStringLiteral("original");
    uint64_t nodePhysicalOffset = 0;
    uint64_t nodeLogicalOffset = 0;
    uint64_t nodeSize = 0;
    QString baseDataDir; // empty = QStandardPaths::AppDataLocation
    int timeoutMs = 300000;
    int analysisTimeoutSec = 180;
    bool useCache = true;
    QString analysisParameters = QStringLiteral("default"); // affects cache identity
};

struct GhidraProjectRecord {
    QString projectName;
    QString projectDir;
    QString projectPath;
    QString payloadPath;
    QString exportJsonPath;
    QString logPath;
    QString modifiedAt;
    bool hasExport = false;
    bool hasLog = false;
};

/// Bounded listing of application-owned isolated Ghidra projects.
[[nodiscard]] QVector<GhidraProjectRecord> listGhidraProjects(const QString &baseDataDir, QString *error = nullptr);
/// Remove one named application-owned project directory after safe path validation.
bool removeGhidraProject(const QString &baseDataDir, const QString &projectName, QString *error = nullptr);
/// Compute the cache key for artifact hash, Ghidra version and analysis parameters.
[[nodiscard]] QString ghidraCacheKey(const QString &payloadSha256, const QString &ghidraVersion,
                                     const QString &analysisParameters);
/// Remove one application-owned cache entry after validating the key. Returns true when removed or absent.
bool invalidateGhidraCache(const QString &baseDataDir, const QString &payloadSha256, const QString &ghidraVersion,
                           const QString &analysisParameters, QString *error = nullptr);
/// Remove all application-owned Ghidra cache entries while preserving isolated projects/payloads.
int clearGhidraCache(const QString &baseDataDir, QString *error = nullptr);

struct GhidraBatchProfile {
    QString name = QStringLiteral("default");
    QString analysisParameters = QStringLiteral("default");
    int maxConcurrency = 2;
    int timeoutMs = 300000;
    int analysisTimeoutSec = 180;
    bool useCache = true;
};

struct GhidraBatchItem {
    QString executableName;
    QString moduleGuid;
    QByteArray payload;
    ExecutableInfo executable;
    QString provenance;
    QString nodeSourceKind = QStringLiteral("original");
    uint64_t nodePhysicalOffset = 0;
    uint64_t nodeLogicalOffset = 0;
    uint64_t nodeSize = 0;
};

struct GhidraBatchItemResult {
    QString executableName;
    QString moduleGuid;
    QString state; // cached | done | failed | cancelled | unsupported
    QString stateDetail;
    GhidraAnalysisResult result;
};

struct GhidraBatchRequest {
    QString installDir;
    QString imageSha256;
    QString imageLabel;
    QString baseDataDir;
    GhidraBatchProfile profile;
    QVector<GhidraBatchItem> items;
};

struct GhidraBatchResult {
    bool ok = false;
    bool cancelled = false;
    QString error;
    QString profileName;
    GhidraBatchProfile profile;
    QVector<GhidraBatchItemResult> items;
    int succeeded = 0;
    int cached = 0;
    int failed = 0;
    int unsupported = 0;
    int cancelledCount = 0;
    qint64 durationMs = 0;
};

/// Run Ghidra headless analysis over an explicit module list with bounded concurrency, optional
/// pause gate, cancellation and per-item explicit states (cached/done/failed/cancelled/unsupported).
[[nodiscard]] GhidraBatchResult runGhidraBatch(const GhidraBatchRequest &request, const CancellationToken &token = {},
                                               const std::shared_ptr<std::atomic_bool> &pauseGate = {},
                                               const ProgressFn &progress = {});

/// Run Ghidra's official headless analyzer in an isolated application-owned project directory.
/// Requires explicit invocation by the user. No shell is used; argument arrays are passed to QProcess.
[[nodiscard]] GhidraAnalysisResult runGhidraHeadless(const GhidraAnalyzeRequest &request, const CancellationToken &token = {},
                                                     const ProgressFn &progress = {});

/// Launch the Ghidra GUI for an existing analysis project. Only call after an explicit user action.
bool launchGhidraProject(const GhidraAnalysisResult &analysis, QString *error = nullptr);

// ---------------------------------------------------------------------------
// Executable-analysis comparison (Ghidra results)
// ---------------------------------------------------------------------------

enum class GhidraMatchKind {
    SymbolIdentity,
    NormalizedSequence,
    StructuralApprox,
    Ambiguous,
    OnlyOld,
    OnlyNew,
};

struct GhidraFunctionMatch {
    GhidraMatchKind kind = GhidraMatchKind::OnlyOld;
    QString oldName;
    QString newName;
    uint64_t oldEntry = 0;
    uint64_t newEntry = 0;
    std::optional<uint64_t> oldFileOffset;
    std::optional<uint64_t> newFileOffset;
    QString confidence; // confirmed | probable | heuristic | ambiguous | none
    QString details;
    QString oldPseudocode;
    QString newPseudocode;
    bool pseudocodeChanged = false;
    bool instructionsChanged = false;
    bool constantsChanged = false;
    bool callRelationshipsChanged = false;
    double similarity = 0.0;
};

struct GhidraComparisonResult {
    int symbolMatches = 0;
    int normalizedMatches = 0;
    int structuralMatches = 0;
    int ambiguousMatches = 0;
    int onlyOld = 0;
    int onlyNew = 0;
    std::vector<GhidraFunctionMatch> entries;
    QStringList warnings;
};

[[nodiscard]] QString ghidraMatchKey(GhidraMatchKind kind);
[[nodiscard]] QString ghidraMatchLabel(GhidraMatchKind kind);
[[nodiscard]] GhidraComparisonResult compareGhidraAnalyses(const GhidraAnalysisResult &oldAnalysis,
                                                           const GhidraAnalysisResult &newAnalysis);

} // namespace fs
