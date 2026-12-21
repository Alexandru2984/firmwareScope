#pragma once

#include "core/Cancellation.h"
#include "core/Hash.h"
#include "intelligence/FirmwareForensics.h"
#include "intelligence/IntelligenceTypes.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace fs {

struct GhidraIntelligenceEnvironment {
    bool ok = false;
    bool valid = false;
    bool compatible = false;
    QString state; // available | unavailable | incompatible
    QString ghidraVersion;
    QString javaVersion;
    int requiredJavaMajor = 17;
    QString installDir;
    QString compatibilityNote;
    QString error;

    QJsonObject toJson() const;
};

/// Discovery/compatibility diagnostics for the optional isolated Ghidra adapter. Never installs,
/// downloads or executes imported firmware content; only validates an existing installation.
[[nodiscard]] GhidraIntelligenceEnvironment checkGhidraIntelligenceEnvironment(const QString &explicitDir = QString());

struct GhidraIntelligenceOptions {
    QString workspaceDir;
    QString installDir;
    int timeoutMs = 300000;
    int analysisTimeoutSec = 180;
    bool useCache = true;
    QString analysisParameters = QStringLiteral("default");
    uint64_t maxInputBytes = 512ULL * 1024 * 1024;
    uint64_t maxPayloadBytes = 64ULL * 1024 * 1024;
    int maxFunctions = 256;
    int maxSymbols = 512;
    int maxSections = 128;
    int maxPseudocodeChars = 4096;
    bool persist = true;
};

struct GhidraIntelligenceResult {
    bool ok = false;
    bool cancelled = false;
    bool timedOut = false;
    bool unavailable = false;
    bool incompatible = false;
    bool unsupported = false;
    QString error;
    GhidraIntelligenceEnvironment environment;
    ForensicGhidraRun run;
    QJsonObject provenance;
};

/// Run optional isolated Ghidra headless analysis on one clearly selected UEFI executable module
/// from a stored/verified firmware snapshot. Re-hashes the source path against the immutable
/// snapshot SHA-256, extracts PE32/PE32+ module payload bytes safely within bounds, detects
/// architecture, rejects unsupported TE payloads gracefully, invokes the isolated adapter with
/// timeouts/cancellation, classifies tool output provenance (original metadata vs symbols vs
/// inferred functions vs decompiler pseudocode) and persists the run record in the intelligence
/// store. Never claims inferred names or pseudocode as confirmed source facts.
[[nodiscard]] GhidraIntelligenceResult runGhidraIntelligenceModule(const FirmwareAnalysisSnapshot &snapshot,
                                                                   const QString &imagePath,
                                                                   const QString &moduleSelector,
                                                                   const GhidraIntelligenceOptions &options = {},
                                                                   const CancellationToken &token = {},
                                                                   const ProgressFn &progress = {});

/// List executable UEFI module selectors available for Ghidra analysis from a snapshot.
[[nodiscard]] QJsonArray ghidraIntelligenceCandidates(const FirmwareAnalysisSnapshot &snapshot);

} // namespace fs
