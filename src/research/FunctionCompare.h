#pragma once

#include "core/Cancellation.h"
#include "core/Hash.h"
#include "ghidra/Ghidra.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

inline constexpr const char *kFunctionFeatureSchema = "firmwarescope.function-features.v1";
inline constexpr const char *kFunctionFeatureAlgorithm = "firmwarescope.function-feature-extraction.v1";
inline constexpr const char *kFunctionCorrespondenceAlgorithm = "firmwarescope.function-correspondence.v1";

struct FunctionFeature {
    QString name;
    QStringList aliases;
    uint64_t entry = 0;
    uint64_t fileOffset = kInvalidOffset;
    uint64_t size = 0;
    bool sizeInferred = false;
    bool exported = false;
    bool defined = true;
    bool disassembled = false;
    QString rawSha256;
    QString normalizedHash;
    QString structureHash;
    int instructionCount = 0;
    int basicBlockCount = 0; // linear-scan estimate, heuristic
    QStringList instructionShapes; // normalized mnemonic + operand shapes (immediates/targets masked)
    QStringList instructionNormalized; // normalized instruction text with symbol targets and rip displacement
    QStringList mnemonics;
    QStringList constants;
    QStringList referencedStrings;
    QStringList callees;
    QStringList callers;
    QString disassemblyError;
    QString analysisOrigin; // capstone-elf-symbol / capstone-pete-export / ghidra-headless-export
    QString featureSchema = QString::fromLatin1(kFunctionFeatureSchema);
    QStringList warnings;
};

struct FunctionInventory {
    bool ok = false;
    QString error;
    QString formatKey;
    QString formatLabel;
    QString architecture;
    QString endianness;
    int bits = 0;
    QString rawSha256;
    bool symbolsAvailable = false;
    bool stripped = true;
    QStringList importedFunctions;
    QStringList exportedFunctions;
    QVector<FunctionFeature> functions;
    bool truncated = false;
    QString featureSchema = QString::fromLatin1(kFunctionFeatureSchema);
    QString featureAlgorithm = QString::fromLatin1(kFunctionFeatureAlgorithm);
    QString analysisOrigin;
    bool analysisAvailable = false;
    QStringList warnings;
};

struct FunctionCompareOptions {
    int maxFunctions = 2000;
    int maxInstructionsPerFunction = 4096;
    uint64_t maxFunctionBytes = 1024ULL * 1024;
    int maxSymbols = 100000;
    int maxAliasesPerFunction = 8;
    int maxStringsPerFunction = 16;
    int maxConstantsPerFunction = 48;
    int maxAmbiguousCandidates = 3;
    bool inferZeroSizes = true;
};

enum class FunctionMatchKind {
    ExactContent,
    ExactNormalizedContent,
    PlausibleMatch,
    AmbiguousCandidate,
    OnlyOld,
    OnlyNew,
};

[[nodiscard]] QString functionMatchKindKey(FunctionMatchKind kind);
[[nodiscard]] QString functionMatchKindLabel(FunctionMatchKind kind);

struct FunctionMatch {
    FunctionMatchKind kind = FunctionMatchKind::OnlyOld;
    QString classificationKey;
    QString classificationLabel;
    QString oldName;
    QString newName;
    uint64_t oldEntry = 0;
    uint64_t newEntry = 0;
    uint64_t oldSize = 0;
    uint64_t newSize = 0;
    bool symbolIdentity = false;
    bool renamedFunction = false;
    bool instructionContentChanged = false;
    int oldInstructionCount = 0;
    int newInstructionCount = 0;
    int matchedInstructionCount = 0;
    int mnemonicLcs = 0;
    int fullLcs = 0;
    int sharedConstants = 0;
    int sharedStrings = 0;
    int sharedCallees = 0;
    bool callRelationshipsChanged = false;
    bool basicBlocksChanged = false;
    double similarity = 0.0; // normalized instruction LCS ratio over the longer function; evidence indicator only
    QString similarityBasis = QStringLiteral("normalized_instruction_lcs");
    QString confidenceLabel; // exact_evidence | high_similarity_candidate | weak_candidate | ambiguous | unmatched | incomparable | unavailable
    QStringList evidence;
    QString limitation;
    QString oldNormalizedExcerpt;
    QString newNormalizedExcerpt;
};

struct FunctionCompareResult {
    bool ok = false;
    QString error;
    QString oldFormat;
    QString newFormat;
    QString oldArchitecture;
    QString newArchitecture;
    bool sameArchitecture = false;
    bool instructionComparisonPerformed = false;
    QString oldSha256;
    QString newSha256;
    int oldFunctionCount = 0;
    int newFunctionCount = 0;
    int exactContentMatches = 0;
    int exactNormalizedMatches = 0;
    int plausibleMatches = 0;
    int ambiguousCandidates = 0;
    int onlyOld = 0;
    int onlyNew = 0;
    int unmatchedOld = 0;
    int unmatchedNew = 0;
    bool oldAnalysisAvailable = false;
    bool newAnalysisAvailable = false;
    bool incomparable = false;
    QString incomparableReason;
    QString featureSchema = QString::fromLatin1(kFunctionFeatureSchema);
    QString featureAlgorithm = QString::fromLatin1(kFunctionFeatureAlgorithm);
    QString correspondenceAlgorithm = QString::fromLatin1(kFunctionCorrespondenceAlgorithm);
    QVector<FunctionMatch> entries;
    QStringList warnings;
    QString limitation;
};

/// Parse bounded ELF/PE/TE function metadata. ELF function symbols are read from SHT_SYMTAB and
/// SHT_DYNSYM; PE/TE exports are used where present. Function bodies are statically disassembled
/// with Capstone where architecture support exists; nothing is executed. Stripped binaries without
/// symbol tables report that function identity is unavailable rather than inventing symbols.
[[nodiscard]] FunctionInventory analyzeFunctions(const QByteArray &payload,
                                                 const FunctionCompareOptions &options = {},
                                                 const CancellationToken &token = {});

/// Compare two executables at function granularity with explainable evidence levels.
[[nodiscard]] FunctionCompareResult compareFunctions(const QByteArray &oldPayload, const QByteArray &newPayload,
                                                     const FunctionCompareOptions &options = {},
                                                     const CancellationToken &token = {});

/// Compare two Ghidra headless analysis results using the existing Ghidra function evidence model.
[[nodiscard]] FunctionCompareResult compareFunctionsFromGhidra(const GhidraAnalysisResult &oldAnalysis,
                                                               const GhidraAnalysisResult &newAnalysis,
                                                               const FunctionCompareOptions &options = {},
                                                               const CancellationToken &token = {});

[[nodiscard]] QJsonObject functionInventoryToJson(const FunctionInventory &inventory);
[[nodiscard]] QJsonObject functionCompareToJson(const FunctionCompareResult &result);
[[nodiscard]] QByteArray renderFunctionCompareMarkdown(const FunctionCompareResult &result);

} // namespace fs
