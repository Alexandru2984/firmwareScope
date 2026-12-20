#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

namespace fs {

enum class ExecutableChangeClass {
    Identical,
    MetadataOnly,
    RelocatedUnchanged,
    SymbolTableOnly,
    ImportsExportsChanged,
    SectionsModified,
    DifferentImplementation,
    DifferentFormatOrArchitecture,
    Unsupported,
};

[[nodiscard]] QString executableChangeClassKey(ExecutableChangeClass cls);
[[nodiscard]] QString executableChangeClassLabel(ExecutableChangeClass cls);

struct NormalizedSection {
    QString name;
    uint64_t address = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint64_t flags = 0;
    QString sha256;
    bool executable = false;
    bool writable = false;
    bool readable = false;
    bool metadata = false;
};

struct NormalizedSegment {
    uint32_t type = 0;
    uint64_t offset = 0;
    uint64_t virtualAddress = 0;
    uint64_t size = 0;
    QString sha256;
    bool executable = false;
    bool writable = false;
};

struct NormalizedExecutable {
    bool ok = false;
    QString error;
    QString formatKey;
    QString formatLabel;
    QString architecture;
    QString endianness;
    int bits = 0;
    uint64_t entryPoint = 0;
    uint64_t imageBase = 0;
    QString soname;
    QString interpreter;
    QStringList needed;
    QStringList rpath;
    QStringList runpath;
    bool pie = false;
    bool sharedObject = false;
    QStringList importedSymbols;
    QStringList exportedSymbols;
    QString buildId;
    QString compilerComment;
    uint64_t symbolCount = 0;
    uint64_t functionSymbolCount = 0;
    bool strippedForSymbols = true;
    QString rawSha256;
    QVector<NormalizedSection> sections;
    QVector<NormalizedSegment> segments;
    QStringList warnings;
};

struct ExecutableComparisonDetail {
    QString category; // code_section | data_section | metadata_section | imports | exports | header | symbols | relocation
    QString name;
    QString change; // added | removed | modified | unchanged | relocated
    QString oldValue;
    QString newValue;
    QString note;
};

struct ExecutableComparisonResult {
    bool ok = false;
    QString error;
    ExecutableChangeClass classification = ExecutableChangeClass::Unsupported;
    QString confidence; // confirmed | probable | heuristic
    QString summary;
    bool identical = false;
    bool codeChanged = false;
    bool importsChanged = false;
    bool exportsChanged = false;
    bool buildIdChanged = false;
    bool strippedStateChanged = false;
    bool layoutChanged = false;
    bool metadataOnly = false;
    bool relocatedUnchanged = false;
    int matchedSections = 0;
    int addedSections = 0;
    int removedSections = 0;
    int modifiedSections = 0;
    QVector<ExecutableComparisonDetail> details;
    QStringList warnings;
    QString limitation;
    NormalizedExecutable oldExecutable;
    NormalizedExecutable newExecutable;
};

/// Normalize an ELF/PE/TE executable into hashes, imports/exports, symbols and build metadata.
[[nodiscard]] NormalizedExecutable normalizeExecutable(Bytes data, const CancellationToken &token = {});

/// Compare two executable payloads statically. Section hashes and metadata are evidence only;
/// "DifferentImplementation" and "SectionsModified" are heuristic classifications, not proof of
/// semantic behavior or source identity. Matching sections never prove behavioral equivalence.
[[nodiscard]] ExecutableComparisonResult compareExecutablePayloads(Bytes oldData, Bytes newData,
                                                                   const CancellationToken &token = {});

[[nodiscard]] QJsonObject normalizedExecutableToJson(const NormalizedExecutable &e);
[[nodiscard]] QJsonObject executableComparisonToJson(const ExecutableComparisonResult &result);
[[nodiscard]] QByteArray renderExecutableComparisonHtml(const ExecutableComparisonResult &result, const QString &oldName,
                                                        const QString &newName);

} // namespace fs
