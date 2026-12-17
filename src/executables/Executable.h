#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"

#include <QString>
#include <QStringList>

#include <optional>
#include <vector>

namespace fs {

struct ExecutableSection {
    QString name;
    uint64_t virtualAddress = 0;
    uint64_t virtualSize = 0;
    uint64_t rawOffset = 0;
    uint64_t rawSize = 0;
    uint64_t characteristics = 0;
    bool executable = false;
    bool readable = false;
    bool writable = false;
    QString characteristicsText;
};

struct ExecutableImport {
    QString library;
    QString name;
    uint32_t ordinal = 0;
    bool byOrdinal = false;
    uint64_t addressRva = 0;
};

struct ExecutableExport {
    QString name;
    uint32_t ordinal = 0;
    uint64_t rva = 0;
};

struct ExecutableInfo {
    bool valid = false;
    bool recognizedMagic = false;
    QString format;    // human-readable: PE32+, PE32, TE, ELF64, ELF32
    QString formatKey; // pe32plus, pe32, te, elf64, elf32
    QString arch;      // x86, x86-64, arm, aarch64, ...
    QString archKey;   // capstone-friendly id
    QString endianness = QStringLiteral("little");
    int bits = 0;
    uint64_t entryPoint = 0;
    uint64_t entryPointOffset = kInvalidOffset;
    uint64_t imageBase = 0;
    bool hasImageBase = false;
    QString subsystem;
    uint32_t machine = 0;
    uint32_t coffCharacteristics = 0;
    uint64_t size = 0;
    uint64_t headerSize = 0;
    uint64_t sectionTableOffset = 0;
    unsigned sectionCount = 0;
    std::vector<ExecutableSection> sections;
    std::vector<ExecutableImport> imports;
    std::vector<ExecutableExport> exports;
    uint64_t relocationCount = 0;
    bool relocationTablePresent = false;
    uint64_t debugEntryCount = 0;
    bool debugPresent = false;
    QStringList debugReferences;
    bool hasCertificateTable = false;
    uint64_t certificateOffset = 0;
    uint64_t certificateSize = 0;
    QStringList warnings;
    bool truncated = false;
    uint64_t containerNodeId = 0;

    [[nodiscard]] std::optional<uint64_t> rvaToOffset(uint64_t rva) const;
    [[nodiscard]] std::optional<uint64_t> vaToOffset(uint64_t va) const;
    [[nodiscard]] std::optional<uint64_t> entryPointFileOffset() const;
};

[[nodiscard]] QString executableArchLabel(uint16_t machine);
[[nodiscard]] QString executableArchKey(uint16_t machine);

/// Static executable inspection of PE/COFF, UEFI TE and ELF. Never executes the image.
[[nodiscard]] ExecutableInfo inspectExecutable(Bytes data, const CancellationToken &token = {});

/// Discover validated executable images in a parsed firmware tree (section payloads and executable root).
[[nodiscard]] std::vector<ExecutableInfo> discoverFirmwareExecutables(const FirmwareImage &image,
                                                                       const CancellationToken &token = {});

} // namespace fs
