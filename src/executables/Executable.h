#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "firmware/FirmwareParser.h"

#include <QString>
#include <QStringList>

#include <cstdint>
#include <map>
#include <optional>
#include <vector>

namespace fs {

struct ExecutableSegment {
    uint32_t type = 0;
    uint32_t flags = 0;
    uint64_t offset = 0;
    uint64_t virtualAddress = 0;
    uint64_t fileSize = 0;
    uint64_t memorySize = 0;
    uint64_t alignment = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;
};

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
    uint32_t hint = 0;
    bool hasHint = false;
};

struct ExecutableExport {
    QString name;
    uint32_t ordinal = 0;
    uint64_t rva = 0;
    bool forwarder = false;
    QString forwarderTarget;
};

struct ExecutableMapping {
    bool mapped = false;
    bool ambiguous = false;
    bool virtualTail = false;
    uint64_t offset = kInvalidOffset;
    QString note;
};

struct ExecutableInfo {
    bool valid = false;
    bool recognizedMagic = false;
    QString parseStatus = QStringLiteral("unrecognized"); // unrecognized | malformed | unsupported | valid
    QString format; // human-readable: PE32+, PE32, TE, ELF64, ELF32
    QString formatKey; // pe32plus, pe32, te, elf64, elf32
    QString arch; // x86, x86-64, arm, aarch64, ...
    QString archKey; // capstone-friendly id
    QString endianness = QStringLiteral("little");
    int bits = 0;
    uint64_t entryPoint = 0;
    uint64_t entryPointOffset = kInvalidOffset;
    uint64_t imageBase = 0;
    bool hasImageBase = false;
    QString subsystem;
    uint32_t subsystemRaw = 0;
    uint32_t machine = 0;
    uint32_t coffCharacteristics = 0;
    QStringList coffCharacteristicsLabels;
    uint16_t linkerVersionMajor = 0;
    uint16_t linkerVersionMinor = 0;
    uint32_t timeDateStamp = 0;
    uint32_t baseOfCode = 0;
    uint32_t sectionAlignment = 0;
    uint32_t fileAlignment = 0;
    uint32_t sizeOfImage = 0;
    uint32_t sizeOfHeaders = 0;
    uint32_t peChecksum = 0;
    uint16_t dllCharacteristics = 0;
    QStringList dllCharacteristicsLabels;
    uint16_t elfType = 0;
    uint32_t elfFlags = 0;
    uint8_t elfOsAbi = 0;
    QString elfOsAbiLabel;
    uint64_t programHeaderOffset = 0;
    uint16_t programHeaderEntrySize = 0;
    uint16_t programHeaderCount = 0;
    std::vector<ExecutableSegment> segments;
    uint64_t size = 0;
    uint64_t headerSize = 0;
    uint64_t sectionTableOffset = 0;
    unsigned sectionCount = 0;
    std::vector<ExecutableSection> sections;
    std::vector<ExecutableImport> imports;
    std::vector<ExecutableExport> exports;
    uint64_t relocationCount = 0;
    uint64_t relocationBlockCount = 0;
    std::map<uint16_t, uint64_t> relocationTypeCounts;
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
    [[nodiscard]] ExecutableMapping mapRva(uint64_t rva) const;
    [[nodiscard]] ExecutableMapping mapVa(uint64_t va) const;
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
