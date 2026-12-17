#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"

#include <QString>

namespace fs {

enum class FormatKind {
    Unknown,
    RawFirmware,
    FirmwareVolume,
    Capsule,
    FmpCapsule,
    Pe,
    Te,
    Elf,
    AcpiRsdp,
    AcpiTable,
    CompressedCandidate,
};

enum class Confidence {
    Confirmed,
    Probable,
    Heuristic,
};

struct FormatDetection {
    FormatKind kind = FormatKind::Unknown;
    Confidence confidence = Confidence::Heuristic;
    QString id = QStringLiteral("unknown");
    QString description;
    QString evidence;
    uint64_t embeddedFvOffset = kInvalidOffset;
    uint64_t embeddedFvLength = 0;

    [[nodiscard]] bool isUefiContainer() const
    {
        return kind == FormatKind::RawFirmware || kind == FormatKind::FirmwareVolume
               || kind == FormatKind::Capsule || kind == FormatKind::FmpCapsule;
    }
};

[[nodiscard]] const char *confidenceKey(Confidence confidence) noexcept;

/// Evidence-based detection over a bounded prefix. Never trusts a single magic string alone.
[[nodiscard]] FormatDetection detectFormat(const ByteSource &source, const CancellationToken &token = {});

} // namespace fs
