#pragma once

#include "binary/Binary.h"
#include "core/Cancellation.h"

#include <QByteArray>
#include <QString>

#include <vector>

namespace fs {

struct DisasmOptions {
    QString arch = QStringLiteral("auto"); // x86-16, x86-32, x64, arm, thumb, arm64
    uint64_t offset = 0;                   // offset into the supplied byte span
    uint64_t length = 0;                   // 0 = to end of span
    uint64_t baseAddress = 0;
    uint64_t maxInstructions = 2048;
};

struct Instruction {
    uint64_t address = 0;
    uint64_t offset = 0; // relative to the supplied byte span
    QByteArray bytes;
    QString mnemonic;
    QString operands;
    bool branch = false;
    bool call = false;
    bool returnInstruction = false;
    bool indirect = false;
    bool targetResolved = false;
    uint64_t target = 0;
    bool hasTarget = false;
};

struct DisasmResult {
    bool ok = false;
    QString error;
    QString archUsed;
    std::vector<Instruction> instructions;
    uint64_t bytesConsumed = 0;
    bool truncated = false; // instruction limit reached or undecodable trailing bytes remain
    uint64_t sourceOffset = 0;
};

/// Bounded static linear disassembly using Capstone. Never executes instructions.
[[nodiscard]] DisasmResult disassemble(Bytes data, const DisasmOptions &options, const CancellationToken &token = {});

/// Human-readable architecture support description for the current Capstone build.
[[nodiscard]] QString capstoneSupportSummary();

} // namespace fs
