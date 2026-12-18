#include "executables/Disassembler.h"

#include <QCoreApplication>

#include <capstone/capstone.h>

#include <algorithm>
#include <cstring>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Disassembler", text);
}

struct ArchSelection {
    bool valid = false;
    cs_arch arch = CS_ARCH_X86;
    cs_mode mode = CS_MODE_64;
    QString label;
    QString key;
    bool isX86 = false;
    bool isArm = false;
    bool isArm64 = false;
};

ArchSelection selectArch(const QString &requested)
{
    ArchSelection s;
    const QString a = requested.trimmed().toLower();
    if (a == "x86" || a == "x86-32" || a == "x86_32" || a == "i386" || a == "x86-16" || a == "x86-64" || a == "x64" || a == "x86_64") {
        s.arch = CS_ARCH_X86;
        s.isX86 = true;
        if (a == "x86-16") {
            s.mode = CS_MODE_16;
            s.label = QStringLiteral("x86 (16-bit)");
            s.key = QStringLiteral("x86-16");
        } else if (a == "x86" || a == "x86-32" || a == "x86_32" || a == "i386") {
            s.mode = CS_MODE_32;
            s.label = QStringLiteral("x86 (32-bit)");
            s.key = QStringLiteral("x86-32");
        } else {
            s.mode = CS_MODE_64;
            s.label = QStringLiteral("x86-64");
            s.key = QStringLiteral("x64");
        }
        s.valid = true;
        return s;
    }
    if (a == "arm" || a == "arm32") {
        s.arch = CS_ARCH_ARM;
        s.mode = CS_MODE_ARM;
        s.label = QStringLiteral("ARM");
        s.key = QStringLiteral("arm");
        s.isArm = true;
        s.valid = true;
        return s;
    }
    if (a == "thumb" || a == "arm-thumb" || a == "thumb2") {
        s.arch = CS_ARCH_ARM;
        s.mode = CS_MODE_THUMB;
        s.label = QStringLiteral("ARM Thumb");
        s.key = QStringLiteral("thumb");
        s.isArm = true;
        s.valid = true;
        return s;
    }
    if (a == "arm64" || a == "aarch64") {
        s.arch = CS_ARCH_ARM64;
        s.mode = CS_MODE_ARM;
        s.label = QStringLiteral("AArch64");
        s.key = QStringLiteral("arm64");
        s.isArm64 = true;
        s.valid = true;
        return s;
    }
    return s;
}

bool hasGroup(const cs_insn *insn, uint8_t group)
{
    if (!insn->detail)
        return false;
    for (uint8_t i = 0; i < insn->detail->groups_count; ++i) {
        if (insn->detail->groups[i] == group)
            return true;
    }
    return false;
}

bool immediateTarget(const cs_insn *insn, const ArchSelection &arch, uint64_t &target)
{
    if (!insn->detail)
        return false;
    if (arch.isX86) {
        const cs_x86 &x = insn->detail->x86;
        for (uint8_t i = 0; i < x.op_count; ++i) {
            if (x.operands[i].type == X86_OP_IMM) {
                target = static_cast<uint64_t>(x.operands[i].imm);
                return true;
            }
        }
    } else if (arch.isArm) {
        const cs_arm &a = insn->detail->arm;
        for (uint8_t i = 0; i < a.op_count; ++i) {
            if (a.operands[i].type == ARM_OP_IMM) {
                target = static_cast<uint64_t>(a.operands[i].imm);
                return true;
            }
        }
    } else if (arch.isArm64) {
        const cs_arm64 &a = insn->detail->arm64;
        for (uint8_t i = 0; i < a.op_count; ++i) {
            if (a.operands[i].type == ARM64_OP_IMM) {
                target = static_cast<uint64_t>(a.operands[i].imm);
                return true;
            }
        }
    }
    return false;
}

} // namespace

DisasmResult disassemble(Bytes data, const DisasmOptions &options, const CancellationToken &token)
{
    DisasmResult result;
    const ArchSelection arch = selectArch(options.arch);
    if (!arch.valid) {
        result.error = tr("Unsupported or unspecified architecture '%1'. Select x86-16, x86-32, x64, arm, thumb or arm64.").arg(options.arch);
        return result;
    }
    result.archUsed = arch.key;
    result.sourceOffset = options.offset;
    if (data.empty()) {
        result.error = tr("No bytes are available for disassembly.");
        return result;
    }
    if (options.offset >= data.size()) {
        result.error = tr("Disassembly offset 0x%1 lies outside the selected byte range (%2 bytes).").arg(options.offset, 0, 16).arg(data.size());
        return result;
    }
    uint64_t length = options.length == 0 ? data.size() - options.offset : options.length;
    length = std::min<uint64_t>(length, data.size() - options.offset);
    if (length == 0) {
        result.error = tr("The selected disassembly range is empty.");
        return result;
    }
    const uint64_t maxInstructions = std::clamp<uint64_t>(options.maxInstructions == 0 ? 2048 : options.maxInstructions, 1, 20000);

    csh handle = 0;
    const cs_err openError = cs_open(arch.arch, arch.mode, &handle);
    if (openError != CS_ERR_OK) {
        result.error = tr("Capstone could not initialize %1 support (error %2).").arg(arch.label).arg(int(openError));
        return result;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(handle, CS_OPT_UNSIGNED, CS_OPT_OFF);

    cs_insn *insn = cs_malloc(handle);
    if (!insn) {
        cs_close(&handle);
        result.error = tr("Capstone instruction allocation failed.");
        return result;
    }

    const uint8_t *cursor = data.data() + options.offset;
    size_t remaining = static_cast<size_t>(length);
    uint64_t address = options.baseAddress;
    const uint64_t codeBase = address;
    const uint64_t codeEnd = codeBase + length;

    try {
        while (remaining > 0 && result.instructions.size() < maxInstructions) {
            token.throwIfCancelled();
            uint64_t insnAddress = address;
            const uint8_t *before = cursor;
            const size_t beforeSize = remaining;
            if (!cs_disasm_iter(handle, &cursor, &remaining, &address, insn))
                break;
            Instruction out;
            out.address = insnAddress;
            out.offset = insnAddress - codeBase;
            out.bytes = QByteArray(reinterpret_cast<const char *>(before), static_cast<qsizetype>(beforeSize - remaining));
            out.mnemonic = QString::fromUtf8(insn->mnemonic ? insn->mnemonic : "");
            out.operands = QString::fromUtf8(insn->op_str ? insn->op_str : "");
            const bool jump = hasGroup(insn, CS_GRP_JUMP);
            out.call = hasGroup(insn, CS_GRP_CALL);
            out.returnInstruction = hasGroup(insn, CS_GRP_RET) || out.mnemonic == QStringLiteral("ret") || out.mnemonic == QStringLiteral("retq");
            out.branch = jump || out.call;
            uint64_t target = 0;
            if (out.branch && immediateTarget(insn, arch, target)) {
                out.hasTarget = true;
                out.target = target;
                out.targetResolved = target >= codeBase && target < codeEnd;
            } else if (out.branch) {
                out.indirect = true;
            }
            result.bytesConsumed += out.bytes.size();
            result.instructions.push_back(std::move(out));
        }
    } catch (...) {
        cs_free(insn, 1);
        cs_close(&handle);
        throw;
    }

    cs_free(insn, 1);
    cs_close(&handle);

    if (result.instructions.empty()) {
        result.error = tr("Capstone could not decode any instruction at this offset with the selected architecture.");
        result.truncated = true;
        return result;
    }
    if (remaining > 0) {
        result.truncated = true;
        if (result.instructions.size() >= maxInstructions && remaining > 0)
            result.error = tr("Instruction limit (%1) reached with %2 byte(s) left undecoded.").arg(maxInstructions).arg(remaining);
        else
            result.error = tr("Decoding stopped after %1 byte(s): the remaining %2 byte(s) could not be decoded as %3 instructions.")
                               .arg(result.bytesConsumed)
                               .arg(remaining)
                               .arg(arch.label);
    }
    result.ok = true;
    return result;
}

QString capstoneSupportSummary()
{
    QStringList parts;
    if (cs_support(CS_ARCH_X86))
        parts << QStringLiteral("x86 / x86-64");
    if (cs_support(CS_ARCH_ARM))
        parts << QStringLiteral("ARM / Thumb");
    if (cs_support(CS_ARCH_ARM64))
        parts << QStringLiteral("AArch64");
    return parts.join(QStringLiteral(", "));
}

} // namespace fs
