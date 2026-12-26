#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"

#include <algorithm>

namespace fs {

namespace {

bool parseHexOrDec(const QString &text, uint64_t defaultValue, uint64_t &out, bool hexDefault)
{
    QString t = text.trimmed();
    if (t.isEmpty()) {
        out = defaultValue;
        return true;
    }
    bool ok = false;
    if (t.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive)) {
        t = t.mid(2);
        out = t.toULongLong(&ok, 16);
    } else if (hexDefault) {
        out = t.toULongLong(&ok, 16);
    } else {
        out = t.toULongLong(&ok, 10);
    }
    return ok;
}

QString execDisasmArch(const QString &archKey, QString &label)
{
    if (archKey == QStringLiteral("x64")) {
        label = QStringLiteral("x64");
        return QStringLiteral("x64");
    }
    if (archKey == QStringLiteral("x86")) {
        label = QStringLiteral("x86-32");
        return QStringLiteral("x86-32");
    }
    if (archKey == QStringLiteral("arm")) {
        label = QStringLiteral("arm");
        return QStringLiteral("arm");
    }
    if (archKey == QStringLiteral("thumb")) {
        label = QStringLiteral("thumb");
        return QStringLiteral("thumb");
    }
    if (archKey == QStringLiteral("arm64")) {
        label = QStringLiteral("arm64");
        return QStringLiteral("arm64");
    }
    label.clear();
    return {};
}

} // namespace

void AppController::runDisassembly(const QString &arch, const QString &offsetText, const QString &lengthText, const QString &baseText)
{
    ImageDocument *doc = activeDocument();
    auto fail = [&](const QString &error) {
        disasmState_ = QStringLiteral("failed");
        disasmError_ = error;
        disasmSummary_.clear();
        disasmSummary_.insert(QStringLiteral("error"), error);
        disasmModel_->clear();
        lastDisasm_ = DisasmResult{};
        selectedDisasmRow_ = -1;
        selectedDisasmInstruction_.clear();
        emit disasmChanged();
        if (currentPage_ == QStringLiteral("disassembly"))
            updateInspector();
    };
    if (!doc) {
        fail(trApp("Open a firmware image and select an executable before disassembling."));
        return;
    }
    std::shared_ptr<const ByteSource> payloadSource = doc->fileSource_;
    FirmwareNode *payloadNode = nullptr;
    QString payloadName = doc->name();
    if (doc->selectedExecutableIndex_ >= 0 && doc->selectedExecutableIndex_ < static_cast<int>(doc->execRecords_.size())) {
        const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
        payloadNode = rec.node;
        payloadName = rec.info.format + QStringLiteral(" ") + rec.info.arch;
        if (rec.node) {
            const auto slice = std::make_shared<SliceByteSource>(rec.node->source, rec.node->payloadOffset(), rec.node->payloadSize(), "executable-payload");
            payloadSource = slice;
        }
    }
    const uint64_t payloadSize = payloadSource->size();
    uint64_t offset = 0, length = 256, base = 0;
    if (!parseHexOrDec(offsetText, 0, offset, true) || !parseHexOrDec(lengthText, 256, length, false) || !parseHexOrDec(baseText, 0, base, true)) {
        fail(trApp("Disassembly offset/length/base values must be numeric (offset and base accept hexadecimal, e.g. 0x1000)."));
        return;
    }
    if (offset >= payloadSize && payloadSize > 0) {
        fail(trApp("Disassembly offset %1 lies outside the %2-byte executable payload.").arg(formatOffset(offset)).arg(payloadSize));
        return;
    }
    length = std::clamp<uint64_t>(length, 1, 65536);
    if (length > payloadSize - std::min(offset, payloadSize))
        length = payloadSize - std::min(offset, payloadSize);
    QString archMessage;
    DisasmOptions options;
    options.arch = arch;
    if (options.arch == QStringLiteral("auto") || options.arch.isEmpty()) {
        const QString key = doc->selectedExecutableIndex_ >= 0 ? doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)].info.archKey : QString();
        const QString mapped = execDisasmArch(key, archMessage);
        if (mapped.isEmpty()) {
            fail(trApp("Automatic architecture selection is not reliable here. Choose an architecture explicitly (x86-16, x86-32, x64, arm, thumb or arm64)."));
            return;
        }
        options.arch = mapped;
    }
    options.offset = offset;
    options.length = length;
    options.baseAddress = base;
    options.maxInstructions = 4096;
    const Bytes data = payloadSource->read(0, payloadSize);
    const DisasmResult result = disassemble(data, options, {});
    lastDisasm_ = result;
    lastDisasmContext_.clear();
    if (!result.ok) {
        fail(result.error);
        return;
    }
    disasmModel_->clear();
    QList<QVariantMap> rows;
    int idx = 0;
    for (const Instruction &ins : result.instructions) {
        QVariantMap m;
        m.insert(QStringLiteral("index"), idx++);
        m.insert(QStringLiteral("address"), QStringLiteral("0x%1").arg(ins.address, 8, 16, QLatin1Char('0')).toUpper());
        m.insert(QStringLiteral("bytes"), bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(ins.bytes.constData()), static_cast<size_t>(ins.bytes.size())), true, true));
        m.insert(QStringLiteral("mnemonic"), ins.mnemonic);
        m.insert(QStringLiteral("operands"), ins.operands);
        m.insert(QStringLiteral("branch"), ins.branch);
        m.insert(QStringLiteral("call"), ins.call);
        m.insert(QStringLiteral("indirect"), ins.indirect);
        QString target;
        if (ins.hasTarget)
            target = formatOffset(ins.target) + (ins.targetResolved ? QString() : trApp(" (outside selected range)"));
        else if (ins.indirect)
            target = trApp("<indirect>");
        m.insert(QStringLiteral("target"), target);
        m.insert(QStringLiteral("offset"), formatOffset(offset + ins.offset));
        m.insert(QStringLiteral("annotation"), ins.returnInstruction ? trApp("return") : (ins.call ? trApp("call") : (ins.branch ? trApp("branch") : QString())));
        rows.append(m);
    }
    disasmModel_->setRecords(rows);
    disasmState_ = QStringLiteral("done");
    disasmError_.clear();
    disasmSummary_.clear();
    disasmSummary_.insert(QStringLiteral("ok"), true);
    disasmSummary_.insert(QStringLiteral("arch"), result.archUsed);
    disasmSummary_.insert(QStringLiteral("executable"), payloadName);
    disasmSummary_.insert(QStringLiteral("rangeOffset"), formatOffset(offset));
    disasmSummary_.insert(QStringLiteral("rangeLength"), double(length));
    disasmSummary_.insert(QStringLiteral("baseAddress"), formatOffset(base));
    disasmSummary_.insert(QStringLiteral("instructionCount"), static_cast<int>(result.instructions.size()));
    disasmSummary_.insert(QStringLiteral("bytesConsumed"), static_cast<double>(result.bytesConsumed));
    disasmSummary_.insert(QStringLiteral("truncated"), result.truncated);
    disasmSummary_.insert(QStringLiteral("note"), result.truncated ? result.error : trApp("Static linear disassembly. Addresses, mnemonics and operands are produced by Capstone; execution never occurs."));
    disasmNode_ = payloadNode;
    disasmDocId_ = doc->docId;
    disasmPayloadBase_ = payloadNode ? payloadNode->payloadOffset() : 0;
    selectedDisasmRow_ = -1;
    selectedDisasmInstruction_.clear();
    QStringList ctx;
    ctx << QStringLiteral("Executable/context: %1").arg(payloadName)
        << QStringLiteral("Architecture: %1; selected range offset %2, length %3; base address %4").arg(result.archUsed, formatOffset(offset)).arg(length).arg(formatOffset(base))
        << QStringLiteral("Static Capstone disassembly (not execution; no decompilation):");
    const size_t shown = std::min<size_t>(result.instructions.size(), 300);
    for (size_t i = 0; i < shown; ++i) {
        const Instruction &ins = result.instructions[i];
        ctx << QStringLiteral("%1  %2  %3 %4").arg(formatOffset(ins.address), bytesToHex(Bytes(reinterpret_cast<const uint8_t *>(ins.bytes.constData()), static_cast<size_t>(ins.bytes.size())), true, true), ins.mnemonic, ins.operands);
    }
    if (result.instructions.size() > shown)
        ctx << QStringLiteral("... %1 further instructions omitted from this context").arg(result.instructions.size() - shown);
    if (result.truncated)
        ctx << result.error;
    lastDisasmContext_ = ctx.join(QLatin1Char('\n'));
    emit disasmChanged();
    if (currentPage_ == QStringLiteral("disassembly"))
        updateInspector();
}

void AppController::disassembleSelectedExecutable()
{
    ImageDocument *doc = activeDocument();
    if (!doc) {
        showMessage(QStringLiteral("warning"), trApp("Open an image first."));
        return;
    }
    if (doc->selectedExecutableIndex_ < 0 || doc->selectedExecutableIndex_ >= static_cast<int>(doc->execRecords_.size())) {
        showMessage(QStringLiteral("warning"), trApp("Select an executable in the Executables workspace first."));
        return;
    }
    const ExecutableRecord &rec = doc->execRecords_[static_cast<size_t>(doc->selectedExecutableIndex_)];
    const ExecutableInfo &e = rec.info;
    QString label;
    const QString arch = execDisasmArch(e.archKey, label);
    if (arch.isEmpty()) {
        setCurrentPage(QStringLiteral("disassembly"));
        runDisassembly(QStringLiteral("auto"), QStringLiteral("0"), QStringLiteral("256"), QStringLiteral("0"));
        return;
    }
    const uint64_t payloadSize = rec.node ? rec.node->payloadSize() : e.size;
    uint64_t offset = e.entryPointOffset != kInvalidOffset && e.entryPointOffset < payloadSize ? e.entryPointOffset : 0;
    const uint64_t length = std::min<uint64_t>(384, payloadSize > offset ? payloadSize - offset : 256);
    // The base corresponds to the virtual address of the disassembled start (entry point when available).
    const uint64_t startBase = (e.hasImageBase ? e.imageBase : 0) + (e.entryPointOffset != kInvalidOffset ? e.entryPoint : 0);
    setCurrentPage(QStringLiteral("disassembly"));
    runDisassembly(arch, formatOffset(offset), QString::number(length), formatOffset(startBase));
}

void AppController::selectDisasmRow(int row)
{
    if (row < 0 || row >= disasmModel_->count())
        return;
    selectedDisasmRow_ = row;
    selectedDisasmInstruction_ = disasmModel_->recordAt(row);
    if (currentPage_ == QStringLiteral("disassembly"))
        updateInspector();
}

void AppController::showDisasmInstructionInHex()
{
    ImageDocument *doc = activeDocument();
    if (!doc || selectedDisasmInstruction_.isEmpty() || disasmDocId_ != doc->docId || lastDisasm_.instructions.empty()) {
        showMessage(QStringLiteral("info"), trApp("Select a disassembled instruction first."));
        return;
    }
    if (selectedDisasmRow_ < 0 || selectedDisasmRow_ >= static_cast<int>(lastDisasm_.instructions.size()))
        return;
    const Instruction &ins = lastDisasm_.instructions[static_cast<size_t>(selectedDisasmRow_)];
    const uint64_t streamOffset = disasmPayloadBase_ + lastDisasm_.sourceOffset + ins.offset;
    std::shared_ptr<const ByteSource> stream;
    bool derived = false;
    QString provenance;
    if (disasmNode_) {
        stream = disasmNode_->source;
        derived = disasmNode_->derived;
        provenance = derived ? disasmNode_->provenance : trApp("Original image bytes (physical offsets)");
        if (!derived) {
            stream = doc->fileSource_;
            provenance = trApp("Original image bytes (physical offsets)");
        }
    } else {
        stream = doc->fileSource_;
        provenance = trApp("Original image bytes (physical offsets)");
    }
    if (!stream || !stream->inRange(streamOffset, ins.bytes.size())) {
        showMessage(QStringLiteral("warning"), trApp("The instruction bytes cannot be mapped reliably to a hex byte stream."));
        return;
    }
    doc->setHexHighlight(streamOffset, static_cast<uint64_t>(ins.bytes.size()));
    hexSelStart_ = streamOffset;
    hexSelLength_ = std::max<uint64_t>(1, static_cast<uint64_t>(ins.bytes.size()));
    setHexSearchState({}, -1, QString());
    doc->setHexSource(stream, provenance, derived, 0);
    refreshHexInspection();
    emit hexInspectionChanged();
    setCurrentPage(QStringLiteral("hex"));
}

} // namespace fs
