#include "app/AppController.h"

#include "app/AppControllerSupport.h"
#include "app/HexView.h"
#include "app/VisualItems.h"
#include "extraction/Extraction.h"

#include <QClipboard>
#include <QDir>
#include <QGuiApplication>

#include <algorithm>
#include <functional>

namespace fs {

namespace {

QVariantMap baseInspectorMap()
{
    QVariantMap m;
    m.insert(QStringLiteral("title"), QString());
    m.insert(QStringLiteral("subtitle"), QString());
    m.insert(QStringLiteral("badge"), QString());
    m.insert(QStringLiteral("fields"), QVariantList());
    m.insert(QStringLiteral("actions"), QVariantList());
    m.insert(QStringLiteral("noteEditor"), false);
    m.insert(QStringLiteral("noteKey"), QString());
    m.insert(QStringLiteral("noteText"), QString());
    m.insert(QStringLiteral("noteHint"), QString());
    m.insert(QStringLiteral("scope"), QString());
    m.insert(QStringLiteral("sourceIndex"), -1);
    m.insert(QStringLiteral("graphGuid"), QString());
    return m;
}

QVariantMap actionMap(const QString &id, const QString &label, bool primary = false, bool enabled = true)
{
    return QVariantMap{{QStringLiteral("id"), id}, {QStringLiteral("label"), label}, {QStringLiteral("primary"), primary}, {QStringLiteral("enabled"), enabled}};
}

} // namespace

QVariantMap AppController::baseInspector(const QString &title, const QString &subtitle) const
{
    QVariantMap m = baseInspectorMap();
    m.insert(QStringLiteral("title"), title);
    m.insert(QStringLiteral("subtitle"), subtitle);
    return m;
}

QVariantMap AppController::makeNodeInspector(ImageDocument *doc, FirmwareNode *node, int nodeId)
{
    QVariantMap m = baseInspectorMap();
    if (!doc || !node)
        return m;
    const QVariantMap info = doc->treeModel_->nodeInfo(nodeId);
    inspectorScope_ = QStringLiteral("explorer");
    inspectorNodeId_ = nodeId;
    inspectorKey_ = info.value(QStringLiteral("stableKey")).toString();
    m.insert(QStringLiteral("kind"), QStringLiteral("node"));
    m.insert(QStringLiteral("scope"), QStringLiteral("explorer"));
    m.insert(QStringLiteral("title"), info.value(QStringLiteral("name")).toString());
    m.insert(QStringLiteral("subtitle"), info.value(QStringLiteral("type")).toString());
    m.insert(QStringLiteral("badge"), info.value(QStringLiteral("integrity")).toString());
    m.insert(QStringLiteral("sourceIndex"), nodeId);
    m.insert(QStringLiteral("fields"), fieldList({
                                           {trApp("Type"), info.value(QStringLiteral("type")).toString()},
                                           {trApp("GUID"), info.value(QStringLiteral("guid")).toString().isEmpty() ? trApp("Not applicable") : info.value(QStringLiteral("guid")).toString()},
                                           {trApp("Physical offset"), info.value(QStringLiteral("physicalOffset")).toString()},
                                           {trApp("Logical offset"), info.value(QStringLiteral("logicalOffset")).toString()},
                                           {trApp("Source stream"), info.value(QStringLiteral("derived")).toBool() ? trApp("Derived / decoded byte stream (not an original physical offset)") : trApp("Original image bytes (physical offsets)")},
                                           {trApp("Provenance"), info.value(QStringLiteral("provenance")).toString()},
                                           {trApp("Size"), trApp("%1 bytes (%2)").arg(info.value(QStringLiteral("sizeText")).toString(), QString::number(static_cast<qulonglong>(info.value(QStringLiteral("size")).toDouble())))},
                                           {trApp("Header / payload"), trApp("%1 / %2 bytes").arg(static_cast<qulonglong>(info.value(QStringLiteral("headerSize")).toDouble())).arg(static_cast<qulonglong>(info.value(QStringLiteral("payloadSize")).toDouble()))},
                                           {trApp("Integrity"), info.value(QStringLiteral("integrity")).toString()},
                                           {trApp("Supported"), info.value(QStringLiteral("supported")).toBool() ? trApp("yes") : trApp("no (raw bytes remain available)")},
                                           {trApp("Attributes"), info.value(QStringLiteral("attributes")).toString()},
                                           {trApp("Warnings"), info.value(QStringLiteral("warnings")).toStringList().join(QStringLiteral(" | "))},
                                           {trApp("Detail"), info.value(QStringLiteral("detail")).toString()},
                                           {trApp("Stable node key"), info.value(QStringLiteral("stableKey")).toString()},
                                       }));
    QVariantList actions;
    actions.append(actionMap(QStringLiteral("view_hex"), trApp("View in Hex"), true));
    actions.append(actionMap(QStringLiteral("extract_full"), trApp("Extract full node")));
    if (info.value(QStringLiteral("payloadSize")).toDouble() > 0)
        actions.append(actionMap(QStringLiteral("extract_payload"), trApp("Extract payload")));
    if (info.value(QStringLiteral("hasDecoded")).toBool())
        actions.append(actionMap(QStringLiteral("extract_decoded"), trApp("Extract decoded data")));
    const bool bookmarked = doc->treeModel_->bookmarkedKeys().contains(inspectorKey_);
    actions.append(actionMap(QStringLiteral("toggle_bookmark"), bookmarked ? trApp("Remove bookmark") : trApp("Bookmark node")));
    if (info.value(QStringLiteral("parentId")).toInt() >= 0)
        actions.append(actionMap(QStringLiteral("goto_parent"), trApp("Select parent")));
    actions.append(actionMap(QStringLiteral("ask"), trApp("Explain with Assistant")));
    m.insert(QStringLiteral("actions"), actions);
    ProjectStore *noteStore = storeForDocument(doc);
    const bool noteAllowed = noteStore != nullptr;
    m.insert(QStringLiteral("noteEditor"), noteAllowed);
    m.insert(QStringLiteral("noteKey"), inspectorKey_);
    m.insert(QStringLiteral("noteHint"), noteAllowed ? trApp("Project-local note for this node. Notes are stored in the project database, never in the firmware file.")
                                                     : trApp("Open a project and add this image to the project to persist bookmarks and notes."));
    if (noteAllowed) {
        QString noteText;
        QString err;
        const auto notes = noteStore->notes(doc->projectImageId, &err);
        for (auto it = notes.rbegin(); it != notes.rend(); ++it) {
            if (it->nodeKey == inspectorKey_) {
                noteText = it->text;
                break;
            }
        }
        m.insert(QStringLiteral("noteText"), noteText);
    }
    return m;
}

QVariantMap AppController::makeHexInspector() const
{
    QVariantMap m = baseInspectorMap();
    m.insert(QStringLiteral("kind"), QStringLiteral("hex"));
    m.insert(QStringLiteral("scope"), QStringLiteral("hex"));
    m.insert(QStringLiteral("title"), trApp("Byte inspector"));
    ImageDocument *doc = activeDocument();
    m.insert(QStringLiteral("subtitle"), doc ? (doc->hexDerived_ ? trApp("Derived stream - logical offsets") : trApp("Original image - physical offsets")) : QString());
    QVariantList fields;
    for (const QVariant &v : hexInspection_.value(QStringLiteral("fields")).toList()) {
        const QVariantMap fm = v.toMap();
        fields.append(QVariantMap{{QStringLiteral("name"), fm.value(QStringLiteral("name"))}, {QStringLiteral("value"), fm.value(QStringLiteral("value"))}});
    }
    m.insert(QStringLiteral("fields"), fields);
    QVariantList actions;
    actions.append(actionMap(QStringLiteral("copy_hex"), trApp("Copy hex")));
    actions.append(actionMap(QStringLiteral("copy_spaced"), trApp("Copy spaced hex")));
    actions.append(actionMap(QStringLiteral("copy_ascii"), trApp("Copy ASCII")));
    actions.append(actionMap(QStringLiteral("copy_c"), trApp("Copy C array")));
    actions.append(actionMap(QStringLiteral("save_search"), trApp("Save last hex search")));
    actions.append(actionMap(QStringLiteral("ask"), trApp("Explain selection with Assistant")));
    m.insert(QStringLiteral("actions"), actions);
    return m;
}

void AppController::updateInspector()
{
    ImageDocument *doc = activeDocument();
    QVariantMap m = baseInspectorMap();
    inspectorScope_.clear();
    inspectorNodeId_ = -1;

    if (currentPage_ == QStringLiteral("overview")) {
        m = baseInspector(trApp("Image overview"), trApp("Current image summary"));
        m.insert(QStringLiteral("kind"), QStringLiteral("overview"));
        m.insert(QStringLiteral("scope"), QStringLiteral("summary"));
        QVariantList fields;
        auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
        if (doc) {
            const QVariantMap s = doc->summary_;
            add(trApp("Name"), s.value(QStringLiteral("name")).toString());
            add(trApp("SHA-256"), doc->sha256_);
            add(trApp("Format"), s.value(QStringLiteral("format")).toString());
            add(trApp("Detection confidence"), s.value(QStringLiteral("confidence")).toString());
            add(trApp("Detection evidence"), s.value(QStringLiteral("evidence")).toString());
            add(trApp("Parser version"), s.value(QStringLiteral("parserVersion")).toString());
            add(trApp("Firmware volumes / files / sections"), QStringLiteral("%1 / %2 / %3").arg(static_cast<qint64>(s.value(QStringLiteral("firmwareVolumeCount")).toDouble())).arg(static_cast<qint64>(s.value(QStringLiteral("fileCount")).toDouble())).arg(static_cast<qint64>(s.value(QStringLiteral("sectionCount")).toDouble())));
            add(trApp("Decoded sections / bytes"), QStringLiteral("%1 / %2").arg(static_cast<qint64>(s.value(QStringLiteral("decodedSectionCount")).toDouble())).arg(s.value(QStringLiteral("decompressedText")).toString()));
            add(trApp("ACPI tables"), QString::number(s.value(QStringLiteral("acpiTableCount")).toInt()));
            add(trApp("Validated executables"), QString::number(s.value(QStringLiteral("executableCount")).toInt()));
            add(trApp("Findings (high / medium / low / info)"), QStringLiteral("%1 / %2 / %3 / %4").arg(s.value(QStringLiteral("findingsHigh")).toInt()).arg(s.value(QStringLiteral("findingsMedium")).toInt()).arg(s.value(QStringLiteral("findingsLow")).toInt()).arg(s.value(QStringLiteral("findingsInfo")).toInt()));
            add(trApp("Bookmark / note hint"), trApp("Select a node in the Firmware Explorer to bookmark it or attach a project note."));
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain firmware summary with Assistant"))});
        } else {
            add(trApp("Status"), trApp("No image is open."));
            add(trApp("Getting started"), trApp("Open a firmware or binary image, or drop a path into 'Open image'. Analysis is offline and read-only."));
        }
        m.insert(QStringLiteral("fields"), fields);
    } else if (currentPage_ == QStringLiteral("explorer")) {
        if (doc && doc->treeModel_->currentNodeId() >= 0) {
            const int nodeId = doc->treeModel_->currentNodeId();
            FirmwareNode *node = doc->treeModel_->node(nodeId);
            m = makeNodeInspector(doc, node, nodeId);
        } else {
            m = baseInspector(trApp("Firmware Explorer"), trApp("Select a node"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("Open an image to explore firmware volumes, files and sections.")}}));
        }
    } else if (currentPage_ == QStringLiteral("hex")) {
        m = makeHexInspector();
    } else if (currentPage_ == QStringLiteral("compare")) {
        m = baseInspector(trApp("Comparison detail"), trApp("Binary and structural differences"));
        if (!compareDetail_.isEmpty()) {
            m.insert(QStringLiteral("kind"), QStringLiteral("comparison"));
            m.insert(QStringLiteral("scope"), QStringLiteral("comparison"));
            m.insert(QStringLiteral("title"), compareDetail_.value(QStringLiteral("title")).toString());
            m.insert(QStringLiteral("subtitle"), compareDetail_.value(QStringLiteral("kindLabel")).toString());
            m.insert(QStringLiteral("badge"), compareDetail_.value(QStringLiteral("confidence")).toString());
            QVariantList fields;
            if (compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("raw")) {
                auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
                add(trApp("Mode"), trApp("Raw binary comparison"));
                add(trApp("Kind"), compareDetail_.value(QStringLiteral("kindLabel")).toString());
                add(trApp("Offset in A"), compareDetail_.value(QStringLiteral("offsetA")).toString());
                add(trApp("Offset in B"), compareDetail_.value(QStringLiteral("offsetB")).toString());
                add(trApp("Length in A"), QString::number(static_cast<qulonglong>(compareDetail_.value(QStringLiteral("lengthA")).toDouble())));
                add(trApp("Length in B"), QString::number(static_cast<qulonglong>(compareDetail_.value(QStringLiteral("lengthB")).toDouble())));
                add(trApp("Summary"), compareDetail_.value(QStringLiteral("summary")).toString());
            } else {
                for (const QVariant &v : compareDetail_.value(QStringLiteral("fields")).toList()) {
                    const QVariantMap fm = v.toMap();
                    fields.append(QVariantMap{{QStringLiteral("name"), fm.value(QStringLiteral("name"))}, {QStringLiteral("value"), fm.value(QStringLiteral("value"))}});
                }
            }
            m.insert(QStringLiteral("fields"), fields);
            QVariantList actions;
            if (compareDetail_.value(QStringLiteral("mode")).toString() == QStringLiteral("raw")) {
                actions.append(actionMap(QStringLiteral("compare_hex_A"), trApp("Show segment A in Hex"), true));
                actions.append(actionMap(QStringLiteral("compare_hex_B"), trApp("Show segment B in Hex")));
            } else {
                actions.append(actionMap(QStringLiteral("compare_tree_A"), trApp("Reveal A in Firmware Explorer"), true));
                actions.append(actionMap(QStringLiteral("compare_tree_B"), trApp("Reveal B in Firmware Explorer")));
                actions.append(actionMap(QStringLiteral("compare_hex_A"), trApp("Show A bytes in Hex")));
                actions.append(actionMap(QStringLiteral("compare_hex_B"), trApp("Show B bytes in Hex")));
            }
            actions.append(actionMap(QStringLiteral("ask"), trApp("Explain difference with Assistant")));
            m.insert(QStringLiteral("actions"), actions);
        } else {
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Raw comparison"), trApp("Select images A and B and run a raw comparison.")},
                                                          {trApp("Structural comparison"), trApp("Select images A and B and run a structural comparison.")},
                                                          {trApp("Limits"), trApp("Raw comparison resynchronizes within a bounded lookahead. Structural comparison covers parsed UEFI volumes, files and sections and labels duplicate-GUID pairings and moves conservatively.")}}));
        }
    } else if (currentPage_ == QStringLiteral("executables")) {
        if (doc && doc->selectedExecutableIndex_ >= 0 && !doc->executableDetail_.isEmpty()) {
            m = baseInspector(doc->executableDetail_.value(QStringLiteral("name")).toString(), trApp("Executable detail"));
            m.insert(QStringLiteral("kind"), QStringLiteral("executable"));
            m.insert(QStringLiteral("scope"), QStringLiteral("executable"));
            m.insert(QStringLiteral("badge"), doc->executableDetail_.value(QStringLiteral("format")).toString());
            m.insert(QStringLiteral("fields"), doc->executableDetail_.value(QStringLiteral("fields")).toList());
            m.insert(QStringLiteral("actions"), QVariantList{
                                                    actionMap(QStringLiteral("disasm_exec"), trApp("Open static disassembly"), true),
                                                    actionMap(QStringLiteral("ghidra_exec"), trApp("Analyze with Ghidra (headless)")),
                                                    actionMap(QStringLiteral("ask"), trApp("Explain executable with Assistant")),
                                                });
        } else {
            m = baseInspector(trApp("Executables"), trApp("Static executable inspection"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("No executable is selected. Validated PE32/PE32+, UEFI TE and ELF images are listed in the workspace.")},
                                                          {trApp("Limits"), trApp("Firmware executables are not assumed to behave like operating-system executables. Signatures and certificate trust chains are not verified.")}}));
        }
    } else if (currentPage_ == QStringLiteral("disassembly")) {
        m = baseInspector(trApp("Disassembly"), trApp("Capstone static linear disassembly"));
        if (!selectedDisasmInstruction_.isEmpty()) {
            m.insert(QStringLiteral("kind"), QStringLiteral("disassembly"));
            m.insert(QStringLiteral("scope"), QStringLiteral("disassembly"));
            m.insert(QStringLiteral("title"), selectedDisasmInstruction_.value(QStringLiteral("mnemonic")).toString() + QStringLiteral(" ") + selectedDisasmInstruction_.value(QStringLiteral("operands")).toString());
            m.insert(QStringLiteral("subtitle"), selectedDisasmInstruction_.value(QStringLiteral("address")).toString());
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Virtual address"), selectedDisasmInstruction_.value(QStringLiteral("address")).toString()},
                                                   {trApp("Bytes"), selectedDisasmInstruction_.value(QStringLiteral("bytes")).toString()},
                                                   {trApp("Mnemonic"), selectedDisasmInstruction_.value(QStringLiteral("mnemonic")).toString()},
                                                   {trApp("Operands"), selectedDisasmInstruction_.value(QStringLiteral("operands")).toString()},
                                                   {trApp("Offset in payload"), selectedDisasmInstruction_.value(QStringLiteral("offset")).toString()},
                                                   {trApp("Control flow"), selectedDisasmInstruction_.value(QStringLiteral("target")).toString().isEmpty() ? selectedDisasmInstruction_.value(QStringLiteral("annotation")).toString() : selectedDisasmInstruction_.value(QStringLiteral("target")).toString()},
                                                   {trApp("Note"), trApp("Linear static disassembly only. No decompilation, function-boundary inference or execution is performed.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{
                                                    actionMap(QStringLiteral("show_in_hex"), trApp("Show instruction bytes in Hex"), true),
                                                    actionMap(QStringLiteral("copy_bytes"), trApp("Copy instruction bytes")),
                                                    actionMap(QStringLiteral("ask"), trApp("Explain disassembly with Assistant")),
                                                });
        } else {
            QVariantList fields;
            auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
            if (!disasmSummary_.isEmpty()) {
                add(trApp("State"), disasmState_);
                add(trApp("Architecture"), disasmSummary_.value(QStringLiteral("arch")).toString());
                add(trApp("Context"), disasmSummary_.value(QStringLiteral("executable")).toString());
                add(trApp("Range"), trApp("offset %1, length %2, base %3").arg(disasmSummary_.value(QStringLiteral("rangeOffset")).toString(), QString::number(disasmSummary_.value(QStringLiteral("rangeLength")).toDouble()), disasmSummary_.value(QStringLiteral("baseAddress")).toString()));
                add(trApp("Instructions"), QString::number(disasmSummary_.value(QStringLiteral("instructionCount")).toInt()));
                add(trApp("Note"), disasmSummary_.value(QStringLiteral("note")).toString());
                if (disasmState_ == QStringLiteral("done"))
                    m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain disassembly with Assistant"))});
            } else {
                add(trApp("Status"), trApp("Run disassembly from an executable or enter an architecture, offset, length and base address."));
                add(trApp("Supported architectures"), trApp("x86-16, x86-32, x64, arm, thumb and arm64, subject to the linked Capstone build."));
            }
            m.insert(QStringLiteral("fields"), fields);
        }
    } else if (currentPage_ == QStringLiteral("acpi")) {
        if (doc && selectedAcpiIndex_ >= 0 && selectedAcpiIndex_ < static_cast<int>(doc->acpi_.tables.size())) {
            const AcpiTable &t = doc->acpi_.tables[static_cast<size_t>(selectedAcpiIndex_)];
            m = baseInspector(t.signature + QStringLiteral(" - ") + t.summary, formatOffset(t.offset));
            m.insert(QStringLiteral("kind"), QStringLiteral("acpi"));
            m.insert(QStringLiteral("scope"), QStringLiteral("acpi"));
            m.insert(QStringLiteral("badge"), t.checksumValid ? trApp("checksum valid") : trApp("checksum mismatch"));
            m.insert(QStringLiteral("sourceIndex"), selectedAcpiIndex_);
            QVariantList fields;
            fields.append(QVariantMap{{QStringLiteral("name"), trApp("Detected table")}, {QStringLiteral("value"), t.summary}});
            for (const AcpiField &f : t.fields)
                fields.append(QVariantMap{{QStringLiteral("name"), f.name}, {QStringLiteral("value"), f.value}});
            if (!t.warnings.isEmpty())
                fields.append(QVariantMap{{QStringLiteral("name"), trApp("Warnings")}, {QStringLiteral("value"), t.warnings.join(QStringLiteral(" | "))}});
            fields.append(QVariantMap{{QStringLiteral("name"), trApp("Note")}, {QStringLiteral("value"), trApp("Fields are decoded from actual table bytes. AML payloads are not executed and physical table addresses are not dereferenced.")}});
            m.insert(QStringLiteral("fields"), fields);
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain ACPI table with Assistant"))});
        } else {
            m = baseInspector(trApp("ACPI Explorer"), trApp("Detected and validated tables"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), doc ? trApp("Select a detected ACPI table to inspect its fields.") : trApp("No image is open.")},
                                                          {trApp("Detection policy"), trApp("Embedded tables are reported only when a recognized signature, in-bounds length and valid checksum are present. AML is never executed.")}}));
        }
    } else if (currentPage_ == QStringLiteral("graph")) {
        if (doc && !selectedGraphGuid_.isEmpty()) {
            m = baseInspector(selectedGraphGuid_, trApp("Module relationship node"));
            m.insert(QStringLiteral("kind"), QStringLiteral("graph"));
            m.insert(QStringLiteral("scope"), QStringLiteral("graph"));
            m.insert(QStringLiteral("graphGuid"), selectedGraphGuid_);
            QStringList incoming, outgoing;
            bool unresolved = false, cycle = false;
            int fileCount = 0;
            QString name;
            for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("nodes")).toList()) {
                const QVariantMap nm = v.toMap();
                if (nm.value(QStringLiteral("id")).toString() == selectedGraphGuid_) {
                    unresolved = nm.value(QStringLiteral("unresolved")).toBool();
                    cycle = nm.value(QStringLiteral("cycle")).toBool();
                    fileCount = nm.value(QStringLiteral("fileCount")).toInt();
                    name = nm.value(QStringLiteral("name")).toString();
                    break;
                }
            }
            for (const QVariant &v : doc->dependencyGraph_.value(QStringLiteral("edges")).toList()) {
                const QVariantMap em = v.toMap();
                if (em.value(QStringLiteral("from")).toString() == selectedGraphGuid_)
                    outgoing << em.value(QStringLiteral("to")).toString();
                if (em.value(QStringLiteral("to")).toString() == selectedGraphGuid_)
                    incoming << em.value(QStringLiteral("from")).toString();
            }
            m.insert(QStringLiteral("title"), name.isEmpty() ? selectedGraphGuid_ : name);
            m.insert(QStringLiteral("subtitle"), trApp("Dependency expression GUID reference"));
            m.insert(QStringLiteral("badge"), unresolved ? trApp("unresolved") : cycle ? trApp("cycle")
                                                                                       : trApp("resolved"));
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("GUID"), selectedGraphGuid_},
                                                   {trApp("Matching firmware files"), unresolved ? trApp("None - unresolved reference") : QString::number(fileCount)},
                                                   {trApp("Cycle membership"), cycle ? trApp("Part of a referenced-GUID cycle") : trApp("No cycle detected")},
                                                   {trApp("References (outgoing)"), outgoing.isEmpty() ? trApp("None") : outgoing.join(QLatin1Char('\n'))},
                                                   {trApp("Referenced by (incoming)"), incoming.isEmpty() ? trApp("None") : incoming.join(QLatin1Char('\n'))},
                                                   {trApp("Evidence"), trApp("Edges come from parsed PUSH/BEFORE/AFTER GUIDs in statically decoded DXE/MM dependency expressions. File order does not establish execution order.")},
                                               }));
            QVariantList actions;
            if (doc->treeModel_->nodeIdForGuid(selectedGraphGuid_) >= 0)
                actions.append(actionMap(QStringLiteral("goto_node"), trApp("Locate file in Firmware Explorer"), true));
            actions.append(actionMap(QStringLiteral("ask"), trApp("Explain dependency with Assistant")));
            m.insert(QStringLiteral("actions"), actions);
        } else {
            m = baseInspector(trApp("Dependency Graph"), trApp("Static GUID relationship view"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("Select a node in the graph or run analysis after opening an image with DXE/MM dependency expressions.")},
                                                          {trApp("Evidence policy"), trApp("Only GUIDs parsed from valid dependency expressions are shown. Confirmed edges reference file GUIDs present in the image; unresolved references are marked explicitly.")}}));
        }
    } else if (currentPage_ == QStringLiteral("ghidra")) {
        if (doc && doc->selectedGhidraFunction_ >= 0 && !doc->ghidraFunctionDetail_.isEmpty()) {
            const QVariantMap d = doc->ghidraFunctionDetail_;
            m = baseInspector(d.value(QStringLiteral("name")).toString(), trApp("Ghidra function (structured import)"));
            m.insert(QStringLiteral("kind"), QStringLiteral("ghidra"));
            m.insert(QStringLiteral("scope"), QStringLiteral("ghidra"));
            m.insert(QStringLiteral("badge"), d.value(QStringLiteral("decompilationAvailable")).toBool() ? trApp("decompiled") : trApp("no pseudocode"));
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Function"), d.value(QStringLiteral("name")).toString()},
                                                   {trApp("Ghidra entry address"), d.value(QStringLiteral("entry")).toString()},
                                                   {trApp("RVA (derived)"), d.value(QStringLiteral("rva")).toString()},
                                                   {trApp("File offset (mapped)"), d.value(QStringLiteral("fileOffset")).toString()},
                                                   {trApp("Signature"), d.value(QStringLiteral("signature")).toString()},
                                                   {trApp("Parameters"), d.value(QStringLiteral("parameters")).toString()},
                                                   {trApp("Body size"), trApp("%1 bytes").arg(static_cast<qulonglong>(d.value(QStringLiteral("bodySize")).toDouble()))},
                                                   {trApp("Instructions / basic blocks"), QStringLiteral("%1 / %2").arg(d.value(QStringLiteral("instructionCount")).toInt()).arg(d.value(QStringLiteral("blockCount")).toInt())},
                                                   {trApp("Constants"), d.value(QStringLiteral("constants")).toString()},
                                                   {trApp("Callers"), d.value(QStringLiteral("callers")).toString()},
                                                   {trApp("Callees"), d.value(QStringLiteral("callees")).toString()},
                                                   {trApp("Note"), trApp("Ghidra function names, boundaries and decompiled pseudocode are tool results and may be heuristic. File offsets are shown only when the validated executable section table maps the virtual address reliably.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{
                                                    actionMap(QStringLiteral("ask"), trApp("Explain function with Assistant"), true),
                                                    actionMap(QStringLiteral("copy_pseudocode"), trApp("Copy decompiled pseudocode")),
                                                    actionMap(QStringLiteral("launch_ghidra"), trApp("Open isolated project in Ghidra GUI")),
                                                });
        } else {
            m = baseInspector(trApp("Ghidra integration"), trApp("Optional headless analysis"));
            QVariantList fields;
            auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
            if (doc && !doc->ghidraInfo_.isEmpty()) {
                add(trApp("State"), doc->ghidraState_);
                add(trApp("Executable"), doc->ghidraInfo_.value(QStringLiteral("executable")).toString());
                add(trApp("Ghidra version"), doc->ghidraInfo_.value(QStringLiteral("ghidraVersion")).toString());
                add(trApp("Export format"), doc->ghidraInfo_.value(QStringLiteral("executableFormat")).toString() + QStringLiteral(" / ") + doc->ghidraInfo_.value(QStringLiteral("language")).toString());
                add(trApp("Program entry point"), doc->ghidraInfo_.value(QStringLiteral("programEntryPoint")).toString());
                add(trApp("Sections exported"), QString::number(doc->ghidraInfo_.value(QStringLiteral("sectionCount")).toInt()));
                add(trApp("Source hash provenance"), doc->ghidraInfo_.value(QStringLiteral("sourceHashVerified")).toBool()
                                                         ? trApp("Export SHA-256 matches selected payload")
                                                         : trApp("Not embedded in export; payload identity from adapter context"));
                add(trApp("Analysis cache"), doc->ghidraInfo_.value(QStringLiteral("cacheHit")).toBool()
                                                 ? trApp("Validated cache hit (artifact hash, Ghidra version and analysis parameters matched)")
                                                 : trApp("Fresh headless run"));
                add(trApp("Project"), doc->ghidraInfo_.value(QStringLiteral("projectDir")).toString());
                add(trApp("Export JSON"), doc->ghidraInfo_.value(QStringLiteral("exportJsonPath")).toString());
                add(trApp("Log"), doc->ghidraInfo_.value(QStringLiteral("logPath")).toString());
            } else {
                add(trApp("Status"), trApp("Select an executable and run headless analysis after configuring a Ghidra installation in Settings."));
                add(trApp("Workflow"), trApp("FirmwareScope extracts only the explicitly selected executable into an isolated application-owned directory, invokes the trusted packaged export script with an argument array, and imports structured results. Ghidra is never installed automatically."));
            }
            m.insert(QStringLiteral("fields"), fields);
        }
    } else if (currentPage_ == QStringLiteral("strings")) {
        if (doc && selectedStringIndex_ >= 0 && selectedStringIndex_ < doc->stringsModel_->count()) {
            const QVariantMap r = doc->stringsModel_->recordAt(selectedStringIndex_);
            m = baseInspector(trApp("Extracted string"), r.value(QStringLiteral("encoding")).toString() + QStringLiteral(" @ ") + r.value(QStringLiteral("offset")).toString());
            m.insert(QStringLiteral("kind"), QStringLiteral("string"));
            m.insert(QStringLiteral("scope"), QStringLiteral("string"));
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Offset"), r.value(QStringLiteral("offset")).toString()},
                                                   {trApp("Encoding (heuristic)"), r.value(QStringLiteral("encoding")).toString()},
                                                   {trApp("Byte length"), QString::number(r.value(QStringLiteral("length")).toInt())},
                                                   {trApp("Text"), r.value(QStringLiteral("text")).toString()},
                                                   {trApp("Note"), trApp("Strings are untrusted data extracted from the image. Encoding classification is heuristic and text is never executed.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("copy_text"), trApp("Copy string")), actionMap(QStringLiteral("ask"), trApp("Explain string with Assistant"))});
        } else {
            m = baseInspector(trApp("Strings"), trApp("Extracted text candidates"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), trApp("Run string extraction and select a row to inspect it.")}}));
        }
    } else if (currentPage_ == QStringLiteral("security")) {
        if (doc && selectedFindingIndex_ >= 0 && selectedFindingIndex_ < static_cast<int>(doc->findings_.size())) {
            const Finding &f = doc->findings_[static_cast<size_t>(selectedFindingIndex_)];
            m = baseInspector(f.title, f.id + QStringLiteral(" - ") + f.category);
            m.insert(QStringLiteral("kind"), QStringLiteral("finding"));
            m.insert(QStringLiteral("scope"), QStringLiteral("finding"));
            m.insert(QStringLiteral("badge"), f.severity);
            m.insert(QStringLiteral("sourceIndex"), selectedFindingIndex_);
            m.insert(QStringLiteral("fields"), fieldList({
                                                   {trApp("Finding ID"), f.id},
                                                   {trApp("Severity"), f.severity},
                                                   {trApp("Confidence"), f.confidence},
                                                   {trApp("Category"), f.category},
                                                   {trApp("Description"), f.description},
                                                   {trApp("Evidence"), f.evidence},
                                                   {trApp("Source region"), f.source},
                                                   {trApp("Offset / length"), QStringLiteral("%1 / %2 bytes").arg(formatOffset(f.offset)).arg(f.length)},
                                                   {trApp("Specification reference"), f.specRef.isEmpty() ? trApp("Not applicable") : f.specRef},
                                                   {trApp("Recommended investigation"), f.recommendation},
                                                   {trApp("Scope note"), trApp("Findings are evidence-based offline observations, not exploit reports or security certifications. Signature verification is not performed.")},
                                               }));
            m.insert(QStringLiteral("actions"), QVariantList{actionMap(QStringLiteral("ask"), trApp("Explain finding with Assistant"))});
        } else {
            m = baseInspector(trApp("Security Review"), trApp("Evidence-based integrity and security observations"));
            m.insert(QStringLiteral("fields"), fieldList({{trApp("Status"), doc ? trApp("Select a finding to inspect its evidence and guidance.") : trApp("Open an image to run the review.")},
                                                          {trApp("Interpretation"), trApp("Confirmed structural integrity errors, parser limitations, heuristic observations and signature-status notes are kept distinct. High entropy alone is never reported as encryption or malicious behavior.")}}));
        }
    } else if (currentPage_ == QStringLiteral("assistant")) {
        m = baseInspector(trApp("Local AI Assistant"), trApp("Privacy-first, loopback-only explanation"));
        m.insert(QStringLiteral("kind"), QStringLiteral("assistant"));
        m.insert(QStringLiteral("scope"), QStringLiteral("summary"));
        QVariantList fields;
        auto add = [&](const QString &k, const QString &v) { fields.append(QVariantMap{{QStringLiteral("name"), k}, {QStringLiteral("value"), v}}); };
        add(trApp("Provider / model"), aiProvider_ + QStringLiteral(" / ") + (aiModelName_.isEmpty() ? trApp("(no model selected)") : aiModelName_));
        add(trApp("Endpoint (loopback only)"), aiEndpoint_);
        add(trApp("Prepared context"), assistantContextInfo_.value(QStringLiteral("title")).toString().isEmpty() ? trApp("No context prepared yet. Use a contextual Ask button or choose a context in the Assistant workspace.") : assistantContextInfo_.value(QStringLiteral("title")).toString());
        if (hasPendingBundle_) {
            add(trApp("Evidence IDs / estimated tokens"), QStringLiteral("%1 / %2").arg(pendingBundle_.evidenceIds.size()).arg(pendingBundle_.estimatedTokens));
            add(trApp("Context budget"), trApp("%1 tokens%2").arg(aiContextBudget_).arg(pendingBundle_.truncated ? trApp(" (truncated to fit)") : QString()));
            add(trApp("Provenance"), trApp("Only the bounded evidence bundle is sent to the configured loopback inference endpoint. No firmware image is uploaded and no remote endpoint is accepted."));
        }
        if (!aiLastError_.isEmpty())
            add(trApp("Last error"), aiLastError_);
        m.insert(QStringLiteral("fields"), fields);
    } else if (currentPage_ == QStringLiteral("reports")) {
        m = baseInspector(trApp("Reports"), trApp("Structured, reproducible exports"));
        m.insert(QStringLiteral("fields"), fieldList({
                                               {trApp("Formats"), trApp("JSON, CSV, self-contained HTML, plain text and PDF through native Qt/FirmwareScope rendering.")},
                                               {trApp("Contents"), trApp("Exports recompute the analysis from the read-only source in the background and include image SHA-256, parser version, findings, parameters and explicit limitations.")},
                                               {trApp("Overwrite policy"), trApp("The native save dialog asks before an existing report is replaced. Extraction operations never overwrite existing files.")},
                                               {trApp("PDF limitation"), trApp("PDF reports use built-in Helvetica/Courier fonts with Latin-1 text; non-Latin glyphs are transliterated or replaced.")},
                                           }));
    } else if (currentPage_ == QStringLiteral("settings")) {
        m = baseInspector(trApp("Settings"), trApp("Application, analysis and integration preferences"));
        m.insert(QStringLiteral("fields"), fieldList({
                                               {trApp("Persistence"), trApp("Preferences are stored locally with QSettings. FirmwareScope never contacts remote services.")},
                                               {trApp("Languages"), trApp("English and Romanian. Changing the language reloads the QML presentation and keeps the open documents.")},
                                               {trApp("Ghidra"), trApp("Optional. Configure an existing installation directory; FirmwareScope validates analyzeHeadless and Java and never downloads or installs Ghidra or Java.")},
                                               {trApp("AI Assistant"), trApp("Optional and disabled until a local model is selected. Only loopback endpoints are accepted.")},
                                           }));
    }

    inspector_ = m;
    emit inspectorChanged();
}

QVariantMap AppController::buildEffectiveInspector() const
{
    return inspector_;
}

void AppController::selectExecutableRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc)
        return;
    doc->selectExecutable(row);
    updateInspector();
}

void AppController::selectFindingRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= static_cast<int>(doc->findings_.size()))
        return;
    selectedFindingIndex_ = row;
    updateInspector();
}

void AppController::selectStringRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= doc->stringsModel_->count())
        return;
    selectedStringIndex_ = row;
    updateInspector();
}

void AppController::selectSignatureRow(int row)
{
    ImageDocument *doc = activeDocument();
    if (!doc || row < 0 || row >= doc->signaturesModel_->count())
        return;
    selectedSignatureIndex_ = row;
    updateInspector();
}

void AppController::copyText(const QString &text)
{
    if (QClipboard *clipboard = QGuiApplication::clipboard())
        clipboard->setText(text);
}

void AppController::saveInspectorNote(const QString &text)
{
    ImageDocument *doc = activeDocument();
    const QString trimmed = text.trimmed();
    if (!doc || inspectorKey_.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("Select a firmware tree node before saving a note."));
        return;
    }
    ProjectStore *docStore = storeForDocument(doc);
    if (!docStore) {
        showMessage(QStringLiteral("warning"), trApp("Open a project and add this image to the project before saving notes."));
        return;
    }
    if (trimmed.isEmpty()) {
        showMessage(QStringLiteral("warning"), trApp("A note cannot be empty."));
        return;
    }
    if (trimmed.size() > 4000) {
        showMessage(QStringLiteral("warning"), trApp("Note is too long for the inspector editor (maximum 4000 characters)."));
        return;
    }
    QString err;
    if (!docStore->addNote(doc->projectImageId, inspectorKey_, trimmed, &err)) {
        showMessage(QStringLiteral("error"), err);
        return;
    }
    refreshDocMarks(doc);
    refreshProjectModels();
    updateInspector();
    showMessage(QStringLiteral("info"), trApp("Saved project-local note for the selected node."));
}

void AppController::gotoNodeFromInspector()
{
    ImageDocument *doc = activeDocument();
    if (!doc || inspectorKey_.isEmpty())
        return;
    const int id = doc->treeModel_->nodeIdForStableKey(inspectorKey_);
    if (id >= 0) {
        doc->treeModel_->selectStableKey(inspectorKey_);
        setCurrentPage(QStringLiteral("explorer"));
        selectTreeNode(id);
    } else {
        showMessage(QStringLiteral("warning"), trApp("The bookmarked or referenced node is not present in the active image."));
    }
}

void AppController::inspectorAction(const QString &actionId)
{
    ImageDocument *doc = activeDocument();
    if (actionId == QStringLiteral("compare_tree_A")) {
        navigateComparisonToTree(QStringLiteral("A"));
        return;
    }
    if (actionId == QStringLiteral("compare_tree_B")) {
        navigateComparisonToTree(QStringLiteral("B"));
        return;
    }
    if (actionId == QStringLiteral("compare_hex_A")) {
        navigateComparisonToHex(QStringLiteral("A"));
        return;
    }
    if (actionId == QStringLiteral("compare_hex_B")) {
        navigateComparisonToHex(QStringLiteral("B"));
        return;
    }
    if (actionId == QStringLiteral("ask")) {
        askAssistant(QStringLiteral("inspector"));
        return;
    }
    if (actionId == QStringLiteral("view_hex")) {
        if (!doc)
            return;
        const int nodeId = doc->treeModel_->currentNodeId();
        attachHexSourceFromNode(doc, nodeId, true);
        setCurrentPage(QStringLiteral("hex"));
        return;
    }
    if (actionId == QStringLiteral("extract_full") || actionId == QStringLiteral("extract_payload") || actionId == QStringLiteral("extract_decoded")) {
        if (!doc)
            return;
        FirmwareNode *node = doc->treeModel_->node(inspectorNodeId_);
        if (!node)
            return;
        std::shared_ptr<const ByteSource> src;
        uint64_t offset = 0, length = 0;
        QString suggested;
        QString kindLabel;
        if (actionId == QStringLiteral("extract_full")) {
            src = node->source;
            offset = node->sourceOffset;
            length = node->size;
            suggested = suggestedFileName(*node);
            kindLabel = trApp("full node");
        } else if (actionId == QStringLiteral("extract_payload")) {
            src = node->source;
            offset = node->payloadOffset();
            length = node->payloadSize();
            suggested = suggestedFileName(*node, QStringLiteral(".payload"));
            kindLabel = trApp("payload");
        } else {
            src = node->decodedSource;
            offset = 0;
            length = node->decodedSource ? node->decodedSource->size() : 0;
            suggested = suggestedFileName(*node, QStringLiteral(".decoded"));
            kindLabel = trApp("decoded payload");
        }
        if (!src) {
            showMessage(QStringLiteral("warning"), trApp("This node has no extracted byte stream for that operation."));
            return;
        }
        const QString dir = chooseDirectory(trApp("Select existing extraction destination directory"), QDir::homePath());
        if (dir.isEmpty())
            return;
        const QString docTag = QStringLiteral("extract:%1").arg(doc->docId);
        startJob(trApp("Extract %1").arg(kindLabel), docTag, [src, offset, length, dir, suggested](const CancellationToken &token, const std::function<void(int, const QString &)> &report) {
                     report(20, trApp("Writing extracted bytes..."));
                     const ExtractionResult r = extractBytes(*src, offset, length, dir, suggested, ExtractionOptions{}, token);
                     if (!r.ok)
                         throw std::runtime_error(r.error.toStdString()); }, [this, kindLabel]() { showMessage(QStringLiteral("info"), trApp("Extracted %1 to the selected destination directory.").arg(kindLabel)); }, [this](const QString &error) {
                     if (error == QStringLiteral("__fs_cancelled__"))
                         showMessage(QStringLiteral("warning"), trApp("Extraction cancelled."));
                     else
                         showMessage(QStringLiteral("error"), trApp("Extraction failed: %1").arg(error)); });
        return;
    }
    if (actionId == QStringLiteral("toggle_bookmark")) {
        if (!doc || inspectorKey_.isEmpty())
            return;
        const bool exists = doc->treeModel_->bookmarkedKeys().contains(inspectorKey_);
        QSet<QString> marks = doc->treeModel_->bookmarkedKeys();
        if (exists) {
            marks.remove(inspectorKey_);
            if (ProjectStore *docStore = storeForDocument(doc)) {
                QString err;
                for (const ProjectBookmark &b : docStore->bookmarks(doc->projectImageId, &err)) {
                    if (b.nodeKey == inspectorKey_) {
                        docStore->removeBookmark(b.id, &err);
                        break;
                    }
                }
            }
        } else {
            marks.insert(inspectorKey_);
            if (ProjectStore *docStore = storeForDocument(doc)) {
                QString err;
                if (!docStore->addBookmark(doc->projectImageId, inspectorKey_, doc->treeModel_->nodeInfo(doc->treeModel_->currentNodeId()).value(QStringLiteral("name")).toString(), &err))
                    showMessage(QStringLiteral("warning"), trApp("Bookmark kept in memory only: %1").arg(err));
            }
        }
        doc->treeModel_->setMarks(marks, doc->treeModel_->notedKeys());
        refreshProjectModels();
        recordTimeline(QStringLiteral("annotation"), exists ? trApp("Removed bookmark") : trApp("Bookmarked node"),
                       doc->treeModel_->nodeInfo(doc->treeModel_->currentNodeId()).value(QStringLiteral("name")).toString());
        updateInspector();
        return;
    }
    if (actionId == QStringLiteral("goto_parent")) {
        if (!doc)
            return;
        const QVariantMap info = doc->treeModel_->nodeInfo(inspectorNodeId_);
        const int parentId = info.value(QStringLiteral("parentId")).toInt();
        if (parentId >= 0) {
            doc->treeModel_->revealNode(parentId);
            selectTreeNode(parentId);
        }
        return;
    }
    if (actionId == QStringLiteral("copy_hex") || actionId == QStringLiteral("copy_spaced") || actionId == QStringLiteral("copy_ascii") || actionId == QStringLiteral("copy_c")) {
        if (!doc || !doc->hexSource_ || hexSelLength_ == 0)
            return;
        const uint64_t take = std::min<uint64_t>(hexSelLength_, 16ULL * 1024 * 1024);
        const Bytes data = doc->hexSource_->read(hexSelStart_, take);
        if (actionId == QStringLiteral("copy_hex")) {
            copyText(bytesToHex(data, false, false));
        } else if (actionId == QStringLiteral("copy_spaced")) {
            copyText(bytesToHex(data, true, true));
        } else if (actionId == QStringLiteral("copy_ascii")) {
            QString a;
            for (uint8_t b : data)
                a.append((b >= 0x20 && b <= 0x7E) ? QChar(b) : QChar('.'));
            copyText(a);
        } else {
            QStringList parts;
            for (uint8_t b : data)
                parts << QStringLiteral("0x%1").arg(b, 2, 16, QLatin1Char('0'));
            copyText(QStringLiteral("{ ") + parts.join(QStringLiteral(", ")) + QStringLiteral(" }"));
        }
        return;
    }
    if (actionId == QStringLiteral("save_search")) {
        saveHexSearch();
        return;
    }
    if (actionId == QStringLiteral("goto_node")) {
        if (!doc || inspectorScope_ != QStringLiteral("graph") || selectedGraphGuid_.isEmpty())
            return;
        const int id = doc->treeModel_->nodeIdForGuid(selectedGraphGuid_);
        if (id >= 0) {
            doc->treeModel_->revealNode(id);
            setCurrentPage(QStringLiteral("explorer"));
            selectTreeNode(id);
        }
        return;
    }
    if (actionId == QStringLiteral("show_in_hex")) {
        showDisasmInstructionInHex();
        return;
    }
    if (actionId == QStringLiteral("copy_bytes")) {
        if (!selectedDisasmInstruction_.isEmpty())
            copyText(selectedDisasmInstruction_.value(QStringLiteral("bytes")).toString());
        return;
    }
    if (actionId == QStringLiteral("disasm_exec")) {
        disassembleSelectedExecutable();
        return;
    }
    if (actionId == QStringLiteral("ghidra_exec")) {
        runGhidraOnSelectedExecutable();
        return;
    }
    if (actionId == QStringLiteral("copy_pseudocode")) {
        copyGhidraPseudocode();
        return;
    }
    if (actionId == QStringLiteral("launch_ghidra")) {
        launchGhidraGui();
        return;
    }
    if (actionId == QStringLiteral("copy_text")) {
        if (inspectorScope_ == QStringLiteral("string") && doc && selectedStringIndex_ >= 0)
            copyText(doc->stringsModel_->recordAt(selectedStringIndex_).value(QStringLiteral("text")).toString());
        return;
    }
    if (actionId == QStringLiteral("goto_from_inspector")) {
        gotoNodeFromInspector();
        return;
    }
}

} // namespace fs
