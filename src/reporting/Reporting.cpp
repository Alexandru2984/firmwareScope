#include "reporting/Reporting.h"

#include "formats/EmbeddedResearch.h"

#include "core/Guid.h"
#include "comparison/SemanticCompare.h"
#include "comparison/UpdateSummary.h"
#include "core/Version.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QUuid>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Reporting", text);
}

QString hexStr(uint64_t value)
{
    return QStringLiteral("0x%1").arg(value, 0, 16);
}

QJsonObject imageIdentity(const ReportInput &input)
{
    QJsonObject o;
    o.insert(QStringLiteral("label"), input.imageLabel);
    o.insert(QStringLiteral("path"), input.imagePath);
    o.insert(QStringLiteral("sha256"), input.sha256);
    return o;
}

QJsonObject detectionToJson(const FormatDetection &d)
{
    QJsonObject o;
    o.insert(QStringLiteral("id"), d.id);
    o.insert(QStringLiteral("kind"), int(d.kind));
    o.insert(QStringLiteral("description"), d.description);
    o.insert(QStringLiteral("confidence"), QString::fromLatin1(confidenceKey(d.confidence)));
    o.insert(QStringLiteral("evidence"), d.evidence);
    if (d.embeddedFvOffset != kInvalidOffset) {
        o.insert(QStringLiteral("embeddedFvOffset"), hexStr(d.embeddedFvOffset));
        o.insert(QStringLiteral("embeddedFvLength"), double(d.embeddedFvLength));
    }
    return o;
}

QJsonArray warningsToJson(const QStringList &warnings)
{
    QJsonArray a;
    for (const QString &w : warnings)
        a.append(w);
    return a;
}

QJsonObject nodeToJson(const FirmwareNode *node, int depth)
{
    QJsonObject o;
    o.insert(QStringLiteral("depth"), depth);
    o.insert(QStringLiteral("typeKey"), QString::fromLatin1(nodeTypeKey(node->type)));
    o.insert(QStringLiteral("type"), nodeTypeLabel(node->type));
    o.insert(QStringLiteral("name"), node->name);
    if (node->guid)
        o.insert(QStringLiteral("guid"), QString::fromStdString(node->guid->toString()));
    o.insert(QStringLiteral("physicalOffset"), hexStr(node->physicalOffset));
    o.insert(QStringLiteral("logicalOffset"), hexStr(node->logicalOffset));
    o.insert(QStringLiteral("sourceOffset"), hexStr(node->sourceOffset));
    o.insert(QStringLiteral("size"), double(node->size));
    o.insert(QStringLiteral("headerSize"), double(node->headerSize));
    o.insert(QStringLiteral("derived"), node->derived);
    o.insert(QStringLiteral("sourceKind"), node->derived ? QStringLiteral("derived") : QStringLiteral("original"));
    o.insert(QStringLiteral("provenance"), node->provenance);
    o.insert(QStringLiteral("integrity"), node->integrity);
    o.insert(QStringLiteral("supported"), node->supported);
    o.insert(QStringLiteral("attributes"), hexStr(node->attributes));
    o.insert(QStringLiteral("attributesText"), node->attributesText);
    o.insert(QStringLiteral("detail"), node->detail);
    if (!node->warnings.isEmpty())
        o.insert(QStringLiteral("warnings"), warningsToJson(node->warnings));
    return o;
}

QJsonObject buildJson(const ReportInput &input, const ReportOptions &options)
{
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.report.v1"));
    QJsonObject app;
    app.insert(QStringLiteral("name"), QString::fromLatin1(kAppName));
    app.insert(QStringLiteral("version"), QString::fromLatin1(kAppVersion));
    app.insert(QStringLiteral("parserVersion"), QString::fromLatin1(kParserVersion));
    app.insert(QStringLiteral("generatedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    app.insert(QStringLiteral("reportLanguage"), QLocale().name());
    root.insert(QStringLiteral("application"), app);
    root.insert(QStringLiteral("image"), imageIdentity(input));

    QJsonObject imageObj = imageIdentity(input);
    if (input.image) {
        imageObj.insert(QStringLiteral("size"), double(input.image->imageSize));
        imageObj.insert(QStringLiteral("parserVersion"), input.image->parserVersion);
        imageObj.insert(QStringLiteral("detection"), detectionToJson(input.image->detection));
        imageObj.insert(QStringLiteral("warnings"), warningsToJson(input.image->warnings));
        QJsonObject stats;
        stats.insert(QStringLiteral("nodeCount"), double(input.image->stats.nodeCount));
        stats.insert(QStringLiteral("firmwareVolumeCount"), double(input.image->stats.firmwareVolumeCount));
        stats.insert(QStringLiteral("fileCount"), double(input.image->stats.fileCount));
        stats.insert(QStringLiteral("sectionCount"), double(input.image->stats.sectionCount));
        stats.insert(QStringLiteral("compressedSectionCount"), double(input.image->stats.compressedSectionCount));
        stats.insert(QStringLiteral("decodedSectionCount"), double(input.image->stats.decodedSectionCount));
        stats.insert(QStringLiteral("unsupportedSectionCount"), double(input.image->stats.unsupportedSectionCount));
        stats.insert(QStringLiteral("executableSectionCount"), double(input.image->stats.executableSectionCount));
        stats.insert(QStringLiteral("decompressedBytes"), double(input.image->stats.decompressedBytes));
        stats.insert(QStringLiteral("freeSpaceBytes"), double(input.image->stats.freeSpaceBytes));
        stats.insert(QStringLiteral("maxDepthReached"), input.image->stats.maxDepthReached);
        stats.insert(QStringLiteral("nodeLimitReached"), input.image->stats.nodeLimitReached);
        imageObj.insert(QStringLiteral("statistics"), stats);

        QJsonArray nodes;
        std::vector<std::pair<const FirmwareNode *, int>> stack;
        stack.push_back({input.image->root.get(), 0});
        bool nodesTruncated = false;
        while (!stack.empty()) {
            auto [node, depth] = stack.back();
            stack.pop_back();
            if (!node)
                continue;
            if (nodes.size() >= static_cast<int>(options.maxNodes)) {
                nodesTruncated = true;
                break;
            }
            nodes.append(nodeToJson(node, depth));
            for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
                stack.push_back({it->get(), depth + 1});
        }
        QJsonObject structure;
        structure.insert(QStringLiteral("nodes"), nodes);
        structure.insert(QStringLiteral("truncated"), nodesTruncated);
        structure.insert(QStringLiteral("nodeLimit"), double(options.maxNodes));
        imageObj.insert(QStringLiteral("structure"), structure);
    }
    root.insert(QStringLiteral("imageData"), imageObj);

    // ACPI
    if (input.acpi) {
        QJsonObject a;
        a.insert(QStringLiteral("rsdpPresent"), input.acpi->rsdpPresent);
        a.insert(QStringLiteral("rsdpChecksumValid"), input.acpi->rsdpChecksumValid);
        a.insert(QStringLiteral("scannedBytes"), double(input.acpi->scannedBytes));
        a.insert(QStringLiteral("warnings"), warningsToJson(input.acpi->warnings));
        QJsonArray tables;
        for (const AcpiTable &t : input.acpi->tables) {
            QJsonObject o;
            o.insert(QStringLiteral("signature"), t.signature);
            o.insert(QStringLiteral("offset"), hexStr(t.offset));
            o.insert(QStringLiteral("physicalOffset"), hexStr(t.physicalOffset));
            o.insert(QStringLiteral("logicalOffset"), hexStr(t.logicalOffset));
            o.insert(QStringLiteral("derived"), t.derived);
            o.insert(QStringLiteral("sourceKind"), t.sourceKind);
            o.insert(QStringLiteral("provenance"), t.provenance);
            o.insert(QStringLiteral("declaredLength"), double(t.declaredLength));
            o.insert(QStringLiteral("revision"), int(t.revision));
            o.insert(QStringLiteral("checksumValid"), t.checksumValid);
            o.insert(QStringLiteral("truncated"), t.truncated);
            o.insert(QStringLiteral("summary"), t.summary);
            o.insert(QStringLiteral("oemId"), t.oemId);
            o.insert(QStringLiteral("oemTableId"), t.oemTableId);
            if (!t.amlCandidates.isEmpty())
                o.insert(QStringLiteral("amlCandidates"), QJsonArray::fromStringList(t.amlCandidates));
            if (t.amlTruncated)
                o.insert(QStringLiteral("amlTruncated"), true);
            QJsonArray fields;
            for (const AcpiField &f : t.fields) {
                QJsonObject fo;
                fo.insert(QStringLiteral("name"), f.name);
                fo.insert(QStringLiteral("value"), f.value);
                fields.append(fo);
            }
            o.insert(QStringLiteral("fields"), fields);
            if (!t.warnings.isEmpty())
                o.insert(QStringLiteral("warnings"), warningsToJson(t.warnings));
            tables.append(o);
        }
        a.insert(QStringLiteral("tables"), tables);
        root.insert(QStringLiteral("acpi"), a);
    }

    // 0.5 AML namespace evidence.
    if (input.aml) {
        QJsonObject a;
        a.insert(QStringLiteral("ok"), input.aml->ok);
        a.insert(QStringLiteral("backend"), input.aml->backend);
        a.insert(QStringLiteral("usedExternal"), input.aml->usedExternal);
        a.insert(QStringLiteral("iaslVersion"), input.aml->iaslVersion);
        a.insert(QStringLiteral("summary"), input.aml->summary);
        a.insert(QStringLiteral("truncated"), input.aml->truncated);
        a.insert(QStringLiteral("warnings"), warningsToJson(input.aml->warnings));
        a.insert(QStringLiteral("objectCount"), static_cast<int>(input.aml->objects.size()));
        a.insert(QStringLiteral("disassembledCount"), input.aml->disassembledCount);
        a.insert(QStringLiteral("fallbackCount"), input.aml->fallbackCount);
        a.insert(QStringLiteral("crossReferenceCount"), static_cast<int>(input.aml->crossReferences.size()));
        a.insert(QStringLiteral("powerManagementObjects"), QJsonArray::fromStringList(input.aml->powerManagementObjects.mid(0, 200)));
        a.insert(QStringLiteral("securityRelatedObjects"), QJsonArray::fromStringList(input.aml->securityRelatedObjects.mid(0, 200)));
        QJsonArray objects;
        int objShown = 0;
        for (const AmlObject &obj : input.aml->objects) {
            if (++objShown > 1000) {
                a.insert(QStringLiteral("objectsTruncated"), true);
                break;
            }
            QJsonObject o;
            o.insert(QStringLiteral("kind"), obj.kind);
            o.insert(QStringLiteral("name"), obj.name);
            o.insert(QStringLiteral("tableSignature"), obj.tableSignature);
            o.insert(QStringLiteral("tableIndex"), obj.tableIndex);
            o.insert(QStringLiteral("amlOffset"), hexStr(obj.amlOffset));
            o.insert(QStringLiteral("offsetApproximate"), obj.offsetApproximate);
            o.insert(QStringLiteral("powerRelated"), obj.powerRelated);
            o.insert(QStringLiteral("securityRelated"), obj.securityRelated);
            o.insert(QStringLiteral("fromExternalTool"), obj.fromExternalTool);
            o.insert(QStringLiteral("confidence"), obj.confidence);
            objects.append(o);
        }
        a.insert(QStringLiteral("objects"), objects);
        QJsonArray disasms;
        for (const AcpiTableDisassembly &d : input.aml->disassemblies) {
            QJsonObject o;
            o.insert(QStringLiteral("tableIndex"), d.tableIndex);
            o.insert(QStringLiteral("signature"), d.signature);
            o.insert(QStringLiteral("backend"), d.backend);
            o.insert(QStringLiteral("status"), d.status);
            o.insert(QStringLiteral("objectCount"), d.objectCount);
            o.insert(QStringLiteral("truncated"), d.truncated);
            o.insert(QStringLiteral("checksumValid"), d.checksumValid);
            o.insert(QStringLiteral("aslSha256"), d.aslSha256);
            disasms.append(o);
        }
        a.insert(QStringLiteral("disassemblies"), disasms);
        root.insert(QStringLiteral("aml"), a);
    }

    if (input.securityInventory)
        root.insert(QStringLiteral("securityInventory"),
                    securityInventoryToJson(*input.securityInventory, input.imageLabel, input.sha256));
    if (input.components)
        root.insert(QStringLiteral("components"), componentInventoryToJson(*input.components, input.imageLabel, input.sha256));
    if (input.semanticComparison)
        root.insert(QStringLiteral("semanticComparison"), semanticComparisonToJson(*input.semanticComparison));

    // Executables
    if (input.executables) {
        QJsonArray arr;
        for (const ExecutableInfo &e : *input.executables) {
            QJsonObject o;
            o.insert(QStringLiteral("format"), e.format);
            o.insert(QStringLiteral("formatKey"), e.formatKey);
            o.insert(QStringLiteral("architecture"), e.arch);
            o.insert(QStringLiteral("architectureKey"), e.archKey);
            o.insert(QStringLiteral("bits"), e.bits);
            o.insert(QStringLiteral("endianness"), e.endianness);
            o.insert(QStringLiteral("parseStatus"), e.parseStatus);
            o.insert(QStringLiteral("entryPoint"), hexStr(e.entryPoint));
            o.insert(QStringLiteral("entryPointFileOffset"), e.entryPointOffset == kInvalidOffset ? QString() : hexStr(e.entryPointOffset));
            if (e.hasImageBase)
                o.insert(QStringLiteral("imageBase"), hexStr(e.imageBase));
            o.insert(QStringLiteral("subsystem"), e.subsystem);
            o.insert(QStringLiteral("subsystemValue"), int(e.subsystemRaw));
            o.insert(QStringLiteral("machine"), int(e.machine));
            o.insert(QStringLiteral("coffCharacteristics"), hexStr(e.coffCharacteristics));
            o.insert(QStringLiteral("coffCharacteristicsLabels"), warningsToJson(e.coffCharacteristicsLabels));
            o.insert(QStringLiteral("dllCharacteristics"), hexStr(e.dllCharacteristics));
            o.insert(QStringLiteral("dllCharacteristicsLabels"), warningsToJson(e.dllCharacteristicsLabels));
            o.insert(QStringLiteral("linkerVersion"), QStringLiteral("%1.%2").arg(e.linkerVersionMajor).arg(e.linkerVersionMinor));
            o.insert(QStringLiteral("timeDateStamp"), hexStr(e.timeDateStamp));
            o.insert(QStringLiteral("baseOfCode"), hexStr(e.baseOfCode));
            o.insert(QStringLiteral("sectionAlignment"), hexStr(e.sectionAlignment));
            o.insert(QStringLiteral("fileAlignment"), hexStr(e.fileAlignment));
            o.insert(QStringLiteral("sizeOfImage"), hexStr(e.sizeOfImage));
            o.insert(QStringLiteral("sizeOfHeaders"), hexStr(e.sizeOfHeaders));
            o.insert(QStringLiteral("checksum"), hexStr(e.peChecksum));
            o.insert(QStringLiteral("checksumVerified"), false);
            o.insert(QStringLiteral("elfType"), int(e.elfType));
            o.insert(QStringLiteral("elfFlags"), hexStr(e.elfFlags));
            o.insert(QStringLiteral("elfOsAbi"), int(e.elfOsAbi));
            o.insert(QStringLiteral("elfOsAbiLabel"), e.elfOsAbiLabel);
            o.insert(QStringLiteral("programHeaderOffset"), hexStr(e.programHeaderOffset));
            o.insert(QStringLiteral("programHeaderEntrySize"), int(e.programHeaderEntrySize));
            o.insert(QStringLiteral("programHeaderCount"), int(e.programHeaderCount));
            QJsonArray segments;
            for (const auto &seg : e.segments) {
                QJsonObject so;
                so.insert(QStringLiteral("type"), int(seg.type));
                so.insert(QStringLiteral("flags"), hexStr(seg.flags));
                so.insert(QStringLiteral("offset"), hexStr(seg.offset));
                so.insert(QStringLiteral("virtualAddress"), hexStr(seg.virtualAddress));
                so.insert(QStringLiteral("fileSize"), double(seg.fileSize));
                so.insert(QStringLiteral("memorySize"), double(seg.memorySize));
                so.insert(QStringLiteral("alignment"), hexStr(seg.alignment));
                so.insert(QStringLiteral("readable"), seg.readable);
                so.insert(QStringLiteral("writable"), seg.writable);
                so.insert(QStringLiteral("executable"), seg.executable);
                segments.append(so);
            }
            o.insert(QStringLiteral("segments"), segments);
            o.insert(QStringLiteral("size"), double(e.size));
            o.insert(QStringLiteral("recognizedMagic"), e.recognizedMagic);
            o.insert(QStringLiteral("valid"), e.valid);
            o.insert(QStringLiteral("warnings"), warningsToJson(e.warnings));
            o.insert(QStringLiteral("truncated"), e.truncated);
            QJsonArray sections;
            for (const auto &s : e.sections) {
                QJsonObject so;
                so.insert(QStringLiteral("name"), s.name);
                so.insert(QStringLiteral("virtualAddress"), hexStr(s.virtualAddress));
                so.insert(QStringLiteral("virtualSize"), double(s.virtualSize));
                so.insert(QStringLiteral("rawOffset"), hexStr(s.rawOffset));
                so.insert(QStringLiteral("rawSize"), double(s.rawSize));
                so.insert(QStringLiteral("characteristics"), s.characteristicsText);
                so.insert(QStringLiteral("executable"), s.executable);
                so.insert(QStringLiteral("writable"), s.writable);
                sections.append(so);
            }
            o.insert(QStringLiteral("sections"), sections);
            QJsonArray imports;
            for (const auto &imp : e.imports) {
                QJsonObject io;
                io.insert(QStringLiteral("library"), imp.library);
                io.insert(QStringLiteral("name"), imp.name);
                io.insert(QStringLiteral("ordinal"), int(imp.ordinal));
                io.insert(QStringLiteral("byOrdinal"), imp.byOrdinal);
                if (imp.hasHint)
                    io.insert(QStringLiteral("hint"), int(imp.hint));
                imports.append(io);
            }
            o.insert(QStringLiteral("imports"), imports);
            QJsonArray exports;
            for (const auto &ex : e.exports) {
                QJsonObject eo;
                eo.insert(QStringLiteral("name"), ex.name);
                eo.insert(QStringLiteral("ordinal"), int(ex.ordinal));
                eo.insert(QStringLiteral("rva"), hexStr(ex.rva));
                if (ex.forwarder) {
                    eo.insert(QStringLiteral("forwarder"), true);
                    eo.insert(QStringLiteral("forwarderTarget"), ex.forwarderTarget);
                }
                exports.append(eo);
            }
            o.insert(QStringLiteral("exports"), exports);
            o.insert(QStringLiteral("relocationTablePresent"), e.relocationTablePresent);
            o.insert(QStringLiteral("relocationCount"), double(e.relocationCount));
            o.insert(QStringLiteral("relocationBlockCount"), double(e.relocationBlockCount));
            QJsonObject relocTypes;
            for (const auto &kv : e.relocationTypeCounts)
                relocTypes.insert(QStringLiteral("0x%1").arg(kv.first, 0, 16), double(kv.second));
            o.insert(QStringLiteral("relocationTypes"), relocTypes);
            o.insert(QStringLiteral("debugPresent"), e.debugPresent);
            o.insert(QStringLiteral("debugEntryCount"), double(e.debugEntryCount));
            o.insert(QStringLiteral("debugReferences"), warningsToJson(e.debugReferences));
            o.insert(QStringLiteral("certificateTablePresent"), e.hasCertificateTable);
            o.insert(QStringLiteral("certificateVerified"), false);
            if (e.hasCertificateTable) {
                o.insert(QStringLiteral("certificateOffset"), hexStr(e.certificateOffset));
                o.insert(QStringLiteral("certificateSize"), double(e.certificateSize));
            }
            arr.append(o);
        }
        root.insert(QStringLiteral("executables"), arr);
    }

    if (input.entropy) {
        QJsonObject e;
        e.insert(QStringLiteral("ok"), input.entropy->ok);
        e.insert(QStringLiteral("error"), input.entropy->error);
        e.insert(QStringLiteral("windowSize"), double(input.entropy->windowSize));
        e.insert(QStringLiteral("totalBytes"), double(input.entropy->totalBytes));
        e.insert(QStringLiteral("meanEntropy"), input.entropy->meanEntropy);
        e.insert(QStringLiteral("minEntropy"), input.entropy->minEntropy);
        e.insert(QStringLiteral("maxEntropy"), input.entropy->maxEntropy);
        e.insert(QStringLiteral("highEntropyWindows"), double(input.entropy->highEntropyWindows));
        e.insert(QStringLiteral("highEntropyThresholdBitsPerByte"), 7.5);
        e.insert(QStringLiteral("note"), tr("High entropy may indicate compression, encryption or random data; it is not proof of encryption."));
        if (input.entropy->points.size() <= 2048) {
            QJsonArray pts;
            for (const auto &p : input.entropy->points) {
                QJsonObject po;
                po.insert(QStringLiteral("offset"), hexStr(p.offset));
                po.insert(QStringLiteral("length"), double(p.length));
                po.insert(QStringLiteral("entropy"), p.entropy);
                pts.append(po);
            }
            e.insert(QStringLiteral("windows"), pts);
        } else {
            e.insert(QStringLiteral("windowsOmitted"), true);
            e.insert(QStringLiteral("windowCount"), double(input.entropy->points.size()));
        }
        root.insert(QStringLiteral("entropy"), e);
    }

    if (input.strings) {
        QJsonObject s;
        s.insert(QStringLiteral("totalFound"), double(input.strings->totalFound));
        s.insert(QStringLiteral("truncatedDuringScan"), input.strings->truncated);
        s.insert(QStringLiteral("reportTruncated"), input.strings->strings.size() > options.maxStrings);
        QJsonArray arr;
        const size_t count = std::min<size_t>(input.strings->strings.size(), options.maxStrings);
        for (size_t i = 0; i < count; ++i) {
            const auto &str = input.strings->strings[i];
            QJsonObject o;
            o.insert(QStringLiteral("offset"), hexStr(str.offset));
            o.insert(QStringLiteral("byteLength"), int(str.byteLength));
            o.insert(QStringLiteral("encoding"), str.encoding);
            o.insert(QStringLiteral("text"), str.text);
            arr.append(o);
        }
        s.insert(QStringLiteral("strings"), arr);
        root.insert(QStringLiteral("strings"), s);
    }

    if (input.signatures) {
        QJsonObject s;
        s.insert(QStringLiteral("truncated"), input.signatures->truncated || input.signatures->hits.size() > options.maxSignatures);
        QJsonArray arr;
        const size_t count = std::min<size_t>(input.signatures->hits.size(), options.maxSignatures);
        for (size_t i = 0; i < count; ++i) {
            const auto &h = input.signatures->hits[i];
            QJsonObject o;
            o.insert(QStringLiteral("offset"), hexStr(h.offset));
            o.insert(QStringLiteral("name"), h.name);
            o.insert(QStringLiteral("category"), h.category);
            o.insert(QStringLiteral("confidence"), h.confidence);
            o.insert(QStringLiteral("detail"), h.detail);
            arr.append(o);
        }
        s.insert(QStringLiteral("hits"), arr);
        root.insert(QStringLiteral("signatures"), s);
    }

    if (input.statistics) {
        const StatisticsResult &st = *input.statistics;
        QJsonObject s;
        s.insert(QStringLiteral("totalBytes"), double(st.totalBytes));
        s.insert(QStringLiteral("printableRatio"), st.printableRatio);
        s.insert(QStringLiteral("zeroBytes"), double(st.zeroBytes));
        s.insert(QStringLiteral("erasedBytes"), double(st.erasedBytes));
        s.insert(QStringLiteral("zeroRunCount"), double(st.zeroRunCount));
        s.insert(QStringLiteral("erasedRunCount"), double(st.erasedRunCount));
        s.insert(QStringLiteral("duplicateBlockSize"), double(st.duplicateBlockSize));
        s.insert(QStringLiteral("analyzedBlocks"), double(st.analyzedBlocks));
        s.insert(QStringLiteral("duplicateGroups"), double(st.duplicateGroups));
        QJsonArray freq;
        for (uint64_t c : st.byteFrequency)
            freq.append(double(c));
        s.insert(QStringLiteral("byteFrequency"), freq);
        QJsonArray mod;
        for (uint64_t c : st.nonZeroModulo8)
            mod.append(double(c));
        s.insert(QStringLiteral("nonZeroBytesByAddressModulo8"), mod);
        QJsonArray runs;
        for (const auto &r : st.zeroRuns) {
            QJsonObject o;
            o.insert(QStringLiteral("offset"), hexStr(r.offset));
            o.insert(QStringLiteral("length"), double(r.length));
            o.insert(QStringLiteral("kind"), QStringLiteral("zero"));
            runs.append(o);
        }
        for (const auto &r : st.erasedRuns) {
            QJsonObject o;
            o.insert(QStringLiteral("offset"), hexStr(r.offset));
            o.insert(QStringLiteral("length"), double(r.length));
            o.insert(QStringLiteral("kind"), QStringLiteral("erased"));
            runs.append(o);
        }
        s.insert(QStringLiteral("largeRuns"), runs);
        QJsonArray dups;
        for (const auto &g : st.duplicates) {
            QJsonObject o;
            o.insert(QStringLiteral("blockSize"), double(g.blockSize));
            o.insert(QStringLiteral("sha256"), g.sha256Hex);
            o.insert(QStringLiteral("occurrences"), double(g.occurrences));
            QJsonArray offs;
            for (uint64_t off : g.offsets)
                offs.append(hexStr(off));
            o.insert(QStringLiteral("offsets"), offs);
            dups.append(o);
        }
        s.insert(QStringLiteral("duplicateBlocks"), dups);
        root.insert(QStringLiteral("statistics"), s);
    }

    if (input.findings) {
        QJsonArray arr;
        for (const Finding &f : *input.findings) {
            QJsonObject o;
            o.insert(QStringLiteral("id"), f.id);
            o.insert(QStringLiteral("category"), f.category);
            o.insert(QStringLiteral("severity"), f.severity);
            o.insert(QStringLiteral("confidence"), f.confidence);
            o.insert(QStringLiteral("title"), f.title);
            o.insert(QStringLiteral("description"), f.description);
            o.insert(QStringLiteral("evidence"), f.evidence);
            o.insert(QStringLiteral("specRef"), f.specRef);
            o.insert(QStringLiteral("recommendation"), f.recommendation);
            o.insert(QStringLiteral("source"), f.source);
            o.insert(QStringLiteral("offset"), hexStr(f.offset));
            o.insert(QStringLiteral("length"), double(f.length));
            arr.append(o);
        }
        root.insert(QStringLiteral("findings"), arr);
    }

    if (input.rawCompare) {
        QJsonObject c;
        c.insert(QStringLiteral("ok"), input.rawCompare->ok);
        c.insert(QStringLiteral("error"), input.rawCompare->error);
        c.insert(QStringLiteral("sizeA"), double(input.rawCompare->sizeA));
        c.insert(QStringLiteral("sizeB"), double(input.rawCompare->sizeB));
        c.insert(QStringLiteral("equalBytes"), double(input.rawCompare->equalBytes));
        c.insert(QStringLiteral("changedBytesA"), double(input.rawCompare->changedBytesA));
        c.insert(QStringLiteral("changedBytesB"), double(input.rawCompare->changedBytesB));
        c.insert(QStringLiteral("removedBytes"), double(input.rawCompare->removedBytes));
        c.insert(QStringLiteral("insertedBytes"), double(input.rawCompare->insertedBytes));
        c.insert(QStringLiteral("segmentCount"), double(input.rawCompare->segmentCount));
        c.insert(QStringLiteral("truncated"), input.rawCompare->truncated);
        c.insert(QStringLiteral("approximate"), input.rawCompare->approximate);
        c.insert(QStringLiteral("algorithmNote"), input.rawCompare->algorithmNote);
        QJsonArray segs;
        const size_t cap = 5000;
        for (size_t i = 0; i < input.rawCompare->segments.size() && i < cap; ++i) {
            const auto &seg = input.rawCompare->segments[i];
            QJsonObject o;
            o.insert(QStringLiteral("kind"), rawChangeKey(seg.kind));
            o.insert(QStringLiteral("offsetA"), hexStr(seg.offsetA));
            o.insert(QStringLiteral("offsetB"), hexStr(seg.offsetB));
            o.insert(QStringLiteral("lengthA"), double(seg.lengthA));
            o.insert(QStringLiteral("lengthB"), double(seg.lengthB));
            segs.append(o);
        }
        c.insert(QStringLiteral("segments"), segs);
        c.insert(QStringLiteral("segmentsOmitted"), input.rawCompare->segments.size() > cap);
        root.insert(QStringLiteral("rawComparison"), c);
    }

    if (input.structuralCompare) {
        const auto &sc = *input.structuralCompare;
        QJsonObject c;
        c.insert(QStringLiteral("ok"), sc.ok);
        c.insert(QStringLiteral("error"), sc.error);
        c.insert(QStringLiteral("comparable"), sc.comparable);
        c.insert(QStringLiteral("truncated"), sc.truncated);
        c.insert(QStringLiteral("entriesTotal"), double(sc.entriesTotal));
        c.insert(QStringLiteral("unchangedCount"), double(sc.unchangedCount));
        QJsonObject summary;
        summary.insert(QStringLiteral("added"), double(sc.added));
        summary.insert(QStringLiteral("removed"), double(sc.removed));
        summary.insert(QStringLiteral("contentChanged"), double(sc.contentChanged));
        summary.insert(QStringLiteral("metadataChanged"), double(sc.metadataChanged));
        summary.insert(QStringLiteral("moved"), double(sc.moved));
        summary.insert(QStringLiteral("firmwareVolumesCompared"), double(sc.firmwareVolumesCompared));
        summary.insert(QStringLiteral("filesCompared"), double(sc.filesCompared));
        c.insert(QStringLiteral("summary"), summary);
        c.insert(QStringLiteral("warnings"), warningsToJson(sc.warnings));
        c.insert(QStringLiteral("imageA"), QStringLiteral("A"));
        c.insert(QStringLiteral("imageB"), QStringLiteral("B"));
        c.insert(QStringLiteral("nameA"), input.comparisonNameA);
        c.insert(QStringLiteral("nameB"), input.comparisonNameB);
        c.insert(QStringLiteral("sha256A"), input.comparisonShaA);
        c.insert(QStringLiteral("sha256B"), input.comparisonShaB);
        QJsonArray entries;
        for (const auto &e : sc.entries) {
            QJsonObject o;
            o.insert(QStringLiteral("kind"), structuralChangeKey(e.kind));
            o.insert(QStringLiteral("kindLabel"), structuralChangeLabel(e.kind));
            o.insert(QStringLiteral("nodeType"), e.nodeType);
            o.insert(QStringLiteral("nodeTypeKey"), e.nodeTypeKey);
            o.insert(QStringLiteral("name"), e.name);
            o.insert(QStringLiteral("guid"), e.guid);
            o.insert(QStringLiteral("details"), e.details);
            o.insert(QStringLiteral("oldOffset"), e.oldOffset == kInvalidOffset ? QString() : hexStr(e.oldOffset));
            o.insert(QStringLiteral("newOffset"), e.newOffset == kInvalidOffset ? QString() : hexStr(e.newOffset));
            o.insert(QStringLiteral("oldSize"), double(e.oldSize));
            o.insert(QStringLiteral("newSize"), double(e.newSize));
            o.insert(QStringLiteral("confidence"), e.confidence);
            o.insert(QStringLiteral("oldIntegrity"), e.oldIntegrity);
            o.insert(QStringLiteral("newIntegrity"), e.newIntegrity);
            o.insert(QStringLiteral("oldHash"), e.oldHash);
            o.insert(QStringLiteral("newHash"), e.newHash);
            entries.append(o);
        }
        c.insert(QStringLiteral("entries"), entries);
        root.insert(QStringLiteral("structuralComparison"), c);
    }

    QJsonArray limits;
    const char *limitations[] = {
        "FirmwareScope is a read-only offline analysis tool. It never flashes, patches or executes firmware.",
        "Signature and certificate verification is not performed. Presence of a certificate table does not establish authenticity.",
        "UEFI standard and Tiano decompression are bounded and enabled; LZMA-F86, unsupported compression types and unknown GUID-defined processing are not decoded in this version.",
        "ACPI AML payloads are not decoded or executed. Physical table addresses such as RSDT/XSDT entries are not dereferenced.",
        "High entropy is not proof of encryption; it can result from compression, media data or random bytes.",
        "Raw comparison resynchronizes within a bounded lookahead. Bytes outside that lookahead may be reported as replaced blocks.",
        "Structural comparison pairs duplicate GUIDs deterministically and labels content-identical moves as probable rather than certain.",
        "Unsupported or unrecognized binary formats remain available for raw hexadecimal inspection only.",
    };
    for (const char *l : limitations)
        limits.append(tr(l));
    if (input.embeddedResearch && input.embeddedResearch->ok) {
        QJsonObject research = embeddedResearchToJson(*input.embeddedResearch, false, true, false);
        research.insert(QStringLiteral("reportIntegration"),
                        tr("Additive embedded research summary (artifacts and boot-chain evidence classes remain separate from byte/range provenance)."));
        root.insert(QStringLiteral("embeddedResearch"), research);
    }
    root.insert(QStringLiteral("limitations"), limits);
    return root;
}

// Names come from the image, so control characters must not reach a terminal.
QString printableLine(const QString &text)
{
    QString out;
    for (const QChar c : text)
        out.append(c.isPrint() ? c : QChar(QLatin1Char('?')));
    return out;
}

QString esc(const QString &s)
{
    return s.toHtmlEscaped();
}

QString htmlTable(const QStringList &headers, const QList<QStringList> &rows, bool rawCells = true)
{
    QString h = QStringLiteral("<div class=\"table-wrap\"><table><thead><tr>");
    for (const QString &head : headers)
        h += QStringLiteral("<th>") + esc(head) + QStringLiteral("</th>");
    h += QStringLiteral("</tr></thead><tbody>");
    for (const QStringList &row : rows) {
        h += QStringLiteral("<tr>");
        for (const QString &cell : row)
            h += QStringLiteral("<td>") + (rawCells ? cell : esc(cell)) + QStringLiteral("</td>");
        h += QStringLiteral("</tr>");
    }
    h += QStringLiteral("</tbody></table></div>");
    return h;
}

const char *kReportCss = R"CSS(
:root{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:#f2efe8;color:#1b2530;font-family:"DejaVu Sans","Segoe UI",Arial,sans-serif;font-size:13px;line-height:1.5}
main{max-width:1180px;margin:0 auto;padding:36px 32px 64px}
header{border-bottom:3px solid #b45309;padding-bottom:18px;margin-bottom:24px}
header .eyebrow{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#0f766e;font-weight:700}
h1{font-size:28px;margin:6px 0 4px;font-weight:650;letter-spacing:-.01em}
h2{font-size:17px;margin:34px 0 10px;padding-bottom:5px;border-bottom:1px solid #cfc8ba;color:#13202b}
h3{font-size:13px;margin:18px 0 6px;color:#334155;text-transform:uppercase;letter-spacing:.08em}
.meta{color:#5b6a79;font-size:12px;font-family:"DejaVu Sans Mono",Consolas,monospace}
.mono{font-family:"DejaVu Sans Mono",Consolas,monospace;font-size:12px}
.kv{display:grid;grid-template-columns:minmax(160px,240px) 1fr;gap:0;border:1px solid #d7d0c3;border-radius:4px;overflow:hidden;background:#fbfaf6}
.kv div{padding:7px 11px;border-bottom:1px solid #e4ded2;min-width:0;overflow-wrap:anywhere}
.kv div:nth-child(odd){background:#f3efe6;color:#44515e;font-weight:600}
.table-wrap{overflow-x:auto;border:1px solid #d7d0c3;border-radius:4px;background:#fbfaf6}
table{border-collapse:collapse;width:100%}
th{text-align:left;background:#e9e3d7;color:#334155;font-size:11px;text-transform:uppercase;letter-spacing:.06em;padding:7px 9px;border-bottom:1px solid #cfc8ba;white-space:nowrap}
td{padding:6px 9px;border-bottom:1px solid #e8e2d7;vertical-align:top;overflow-wrap:anywhere}
tr:last-child td{border-bottom:none}
.badge{display:inline-block;padding:1px 7px;border-radius:3px;font-size:11px;font-weight:700;letter-spacing:.03em;text-transform:uppercase}
.high{background:#f6d5d1;color:#8f1d16}.medium{background:#fae2bd;color:#82450b}.low{background:#dce9e8;color:#155e58}.info{background:#e3e7ec;color:#354354}
.callout{border-left:3px solid #0f766e;background:#e9f3f1;padding:10px 13px;margin:10px 0;border-radius:0 4px 4px 0}
.limits{background:#fbf6ea;border:1px solid #e6d7b5;padding:12px 16px 12px 30px;border-radius:4px}
.limits li{margin:5px 0}
code{font-family:"DejaVu Sans Mono",Consolas,monospace;font-size:12px;background:#ece7dd;padding:1px 4px;border-radius:3px}
details{border:1px solid #d7d0c3;border-radius:4px;padding:7px 10px;margin:7px 0;background:#fbfaf6}
summary{cursor:pointer;font-weight:600}
footer{margin-top:42px;padding-top:14px;border-top:1px solid #cfc8ba;color:#687786;font-size:11px}
@media print{body{background:#fff}main{max-width:none;padding:0}details{break-inside:avoid}.table-wrap{overflow:visible}}
)CSS";

QString kvHtml(const QList<QPair<QString, QString>> &items, bool rawValues = false)
{
    QString h = QStringLiteral("<div class=\"kv\">");
    for (const auto &[k, v] : items)
        h += QStringLiteral("<div>") + esc(k) + QStringLiteral("</div><div>") + (rawValues ? v : esc(v)) + QStringLiteral("</div>");
    h += QStringLiteral("</div>");
    return h;
}

QString htmlDocument(const QString &title, const QString &bodyHtml)
{
    return QStringLiteral("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>") + esc(title) + QStringLiteral("</title><style>") + QString::fromLatin1(kReportCss) + QStringLiteral("</style></head><body><main>") + bodyHtml + QStringLiteral("<footer>Generated by FirmwareScope ") + QString::fromLatin1(kAppVersion) + QStringLiteral(". Offline, read-only analysis report. Verify findings independently before operational decisions.</footer></main></body></html>");
}

QString renderHtml(const QJsonObject &root)
{
    const QJsonObject image = root.value(QStringLiteral("imageData")).toObject();
    QString b;
    b += QStringLiteral("<header><div class=\"eyebrow\">FirmwareScope &middot; Offline Firmware Analysis</div><h1>Firmware Analysis Report</h1><div class=\"meta\">") + esc(root.value(QStringLiteral("application")).toObject().value(QStringLiteral("generatedAt")).toString()) + QStringLiteral(" &middot; FirmwareScope ") + esc(root.value(QStringLiteral("application")).toObject().value(QStringLiteral("version")).toString()) + QStringLiteral("</div></header>");

    b += QStringLiteral("<h2>Image identity</h2>");
    QList<QPair<QString, QString>> identity;
    identity.push_back({tr("Label"), image.value(QStringLiteral("label")).toString()});
    identity.push_back({tr("Path"), image.value(QStringLiteral("path")).toString()});
    identity.push_back({tr("SHA-256"), image.value(QStringLiteral("sha256")).toString()});
    identity.push_back({tr("Size"), QStringLiteral("%1 bytes").arg(static_cast<qint64>(image.value(QStringLiteral("size")).toDouble()))});
    identity.push_back({tr("Parser version"), image.value(QStringLiteral("parserVersion")).toString()});
    b += kvHtml(identity);

    if (image.contains(QStringLiteral("detection"))) {
        const QJsonObject d = image.value(QStringLiteral("detection")).toObject();
        b += QStringLiteral("<h3>Detected format</h3>");
        b += kvHtml({
            {tr("Description"), d.value(QStringLiteral("description")).toString()},
            {tr("Detection ID"), d.value(QStringLiteral("id")).toString()},
            {tr("Confidence"), d.value(QStringLiteral("confidence")).toString()},
            {tr("Evidence"), d.value(QStringLiteral("evidence")).toString()},
        });
    }
    const QJsonArray findings = root.value(QStringLiteral("findings")).toArray();
    b += QStringLiteral("<h2>Integrity and security review</h2>");
    if (findings.isEmpty()) {
        b += QStringLiteral("<p>No integrity review was run for this report.</p>");
    } else {
        b += QStringLiteral("<div class=\"callout\">Findings in this section are offline parser and static-analysis observations. They are not a security certification and do not establish authenticity.</div>");
        QList<QStringList> rows;
        for (const QJsonValue &v : findings) {
            const QJsonObject f = v.toObject();
            const QString sev = f.value(QStringLiteral("severity")).toString();
            rows.push_back({
                esc(f.value(QStringLiteral("id")).toString()),
                QStringLiteral("<span class=\"badge ") + esc(sev) + QStringLiteral("\">") + esc(sev) + QStringLiteral("</span>"),
                esc(f.value(QStringLiteral("confidence")).toString()),
                QStringLiteral("<strong>") + esc(f.value(QStringLiteral("title")).toString()) + QStringLiteral("</strong><br>") + esc(f.value(QStringLiteral("description")).toString()) + QStringLiteral("<br><span class=\"mono\">") + esc(f.value(QStringLiteral("evidence")).toString()) + QStringLiteral("</span>") + (f.value(QStringLiteral("specRef")).toString().isEmpty() ? QString() : QStringLiteral("<br><em>Reference: ") + esc(f.value(QStringLiteral("specRef")).toString()) + QStringLiteral("</em>")) + QStringLiteral("<br><span class=\"meta\">") + esc(f.value(QStringLiteral("recommendation")).toString()) + QStringLiteral("</span>"),
                QStringLiteral("<span class=\"mono\">") + esc(f.value(QStringLiteral("offset")).toString()) + QStringLiteral("</span>"),
            });
        }
        b += htmlTable({tr("ID"), tr("Severity"), tr("Confidence"), tr("Finding and evidence"), tr("Offset")}, rows);
    }

    const QJsonObject ed = image.value(QStringLiteral("statistics")).toObject();
    const QJsonObject detection = image.value(QStringLiteral("detection")).toObject();
    b += QStringLiteral("<h2>Structural summary</h2>");
    b += kvHtml({
        {tr("Format"), detection.value(QStringLiteral("description")).toString()},
        {tr("Nodes"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("nodeCount")).toDouble()))},
        {tr("Firmware volumes"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("firmwareVolumeCount")).toDouble()))},
        {tr("FFS files"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("fileCount")).toDouble()))},
        {tr("Sections"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("sectionCount")).toDouble()))},
        {tr("Compressed sections"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("compressedSectionCount")).toDouble()))},
        {tr("Decoded sections"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("decodedSectionCount")).toDouble()))},
        {tr("Unsupported sections"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("unsupportedSectionCount")).toDouble()))},
        {tr("Decompressed bytes (bounded)"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("decompressedBytes")).toDouble()))},
        {tr("Free-space bytes"), QString::number(static_cast<qint64>(ed.value(QStringLiteral("freeSpaceBytes")).toDouble()))},
    });

    b += QStringLiteral("<h2>Executables</h2>");
    const QJsonArray executables = root.value(QStringLiteral("executables")).toArray();
    if (executables.isEmpty()) {
        b += QStringLiteral("<p>No validated executable images were found, or executable analysis was not run.</p>");
    } else {
        QList<QStringList> rows;
        for (const QJsonValue &v : executables) {
            const QJsonObject e = v.toObject();
            rows.push_back({
                esc(e.value(QStringLiteral("format")).toString()),
                esc(e.value(QStringLiteral("architecture")).toString()),
                QStringLiteral("<span class=\"mono\">") + esc(e.value(QStringLiteral("entryPoint")).toString()) + QStringLiteral("</span>"),
                QString::number(e.value(QStringLiteral("sections")).toArray().size()),
                QString::number(e.value(QStringLiteral("imports")).toArray().size()),
                QString::number(e.value(QStringLiteral("exports")).toArray().size()),
                e.value(QStringLiteral("warnings")).toArray().isEmpty() ? tr("none") : esc(e.value(QStringLiteral("warnings")).toArray().first().toString()),
            });
        }
        b += htmlTable({tr("Format"), tr("Architecture"), tr("Entry point"), tr("Sections"), tr("Imports"), tr("Exports"), tr("Warnings")}, rows);
    }

    const QJsonObject acpi = root.value(QStringLiteral("acpi")).toObject();
    b += QStringLiteral("<h2>ACPI tables</h2>");
    if (acpi.isEmpty()) {
        b += QStringLiteral("<p>ACPI discovery was not run.</p>");
    } else {
        const QJsonArray tables = acpi.value(QStringLiteral("tables")).toArray();
        if (tables.isEmpty()) {
            b += QStringLiteral("<p>No validated ACPI tables were discovered in the scanned regions.</p>");
        }
        for (const QJsonValue &v : tables) {
            const QJsonObject t = v.toObject();
            b += QStringLiteral("<details open><summary>") + esc(t.value(QStringLiteral("signature")).toString()) + QStringLiteral(" &mdash; ") + esc(t.value(QStringLiteral("summary")).toString()) + QStringLiteral(" <span class=\"meta\">@ ") + esc(t.value(QStringLiteral("offset")).toString()) + QStringLiteral("</span></summary>");
            QList<QStringList> rows;
            for (const QJsonValue &fv : t.value(QStringLiteral("fields")).toArray()) {
                const QJsonObject f = fv.toObject();
                rows.push_back({esc(f.value(QStringLiteral("name")).toString()), esc(f.value(QStringLiteral("value")).toString())});
            }
            b += htmlTable({tr("Field"), tr("Value")}, rows);
            if (!t.value(QStringLiteral("warnings")).toArray().isEmpty())
                b += QStringLiteral("<p class=\"callout\">") + esc(t.value(QStringLiteral("warnings")).toArray().first().toString()) + QStringLiteral("</p>");
            b += QStringLiteral("</details>");
        }
    }

    if (root.contains(QStringLiteral("entropy"))) {
        const QJsonObject e = root.value(QStringLiteral("entropy")).toObject();
        b += QStringLiteral("<h2>Entropy analysis</h2>");
        if (!e.value(QStringLiteral("ok")).toBool()) {
            b += QStringLiteral("<p>") + esc(e.value(QStringLiteral("error")).toString()) + QStringLiteral("</p>");
        } else {
            b += kvHtml({
                {tr("Window size"), QString::number(static_cast<qint64>(e.value(QStringLiteral("windowSize")).toDouble())) + tr(" bytes")},
                {tr("Mean entropy"), QString::number(e.value(QStringLiteral("meanEntropy")).toDouble(), 'f', 3) + tr(" bits/byte")},
                {tr("Minimum / maximum"), QString::number(e.value(QStringLiteral("minEntropy")).toDouble(), 'f', 3) + QStringLiteral(" / ") + QString::number(e.value(QStringLiteral("maxEntropy")).toDouble(), 'f', 3)},
                {tr("Windows at or above 7.5 bits/byte"), QString::number(static_cast<qint64>(e.value(QStringLiteral("highEntropyWindows")).toDouble()))},
            });
            b += QStringLiteral("<p class=\"callout\">") + esc(e.value(QStringLiteral("note")).toString()) + QStringLiteral("</p>");
        }
    }

    if (root.contains(QStringLiteral("strings"))) {
        const QJsonArray arr = root.value(QStringLiteral("strings")).toObject().value(QStringLiteral("strings")).toArray();
        b += QStringLiteral("<h2>Extracted strings</h2><p class=\"meta\">Showing ") + QString::number(arr.size()) + QStringLiteral(" of ") + QString::number(static_cast<qint64>(root.value(QStringLiteral("strings")).toObject().value(QStringLiteral("totalFound")).toDouble())) + QStringLiteral(" strings.</p>");
        QList<QStringList> rows;
        for (const QJsonValue &v : arr) {
            const QJsonObject s = v.toObject();
            rows.push_back({QStringLiteral("<span class=\"mono\">") + esc(s.value(QStringLiteral("offset")).toString()) + QStringLiteral("</span>"),
                            esc(s.value(QStringLiteral("encoding")).toString()), esc(s.value(QStringLiteral("text")).toString())});
        }
        b += htmlTable({tr("Offset"), tr("Encoding"), tr("Text")}, rows);
    }

    if (root.contains(QStringLiteral("signatures"))) {
        const QJsonArray arr = root.value(QStringLiteral("signatures")).toObject().value(QStringLiteral("hits")).toArray();
        b += QStringLiteral("<h2>Signature scan</h2>");
        QList<QStringList> rows;
        for (const QJsonValue &v : arr) {
            const QJsonObject s = v.toObject();
            rows.push_back({QStringLiteral("<span class=\"mono\">") + esc(s.value(QStringLiteral("offset")).toString()) + QStringLiteral("</span>"),
                            esc(s.value(QStringLiteral("name")).toString()), esc(s.value(QStringLiteral("confidence")).toString()),
                            esc(s.value(QStringLiteral("detail")).toString())});
        }
        b += rows.isEmpty() ? QStringLiteral("<p>No signature candidates were recorded.</p>") : htmlTable({tr("Offset"), tr("Candidate"), tr("Confidence"), tr("Evidence")}, rows);
    }

    if (root.contains(QStringLiteral("statistics"))) {
        const QJsonObject s = root.value(QStringLiteral("statistics")).toObject();
        b += QStringLiteral("<h2>Byte statistics</h2>");
        b += kvHtml({
            {tr("Printable byte ratio"), QString::number(s.value(QStringLiteral("printableRatio")).toDouble() * 100.0, 'f', 2) + QStringLiteral("%")},
            {tr("Zero bytes"), QString::number(static_cast<qint64>(s.value(QStringLiteral("zeroBytes")).toDouble()))},
            {tr("Erased (0xFF) bytes"), QString::number(static_cast<qint64>(s.value(QStringLiteral("erasedBytes")).toDouble()))},
            {tr("Large zero runs"), QString::number(static_cast<qint64>(s.value(QStringLiteral("zeroRunCount")).toDouble()))},
            {tr("Large erased runs"), QString::number(static_cast<qint64>(s.value(QStringLiteral("erasedRunCount")).toDouble()))},
            {tr("Duplicate block groups"), QString::number(static_cast<qint64>(s.value(QStringLiteral("duplicateGroups")).toDouble())) + tr(" (block size %1 bytes)").arg(static_cast<qint64>(s.value(QStringLiteral("duplicateBlockSize")).toDouble()))},
            {tr("Non-zero bytes by address mod 8"), [&]() {
                 QStringList parts;
                 const QJsonArray arr = s.value(QStringLiteral("nonZeroBytesByAddressModulo8")).toArray();
                 for (int i = 0; i < arr.size(); ++i)
                     parts << QStringLiteral("%1: %2").arg(i).arg(static_cast<qint64>(arr[i].toDouble()));
                 return parts.join(QStringLiteral("  "));
             }()},
        });
    }

    if (image.contains(QStringLiteral("structure"))) {
        const QJsonArray nodes = image.value(QStringLiteral("structure")).toObject().value(QStringLiteral("nodes")).toArray();
        b += QStringLiteral("<h2>Structure listing</h2><p class=\"meta\">Showing ") + QString::number(nodes.size()) + QStringLiteral(" node(s).</p>");
        QList<QStringList> rows;
        for (const QJsonValue &v : nodes) {
            const QJsonObject n = v.toObject();
            const int depth = n.value(QStringLiteral("depth")).toInt();
            const QString indent = QString(depth, QChar(0x00A0)).replace(QChar(0x00A0), QStringLiteral("&nbsp;&nbsp;"));
            rows.push_back({
                esc(n.value(QStringLiteral("physicalOffset")).toString()),
                indent + esc(n.value(QStringLiteral("type")).toString()) + (n.value(QStringLiteral("name")).toString().isEmpty() ? QString() : QStringLiteral(" &mdash; ") + esc(n.value(QStringLiteral("name")).toString())),
                QStringLiteral("<span class=\"mono\">") + esc(n.value(QStringLiteral("guid")).toString()) + QStringLiteral("</span>"),
                QString::number(static_cast<qint64>(n.value(QStringLiteral("size")).toDouble())),
                esc(n.value(QStringLiteral("integrity")).toString()) + (n.value(QStringLiteral("derived")).toBool() ? QStringLiteral(" (derived)") : QString()),
            });
        }
        b += htmlTable({tr("Physical offset"), tr("Structure"), tr("GUID"), tr("Size"), tr("Integrity / source")}, rows);
    }

    if (root.contains(QStringLiteral("rawComparison"))) {
        const QJsonObject c = root.value(QStringLiteral("rawComparison")).toObject();
        b += QStringLiteral("<h2>Raw binary comparison</h2>");
        if (!c.value(QStringLiteral("ok")).toBool()) {
            b += QStringLiteral("<p>") + esc(c.value(QStringLiteral("error")).toString()) + QStringLiteral("</p>");
        } else {
            b += kvHtml({
                {tr("Size A / B"), QString::number(static_cast<qint64>(c.value(QStringLiteral("sizeA")).toDouble())) + QStringLiteral(" / ") + QString::number(static_cast<qint64>(c.value(QStringLiteral("sizeB")).toDouble())) + tr(" bytes")},
                {tr("Equal bytes"), QString::number(static_cast<qint64>(c.value(QStringLiteral("equalBytes")).toDouble()))},
                {tr("Changed bytes in A / B"), QString::number(static_cast<qint64>(c.value(QStringLiteral("changedBytesA")).toDouble())) + QStringLiteral(" / ") + QString::number(static_cast<qint64>(c.value(QStringLiteral("changedBytesB")).toDouble()))},
                {tr("Only in A / only in B"), QString::number(static_cast<qint64>(c.value(QStringLiteral("removedBytes")).toDouble())) + QStringLiteral(" / ") + QString::number(static_cast<qint64>(c.value(QStringLiteral("insertedBytes")).toDouble()))},
                {tr("Segments (before cap)"), QString::number(static_cast<qint64>(c.value(QStringLiteral("segmentCount")).toDouble()))},
                {tr("Algorithm note"), c.value(QStringLiteral("algorithmNote")).toString()},
            });
        }
    }

    if (root.contains(QStringLiteral("structuralComparison"))) {
        const QJsonObject c = root.value(QStringLiteral("structuralComparison")).toObject();
        b += QStringLiteral("<h2>Structural firmware comparison</h2>");
        const QJsonObject sum = c.value(QStringLiteral("summary")).toObject();
        b += kvHtml({
            {tr("Image A"), c.value(QStringLiteral("nameA")).toString() + QStringLiteral(" (") + c.value(QStringLiteral("sha256A")).toString() + QStringLiteral(")")},
            {tr("Image B"), c.value(QStringLiteral("nameB")).toString() + QStringLiteral(" (") + c.value(QStringLiteral("sha256B")).toString() + QStringLiteral(")")},
            {tr("Added / removed"), QString::number(static_cast<qint64>(sum.value(QStringLiteral("added")).toDouble())) + QStringLiteral(" / ") + QString::number(static_cast<qint64>(sum.value(QStringLiteral("removed")).toDouble()))},
            {tr("Content / metadata changed"), QString::number(static_cast<qint64>(sum.value(QStringLiteral("contentChanged")).toDouble())) + QStringLiteral(" / ") + QString::number(static_cast<qint64>(sum.value(QStringLiteral("metadataChanged")).toDouble()))},
            {tr("Moved / relocated"), QString::number(static_cast<qint64>(sum.value(QStringLiteral("moved")).toDouble()))},
            {tr("Unchanged matched files"), QString::number(static_cast<qint64>(c.value(QStringLiteral("unchangedCount")).toDouble()))},
        });
        if (!c.value(QStringLiteral("warnings")).toArray().isEmpty()) {
            for (const QJsonValue &w : c.value(QStringLiteral("warnings")).toArray())
                b += QStringLiteral("<p class=\"callout\">") + esc(w.toString()) + QStringLiteral("</p>");
        }
        QList<QStringList> rows;
        for (const QJsonValue &v : c.value(QStringLiteral("entries")).toArray()) {
            const QJsonObject e = v.toObject();
            rows.push_back({
                esc(e.value(QStringLiteral("kindLabel")).toString()),
                esc(e.value(QStringLiteral("nodeType")).toString()) + QStringLiteral("<br><span class=\"mono\">") + esc(e.value(QStringLiteral("guid")).toString()) + QStringLiteral("</span>"),
                QStringLiteral("<strong>") + esc(e.value(QStringLiteral("name")).toString()) + QStringLiteral("</strong><br>") + esc(e.value(QStringLiteral("details")).toString()),
                QStringLiteral("<span class=\"mono\">") + esc(e.value(QStringLiteral("oldOffset")).toString()) + QStringLiteral(" &rarr; ") + esc(e.value(QStringLiteral("newOffset")).toString()) + QStringLiteral("</span>"),
                esc(e.value(QStringLiteral("confidence")).toString()),
            });
        }
        if (!rows.isEmpty())
            b += htmlTable({tr("Change"), tr("Node"), tr("Details"), tr("Offsets"), tr("Confidence")}, rows);
    }

    if (root.contains(QStringLiteral("aml"))) {
        const QJsonObject a = root.value(QStringLiteral("aml")).toObject();
        b += QStringLiteral("<h2>ACPI/AML namespace analysis</h2>");
        b += QStringLiteral("<p class=\"callout\">") + esc(a.value(QStringLiteral("summary")).toString()) + QStringLiteral("</p>");
        const QJsonArray objects = a.value(QStringLiteral("objects")).toArray();
        QList<QStringList> rows;
        int shown = 0;
        for (const QJsonValue &v : objects) {
            if (++shown > 300) {
                b += QStringLiteral("<p class=\"meta\">Further namespace objects omitted from bounded HTML rendering; use JSON report for all retained objects.</p>");
                break;
            }
            const QJsonObject o = v.toObject();
            rows.push_back({esc(o.value(QStringLiteral("kind")).toString()), esc(o.value(QStringLiteral("name")).toString()),
                            esc(o.value(QStringLiteral("tableSignature")).toString()) + QStringLiteral(" <span class=\"mono\">") + esc(o.value(QStringLiteral("amlOffset")).toString()) + QStringLiteral("</span>"),
                            esc(o.value(QStringLiteral("confidence")).toString())});
        }
        if (!rows.isEmpty())
            b += htmlTable({tr("Kind"), tr("Namespace object"), tr("Table / AML offset"), tr("Confidence")}, rows);
    }
    if (root.contains(QStringLiteral("securityInventory"))) {
        const QJsonObject si = root.value(QStringLiteral("securityInventory")).toObject();
        b += QStringLiteral("<h2>UEFI security inventory (structural metadata only)</h2>");
        b += QStringLiteral("<p class=\"callout\">") + esc(si.value(QStringLiteral("summary")).toString()) + QStringLiteral(" Cryptographic verification, trust establishment and runtime configuration were not performed.</p>");
        const QJsonArray items = si.value(QStringLiteral("items")).toArray();
        QList<QStringList> rows;
        int shown = 0;
        for (const QJsonValue &v : items) {
            if (++shown > 200)
                break;
            const QJsonObject o = v.toObject();
            rows.push_back({esc(o.value(QStringLiteral("category")).toString()), esc(o.value(QStringLiteral("label")).toString()),
                            esc(o.value(QStringLiteral("parseState")).toString()), esc(o.value(QStringLiteral("confidence")).toString()),
                            esc(o.value(QStringLiteral("detail")).toString().left(220))});
        }
        if (!rows.isEmpty())
            b += htmlTable({tr("Category"), tr("Item"), tr("Parse state"), tr("Confidence"), tr("Detail")}, rows);
    }
    if (root.contains(QStringLiteral("components"))) {
        const QJsonObject ci = root.value(QStringLiteral("components")).toObject();
        b += QStringLiteral("<h2>Third-party component identification and advisory matches</h2>");
        b += QStringLiteral("<p class=\"callout\">") + esc(ci.value(QStringLiteral("summary")).toString()) + QStringLiteral(" Identifications and advisory version matches are offline evidence indicators, not vulnerability confirmations.</p>");
        const QJsonArray comps = ci.value(QStringLiteral("components")).toArray();
        QList<QStringList> rows;
        int shown = 0;
        for (const QJsonValue &v : comps) {
            if (++shown > 200)
                break;
            const QJsonObject o = v.toObject();
            QStringList evidenceParts;
            for (const QJsonValue &ev : o.value(QStringLiteral("evidence")).toArray())
                evidenceParts << ev.toString();
            rows.push_back({esc(o.value(QStringLiteral("name")).toString()), esc(o.value(QStringLiteral("vendor")).toString()),
                            esc(o.value(QStringLiteral("version")).toString()), esc(o.value(QStringLiteral("identificationState")).toString()),
                            esc(o.value(QStringLiteral("confidence")).toString()),
                            esc(evidenceParts.join(QStringLiteral(" | ")).left(200))});
        }
        if (!rows.isEmpty())
            b += htmlTable({tr("Component"), tr("Vendor"), tr("Version"), tr("Identification"), tr("Confidence"), tr("Evidence")}, rows);
        const QJsonArray advs = ci.value(QStringLiteral("advisories")).toArray();
        if (!advs.isEmpty()) {
            QList<QStringList> arows;
            for (const QJsonValue &v : advs) {
                if (arows.size() >= 100)
                    break;
                const QJsonObject o = v.toObject();
                arows.push_back({esc(o.value(QStringLiteral("advisoryId")).toString()), esc(o.value(QStringLiteral("componentName")).toString()),
                                 esc(o.value(QStringLiteral("matchedVersion")).toString()), esc(o.value(QStringLiteral("matchState")).toString()),
                                 esc(o.value(QStringLiteral("applicabilityNote")).toString())});
            }
            b += htmlTable({tr("Advisory"), tr("Component"), tr("Matched version"), tr("Match state"), tr("Applicability")}, arows);
        }
    }
    if (root.contains(QStringLiteral("semanticComparison"))) {
        const QJsonObject sc = root.value(QStringLiteral("semanticComparison")).toObject();
        b += QStringLiteral("<h2>Semantic comparison</h2><p class=\"callout\">") + esc(sc.value(QStringLiteral("summary")).toString()) + QStringLiteral("</p>");
        b += QStringLiteral("<p class=\"meta\">") + esc(sc.value(QStringLiteral("limits")).toString()) + QStringLiteral("</p>");
    }
    if (root.contains(QStringLiteral("embeddedResearch"))) {
        const QJsonObject er = root.value(QStringLiteral("embeddedResearch")).toObject();
        b += QStringLiteral("<h2>Embedded layout, device-tree and boot-chain research</h2>");
        b += QStringLiteral("<p class=\"callout\">") + esc(er.value(QStringLiteral("summary")).toString()) + QStringLiteral(" Static declarations, observations and inferred references are distinct; boot behavior is not established.</p>");
        QList<QStringList> rows;
        const QJsonArray comps = er.value(QStringLiteral("bootComponents")).toArray();
        int shown = 0;
        for (const QJsonValue &v : comps) {
            if (++shown > 80)
                break;
            const QJsonObject o = v.toObject();
            rows.push_back({esc(o.value(QStringLiteral("kind")).toString()), esc(o.value(QStringLiteral("name")).toString()),
                            esc(o.value(QStringLiteral("evidence")).toString()), esc(o.value(QStringLiteral("architecture")).toString()),
                            esc(o.value(QStringLiteral("sha256")).toString().left(24))});
        }
        if (!rows.isEmpty())
            b += htmlTable({tr("Boot component"), tr("Name"), tr("Evidence"), tr("Architecture"), tr("SHA-256 prefix")}, rows);
        QList<QStringList> rrows;
        const QJsonArray rels = er.value(QStringLiteral("bootRelationships")).toArray();
        shown = 0;
        for (const QJsonValue &v : rels) {
            if (++shown > 120)
                break;
            const QJsonObject o = v.toObject();
            rrows.push_back({esc(o.value(QStringLiteral("fromId")).toString()), esc(o.value(QStringLiteral("kind")).toString()),
                             esc(o.value(QStringLiteral("toId")).toString()), esc(o.value(QStringLiteral("evidence")).toString()),
                             esc(o.value(QStringLiteral("explanation")).toString().left(180))});
        }
        if (!rrows.isEmpty())
            b += htmlTable({tr("From"), tr("Relationship"), tr("To"), tr("Evidence"), tr("Explanation")}, rrows);
    }
    b += QStringLiteral("<h2>Limitations</h2><ul class=\"limits\">");
    for (const QJsonValue &v : root.value(QStringLiteral("limitations")).toArray())
        b += QStringLiteral("<li>") + esc(v.toString()) + QStringLiteral("</li>");
    b += QStringLiteral("</ul>");
    return htmlDocument(QStringLiteral("FirmwareScope Report"), b);
}

// ---------------------------------------------------------------------------
// Text / PDF
// ---------------------------------------------------------------------------

struct TextLine {
    QString text;
    int style = 0; // 0 body, 1 title, 2 heading, 3 mono
};

void addHeading(std::vector<TextLine> &lines, const QString &text)
{
    lines.push_back({QString(), 0});
    lines.push_back({text, 2});
}

void addKv(std::vector<TextLine> &lines, const QString &key, const QString &value)
{
    lines.push_back({key + QStringLiteral(": ") + value, 0});
}

std::vector<TextLine> buildTextLines(const ReportInput &input, const ReportOptions &options)
{
    std::vector<TextLine> lines;
    const QString generated = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    lines.push_back({QStringLiteral("FirmwareScope Analysis Report"), 1});
    lines.push_back({QStringLiteral("Generated %1 | FirmwareScope %2 | Parser %3").arg(generated, QString::fromLatin1(kAppVersion), QString::fromLatin1(kParserVersion)), 3});

    addHeading(lines, tr("Image identity"));
    addKv(lines, tr("Label"), input.imageLabel);
    addKv(lines, tr("Path"), input.imagePath);
    addKv(lines, tr("SHA-256"), input.sha256);
    if (input.image) {
        addKv(lines, tr("Size"), QStringLiteral("%1 bytes").arg(input.image->imageSize));
        addKv(lines, tr("Detected format"), input.image->detection.description);
        addKv(lines, tr("Detection confidence"), QString::fromLatin1(confidenceKey(input.image->detection.confidence)));
        addKv(lines, tr("Detection evidence"), input.image->detection.evidence);
        addKv(lines, tr("Parser version"), input.image->parserVersion);
    }

    if (input.findings) {
        addHeading(lines, tr("Integrity and security findings"));
        if (input.findings->empty()) {
            lines.push_back({tr("No findings were produced."), 0});
        }
        for (const Finding &f : *input.findings) {
            lines.push_back({QStringLiteral("[%1] (%2 / %3) %4").arg(f.id, f.severity, f.confidence, f.title), 0});
            lines.push_back({QStringLiteral("  %1 | %2 | %3").arg(f.category, formatOffset(f.offset), f.source), 3});
            lines.push_back({QStringLiteral("  ") + f.description, 0});
            if (!f.evidence.isEmpty())
                lines.push_back({QStringLiteral("  Evidence: ") + f.evidence, 0});
            if (!f.specRef.isEmpty())
                lines.push_back({QStringLiteral("  Reference: ") + f.specRef, 0});
            if (!f.recommendation.isEmpty())
                lines.push_back({QStringLiteral("  Guidance: ") + f.recommendation, 0});
        }
    }

    if (input.image) {
        addHeading(lines, tr("Structural summary"));
        const auto &st = input.image->stats;
        addKv(lines, tr("Nodes"), QString::number(st.nodeCount));
        addKv(lines, tr("Firmware volumes"), QString::number(st.firmwareVolumeCount));
        addKv(lines, tr("FFS files"), QString::number(st.fileCount));
        addKv(lines, tr("Sections"), QString::number(st.sectionCount));
        addKv(lines, tr("Compressed / decoded / unsupported sections"), QStringLiteral("%1 / %2 / %3").arg(st.compressedSectionCount).arg(st.decodedSectionCount).arg(st.unsupportedSectionCount));
        addKv(lines, tr("Decompressed bytes (bounded)"), QString::number(st.decompressedBytes));
        addKv(lines, tr("Free-space bytes"), QString::number(st.freeSpaceBytes));
        for (const QString &w : input.image->warnings)
            lines.push_back({QStringLiteral("Warning: ") + w, 0});
    }

    if (input.executables) {
        addHeading(lines, tr("Executables"));
        if (input.executables->empty())
            lines.push_back({tr("No validated executable images were identified."), 0});
        for (const ExecutableInfo &e : *input.executables) {
            lines.push_back({QStringLiteral("%1 | %2 | entry %3 | %4 sections | %5 imports | %6 exports")
                                 .arg(e.format, e.arch, formatOffset(e.entryPoint))
                                 .arg(e.sections.size())
                                 .arg(e.imports.size())
                                 .arg(e.exports.size()),
                             0});
            for (const QString &w : e.warnings)
                lines.push_back({QStringLiteral("  Warning: ") + w, 0});
        }
    }

    if (input.acpi) {
        addHeading(lines, tr("ACPI tables"));
        if (input.acpi->tables.empty())
            lines.push_back({tr("No validated ACPI tables were discovered."), 0});
        for (const AcpiTable &t : input.acpi->tables) {
            lines.push_back({QStringLiteral("%1 | %2 | %3 bytes | offset %4 | checksum %5")
                                 .arg(t.signature, t.summary)
                                 .arg(t.declaredLength)
                                 .arg(formatOffset(t.offset), t.checksumValid ? tr("valid") : tr("mismatch")),
                             0});
            for (const AcpiField &f : t.fields)
                lines.push_back({QStringLiteral("  ") + f.name + QStringLiteral(": ") + f.value, 0});
            for (const QString &w : t.warnings)
                lines.push_back({QStringLiteral("  Warning: ") + w, 0});
        }
    }

    if (input.entropy) {
        addHeading(lines, tr("Entropy analysis"));
        if (!input.entropy->ok) {
            lines.push_back({input.entropy->error, 0});
        } else {
            addKv(lines, tr("Window size"), QStringLiteral("%1 bytes").arg(input.entropy->windowSize));
            addKv(lines, tr("Mean / minimum / maximum entropy"), QStringLiteral("%1 / %2 / %3 bits/byte").arg(input.entropy->meanEntropy, 0, 'f', 3).arg(input.entropy->minEntropy, 0, 'f', 3).arg(input.entropy->maxEntropy, 0, 'f', 3));
            addKv(lines, tr("Windows at or above 7.5 bits/byte"), QString::number(input.entropy->highEntropyWindows));
            lines.push_back({tr("Note: high entropy may indicate compression, encryption or random data; it is not proof of encryption."), 0});
        }
    }

    if (input.strings) {
        addHeading(lines, tr("Extracted strings"));
        const size_t cap = std::min<size_t>(input.strings->strings.size(), std::min<uint32_t>(options.maxStrings, 500));
        addKv(lines, tr("Strings recorded / shown"), QStringLiteral("%1 / %2").arg(input.strings->totalFound).arg(cap));
        for (size_t i = 0; i < cap; ++i) {
            const auto &s = input.strings->strings[i];
            lines.push_back({QStringLiteral("%1  [%2]  %3").arg(formatOffset(s.offset), s.encoding, s.text), 3});
        }
    }

    if (input.signatures) {
        addHeading(lines, tr("Signature scan"));
        const size_t cap = std::min<size_t>(input.signatures->hits.size(), 500);
        addKv(lines, tr("Hits shown"), QStringLiteral("%1 of %2").arg(cap).arg(input.signatures->hits.size()));
        for (size_t i = 0; i < cap; ++i) {
            const auto &h = input.signatures->hits[i];
            lines.push_back({QStringLiteral("%1  [%2]  %3 - %4").arg(formatOffset(h.offset), h.confidence, h.name, h.detail), 0});
        }
    }

    if (input.statistics) {
        const auto &s = *input.statistics;
        addHeading(lines, tr("Byte statistics"));
        addKv(lines, tr("Printable byte ratio"), QStringLiteral("%1%").arg(s.printableRatio * 100.0, 0, 'f', 2));
        addKv(lines, tr("Zero / erased bytes"), QStringLiteral("%1 / %2").arg(s.zeroBytes).arg(s.erasedBytes));
        addKv(lines, tr("Large zero / erased runs"), QStringLiteral("%1 / %2").arg(s.zeroRunCount).arg(s.erasedRunCount));
        addKv(lines, tr("Duplicate block groups / block size"), QStringLiteral("%1 / %2 bytes").arg(s.duplicateGroups).arg(s.duplicateBlockSize));
    }

    if (input.rawCompare) {
        addHeading(lines, tr("Raw binary comparison"));
        const auto &c = *input.rawCompare;
        if (!c.ok) {
            lines.push_back({c.error, 0});
        } else {
            addKv(lines, tr("Size A / B"), QStringLiteral("%1 / %2 bytes").arg(c.sizeA).arg(c.sizeB));
            addKv(lines, tr("Equal bytes"), QString::number(c.equalBytes));
            addKv(lines, tr("Changed bytes in A / B"), QStringLiteral("%1 / %2").arg(c.changedBytesA).arg(c.changedBytesB));
            addKv(lines, tr("Only in A / only in B"), QStringLiteral("%1 / %2").arg(c.removedBytes).arg(c.insertedBytes));
            addKv(lines, tr("Segments (before cap)"), QString::number(c.segmentCount));
            addKv(lines, tr("Algorithm"), c.algorithmNote);
        }
    }

    if (input.structuralCompare) {
        addHeading(lines, tr("Structural firmware comparison"));
        const auto &c = *input.structuralCompare;
        addKv(lines, tr("Image A"), input.comparisonNameA + QStringLiteral(" | ") + input.comparisonShaA);
        addKv(lines, tr("Image B"), input.comparisonNameB + QStringLiteral(" | ") + input.comparisonShaB);
        addKv(lines, tr("Added / removed"), QStringLiteral("%1 / %2").arg(c.added).arg(c.removed));
        addKv(lines, tr("Content changed / metadata changed"), QStringLiteral("%1 / %2").arg(c.contentChanged).arg(c.metadataChanged));
        addKv(lines, tr("Moved / relocated"), QString::number(c.moved));
        addKv(lines, tr("Unchanged matched files"), QString::number(c.unchangedCount));
        for (const QString &w : c.warnings)
            lines.push_back({QStringLiteral("Warning: ") + w, 0});
        const size_t cap = std::min<size_t>(c.entries.size(), 2000);
        for (size_t i = 0; i < cap; ++i) {
            const auto &e = c.entries[i];
            lines.push_back({QStringLiteral("[%1] %2 | %3 | %4 | %5 -> %6 | confidence: %7")
                                 .arg(structuralChangeLabel(e.kind), e.nodeType, e.name,
                                      e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset),
                                      e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset),
                                      e.guid, e.confidence),
                             0});
            lines.push_back({QStringLiteral("  ") + e.details, 0});
        }
    }

    if (input.aml) {
        addHeading(lines, tr("ACPI/AML namespace analysis"));
        addKv(lines, tr("Backend"), input.aml->backend);
        addKv(lines, tr("Summary"), input.aml->summary);
        int shown = 0;
        for (const AmlObject &obj : input.aml->objects) {
            if (++shown > 200) {
                lines.push_back({tr("... further namespace objects omitted (use JSON report)"), 0});
                break;
            }
            lines.push_back({QStringLiteral("%1 | %2 | table %3 @ %4 | %5").arg(obj.kind, obj.name, obj.tableSignature, formatOffset(obj.amlOffset), obj.confidence), 0});
        }
        for (const QString &w : input.aml->warnings)
            lines.push_back({QStringLiteral("Warning: ") + w, 0});
    }
    if (input.securityInventory) {
        addHeading(lines, tr("UEFI security inventory (structural metadata only)"));
        addKv(lines, tr("Summary"), input.securityInventory->summary);
        addKv(lines, tr("Verified / trusted / runtime-verified"), QStringLiteral("%1 / %2 / %3").arg(input.securityInventory->cryptographicallyVerifiedCount).arg(input.securityInventory->trustEstablishedCount).arg(input.securityInventory->runtimeConfigurationVerifiedCount));
        int shown = 0;
        for (const SecurityInventoryItem &item : input.securityInventory->items) {
            if (++shown > 200) {
                lines.push_back({tr("... further security items omitted (use JSON report)"), 0});
                break;
            }
            lines.push_back({QStringLiteral("%1 | %2 | %3 | %4 | %5").arg(item.category, item.label, item.parseState, item.confidence, item.detail.left(240)), 0});
        }
    }
    if (input.components) {
        addHeading(lines, tr("Third-party component identification"));
        addKv(lines, tr("Summary"), input.components->summary);
        int shown = 0;
        for (const ComponentFinding &c : input.components->components) {
            if (++shown > 200) {
                lines.push_back({tr("... further component findings omitted (use JSON report)"), 0});
                break;
            }
            lines.push_back({QStringLiteral("%1 | vendor=%2 | version=%3 | state=%4 | %5 | evidence=%6")
                                 .arg(c.name, c.vendor.isEmpty() ? tr("unknown") : c.vendor,
                                      c.version.isEmpty() ? tr("unknown") : c.version, c.identificationState, c.confidence,
                                      c.evidence.join(QStringLiteral(" ; ")).left(300)),
                             0});
        }
        for (const AdvisoryMatch &a : input.components->advisories)
            lines.push_back({tr("Advisory indicator %1 | %2 %3 | %4 | not a vulnerability confirmation").arg(a.advisoryId, a.componentName, a.matchedVersion, a.matchState), 0});
    }
    if (input.semanticComparison) {
        addHeading(lines, tr("Semantic comparison"));
        addKv(lines, tr("Summary"), input.semanticComparison->summary);
        addKv(lines, tr("Interpretation limit"), tr("Hashes, metadata and structural similarity do not prove behavioral equivalence."));
    }
    addHeading(lines, tr("Limitations"));
    const QJsonObject json = buildJson(input, options);
    for (const QJsonValue &v : json.value(QStringLiteral("limitations")).toArray())
        lines.push_back({QStringLiteral("- ") + v.toString(), 0});
    if (input.embeddedResearch && input.embeddedResearch->ok) {
        const EmbeddedResearchResult &r = *input.embeddedResearch;
        addHeading(lines, tr("Embedded layout, device-tree and boot-chain research"));
        addKv(lines, tr("Format"), r.formatKey);
        addKv(lines, tr("Artifacts / ranges / device trees"), QStringLiteral("%1 / %2 / %3").arg(r.artifacts.size()).arg(r.addressRanges.size()).arg(r.deviceTrees.size()));
        addKv(lines, tr("Boot components / relationships / topology edges"), QStringLiteral("%1 / %2 / %3").arg(r.bootComponents.size()).arg(r.bootRelationships.size()).arg(r.topologyEdges.size()));
        lines.push_back({tr("Evidence classes distinguish declared metadata, observed byte structure, inferred references and unknown/unresolved links; static metadata does not prove runtime boot behavior."), 3});
        int shown = 0;
        for (const BootComponent &c : r.bootComponents) {
            if (++shown > 60)
                break;
            lines.push_back({QStringLiteral("[%1/%2] %3 %4").arg(researchEvidenceKey(c.evidence), c.kind, c.id, c.name), 0});
        }
        shown = 0;
        for (const BootRelationship &rel : r.bootRelationships) {
            if (++shown > 80)
                break;
            lines.push_back({QStringLiteral("  %1 --%2[%3]--> %4").arg(rel.fromId, rel.kind, researchEvidenceKey(rel.evidence), rel.resolved ? rel.toId : QStringLiteral("unresolved:%1").arg(rel.targetName)), 0});
        }
    }
    return lines;
}

QString pdfSafe(const QString &input)
{
    QString out;
    out.reserve(input.size());
    for (const QChar c : input) {
        const ushort u = c.unicode();
        switch (u) {
        case 0x0102:
        case 0x0103: out.append(u == 0x0102 ? QLatin1Char('A') : QLatin1Char('a')); break; // Ă ă
        case 0x00C2:
        case 0x00E2: out.append(u == 0x00C2 ? QLatin1Char('A') : QLatin1Char('a')); break; // Â â
        case 0x00CE:
        case 0x00EE: out.append(u == 0x00CE ? QLatin1Char('I') : QLatin1Char('i')); break; // Î î
        case 0x0218:
        case 0x0219: out.append(u == 0x0218 ? QLatin1Char('S') : QLatin1Char('s')); break; // Ș ș
        case 0x021A:
        case 0x021B: out.append(u == 0x021A ? QLatin1Char('T') : QLatin1Char('t')); break; // Ț ț
        case 0x2013:
        case 0x2014: out.append(QLatin1Char('-')); break;
        case 0x2018:
        case 0x2019: out.append(QLatin1Char('\'')); break;
        case 0x201C:
        case 0x201D: out.append(QLatin1Char('"')); break;
        case 0x2026: out.append(QStringLiteral("...")); break;
        case 0x2192: out.append(QStringLiteral("->")); break;
        case 0x00A0: out.append(QLatin1Char(' ')); break;
        default:
            if (u >= 0x20 && u <= 0x7E)
                out.append(static_cast<char>(u));
            else if (u >= 0xA0 && u <= 0xFF)
                out.append(c);
            else
                out.append(QLatin1Char('?'));
            break;
        }
    }
    return out;
}

QString pdfEscape(const QString &s)
{
    QString out;
    out.reserve(s.size() + 8);
    for (const QChar c : s) {
        const ushort u = c.unicode();
        if (u == '\\' || u == '(' || u == ')')
            out.append(QLatin1Char('\\'));
        if (u <= 0xFF)
            out.append(static_cast<char>(u));
        else
            out.append(QLatin1Char('?'));
    }
    return out;
}

std::vector<QString> wrapText(const QString &text, int width)
{
    std::vector<QString> out;
    if (width < 8)
        width = 8;
    const QStringList paragraphs = text.split(QLatin1Char('\n'));
    for (const QString &para : paragraphs) {
        if (para.isEmpty()) {
            out.push_back(QString());
            continue;
        }
        QString line;
        const QStringList words = para.split(QLatin1Char(' '), Qt::KeepEmptyParts);
        for (const QString &word : words) {
            QString w = word;
            if (line.isEmpty()) {
                while (w.size() > width) {
                    out.push_back(w.left(width));
                    w = w.mid(width);
                }
                line = w;
            } else if (line.size() + 1 + w.size() <= width) {
                line += QLatin1Char(' ') + w;
            } else {
                out.push_back(line);
                line.clear();
                while (w.size() > width) {
                    out.push_back(w.left(width));
                    w = w.mid(width);
                }
                line = w;
            }
        }
        out.push_back(line);
    }
    return out;
}

QByteArray buildPdf(const std::vector<TextLine> &lines)
{
    struct PdfPageLine {
        QString text;
        int font = 1;
        double size = 9.5;
        double leading = 12.0;
    };
    std::vector<std::vector<PdfPageLine>> pages;
    pages.emplace_back();
    const double top = 800.0;
    const double bottom = 52.0;
    double y = top;
    auto newPage = [&]() {
        pages.emplace_back();
        y = top;
    };
    for (const TextLine &line : lines) {
        int font = 1;
        double size = 9.5;
        double leading = 12.0;
        int width = 104;
        QString text = pdfSafe(line.text);
        if (line.style == 1) {
            font = 2;
            size = 17;
            leading = 24;
            width = 62;
            text = pdfSafe(line.text);
        } else if (line.style == 2) {
            font = 2;
            size = 11.5;
            leading = 17;
            width = 86;
        } else if (line.style == 3) {
            font = 3;
            size = 7.8;
            leading = 10.2;
            width = 122;
        }
        // Add a little space before headings and after blocks.
        if (line.style == 1 || line.style == 2) {
            if (y < top - 1.0)
                y -= 6.0;
        }
        for (const QString &wrapped : wrapText(text, width)) {
            if (y < bottom + leading) {
                newPage();
            }
            pages.back().push_back({wrapped, font, size, leading});
            y -= leading;
        }
    }
    if (pages.size() == 1 && pages.front().empty()) {
        pages.front().push_back({QStringLiteral("FirmwareScope report (no content)"), 1, 9.5, 12.0});
    }

    auto fontName = [](int font) -> QByteArray {
        switch (font) {
        case 2: return "/F2";
        case 3: return "/F3";
        default: return "/F1";
        }
    };
    std::vector<QByteArray> streams;
    streams.reserve(pages.size());
    for (size_t pi = 0; pi < pages.size(); ++pi) {
        QByteArray content;
        content += "BT\n";
        double yPos = top;
        for (const PdfPageLine &line : pages[pi]) {
            content += fontName(line.font) + " " + QByteArray::number(line.size, 'f', 1) + " Tf 1 0 0 1 42 " + QByteArray::number(yPos, 'f', 2) + " Tm (" + pdfEscape(line.text).toLatin1() + ") Tj\n";
            yPos -= line.leading;
        }
        content += "/F1 8 Tf 1 0 0 1 42 24 Tm (FirmwareScope " + QByteArray(kAppVersion) + " - page " + QByteArray::number(pi + 1) + " of " + QByteArray::number(pages.size()) + ") Tj\n";
        content += "ET\n";
        streams.push_back(std::move(content));
    }

    const size_t pageCount = pages.size();
    const size_t pageObjStart = 6;
    std::vector<QByteArray> objects(pageObjStart + pageCount * 2);
    auto setObj = [&](size_t num, const QByteArray &body) { objects[num] = body; };
    setObj(1, "<< /Type /Catalog /Pages 2 0 R >>");
    QByteArray kids;
    for (size_t i = 0; i < pageCount; ++i)
        kids += QByteArray::number(pageObjStart + i * 2 + 1) + " 0 R ";
    setObj(2, "<< /Type /Pages /Kids [ " + kids + "] /Count " + QByteArray::number(pageCount) + " >>");
    setObj(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
    setObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
    setObj(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>");
    for (size_t i = 0; i < pageCount; ++i) {
        const size_t contentObj = pageObjStart + i * 2;
        const size_t pageObj = contentObj + 1;
        setObj(contentObj, "<< /Length " + QByteArray::number(streams[i].size()) + " >>\nstream\n" + streams[i] + "endstream");
        setObj(pageObj, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] "
                        "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents " +
                            QByteArray::number(contentObj) + " 0 R >>");
    }

    QByteArray pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
    std::vector<size_t> offsets(objects.size(), 0);
    for (size_t i = 1; i < objects.size(); ++i) {
        offsets[i] = static_cast<size_t>(pdf.size());
        pdf += QByteArray::number(i) + " 0 obj\n" + objects[i] + "\nendobj\n";
    }
    const size_t xrefStart = static_cast<size_t>(pdf.size());
    pdf += "xref\n0 " + QByteArray::number(objects.size()) + "\n";
    pdf += "0000000000 65535 f \n";
    for (size_t i = 1; i < objects.size(); ++i)
        pdf += QByteArray::number(static_cast<qulonglong>(offsets[i])).rightJustified(10, '0') + " 00000 n \n";
    pdf += "trailer\n<< /Size " + QByteArray::number(objects.size()) + " /Root 1 0 R >>\nstartxref\n" + QByteArray::number(xrefStart) + "\n%%EOF\n";
    return pdf;
}

QString csvCellInternal(const QString &value, bool protectFormula)
{
    QString v = value;
    if (protectFormula && !v.isEmpty()) {
        const QChar first = v.at(0);
        if (first == QLatin1Char('=') || first == QLatin1Char('+') || first == QLatin1Char('-') || first == QLatin1Char('@') || first == QLatin1Char('\t') || first == QLatin1Char('\r')) {
            v.prepend(QLatin1Char('\''));
        }
    }
    v.replace(QLatin1Char('"'), QStringLiteral("\"\""));
    return QLatin1Char('"') + v + QLatin1Char('"');
}

QByteArray renderCsvRows(const QList<QStringList> &rows)
{
    QString out;
    for (const QStringList &row : rows) {
        QStringList cells;
        cells.reserve(row.size());
        for (const QString &cell : row)
            cells << csvCellInternal(cell, true);
        out += cells.join(QLatin1Char(',')) + QLatin1Char('\n');
    }
    return out.toUtf8();
}

QByteArray renderReportCsv(const ReportInput &input, const ReportOptions &options)
{
    QList<QStringList> rows;
    rows.push_back({QStringLiteral("section"), QStringLiteral("item"), QStringLiteral("field"), QStringLiteral("value")});
    auto add = [&](const QString &section, const QString &item, const QString &field, const QString &value) {
        rows.push_back({section, item, field, value});
    };
    add(QStringLiteral("report"), QStringLiteral("metadata"), QStringLiteral("generatedAt"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    add(QStringLiteral("report"), QStringLiteral("metadata"), QStringLiteral("applicationVersion"), QString::fromLatin1(kAppVersion));
    add(QStringLiteral("image"), input.imageLabel, QStringLiteral("path"), input.imagePath);
    add(QStringLiteral("image"), input.imageLabel, QStringLiteral("sha256"), input.sha256);
    if (input.image) {
        add(QStringLiteral("image"), input.imageLabel, QStringLiteral("size"), QString::number(input.image->imageSize));
        add(QStringLiteral("image"), input.imageLabel, QStringLiteral("detectedFormat"), input.image->detection.description);
        add(QStringLiteral("image"), input.imageLabel, QStringLiteral("detectionConfidence"), QString::fromLatin1(confidenceKey(input.image->detection.confidence)));
        add(QStringLiteral("image"), input.imageLabel, QStringLiteral("parserVersion"), input.image->parserVersion);
        for (const QString &w : input.image->warnings)
            add(QStringLiteral("parser-warning"), input.imageLabel, QStringLiteral("message"), w);
    }
    if (input.findings) {
        for (const Finding &f : *input.findings) {
            add(QStringLiteral("finding"), f.id, QStringLiteral("severity"), f.severity);
            add(QStringLiteral("finding"), f.id, QStringLiteral("confidence"), f.confidence);
            add(QStringLiteral("finding"), f.id, QStringLiteral("category"), f.category);
            add(QStringLiteral("finding"), f.id, QStringLiteral("title"), f.title);
            add(QStringLiteral("finding"), f.id, QStringLiteral("description"), f.description);
            add(QStringLiteral("finding"), f.id, QStringLiteral("evidence"), f.evidence);
            add(QStringLiteral("finding"), f.id, QStringLiteral("specRef"), f.specRef);
            add(QStringLiteral("finding"), f.id, QStringLiteral("recommendation"), f.recommendation);
            add(QStringLiteral("finding"), f.id, QStringLiteral("offset"), formatOffset(f.offset));
            add(QStringLiteral("finding"), f.id, QStringLiteral("length"), QString::number(f.length));
        }
    }
    if (input.executables) {
        int i = 0;
        for (const auto &e : *input.executables) {
            const QString item = QStringLiteral("executable-%1").arg(++i);
            add(QStringLiteral("executable"), item, QStringLiteral("format"), e.format);
            add(QStringLiteral("executable"), item, QStringLiteral("architecture"), e.arch);
            add(QStringLiteral("executable"), item, QStringLiteral("entryPoint"), formatOffset(e.entryPoint));
            add(QStringLiteral("executable"), item, QStringLiteral("sections"), QString::number(e.sections.size()));
            add(QStringLiteral("executable"), item, QStringLiteral("imports"), QString::number(e.imports.size()));
            add(QStringLiteral("executable"), item, QStringLiteral("exports"), QString::number(e.exports.size()));
            add(QStringLiteral("executable"), item, QStringLiteral("warnings"), e.warnings.join(QStringLiteral(" | ")));
        }
    }
    if (input.acpi) {
        int i = 0;
        for (const auto &t : input.acpi->tables) {
            const QString item = QStringLiteral("%1-%2").arg(t.signature).arg(++i);
            add(QStringLiteral("acpi"), item, QStringLiteral("offset"), formatOffset(t.offset));
            add(QStringLiteral("acpi"), item, QStringLiteral("physicalOffset"), formatOffset(t.physicalOffset));
            add(QStringLiteral("acpi"), item, QStringLiteral("logicalOffset"), formatOffset(t.logicalOffset));
            add(QStringLiteral("acpi"), item, QStringLiteral("sourceKind"), t.sourceKind);
            add(QStringLiteral("acpi"), item, QStringLiteral("provenance"), t.provenance);
            add(QStringLiteral("acpi"), item, QStringLiteral("length"), QString::number(t.declaredLength));
            add(QStringLiteral("acpi"), item, QStringLiteral("checksumValid"), t.checksumValid ? QStringLiteral("true") : QStringLiteral("false"));
            add(QStringLiteral("acpi"), item, QStringLiteral("summary"), t.summary);
            add(QStringLiteral("acpi"), item, QStringLiteral("warnings"), t.warnings.join(QStringLiteral(" | ")));
            for (const auto &f : t.fields)
                add(QStringLiteral("acpi-field"), item, f.name, f.value);
        }
    }
    if (input.entropy) {
        const QString item = QStringLiteral("entropy");
        add(QStringLiteral("analysis"), item, QStringLiteral("ok"), input.entropy->ok ? QStringLiteral("true") : QStringLiteral("false"));
        add(QStringLiteral("analysis"), item, QStringLiteral("windowSize"), QString::number(input.entropy->windowSize));
        add(QStringLiteral("analysis"), item, QStringLiteral("mean"), QString::number(input.entropy->meanEntropy, 'f', 6));
        add(QStringLiteral("analysis"), item, QStringLiteral("min"), QString::number(input.entropy->minEntropy, 'f', 6));
        add(QStringLiteral("analysis"), item, QStringLiteral("max"), QString::number(input.entropy->maxEntropy, 'f', 6));
        add(QStringLiteral("analysis"), item, QStringLiteral("highEntropyWindows"), QString::number(input.entropy->highEntropyWindows));
        add(QStringLiteral("analysis"), item, QStringLiteral("error"), input.entropy->error);
    }
    if (input.strings) {
        add(QStringLiteral("strings"), QStringLiteral("summary"), QStringLiteral("totalFound"), QString::number(input.strings->totalFound));
        const size_t cap = std::min<size_t>(input.strings->strings.size(), options.maxStrings);
        for (size_t i = 0; i < cap; ++i) {
            const auto &s = input.strings->strings[i];
            add(QStringLiteral("string"), QString::number(i), QStringLiteral("offset"), formatOffset(s.offset));
            add(QStringLiteral("string"), QString::number(i), QStringLiteral("encoding"), s.encoding);
            add(QStringLiteral("string"), QString::number(i), QStringLiteral("text"), s.text);
        }
    }
    if (input.signatures) {
        const size_t cap = std::min<size_t>(input.signatures->hits.size(), options.maxSignatures);
        for (size_t i = 0; i < cap; ++i) {
            const auto &h = input.signatures->hits[i];
            const QString item = QString::number(i);
            add(QStringLiteral("signature"), item, QStringLiteral("offset"), formatOffset(h.offset));
            add(QStringLiteral("signature"), item, QStringLiteral("name"), h.name);
            add(QStringLiteral("signature"), item, QStringLiteral("category"), h.category);
            add(QStringLiteral("signature"), item, QStringLiteral("confidence"), h.confidence);
            add(QStringLiteral("signature"), item, QStringLiteral("detail"), h.detail);
        }
    }
    if (input.statistics) {
        const auto &s = *input.statistics;
        add(QStringLiteral("statistics"), QStringLiteral("bytes"), QStringLiteral("total"), QString::number(s.totalBytes));
        add(QStringLiteral("statistics"), QStringLiteral("bytes"), QStringLiteral("printableRatio"), QString::number(s.printableRatio, 'f', 6));
        add(QStringLiteral("statistics"), QStringLiteral("bytes"), QStringLiteral("zeroBytes"), QString::number(s.zeroBytes));
        add(QStringLiteral("statistics"), QStringLiteral("bytes"), QStringLiteral("erasedBytes"), QString::number(s.erasedBytes));
        add(QStringLiteral("statistics"), QStringLiteral("duplicates"), QStringLiteral("blockSize"), QString::number(s.duplicateBlockSize));
        add(QStringLiteral("statistics"), QStringLiteral("duplicates"), QStringLiteral("groupCount"), QString::number(s.duplicateGroups));
    }
    if (input.embeddedResearch && input.embeddedResearch->ok) {
        const EmbeddedResearchResult &r = *input.embeddedResearch;
        add(QStringLiteral("embedded-research"), QStringLiteral("summary"), QStringLiteral("formatKey"), r.formatKey);
        add(QStringLiteral("embedded-research"), QStringLiteral("summary"), QStringLiteral("artifacts"), QString::number(r.artifacts.size()));
        add(QStringLiteral("embedded-research"), QStringLiteral("summary"), QStringLiteral("addressRanges"), QString::number(r.addressRanges.size()));
        add(QStringLiteral("embedded-research"), QStringLiteral("summary"), QStringLiteral("deviceTrees"), QString::number(r.deviceTrees.size()));
        add(QStringLiteral("embedded-research"), QStringLiteral("summary"), QStringLiteral("bootComponents"), QString::number(r.bootComponents.size()));
        add(QStringLiteral("embedded-research"), QStringLiteral("summary"), QStringLiteral("bootRelationships"), QString::number(r.bootRelationships.size()));
        int shown = 0;
        for (const BootComponent &c : r.bootComponents) {
            if (++shown > 120)
                break;
            add(QStringLiteral("boot-component"), c.id, QStringLiteral("kind"), c.kind);
            add(QStringLiteral("boot-component"), c.id, QStringLiteral("name"), c.name);
            add(QStringLiteral("boot-component"), c.id, QStringLiteral("evidence"), researchEvidenceKey(c.evidence));
            add(QStringLiteral("boot-component"), c.id, QStringLiteral("architecture"), c.architecture);
            add(QStringLiteral("boot-component"), c.id, QStringLiteral("limitations"), c.limitations.join(QStringLiteral(" | ")));
        }
        shown = 0;
        for (const BootRelationship &rel : r.bootRelationships) {
            if (++shown > 200)
                break;
            add(QStringLiteral("boot-relationship"), rel.id, QStringLiteral("from"), rel.fromId);
            add(QStringLiteral("boot-relationship"), rel.id, QStringLiteral("kind"), rel.kind);
            add(QStringLiteral("boot-relationship"), rel.id, QStringLiteral("to"), rel.resolved ? rel.toId : QStringLiteral("unresolved:%1").arg(rel.targetName));
            add(QStringLiteral("boot-relationship"), rel.id, QStringLiteral("evidence"), researchEvidenceKey(rel.evidence));
            add(QStringLiteral("boot-relationship"), rel.id, QStringLiteral("explanation"), rel.explanation);
        }
    }
    if (input.rawCompare) {
        const auto &c = *input.rawCompare;
        add(QStringLiteral("raw-comparison"), QStringLiteral("summary"), QStringLiteral("ok"), c.ok ? QStringLiteral("true") : QStringLiteral("false"));
        add(QStringLiteral("raw-comparison"), QStringLiteral("summary"), QStringLiteral("equalBytes"), QString::number(c.equalBytes));
        add(QStringLiteral("raw-comparison"), QStringLiteral("summary"), QStringLiteral("changedBytesA"), QString::number(c.changedBytesA));
        add(QStringLiteral("raw-comparison"), QStringLiteral("summary"), QStringLiteral("changedBytesB"), QString::number(c.changedBytesB));
        add(QStringLiteral("raw-comparison"), QStringLiteral("summary"), QStringLiteral("removedBytes"), QString::number(c.removedBytes));
        add(QStringLiteral("raw-comparison"), QStringLiteral("summary"), QStringLiteral("insertedBytes"), QString::number(c.insertedBytes));
        add(QStringLiteral("raw-comparison"), QStringLiteral("summary"), QStringLiteral("algorithmNote"), c.algorithmNote);
    }
    if (input.structuralCompare) {
        const auto &c = *input.structuralCompare;
        for (const auto &e : c.entries) {
            const QString item = structuralChangeKey(e.kind) + QLatin1Char(':') + e.nodeTypeKey;
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("name"), e.name);
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("guid"), e.guid);
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("category"), e.category);
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("details"), e.details);
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("compressionOnly"), e.compressionOnly ? QStringLiteral("true") : QStringLiteral("false"));
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("paddingOnly"), e.paddingOnly ? QStringLiteral("true") : QStringLiteral("false"));
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("relocationMetadataChanged"), e.relocationMetadataChanged ? QStringLiteral("true") : QStringLiteral("false"));
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("oldOffset"), e.oldOffset == kInvalidOffset ? QString() : formatOffset(e.oldOffset));
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("newOffset"), e.newOffset == kInvalidOffset ? QString() : formatOffset(e.newOffset));
            add(QStringLiteral("structural-comparison"), item, QStringLiteral("confidence"), e.confidence);
        }
    }
    return renderCsvRows(rows);
}

QJsonObject comparisonJson(const StructuralCompareResult &c, const QString &nameA, const QString &nameB, const QString &shaA,
                           const QString &shaB, const SemanticComparisonResult *semantic = nullptr)
{
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.structural-comparison.v1"));
    root.insert(QStringLiteral("application"), QString::fromLatin1(kAppName));
    root.insert(QStringLiteral("applicationVersion"), QString::fromLatin1(kAppVersion));
    root.insert(QStringLiteral("methodologyVersion"), QStringLiteral("firmwarescope.comparison.methodology.v2"));
    QJsonObject a;
    a.insert(QStringLiteral("name"), nameA);
    a.insert(QStringLiteral("sha256"), shaA);
    root.insert(QStringLiteral("imageA"), a);
    QJsonObject b;
    b.insert(QStringLiteral("name"), nameB);
    b.insert(QStringLiteral("sha256"), shaB);
    root.insert(QStringLiteral("imageB"), b);
    root.insert(QStringLiteral("ok"), c.ok);
    root.insert(QStringLiteral("error"), c.error);
    root.insert(QStringLiteral("comparable"), c.comparable);
    root.insert(QStringLiteral("truncated"), c.truncated);
    root.insert(QStringLiteral("entriesTotal"), double(c.entriesTotal));
    root.insert(QStringLiteral("unchangedCount"), double(c.unchangedCount));
    QJsonObject summary;
    summary.insert(QStringLiteral("added"), double(c.added));
    summary.insert(QStringLiteral("removed"), double(c.removed));
    summary.insert(QStringLiteral("contentChanged"), double(c.contentChanged));
    summary.insert(QStringLiteral("metadataChanged"), double(c.metadataChanged));
    summary.insert(QStringLiteral("moved"), double(c.moved));
    summary.insert(QStringLiteral("firmwareVolumesCompared"), double(c.firmwareVolumesCompared));
    summary.insert(QStringLiteral("filesCompared"), double(c.filesCompared));
    root.insert(QStringLiteral("summary"), summary);
    root.insert(QStringLiteral("warnings"), warningsToJson(c.warnings));
    QJsonArray entries;
    for (const auto &e : c.entries) {
        QJsonObject o;
        o.insert(QStringLiteral("kind"), structuralChangeKey(e.kind));
        o.insert(QStringLiteral("kindLabel"), structuralChangeLabel(e.kind));
        o.insert(QStringLiteral("category"), e.category);
        o.insert(QStringLiteral("nodeType"), e.nodeType);
        o.insert(QStringLiteral("nodeTypeKey"), e.nodeTypeKey);
        o.insert(QStringLiteral("name"), e.name);
        o.insert(QStringLiteral("guid"), e.guid);
        o.insert(QStringLiteral("key"), e.key);
        o.insert(QStringLiteral("oldStableKey"), e.oldStableKey);
        o.insert(QStringLiteral("newStableKey"), e.newStableKey);
        o.insert(QStringLiteral("details"), e.details);
        o.insert(QStringLiteral("oldOffset"), e.oldOffset == kInvalidOffset ? QString() : formatOffset(e.oldOffset));
        o.insert(QStringLiteral("newOffset"), e.newOffset == kInvalidOffset ? QString() : formatOffset(e.newOffset));
        o.insert(QStringLiteral("oldSize"), double(e.oldSize));
        o.insert(QStringLiteral("newSize"), double(e.newSize));
        o.insert(QStringLiteral("confidence"), e.confidence);
        o.insert(QStringLiteral("parserUncertainty"), e.parserUncertainty);
        o.insert(QStringLiteral("compressionOnly"), e.compressionOnly);
        o.insert(QStringLiteral("paddingOnly"), e.paddingOnly);
        o.insert(QStringLiteral("relocationMetadataChanged"), e.relocationMetadataChanged);
        o.insert(QStringLiteral("depth"), e.depth);
        o.insert(QStringLiteral("oldIntegrity"), e.oldIntegrity);
        o.insert(QStringLiteral("newIntegrity"), e.newIntegrity);
        o.insert(QStringLiteral("oldHash"), e.oldHash);
        o.insert(QStringLiteral("newHash"), e.newHash);
        entries.append(o);
    }
    root.insert(QStringLiteral("entries"), entries);
    if (semantic)
        root.insert(QStringLiteral("semantic"), semanticComparisonToJson(*semantic));
    root.insert(QStringLiteral("limitations"), warningsToJson({
                                                   tr("Structural comparison is limited to parsed UEFI firmware volumes and their files/sections."),
                                                   tr("Duplicate GUIDs are paired deterministically, and content-identical moves are reported as probable rather than certain."),
                                                   tr("Unsupported compressed content is compared as raw bytes, not as decoded structures."),
                                               }));
    return root;
}

QByteArray comparisonCsv(const StructuralCompareResult &c)
{
    QList<QStringList> rows;
    rows.push_back({QStringLiteral("change"), QStringLiteral("category"), QStringLiteral("nodeType"), QStringLiteral("name"),
                    QStringLiteral("guid"), QStringLiteral("details"), QStringLiteral("oldOffset"), QStringLiteral("newOffset"),
                    QStringLiteral("oldSize"), QStringLiteral("newSize"), QStringLiteral("confidence"),
                    QStringLiteral("compressionOnly"), QStringLiteral("paddingOnly"), QStringLiteral("relocationMetadataChanged"),
                    QStringLiteral("depth"), QStringLiteral("oldStableKey"), QStringLiteral("newStableKey"),
                    QStringLiteral("oldIntegrity"), QStringLiteral("newIntegrity"), QStringLiteral("oldHash"), QStringLiteral("newHash")});
    for (const auto &e : c.entries) {
        rows.push_back({
            structuralChangeKey(e.kind),
            e.category,
            e.nodeTypeKey,
            e.name,
            e.guid,
            e.details,
            e.oldOffset == kInvalidOffset ? QString() : formatOffset(e.oldOffset),
            e.newOffset == kInvalidOffset ? QString() : formatOffset(e.newOffset),
            QString::number(e.oldSize),
            QString::number(e.newSize),
            e.confidence,
            e.compressionOnly ? QStringLiteral("true") : QStringLiteral("false"),
            e.paddingOnly ? QStringLiteral("true") : QStringLiteral("false"),
            e.relocationMetadataChanged ? QStringLiteral("true") : QStringLiteral("false"),
            QString::number(e.depth),
            e.oldStableKey,
            e.newStableKey,
            e.oldIntegrity,
            e.newIntegrity,
            e.oldHash,
            e.newHash,
        });
    }
    return renderCsvRows(rows);
}

QByteArray comparisonHtml(const StructuralCompareResult &c, const QString &nameA, const QString &nameB, const QString &shaA,
                          const QString &shaB, const SemanticComparisonResult *semantic = nullptr)
{
    QString b;
    b += QStringLiteral("<header><div class=\"eyebrow\">FirmwareScope &middot; Structural Comparison</div><h1>Firmware Comparison Report</h1><div class=\"meta\">Methodology firmwarescope.comparison.methodology.v2 &middot; deterministic output (no wall-clock timestamp)</div></header>");
    b += QStringLiteral("<h2>Inputs</h2>");
    b += kvHtml({
        {tr("Image A"), nameA + QStringLiteral(" | ") + shaA},
        {tr("Image B"), nameB + QStringLiteral(" | ") + shaB},
        {tr("Firmware volumes compared"), QString::number(c.firmwareVolumesCompared)},
        {tr("Files compared / unchanged"), QStringLiteral("%1 / %2").arg(c.filesCompared).arg(c.unchangedCount)},
        {tr("Added / removed"), QStringLiteral("%1 / %2").arg(c.added).arg(c.removed)},
        {tr("Content changed / metadata changed"), QStringLiteral("%1 / %2").arg(c.contentChanged).arg(c.metadataChanged)},
        {tr("Moved / relocated"), QString::number(c.moved)},
        {tr("Truncated"), c.truncated ? tr("yes (entry cap reached)") : tr("no")},
    });
    for (const QString &w : c.warnings)
        b += QStringLiteral("<p class=\"callout\">") + esc(w) + QStringLiteral("</p>");
    b += QStringLiteral("<h2>Differences</h2>");
    QList<QStringList> rows;
    for (const auto &e : c.entries) {
        rows.push_back({
            esc(structuralChangeLabel(e.kind)),
            esc(e.nodeType) + QStringLiteral("<br><span class=\"mono\">") + esc(e.guid) + QStringLiteral("</span>"),
            QStringLiteral("<strong>") + esc(e.name) + QStringLiteral("</strong><br>") + esc(e.details),
            QStringLiteral("<span class=\"mono\">") + esc(e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset)) + QStringLiteral(" &rarr; ") + esc(e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset)) + QStringLiteral("</span>"),
            esc(e.category) + QStringLiteral(" &middot; ") + esc(e.confidence) + (e.parserUncertainty ? QStringLiteral("<br>") + esc(tr("parser uncertainty")) : QString()) + (e.compressionOnly ? QStringLiteral("<br>") + esc(tr("compression-only")) : QString()) + (e.paddingOnly ? QStringLiteral("<br>") + esc(tr("padding-only")) : QString()) + (e.relocationMetadataChanged ? QStringLiteral("<br>") + esc(tr("relocation metadata changed")) : QString()),
        });
    }
    if (rows.isEmpty())
        b += QStringLiteral("<p>No structural differences were recorded.</p>");
    else
        b += htmlTable({tr("Change"), tr("Node"), tr("Details"), tr("Offsets"), tr("Confidence")}, rows);
    if (semantic && semantic->ok) {
        b += QStringLiteral("<h2>Semantic comparison</h2><p class=\"callout\">") + esc(semantic->summary) + QStringLiteral("</p>");
        QList<QStringList> srows;
        int n = 0;
        for (const SemanticComponentEntry &e : semantic->entries) {
            if (++n > 500) {
                b += QStringLiteral("<p>") + esc(tr("Further semantic entries omitted from bounded HTML rendering; use JSON export for all retained entries.")) + QStringLiteral("</p>");
                break;
            }
            srows.push_back({esc(e.changeClass), esc(e.layer), esc(e.name) + QStringLiteral("<br><span class=\"mono\">") + esc(e.guid) + QStringLiteral("</span>"),
                             esc(e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset)) + QStringLiteral(" &rarr; ") + esc(e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset)),
                             esc(e.confidence) + QStringLiteral("<br>") + esc(e.details)});
        }
        if (!srows.isEmpty())
            b += htmlTable({tr("Class"), tr("Layer"), tr("Component"), tr("Offsets"), tr("Details")}, srows);
        if (!semantic->acpiTables.isEmpty()) {
            QList<QStringList> arows;
            for (const AcpiTableComparison &t : semantic->acpiTables) {
                arows.push_back({esc(t.signature), esc(t.oemTableId), esc(t.change),
                                 QString::number(t.oldLength) + QStringLiteral(" / ") + QString::number(t.newLength),
                                 esc(t.methodsAdded.mid(0, 12).join(QStringLiteral(", "))) + QStringLiteral("<br>removed: ") + esc(t.methodsRemoved.mid(0, 12).join(QStringLiteral(", ")))});
            }
            b += QStringLiteral("<h3>ACPI table/method comparison</h3>") + htmlTable({tr("Signature"), tr("OEM Table ID"), tr("Change"), tr("Length A/B"), tr("Methods added / removed")}, arows);
        }
    }
    b += QStringLiteral("<h2>Limitations</h2><ul class=\"limits\">") + QStringLiteral("<li>") + esc(tr("Structural comparison covers parsed firmware volumes, files and sections only.")) + QStringLiteral("</li>") + QStringLiteral("<li>") + esc(tr("Duplicate GUIDs are paired deterministically. Content-identical moves are probable, not certain, identity matches.")) + QStringLiteral("</li>") + QStringLiteral("<li>") + esc(tr("No authenticity or vulnerability conclusion is implied by presence, absence or content of a difference.")) + QStringLiteral("</li></ul>");
    return htmlDocument(QStringLiteral("FirmwareScope Structural Comparison"), b).toUtf8();
}

} // namespace

QString reportFormatKey(ReportFormat format)
{
    switch (format) {
    case ReportFormat::Json: return QStringLiteral("json");
    case ReportFormat::Csv: return QStringLiteral("csv");
    case ReportFormat::Html: return QStringLiteral("html");
    case ReportFormat::Pdf: return QStringLiteral("pdf");
    case ReportFormat::Text: return QStringLiteral("txt");
    }
    return QStringLiteral("json");
}

bool parseReportFormat(const QString &key, ReportFormat &out)
{
    const QString k = key.trimmed().toLower();
    if (k == QStringLiteral("json")) {
        out = ReportFormat::Json;
        return true;
    }
    if (k == QStringLiteral("csv")) {
        out = ReportFormat::Csv;
        return true;
    }
    if (k == QStringLiteral("html") || k == QStringLiteral("htm")) {
        out = ReportFormat::Html;
        return true;
    }
    if (k == QStringLiteral("pdf")) {
        out = ReportFormat::Pdf;
        return true;
    }
    if (k == QStringLiteral("txt") || k == QStringLiteral("text")) {
        out = ReportFormat::Text;
        return true;
    }
    return false;
}

QString csvCell(const QString &value)
{
    return csvCellInternal(value, true);
}

QByteArray renderReport(const ReportInput &input, ReportFormat format, const ReportOptions &options, QString *error)
{
    if (options.maxNodes == 0 || options.maxNodes > 200000) {
        if (error)
            *error = tr("Invalid report option: maxNodes must be between 1 and 200000.");
        return {};
    }
    try {
        switch (format) {
        case ReportFormat::Json: {
            const QJsonObject root = buildJson(input, options);
            return QJsonDocument(root).toJson(QJsonDocument::Indented);
        }
        case ReportFormat::Csv:
            return renderReportCsv(input, options);
        case ReportFormat::Html: {
            const QJsonObject root = buildJson(input, options);
            return renderHtml(root).toUtf8();
        }
        case ReportFormat::Text: {
            const auto lines = buildTextLines(input, options);
            QString out;
            for (const TextLine &l : lines)
                out += l.text + QLatin1Char('\n');
            return out.toUtf8();
        }
        case ReportFormat::Pdf: {
            const auto lines = buildTextLines(input, options);
            return buildPdf(lines);
        }
        }
    } catch (const std::exception &e) {
        if (error)
            *error = tr("Report generation failed: %1").arg(QString::fromUtf8(e.what()));
        return {};
    }
    if (error)
        *error = tr("Unsupported report format.");
    return {};
}

QByteArray renderComparisonExport(const StructuralCompareResult &comparison, ReportFormat format, const QString &nameA,
                                  const QString &nameB, const QString &shaA, const QString &shaB, QString *error,
                                  const SemanticComparisonResult *semantic)
{
    if (format == ReportFormat::Json) {
        QJsonObject root = comparisonJson(comparison, nameA, nameB, shaA, shaB, semantic);
        return QJsonDocument(root).toJson(QJsonDocument::Indented);
    }
    if (format == ReportFormat::Csv)
        return comparisonCsv(comparison);
    if (format == ReportFormat::Html)
        return comparisonHtml(comparison, nameA, nameB, shaA, shaB, semantic);
    if (error)
        *error = tr("Structural comparison export supports JSON, CSV and HTML.");
    return {};
}

QByteArray renderUpdateSummary(const UpdateSummary &summary, ReportFormat format, const QString &oldName, const QString &newName,
                               const QString &oldSha, const QString &newSha, QString *error)
{
    if (!summary.ok) {
        if (error)
            *error = summary.error;
        return {};
    }
    if (format == ReportFormat::Json) {
        QJsonObject root = updateSummaryToJson(summary);
        root.insert(QStringLiteral("old"), QJsonObject{{QStringLiteral("name"), oldName}, {QStringLiteral("sha256"), oldSha}});
        root.insert(QStringLiteral("new"), QJsonObject{{QStringLiteral("name"), newName}, {QStringLiteral("sha256"), newSha}});
        return QJsonDocument(root).toJson(QJsonDocument::Indented);
    }
    if (format != ReportFormat::Text && format != ReportFormat::Html) {
        if (error)
            *error = tr("The update summary supports text, JSON and HTML.");
        return {};
    }
    if (format == ReportFormat::Html) {
        QString b = QStringLiteral("<header><div class=\"eyebrow\">FirmwareScope</div><h1>") + esc(tr("Firmware update summary")) + QStringLiteral("</h1></header>");
        b += kvHtml({{tr("Old image"), oldName + QStringLiteral(" | ") + oldSha}, {tr("New image"), newName + QStringLiteral(" | ") + newSha}});
        b += QStringLiteral("<p class=\"callout\">") + esc(summary.headline()) + QStringLiteral("</p>");
        const auto section = [&b](const QString &title, const QStringList &headers, const QList<QStringList> &rows, const QString &empty) {
            b += QStringLiteral("<h2>") + esc(title) + QStringLiteral("</h2>");
            b += rows.isEmpty() ? QStringLiteral("<p>") + esc(empty) + QStringLiteral("</p>") : htmlTable(headers, rows, false);
        };
        QList<QStringList> rows;
        for (const UpdateProtectionChange &p : summary.protections)
            rows.push_back({updateProtectionLabel(p), p.subject, p.detail});
        section(tr("Protections"), {tr("Change"), tr("Subject"), tr("Details")}, rows, tr("No change in the checked protections."));
        rows.clear();
        for (const UpdateMicrocodeChange &m : summary.microcode)
            rows.push_back({updateMicrocodeText(m)});
        section(tr("Processor microcode"), {tr("Change")}, rows, tr("No change in the Intel microcode updates."));
        rows.clear();
        for (const UpdateModuleChange &m : summary.modules)
            rows.push_back({updateModuleChangeLabel(m.change), updateModuleName(m), m.guid, m.fileType, updateVersionText(m), updateSizeText(m)});
        section(tr("Modules"), {tr("Change"), tr("Name"), tr("GUID"), tr("Type"), tr("Version"), tr("Size")}, rows, tr("No module changed."));
        b += QStringLiteral("<h2>") + esc(tr("Limits of this summary")) + QStringLiteral("</h2><ul>");
        for (const QString &l : summary.limitations)
            b += QStringLiteral("<li>") + esc(l) + QStringLiteral("</li>");
        b += QStringLiteral("</ul>");
        return htmlDocument(tr("Firmware update summary"), b).toUtf8();
    }
    QStringList lines{tr("Firmware update summary"), tr("Old: %1").arg(oldName), QStringLiteral("  sha256 ") + oldSha, tr("New: %1").arg(newName), QStringLiteral("  sha256 ") + newSha, QString(), summary.headline()};
    const auto heading = [&lines](const QString &title) {
        lines << QString() << title;
    };
    heading(tr("Protections"));
    for (const UpdateProtectionChange &p : summary.protections)
        lines << QStringLiteral("  %1  %2: %3").arg(updateProtectionLabel(p), printableLine(p.subject), p.detail);
    if (summary.protections.isEmpty())
        lines << QStringLiteral("  ") + tr("No change in the checked protections.");
    heading(tr("Processor microcode"));
    for (const UpdateMicrocodeChange &m : summary.microcode)
        lines << QStringLiteral("  ") + updateMicrocodeText(m);
    if (summary.microcode.isEmpty())
        lines << QStringLiteral("  ") + tr("No change in the Intel microcode updates.");
    for (const QString &change : {QStringLiteral("removed"), QStringLiteral("added"), QStringLiteral("changed")}) {
        const int count = summary.moduleCount(change);
        if (count == 0)
            continue;
        heading(QStringLiteral("%1 (%2)").arg(updateModuleChangeLabel(change)).arg(count));
        for (const UpdateModuleChange &m : summary.modules) {
            if (m.change != change)
                continue;
            const QString version = printableLine(updateVersionText(m));
            lines << QStringLiteral("  %1  %2%3").arg(printableLine(updateModuleName(m)), updateSizeText(m), version.isEmpty() ? QString() : QStringLiteral("  ") + tr("version %1").arg(version));
        }
    }
    heading(tr("Limits of this summary"));
    for (const QString &l : summary.limitations)
        lines << QStringLiteral("  ") + l;
    return lines.join(QLatin1Char('\n')).toUtf8() + '\n';
}

QByteArray renderRevisionComparisonExport(const RevisionComparisonResult &comparison, ReportFormat format, const QString &nameA,
                                          const QString &nameB, const QString &shaA, const QString &shaB, QString *error)
{
    if (format != ReportFormat::Json && format != ReportFormat::Html) {
        if (error)
            *error = tr("Revision comparison report supports JSON and HTML.");
        return {};
    }
    if (!comparison.ok) {
        if (error)
            *error = comparison.error.isEmpty() ? tr("Revision comparison did not complete.") : comparison.error;
        return {};
    }
    if (format == ReportFormat::Json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.comparison-report.v2"));
        root.insert(QStringLiteral("application"), QString::fromLatin1(kAppName));
        root.insert(QStringLiteral("applicationVersion"), QString::fromLatin1(kAppVersion));
        root.insert(QStringLiteral("methodologyVersion"), comparison.methodology);
        QJsonObject a;
        a.insert(QStringLiteral("name"), nameA);
        a.insert(QStringLiteral("sha256"), shaA);
        root.insert(QStringLiteral("imageA"), a);
        QJsonObject b;
        b.insert(QStringLiteral("name"), nameB);
        b.insert(QStringLiteral("sha256"), shaB);
        root.insert(QStringLiteral("imageB"), b);
        root.insert(QStringLiteral("structural"), comparisonJson(comparison.structural, nameA, nameB, shaA, shaB));
        QJsonObject summary;
        summary.insert(QStringLiteral("executableChanges"), static_cast<double>(comparison.executableChanges));
        summary.insert(QStringLiteral("relocationChanges"), static_cast<double>(comparison.relocationChanges));
        summary.insert(QStringLiteral("metadataChanges"), static_cast<double>(comparison.metadataChanges));
        summary.insert(QStringLiteral("paddingOnlyChanges"), static_cast<double>(comparison.paddingOnlyChanges));
        summary.insert(QStringLiteral("compressionOnlyChanges"), static_cast<double>(comparison.compressionOnlyChanges));
        summary.insert(QStringLiteral("stringsCompared"), comparison.stringsCompared);
        summary.insert(QStringLiteral("functionsCompared"), comparison.functionsCompared);
        root.insert(QStringLiteral("summary"), summary);
        root.insert(QStringLiteral("evidenceSummary"), comparison.evidenceSummary);
        QJsonObject strings;
        strings.insert(QStringLiteral("uniqueA"), static_cast<double>(comparison.strings.uniqueA));
        strings.insert(QStringLiteral("uniqueB"), static_cast<double>(comparison.strings.uniqueB));
        strings.insert(QStringLiteral("commonUnique"), static_cast<double>(comparison.strings.commonUnique));
        strings.insert(QStringLiteral("onlyA"), static_cast<double>(comparison.strings.onlyA));
        strings.insert(QStringLiteral("onlyB"), static_cast<double>(comparison.strings.onlyB));
        strings.insert(QStringLiteral("truncated"), comparison.strings.truncated);
        QJsonArray onlyA, onlyB;
        for (const QString &s : comparison.strings.onlyASamples)
            onlyA.append(s);
        for (const QString &s : comparison.strings.onlyBSamples)
            onlyB.append(s);
        strings.insert(QStringLiteral("onlyASample"), onlyA);
        strings.insert(QStringLiteral("onlyBSample"), onlyB);
        root.insert(QStringLiteral("strings"), strings);
        QJsonObject funcs;
        funcs.insert(QStringLiteral("compared"), comparison.functionsCompared);
        funcs.insert(QStringLiteral("symbolMatches"), comparison.functions.symbolMatches);
        funcs.insert(QStringLiteral("normalizedMatches"), comparison.functions.normalizedMatches);
        funcs.insert(QStringLiteral("structuralApproximateMatches"), comparison.functions.structuralMatches);
        funcs.insert(QStringLiteral("ambiguousMatches"), comparison.functions.ambiguousMatches);
        funcs.insert(QStringLiteral("onlyOld"), comparison.functions.onlyOld);
        funcs.insert(QStringLiteral("onlyNew"), comparison.functions.onlyNew);
        QJsonArray functionEntries;
        for (const GhidraFunctionMatch &m : comparison.functions.entries) {
            if (functionEntries.size() >= 500)
                break;
            QJsonObject fo;
            fo.insert(QStringLiteral("kind"), ghidraMatchKey(m.kind));
            fo.insert(QStringLiteral("kindLabel"), ghidraMatchLabel(m.kind));
            fo.insert(QStringLiteral("oldName"), m.oldName);
            fo.insert(QStringLiteral("newName"), m.newName);
            fo.insert(QStringLiteral("oldEntry"), m.oldName.isEmpty() ? QString() : formatOffset(m.oldEntry));
            fo.insert(QStringLiteral("newEntry"), m.newName.isEmpty() ? QString() : formatOffset(m.newEntry));
            fo.insert(QStringLiteral("oldFileOffset"), m.oldFileOffset ? formatOffset(*m.oldFileOffset) : QString());
            fo.insert(QStringLiteral("newFileOffset"), m.newFileOffset ? formatOffset(*m.newFileOffset) : QString());
            fo.insert(QStringLiteral("confidence"), m.confidence);
            fo.insert(QStringLiteral("similarity"), m.similarity);
            fo.insert(QStringLiteral("details"), m.details);
            fo.insert(QStringLiteral("pseudocodeChanged"), m.pseudocodeChanged);
            fo.insert(QStringLiteral("instructionsChanged"), m.instructionsChanged);
            fo.insert(QStringLiteral("constantsChanged"), m.constantsChanged);
            fo.insert(QStringLiteral("callRelationshipsChanged"), m.callRelationshipsChanged);
            functionEntries.append(fo);
        }
        funcs.insert(QStringLiteral("entries"), functionEntries);
        root.insert(QStringLiteral("functions"), funcs);
        root.insert(QStringLiteral("warnings"), warningsToJson(comparison.warnings));
        root.insert(QStringLiteral("limitations"), warningsToJson({
                                                       tr("Structural comparison covers parsed UEFI volumes/files/sections and recursively decoded sections only."),
                                                       tr("String differences are set membership over bounded heuristic string extraction; they do not prove behavior or intent."),
                                                       tr("Normalized-sequence, approximate and ambiguous function pairings are heuristics; only symbol identity is a confirmed name match. Decompiled output is tool interpretation."),
                                                       tr("Identical region hashes or relocation-only metadata changes do not establish semantic equivalence by themselves."),
                                                   }));
        return QJsonDocument(root).toJson(QJsonDocument::Indented);
    }

    QString body;
    body += QStringLiteral("<header><div class=\"eyebrow\">FirmwareScope &middot; Revision Comparison</div><h1>Firmware Revision Comparison Report</h1><div class=\"meta\">Methodology %1 &middot; deterministic output (no wall-clock timestamp)</div></header>").arg(esc(comparison.methodology));
    body += QStringLiteral("<h2>Inputs and evidence summary</h2>");
    body += kvHtml({
        {tr("Image A"), nameA + QStringLiteral(" | ") + shaA},
        {tr("Image B"), nameB + QStringLiteral(" | ") + shaB},
        {tr("Evidence summary"), comparison.evidenceSummary},
        {tr("Executable / relocation / metadata changes"), QStringLiteral("%1 / %2 / %3").arg(comparison.executableChanges).arg(comparison.relocationChanges).arg(comparison.metadataChanges)},
        {tr("Padding-only / compression-only"), QStringLiteral("%1 / %2").arg(comparison.paddingOnlyChanges).arg(comparison.compressionOnlyChanges)},
    });
    for (const QString &w : comparison.warnings)
        body += QStringLiteral("<p class=\"callout\">") + esc(w) + QStringLiteral("</p>");
    body += QStringLiteral("<h2>Structural differences</h2>");
    QList<QStringList> rows;
    for (const StructuralDiffEntry &e : comparison.structural.entries) {
        rows.push_back({
            esc(structuralChangeLabel(e.kind)),
            esc(e.nodeType) + QStringLiteral("<br><span class=\"mono\">") + esc(e.guid) + QStringLiteral("</span>"),
            QStringLiteral("<strong>") + esc(e.name) + QStringLiteral("</strong><br>") + esc(e.details),
            QStringLiteral("<span class=\"mono\">") + esc(e.oldOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.oldOffset)) + QStringLiteral(" &rarr; ") + esc(e.newOffset == kInvalidOffset ? QStringLiteral("-") : formatOffset(e.newOffset)) + QStringLiteral("</span>"),
            esc(e.category) + QStringLiteral(" &middot; ") + esc(e.confidence) + (e.compressionOnly ? QStringLiteral("<br>") + esc(tr("compression-only")) : QString()) + (e.paddingOnly ? QStringLiteral("<br>") + esc(tr("padding-only")) : QString()),
        });
    }
    if (rows.isEmpty())
        body += QStringLiteral("<p>No structural differences were recorded.</p>");
    else
        body += htmlTable({tr("Change"), tr("Node"), tr("Details"), tr("Offsets"), tr("Confidence")}, rows);

    body += QStringLiteral("<h2>Extracted string sets</h2>");
    if (!comparison.stringsCompared) {
        body += QStringLiteral("<p>String-set comparison was not performed.</p>");
    } else {
        body += kvHtml({
            {tr("Unique strings A / B"), QStringLiteral("%1 / %2").arg(comparison.strings.uniqueA).arg(comparison.strings.uniqueB)},
            {tr("Common / only A / only B"), QStringLiteral("%1 / %2 / %3").arg(comparison.strings.commonUnique).arg(comparison.strings.onlyA).arg(comparison.strings.onlyB)},
            {tr("Sample list truncated"), comparison.strings.truncated ? tr("yes") : tr("no")},
        });
        QList<QStringList> stringRows;
        const size_t n = std::max(comparison.strings.onlyASamples.size(), comparison.strings.onlyBSamples.size());
        for (size_t i = 0; i < n && i < 200; ++i) {
            const QString a = i < comparison.strings.onlyASamples.size() ? comparison.strings.onlyASamples[i] : QString();
            const QString b = i < comparison.strings.onlyBSamples.size() ? comparison.strings.onlyBSamples[i] : QString();
            stringRows.push_back({QStringLiteral("<span class=\"mono\">") + esc(a) + QStringLiteral("</span>"), QStringLiteral("<span class=\"mono\">") + esc(b) + QStringLiteral("</span>")});
        }
        if (!stringRows.isEmpty())
            body += htmlTable({tr("Only in A (sample)"), tr("Only in B (sample)")}, stringRows);
    }

    body += QStringLiteral("<h2>Imported function comparison</h2>");
    if (!comparison.functionsCompared) {
        body += QStringLiteral("<p>Imported function comparison was not performed; completed Ghidra analyses for both revisions are required.</p>");
    } else {
        body += kvHtml({
            {tr("Symbol identity / normalized sequence"), QStringLiteral("%1 / %2").arg(comparison.functions.symbolMatches).arg(comparison.functions.normalizedMatches)},
            {tr("Approximate / ambiguous"), QStringLiteral("%1 / %2").arg(comparison.functions.structuralMatches).arg(comparison.functions.ambiguousMatches)},
            {tr("Only in A / only in B"), QStringLiteral("%1 / %2").arg(comparison.functions.onlyOld).arg(comparison.functions.onlyNew)},
        });
        QList<QStringList> fnRows;
        for (const GhidraFunctionMatch &m : comparison.functions.entries) {
            if (fnRows.size() >= 500)
                break;
            fnRows.push_back({
                esc(ghidraMatchLabel(m.kind)),
                esc(m.oldName) + QStringLiteral(" &rarr; ") + esc(m.newName),
                QStringLiteral("<span class=\"mono\">") + esc(m.oldFileOffset ? formatOffset(*m.oldFileOffset) : QStringLiteral("-")) + QStringLiteral(" &rarr; ") + esc(m.newFileOffset ? formatOffset(*m.newFileOffset) : QStringLiteral("-")) + QStringLiteral("</span>"),
                esc(m.confidence) + QStringLiteral(" &middot; ") + esc(m.details) +
                    (m.pseudocodeChanged ? QStringLiteral("<br>") + esc(tr("decompiled text differs")) : QString()) +
                    (m.instructionsChanged ? QStringLiteral("<br>") + esc(tr("instructions differ")) : QString()),
            });
        }
        if (!fnRows.isEmpty())
            body += htmlTable({tr("Match class"), tr("Functions"), tr("Mapped files"), tr("Evidence")}, fnRows);
    }
    body += QStringLiteral("<h2>Limitations</h2><ul class=\"limits\">") + QStringLiteral("<li>") + esc(tr("Structural comparison covers parsed firmware structures only; unsupported compressed payloads are compared as raw bytes.")) + QStringLiteral("</li>") + QStringLiteral("<li>") + esc(tr("String sets are bounded heuristic extraction; presence/absence does not prove behavior or intent.")) + QStringLiteral("</li>") + QStringLiteral("<li>") + esc(tr("Function matching beyond unique symbol identity is heuristic; decompiler output is not verified source code.")) + QStringLiteral("</li>") + QStringLiteral("<li>") + esc(tr("Identical hashes of individual regions or relocation-only metadata differences do not establish semantic equivalence.")) + QStringLiteral("</li>") + QStringLiteral("</ul>");
    return htmlDocument(QStringLiteral("FirmwareScope Revision Comparison"), body).toUtf8();
}

bool writeReportFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error)
{
    const QFileInfo fi(path);
    if (path.trimmed().isEmpty() || fi.fileName().isEmpty()) {
        if (error)
            *error = tr("No output file path was provided.");
        return false;
    }
    const QString dirPath = fi.absolutePath();
    const QByteArray dirEncoded = QFile::encodeName(dirPath);
    const QByteArray destEncoded = QFile::encodeName(fi.absoluteFilePath());
    struct stat dirStat {};
    if (::stat(dirEncoded.constData(), &dirStat) != 0 || !S_ISDIR(dirStat.st_mode)) {
        if (error)
            *error = tr("Output directory does not exist: %1").arg(dirPath);
        return false;
    }
    const QByteArray tempName = ".firmwareScope-report-" + QUuid::createUuid().toString(QUuid::Id128).toLatin1() + ".part";
    const QByteArray tempPath = dirEncoded + "/" + tempName;
    const int fd = ::open(tempPath.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        if (error)
            *error = tr("Cannot create temporary report file: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    size_t done = 0;
    bool ok = true;
    QString err;
    while (done < static_cast<size_t>(bytes.size())) {
        const ssize_t n = ::write(fd, bytes.constData() + done, static_cast<size_t>(bytes.size()) - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            err = tr("Writing report failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
            ok = false;
            break;
        }
        done += static_cast<size_t>(n);
    }
    if (ok && ::fsync(fd) != 0) {
        err = tr("Flushing report failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        ok = false;
    }
    ::close(fd);
    if (ok) {
        if (overwrite) {
            if (::rename(tempPath.constData(), destEncoded.constData()) != 0) {
                ok = false;
                err = tr("Publishing report failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
            }
        } else {
            if (::link(tempPath.constData(), destEncoded.constData()) != 0) {
                ok = false;
                if (errno == EEXIST)
                    err = tr("Output file already exists; refusing to overwrite: %1").arg(fi.absoluteFilePath());
                else
                    err = tr("Publishing report without overwrite failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
            }
        }
    }
    ::unlink(tempPath.constData());
    if (ok) {
        const int dirFd = ::open(dirEncoded.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirFd >= 0) {
            ::fsync(dirFd);
            ::close(dirFd);
        }
    }
    if (!ok) {
        if (error)
            *error = err;
        return false;
    }
    return true;
}

} // namespace fs
