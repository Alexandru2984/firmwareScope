#include "cli/Cli.h"

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "comparison/SemanticCompare.h"
#include "component/ComponentInventory.h"
#include "security/SecurityInventory.h"
#include "analysis/Analysis.h"
#include "comparison/Compare.h"
#include "core/Diagnostics.h"
#include "core/Hash.h"
#include "core/Version.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "firmware/StructureScanner.h"
#include "reporting/Reporting.h"
#include "search/Search.h"
#include "tools/ToolManager.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>

#include <csignal>
#include <cstdio>
#include <iostream>

namespace fs {
namespace {

constexpr int kExitOk = 0;
constexpr int kExitInput = 2;
constexpr int kExitAnalysis = 3;
constexpr int kExitCompare = 4;
constexpr int kExitExport = 5;
constexpr int kExitUsage = 64;
constexpr int kExitCancelled = 130;

CancellationToken gCliToken;

void handleSignal(int)
{
    gCliToken.cancel();
}

struct CliError {
    int code = kExitAnalysis;
    QString message;
};

void printOut(const QString &text)
{
    std::cout << text.toUtf8().constData();
    if (!text.endsWith(QLatin1Char('\n')))
        std::cout << '\n';
    std::cout.flush();
}

void printErr(const QString &message, bool json)
{
    if (json) {
        QJsonObject o;
        o.insert(QStringLiteral("ok"), false);
        o.insert(QStringLiteral("error"), message);
        std::cerr << QJsonDocument(o).toJson(QJsonDocument::Compact).constData() << '\n';
    } else {
        std::cerr << "Error: " << message.toUtf8().constData() << '\n';
    }
    std::cerr.flush();
}

QString jsonText(const QJsonObject &o)
{
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Indented));
}

QJsonObject toolObject()
{
    QJsonObject t;
    t.insert(QStringLiteral("name"), QString::fromLatin1(kAppName));
    t.insert(QStringLiteral("version"), QString::fromLatin1(kAppVersion));
    return t;
}

QJsonObject imageObject(const QString &path, const ByteSource &source, const QString &sha256)
{
    QJsonObject o;
    o.insert(QStringLiteral("path"), QFileInfo(path).absoluteFilePath());
    o.insert(QStringLiteral("size"), double(source.size()));
    o.insert(QStringLiteral("sha256"), sha256);
    return o;
}

QJsonObject detectionObject(const FormatDetection &d)
{
    QJsonObject o;
    o.insert(QStringLiteral("id"), d.id);
    o.insert(QStringLiteral("description"), d.description);
    o.insert(QStringLiteral("confidence"), QString::fromLatin1(confidenceKey(d.confidence)));
    o.insert(QStringLiteral("evidence"), d.evidence);
    if (d.embeddedFvOffset != kInvalidOffset) {
        o.insert(QStringLiteral("embeddedFvOffset"), QStringLiteral("0x%1").arg(d.embeddedFvOffset, 0, 16));
        o.insert(QStringLiteral("embeddedFvLength"), double(d.embeddedFvLength));
    }
    return o;
}

QJsonObject statsObject(const ParseStatistics &s)
{
    QJsonObject o;
    o.insert(QStringLiteral("nodeCount"), double(s.nodeCount));
    o.insert(QStringLiteral("firmwareVolumeCount"), double(s.firmwareVolumeCount));
    o.insert(QStringLiteral("fileCount"), double(s.fileCount));
    o.insert(QStringLiteral("sectionCount"), double(s.sectionCount));
    o.insert(QStringLiteral("compressedSectionCount"), double(s.compressedSectionCount));
    o.insert(QStringLiteral("decodedSectionCount"), double(s.decodedSectionCount));
    o.insert(QStringLiteral("unsupportedSectionCount"), double(s.unsupportedSectionCount));
    o.insert(QStringLiteral("executableSectionCount"), double(s.executableSectionCount));
    o.insert(QStringLiteral("decompressedBytes"), double(s.decompressedBytes));
    o.insert(QStringLiteral("freeSpaceBytes"), double(s.freeSpaceBytes));
    o.insert(QStringLiteral("maxDepthReached"), s.maxDepthReached);
    o.insert(QStringLiteral("nodeLimitReached"), s.nodeLimitReached);
    return o;
}

QJsonArray stringArray(const QStringList &list)
{
    QJsonArray a;
    for (const QString &s : list)
        a.append(s);
    return a;
}

QJsonObject findingObject(const Finding &f)
{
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
    o.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(f.offset, 0, 16));
    o.insert(QStringLiteral("length"), double(f.length));
    return o;
}

std::shared_ptr<const ByteSource> loadImage(const QString &path, CliError &err)
{
    try {
        return FileByteSource::open(path);
    } catch (const std::exception &e) {
        err = {kExitInput, QStringLiteral("Cannot open '%1': %2").arg(path, QString::fromUtf8(e.what()))};
        return nullptr;
    }
}

std::unique_ptr<FirmwareImage> parseOrThrow(const std::shared_ptr<const ByteSource> &source, ParseOptions opts, CliError &err)
{
    try {
        return parseFirmware(source, opts, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        err = {kExitAnalysis, QStringLiteral("Firmware parsing failed: %1").arg(QString::fromUtf8(e.what()))};
        return nullptr;
    }
}

const char *kHelp = R"HELP(FirmwareScope - offline, read-only firmware analysis workstation

Usage:
  firmwareScope [file ...]                 Launch the native graphical application (optional files to open)
  firmwareScope <command> [options]

Commands:
  inspect <image> [--json] [--max-depth N] [--max-nodes N]
      Detect the format and print the parsed firmware structure.
  hash <image> [--json]
      Compute SHA-256, SHA-1 and MD5 (all read-only, streaming).
  strings <image> [--json] [--min N] [--max-results N]
      Extract ASCII, UTF-8, UTF-16LE and UTF-16BE string candidates.
  entropy <image> [--json] [--window-size N]
      Compute Shannon entropy over fixed-size windows (default 4096 bytes).
  validate <image> [--json]
      Run structural parsing, ACPI discovery, executable discovery, entropy analysis
      and evidence-based integrity review. Not a security certification.
  compare <a> <b> [--json] [--structural] [--format json|csv|html] [--output FILE] [--force]
      Compare two images. Raw binary comparison is the default; --structural compares
      parsed UEFI volumes, files and sections.
  report <image> --format html|json|csv|pdf|txt --output FILE [--force]
                 [--min N] [--window-size N] [--max-nodes N]
      Generate a report containing actual analysis results, provenance and limitations.
  acpi <image> [--iasl PATH] [--no-iasl] [--json]
      Discover ACPI tables and run optional ACPICA iasl disassembly/namespace analysis.
  security <image> [--json]
      Read-only UEFI security inventory (signature lists, certificates, references, capsule metadata).
  sbom <image> [--format spdx|cyclonedx|json] [--output FILE [--force]]
      [--component-db FILE] [--advisory-db FILE]
      Offline component inventory and validated SPDX 2.3 / CycloneDX 1.5 SBOM export.
  doctor [--json]
      Check runtime dependencies, version metadata and optional local tools without network access.
  --help, -h                               Show this help.
  --version                                Show version information.

Exit codes:
  0   success
  2   input file cannot be opened or read
  3   parsing/analysis failed or requested operation is unsupported
  4   comparison could not be completed
  5   output file could not be written (including refusal to overwrite without --force)
  64  invalid command line
  130 cancelled by signal (Ctrl+C)

Safety:
  FirmwareScope never flashes or modifies firmware, never executes code found in an image,
  never accesses raw devices or /dev/mem, and never requires network or root privileges.
)HELP";

struct OptionReader {
    QStringList args;
    int index = 0;
    bool json = false;

    bool hasNext() const { return index < args.size(); }
    QString peek() const { return index < args.size() ? args[index] : QString(); }
    QString take() { return index < args.size() ? args[index++] : QString(); }
};

bool needValue(OptionReader &r, const QString &option, QString &out, CliError &err)
{
    if (!r.hasNext()) {
        err = {kExitUsage, QStringLiteral("Option %1 requires a value.").arg(option)};
        return false;
    }
    out = r.args[r.index++];
    return true;
}

int cmdInspect(OptionReader r, const QString &path, int maxDepth, int maxNodes, bool dummy)
{
    Q_UNUSED(dummy);
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    ParseOptions opts;
    if (maxDepth > 0)
        opts.maxDepth = maxDepth;
    auto image = parseOrThrow(source, opts, err);
    if (!image) {
        printErr(err.message, r.json);
        return err.code;
    }
    const QString sha = sha256Hex(*source);

    std::vector<std::pair<const FirmwareNode *, int>> stack;
    stack.push_back({image->root.get(), 0});
    QJsonArray nodes;
    while (!stack.empty()) {
        auto [node, depth] = stack.back();
        stack.pop_back();
        if (!node)
            continue;
        if (nodes.size() >= maxNodes)
            break;
        if (r.json) {
            QJsonObject o;
            o.insert(QStringLiteral("depth"), depth);
            o.insert(QStringLiteral("typeKey"), QString::fromLatin1(nodeTypeKey(node->type)));
            o.insert(QStringLiteral("type"), nodeTypeLabel(node->type));
            o.insert(QStringLiteral("name"), node->name);
            if (node->guid)
                o.insert(QStringLiteral("guid"), QString::fromStdString(node->guid->toString()));
            o.insert(QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(node->physicalOffset, 0, 16));
            o.insert(QStringLiteral("logicalOffset"), QStringLiteral("0x%1").arg(node->logicalOffset, 0, 16));
            o.insert(QStringLiteral("size"), double(node->size));
            o.insert(QStringLiteral("headerSize"), double(node->headerSize));
            o.insert(QStringLiteral("sourceKind"), node->derived ? QStringLiteral("derived") : QStringLiteral("original"));
            o.insert(QStringLiteral("provenance"), node->provenance);
            o.insert(QStringLiteral("integrity"), node->integrity);
            o.insert(QStringLiteral("supported"), node->supported);
            o.insert(QStringLiteral("attributes"), QStringLiteral("0x%1").arg(node->attributes, 0, 16));
            o.insert(QStringLiteral("attributesText"), node->attributesText);
            if (!node->moduleRole.isEmpty()) {
                o.insert(QStringLiteral("moduleRole"), node->moduleRole);
                o.insert(QStringLiteral("moduleRoleEvidence"), node->moduleRoleEvidence);
            }
            if (!node->warnings.isEmpty())
                o.insert(QStringLiteral("warnings"), stringArray(node->warnings));
            nodes.append(o);
        } else {
            QString line = QString(depth * 2, QLatin1Char(' '));
            line += QStringLiteral("%1  phys=%2 log=%3 size=%4").arg(nodeTypeLabel(node->type), formatOffset(node->physicalOffset), formatOffset(node->logicalOffset)).arg(node->size);
            if (node->guid)
                line += QStringLiteral("  guid=%1").arg(QString::fromStdString(node->guid->toString()));
            if (!node->name.isEmpty())
                line += QStringLiteral("  name=\"%1\"").arg(node->name);
            if (!node->moduleRole.isEmpty())
                line += QStringLiteral("  role=%1").arg(node->moduleRole);
            if (node->derived)
                line += QStringLiteral("  [derived: %1]").arg(node->provenance);
            if (node->integrity != "valid" && node->integrity != "not-applicable")
                line += QStringLiteral("  integrity=%1").arg(node->integrity);
            if (!node->warnings.isEmpty())
                line += QStringLiteral("  warning=\"%1\"").arg(node->warnings.first());
            printOut(line);
        }
        for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
            stack.push_back({it->get(), depth + 1});
    }

    const StructureScanResult structures = scanFirmwareStructures(*source);
    if (r.json) {
        QJsonArray structureArray;
        for (const FirmwareStructure &s : structures.structures) {
            if (structureArray.size() >= 512)
                break;
            QJsonObject so;
            so.insert(QStringLiteral("key"), s.key);
            so.insert(QStringLiteral("kind"), s.kind);
            so.insert(QStringLiteral("parentKey"), s.parentKey);
            so.insert(QStringLiteral("name"), s.name);
            so.insert(QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(s.physicalOffset, 0, 16));
            so.insert(QStringLiteral("size"), double(s.size));
            so.insert(QStringLiteral("headerSize"), double(s.headerSize));
            so.insert(QStringLiteral("confidence"), s.confidence);
            so.insert(QStringLiteral("supported"), s.supported);
            so.insert(QStringLiteral("truncated"), s.truncated);
            so.insert(QStringLiteral("evidence"), s.evidence);
            if (!s.warnings.isEmpty())
                so.insert(QStringLiteral("warnings"), stringArray(s.warnings));
            QJsonArray fields;
            for (const StructureField &f : s.fields) {
                QJsonObject fo;
                fo.insert(QStringLiteral("name"), f.name);
                fo.insert(QStringLiteral("value"), f.value);
                fields.append(fo);
            }
            so.insert(QStringLiteral("fields"), fields);
            structureArray.append(so);
        }
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.inspect.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha));
        root.insert(QStringLiteral("detection"), detectionObject(image->detection));
        root.insert(QStringLiteral("parserVersion"), image->parserVersion);
        root.insert(QStringLiteral("statistics"), statsObject(image->stats));
        root.insert(QStringLiteral("warnings"), stringArray(image->warnings));
        root.insert(QStringLiteral("nodes"), nodes);
        root.insert(QStringLiteral("nodesTruncated"), image->stats.nodeCount > static_cast<uint64_t>(nodes.size()));
        root.insert(QStringLiteral("structures"), structureArray);
        root.insert(QStringLiteral("structureWarnings"), stringArray(structures.warnings));
        root.insert(QStringLiteral("structureScanTruncated"), structures.truncatedScan);
        root.insert(QStringLiteral("limitations"), stringArray({
                                                       QCoreApplication::translate("Cli", "Read-only structural inspection; no code from the image is executed."),
                                                       QCoreApplication::translate("Cli", "UEFI standard and Tiano decompression are bounded and enabled; LZMA-F86, unsupported compression types and unknown GUID-defined processing are not decoded."),
                                                       QCoreApplication::translate("Cli", "Intel flash descriptor/microcode and AMD PSP directory signatures are parsed conservatively; unsupported/vendor entries remain explicit and are never guessed."),
                                                   }));
        printOut(jsonText(root));
    } else {
        printOut(QStringLiteral("Image: %1").arg(QFileInfo(path).absoluteFilePath()));
        printOut(QStringLiteral("Size: %1 bytes").arg(source->size()));
        printOut(QStringLiteral("SHA-256: %1").arg(sha));
        printOut(QStringLiteral("Format: %1 [%2] - %3").arg(image->detection.description, QString::fromLatin1(confidenceKey(image->detection.confidence)), image->detection.evidence));
        printOut(QStringLiteral("Parser: FirmwareScope %1, parser %2").arg(QString::fromLatin1(kAppVersion), image->parserVersion));
        printOut(QStringLiteral("Nodes: %1 parsed; tree output capped at %2 nodes").arg(image->stats.nodeCount).arg(maxNodes));
        for (const FirmwareStructure &s : structures.structures) {
            if (s.physicalOffset > 0 && structures.structures.size() > 64)
                break;
            printOut(QStringLiteral("Structure: %1 at %2 size=%3 confidence=%4%5")
                         .arg(s.name, formatOffset(s.physicalOffset))
                         .arg(s.size)
                         .arg(s.confidence, s.supported ? QString() : QStringLiteral(" [unsupported]")));
        }
    }
    return kExitOk;
}

int cmdHash(OptionReader r, const QString &path)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    try {
        const Bytes all = source->all();
        QString sha;
        QCryptographicHash sha256(QCryptographicHash::Sha256);
        QCryptographicHash sha1(QCryptographicHash::Sha1);
        QCryptographicHash md5(QCryptographicHash::Md5);
        constexpr uint64_t chunk = 1024 * 1024;
        for (uint64_t off = 0; off < source->size(); off += chunk) {
            gCliToken.throwIfCancelled();
            const Bytes part = source->read(off, std::min<uint64_t>(chunk, source->size() - off));
            const QByteArrayView view(reinterpret_cast<const char *>(part.data()), static_cast<qsizetype>(part.size()));
            sha256.addData(view);
            sha1.addData(view);
            md5.addData(view);
        }
        (void)all;
        sha = QString::fromLatin1(sha256.result().toHex());
        const QString sha1s = QString::fromLatin1(sha1.result().toHex());
        const QString md5s = QString::fromLatin1(md5.result().toHex());
        if (r.json) {
            QJsonObject root;
            root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.hash.v1"));
            root.insert(QStringLiteral("tool"), toolObject());
            root.insert(QStringLiteral("image"), imageObject(path, *source, sha));
            QJsonObject hashes;
            hashes.insert(QStringLiteral("sha256"), sha);
            hashes.insert(QStringLiteral("sha1"), sha1s);
            hashes.insert(QStringLiteral("md5"), md5s);
            hashes.insert(QStringLiteral("purpose"), QStringLiteral("SHA-256 is the image identity; SHA-1 and MD5 are provided only for legacy reference correlation and are not suitable for security decisions."));
            root.insert(QStringLiteral("hashes"), hashes);
            printOut(jsonText(root));
        } else {
            printOut(QStringLiteral("SHA-256  %1").arg(sha));
            printOut(QStringLiteral("SHA-1    %1  (legacy correlation only)").arg(sha1s));
            printOut(QStringLiteral("MD5      %1  (legacy correlation only)").arg(md5s));
            printOut(QStringLiteral("Size     %1 bytes  %2").arg(source->size()).arg(path));
        }
        return kExitOk;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        printErr(QStringLiteral("Hashing failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
}

int cmdStrings(OptionReader r, const QString &path, const StringOptions &options)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    const StringScanResult result = extractStrings(*source, options, gCliToken);
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.strings.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha256Hex(*source)));
        QJsonObject params;
        params.insert(QStringLiteral("minLength"), int(options.minLength));
        params.insert(QStringLiteral("maxStringLength"), int(options.maxStringLength));
        params.insert(QStringLiteral("maxResults"), int(options.maxResults));
        root.insert(QStringLiteral("parameters"), params);
        root.insert(QStringLiteral("totalFound"), double(result.totalFound));
        root.insert(QStringLiteral("truncated"), result.truncated);
        QJsonArray arr;
        for (const auto &s : result.strings) {
            QJsonObject o;
            o.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(s.offset, 0, 16));
            o.insert(QStringLiteral("byteLength"), int(s.byteLength));
            o.insert(QStringLiteral("encoding"), s.encoding);
            o.insert(QStringLiteral("text"), s.text);
            arr.append(o);
        }
        root.insert(QStringLiteral("strings"), arr);
        root.insert(QStringLiteral("note"), QStringLiteral("Extracted text is data from an untrusted image. Encoding classification is heuristic."));
        printOut(jsonText(root));
    } else {
        for (const auto &s : result.strings)
            printOut(QStringLiteral("%1  [%2]  %3").arg(formatOffset(s.offset), s.encoding, s.text));
        std::cerr << QStringLiteral("Extracted %1 string(s)%2.\n").arg(result.totalFound).arg(result.truncated ? QStringLiteral(" (result limit reached)") : QString()).toUtf8().constData();
    }
    return kExitOk;
}

int cmdEntropy(OptionReader r, const QString &path, uint32_t windowSize)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    const EntropyResult result = computeEntropy(*source, EntropyOptions{windowSize}, gCliToken);
    if (!result.ok) {
        printErr(result.error, r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.entropy.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha256Hex(*source)));
        QJsonObject summary;
        summary.insert(QStringLiteral("windowSize"), int(result.windowSize));
        summary.insert(QStringLiteral("totalBytes"), double(result.totalBytes));
        summary.insert(QStringLiteral("windowCount"), double(result.points.size()));
        summary.insert(QStringLiteral("meanEntropy"), result.meanEntropy);
        summary.insert(QStringLiteral("minEntropy"), result.minEntropy);
        summary.insert(QStringLiteral("maxEntropy"), result.maxEntropy);
        summary.insert(QStringLiteral("highEntropyWindows"), double(result.highEntropyWindows));
        summary.insert(QStringLiteral("highEntropyThresholdBitsPerByte"), 7.5);
        root.insert(QStringLiteral("summary"), summary);
        QJsonArray points;
        for (const auto &p : result.points) {
            QJsonObject o;
            o.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(p.offset, 0, 16));
            o.insert(QStringLiteral("length"), int(p.length));
            o.insert(QStringLiteral("entropy"), p.entropy);
            points.append(o);
        }
        root.insert(QStringLiteral("windows"), points);
        root.insert(QStringLiteral("note"), QStringLiteral("High entropy may indicate compression, encryption or random data; it is not proof of encryption."));
        printOut(jsonText(root));
    } else {
        printOut(QStringLiteral("Window size: %1 bytes").arg(result.windowSize));
        printOut(QStringLiteral("Windows: %1").arg(result.points.size()));
        printOut(QStringLiteral("Entropy: mean %1, min %2, max %3 bits/byte")
                     .arg(result.meanEntropy, 0, 'f', 4)
                     .arg(result.minEntropy, 0, 'f', 4)
                     .arg(result.maxEntropy, 0, 'f', 4));
        printOut(QStringLiteral("Windows >= 7.5 bits/byte: %1 (high entropy is not proof of encryption)").arg(result.highEntropyWindows));
    }
    return kExitOk;
}

struct FullAnalysis {
    QString sha256;
    std::unique_ptr<FirmwareImage> image;
    AcpiScanResult acpi;
    std::vector<ExecutableInfo> executables;
    EntropyResult entropy;
    StringScanResult strings;
    SignatureScanResult signatures;
    StatisticsResult statistics;
    std::vector<Finding> findings;
    bool includeStrings = false;
    bool includeSignatures = false;
    bool includeStats = false;
    bool includeEntropy = false;
    bool includeAcpi = false;
    bool includeExecutables = false;
};

FullAnalysis runFullAnalysis(const QString &path, OptionReader &r, const std::shared_ptr<const ByteSource> &source, CliError &err,
                             uint32_t entropyWindow, const StringOptions &stringOptions, int maxNodes, bool light)
{
    FullAnalysis a;
    a.sha256 = sha256Hex(*source, gCliToken);
    a.image = parseOrThrow(source, ParseOptions{}, err);
    if (!a.image)
        return a;
    a.acpi = scanAcpiInFirmware(*a.image, gCliToken);
    a.executables = discoverFirmwareExecutables(*a.image, gCliToken);
    a.includeAcpi = true;
    a.includeExecutables = true;
    if (light) {
        ReviewInputs in;
        in.image = a.image.get();
        in.acpi = &a.acpi;
        in.executables = &a.executables;
        a.findings = buildSecurityReview(in);
        return a;
    }
    a.entropy = computeEntropy(*source, EntropyOptions{entropyWindow}, gCliToken);
    a.includeEntropy = true;
    if (a.entropy.ok) {
        ReviewInputs in;
        in.image = a.image.get();
        in.acpi = &a.acpi;
        in.executables = &a.executables;
        in.entropy = &a.entropy;
        a.findings = buildSecurityReview(in);
    } else {
        ReviewInputs in;
        in.image = a.image.get();
        in.acpi = &a.acpi;
        in.executables = &a.executables;
        a.findings = buildSecurityReview(in);
    }
    if (r.json) {
        if (a.image)
            a.includeEntropy = true;
    }
    return a;
}

int cmdValidate(OptionReader r, const QString &path)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        printErr(err.message, r.json);
        return err.code;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.validate.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("image"), imageObject(path, *source, analysis.sha256));
        root.insert(QStringLiteral("detection"), detectionObject(analysis.image->detection));
        root.insert(QStringLiteral("statistics"), statsObject(analysis.image->stats));
        QJsonObject acpi;
        acpi.insert(QStringLiteral("rsdpPresent"), analysis.acpi.rsdpPresent);
        acpi.insert(QStringLiteral("rsdpChecksumValid"), analysis.acpi.rsdpChecksumValid);
        acpi.insert(QStringLiteral("tableCount"), int(analysis.acpi.tables.size()));
        QJsonArray tables;
        for (const auto &t : analysis.acpi.tables) {
            QJsonObject o;
            o.insert(QStringLiteral("signature"), t.signature);
            o.insert(QStringLiteral("offset"), QStringLiteral("0x%1").arg(t.offset, 0, 16));
            o.insert(QStringLiteral("physicalOffset"), QStringLiteral("0x%1").arg(t.physicalOffset, 0, 16));
            o.insert(QStringLiteral("logicalOffset"), QStringLiteral("0x%1").arg(t.logicalOffset, 0, 16));
            o.insert(QStringLiteral("derived"), t.derived);
            o.insert(QStringLiteral("sourceKind"), t.sourceKind);
            o.insert(QStringLiteral("provenance"), t.provenance);
            o.insert(QStringLiteral("length"), double(t.declaredLength));
            o.insert(QStringLiteral("checksumValid"), t.checksumValid);
            o.insert(QStringLiteral("summary"), t.summary);
            o.insert(QStringLiteral("amlCandidateCount"), int(t.amlCandidates.size()));
            tables.append(o);
        }
        acpi.insert(QStringLiteral("tables"), tables);
        root.insert(QStringLiteral("acpi"), acpi);
        root.insert(QStringLiteral("executableCount"), int(analysis.executables.size()));
        QJsonArray findings;
        for (const auto &f : analysis.findings)
            findings.append(findingObject(f));
        root.insert(QStringLiteral("findings"), findings);
        root.insert(QStringLiteral("scopeNote"), QStringLiteral("Review findings are evidence-based offline observations. They do not verify signatures and are not a security certification."));
        printOut(jsonText(root));
    } else {
        printOut(QStringLiteral("Image: %1").arg(QFileInfo(path).absoluteFilePath()));
        printOut(QStringLiteral("SHA-256: %1").arg(analysis.sha256));
        printOut(QStringLiteral("Detected: %1 [%2]").arg(analysis.image->detection.description, QString::fromLatin1(confidenceKey(analysis.image->detection.confidence))));
        printOut(QStringLiteral("Parsed: %1 nodes, %2 firmware volumes, %3 files, %4 sections")
                     .arg(analysis.image->stats.nodeCount)
                     .arg(analysis.image->stats.firmwareVolumeCount)
                     .arg(analysis.image->stats.fileCount)
                     .arg(analysis.image->stats.sectionCount));
        printOut(QStringLiteral("ACPI: %1 table(s), RSDP present: %2").arg(analysis.acpi.tables.size()).arg(analysis.acpi.rsdpPresent ? "yes" : "no"));
        printOut(QStringLiteral("Executables: %1 validated image(s)").arg(analysis.executables.size()));
        printOut(QStringLiteral("Findings: %1").arg(analysis.findings.size()));
        for (const Finding &f : analysis.findings) {
            printOut(QStringLiteral("[%1] %2/%3 (%4) %5  at %6").arg(f.id, f.severity, f.confidence, f.category, f.title, formatOffset(f.offset)));
            printOut(QStringLiteral("    %1").arg(f.description));
        }
        printOut(QStringLiteral("Note: this is an offline structural review, not an authenticity or security certification."));
    }
    return kExitOk;
}

int cmdCompare(OptionReader r, const QString &pathA, const QString &pathB, bool structural, const QString &formatStr,
               const QString &outputPath, bool force, const QString &iaslPath = QString(), bool noIasl = false)
{
    CliError err;
    auto sourceA = loadImage(pathA, err);
    if (!sourceA) {
        printErr(err.message, r.json);
        return err.code;
    }
    auto sourceB = loadImage(pathB, err);
    if (!sourceB) {
        printErr(err.message, r.json);
        return err.code;
    }
    const QString shaA = sha256Hex(*sourceA, gCliToken);
    const QString shaB = sha256Hex(*sourceB, gCliToken);
    if (structural) {
        auto imgA = parseOrThrow(sourceA, ParseOptions{}, err);
        auto imgB = imgA ? parseOrThrow(sourceB, ParseOptions{}, err) : nullptr;
        if (!imgA || !imgB) {
            printErr(err.message, r.json);
            return kExitCompare;
        }
        const StructuralCompareResult cmp = compareStructures(*imgA, *imgB, gCliToken);
        if (!cmp.ok) {
            printErr(cmp.error, r.json);
            return kExitCompare;
        }
        ReportFormat fmt = ReportFormat::Json;
        if (!formatStr.isEmpty() && !parseReportFormat(formatStr, fmt)) {
            printErr(QStringLiteral("Unsupported comparison format '%1'. Use json, csv or html.").arg(formatStr), r.json);
            return kExitUsage;
        }
        if (fmt == ReportFormat::Pdf || fmt == ReportFormat::Text) {
            printErr(QStringLiteral("Structural comparison export supports JSON, CSV and HTML."), r.json);
            return kExitUsage;
        }
        AcpiScanResult acpiA, acpiB;
        AmlAnalysisResult amlA, amlB;
        StructureScanResult structuresA, structuresB;
        SemanticComparisonResult semantic;
        try {
            acpiA = scanAcpiInFirmware(*imgA, gCliToken);
            acpiB = scanAcpiInFirmware(*imgB, gCliToken);
            AmlAnalysisOptions amlOpts;
            amlOpts.iaslPath = iaslPath;
            amlOpts.useExternal = !noIasl;
            amlA = analyzeAml(acpiA, amlOpts, gCliToken);
            amlB = analyzeAml(acpiB, amlOpts, gCliToken);
            structuresA = scanFirmwareStructures(*sourceA, {}, gCliToken);
            structuresB = scanFirmwareStructures(*sourceB, {}, gCliToken);
            SemanticComparisonInputs si;
            si.oldImage = imgA.get();
            si.newImage = imgB.get();
            si.structural = &cmp;
            si.oldAcpi = &acpiA;
            si.newAcpi = &acpiB;
            si.oldAml = &amlA;
            si.newAml = &amlB;
            si.oldStructures = &structuresA;
            si.newStructures = &structuresB;
            semantic = compareSemantic(si, gCliToken);
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &e) {
            printErr(QStringLiteral("Semantic comparison failed: %1").arg(QString::fromUtf8(e.what())), r.json);
            return kExitCompare;
        }
        QString exportErr;
        const QByteArray bytes = renderComparisonExport(cmp, fmt, QFileInfo(pathA).fileName(), QFileInfo(pathB).fileName(), shaA, shaB, &exportErr, &semantic);
        if (!exportErr.isEmpty()) {
            printErr(exportErr, r.json);
            return kExitCompare;
        }
        if (!outputPath.isEmpty()) {
            if (!writeReportFile(outputPath, bytes, force, &exportErr)) {
                printErr(exportErr, r.json);
                return kExitExport;
            }
            if (r.json) {
                QJsonObject o;
                o.insert(QStringLiteral("ok"), true);
                o.insert(QStringLiteral("output"), outputPath);
                o.insert(QStringLiteral("format"), reportFormatKey(fmt));
                o.insert(QStringLiteral("entries"), double(cmp.entries.size()));
                o.insert(QStringLiteral("semantic"), semanticComparisonToJson(semantic));
                printOut(jsonText(o));
            } else {
                printOut(QStringLiteral("Wrote structural comparison (%1 differences) to %2").arg(cmp.entries.size()).arg(outputPath));
            }
        } else {
            printOut(QString::fromUtf8(bytes));
        }
        return kExitOk;
    }

    const RawCompareResult raw = compareRaw(*sourceA, *sourceB, {}, gCliToken);
    if (!raw.ok) {
        printErr(raw.error, r.json);
        return kExitCompare;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.compare.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("mode"), QStringLiteral("raw"));
        root.insert(QStringLiteral("imageA"), imageObject(pathA, *sourceA, shaA));
        root.insert(QStringLiteral("imageB"), imageObject(pathB, *sourceB, shaB));
        QJsonObject summary;
        summary.insert(QStringLiteral("equalBytes"), double(raw.equalBytes));
        summary.insert(QStringLiteral("changedBytesA"), double(raw.changedBytesA));
        summary.insert(QStringLiteral("changedBytesB"), double(raw.changedBytesB));
        summary.insert(QStringLiteral("removedBytes"), double(raw.removedBytes));
        summary.insert(QStringLiteral("insertedBytes"), double(raw.insertedBytes));
        summary.insert(QStringLiteral("segmentCount"), double(raw.segmentCount));
        summary.insert(QStringLiteral("truncated"), raw.truncated);
        summary.insert(QStringLiteral("approximate"), raw.approximate);
        root.insert(QStringLiteral("summary"), summary);
        root.insert(QStringLiteral("algorithmNote"), raw.algorithmNote);
        QJsonArray segs;
        const size_t cap = 5000;
        for (size_t i = 0; i < raw.segments.size() && i < cap; ++i) {
            const auto &s = raw.segments[i];
            QJsonObject o;
            o.insert(QStringLiteral("kind"), rawChangeKey(s.kind));
            o.insert(QStringLiteral("offsetA"), QStringLiteral("0x%1").arg(s.offsetA, 0, 16));
            o.insert(QStringLiteral("offsetB"), QStringLiteral("0x%1").arg(s.offsetB, 0, 16));
            o.insert(QStringLiteral("lengthA"), double(s.lengthA));
            o.insert(QStringLiteral("lengthB"), double(s.lengthB));
            segs.append(o);
        }
        root.insert(QStringLiteral("segments"), segs);
        root.insert(QStringLiteral("segmentsTruncated"), raw.segments.size() > cap);
        if (!outputPath.isEmpty()) {
            QString writeErr;
            const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
            if (!writeReportFile(outputPath, bytes, force, &writeErr)) {
                printErr(writeErr, true);
                return kExitExport;
            }
        } else {
            printOut(jsonText(root));
        }
    } else {
        printOut(QStringLiteral("Raw comparison: %1 vs %2").arg(pathA, pathB));
        printOut(QStringLiteral("A: %1 bytes, SHA-256 %2").arg(raw.sizeA).arg(shaA));
        printOut(QStringLiteral("B: %1 bytes, SHA-256 %2").arg(raw.sizeB).arg(shaB));
        printOut(QStringLiteral("Equal: %1 bytes; changed in A/B: %2/%3; only in A: %4; only in B: %5")
                     .arg(raw.equalBytes)
                     .arg(raw.changedBytesA)
                     .arg(raw.changedBytesB)
                     .arg(raw.removedBytes)
                     .arg(raw.insertedBytes));
        int shown = 0;
        for (const auto &s : raw.segments) {
            if (s.kind == RawChangeKind::Equal)
                continue;
            if (shown++ >= 50) {
                printOut(QStringLiteral("... further difference segments omitted from text output."));
                break;
            }
            printOut(QStringLiteral("%1  A[%2 +%3]  B[%4 +%5]").arg(rawChangeLabel(s.kind), formatOffset(s.offsetA)).arg(s.lengthA).arg(formatOffset(s.offsetB)).arg(s.lengthB));
        }
        printOut(raw.algorithmNote);
        if (!outputPath.isEmpty()) {
            QString writeErr;
            const QByteArray bytes = renderReport([&]() {
                ReportInput in;
                in.imageLabel = QFileInfo(pathB).fileName();
                in.imagePath = pathB;
                in.sha256 = shaB;
                in.rawCompare = &raw;
                in.comparisonNameA = QFileInfo(pathA).fileName();
                in.comparisonNameB = QFileInfo(pathB).fileName();
                in.comparisonShaA = shaA;
                in.comparisonShaB = shaB;
                // Raw comparison export uses the report JSON renderer for consistency.
                return in;
            }(),
                                                  ReportFormat::Json, {}, &writeErr);
            if (!writeReportFile(outputPath, bytes, force, &writeErr)) {
                printErr(writeErr, false);
                return kExitExport;
            }
            printOut(QStringLiteral("Wrote comparison report to %1").arg(outputPath));
        }
    }
    return kExitOk;
}

int cmdReport(OptionReader r, const QString &path, const QString &formatStr, const QString &outputPath, bool force,
              uint32_t entropyWindow, const StringOptions &stringOptions, int maxNodes)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, entropyWindow, stringOptions, maxNodes, false);
    if (!analysis.image) {
        printErr(err.message, r.json);
        return err.code;
    }
    // The full report always includes strings, signatures and byte statistics.
    analysis.strings = extractStrings(*source, stringOptions, gCliToken);
    analysis.signatures = scanSignatures(*source, SignatureOptions{}, gCliToken);
    analysis.statistics = computeStatistics(*source, StatisticsOptions{}, gCliToken);

    // Deterministic 0.5 evidence: internal AML heuristic only (no external tool dependency in a
    // reproducible report), structural security inventory and offline component inventory.
    AmlAnalysisOptions amlOpts;
    amlOpts.useExternal = false;
    const AmlAnalysisResult aml = analyzeAml(analysis.acpi, amlOpts, gCliToken);
    const SecurityInventoryResult security = buildSecurityInventory(*analysis.image, analysis.acpi, &analysis.executables, &aml, gCliToken);
    ComponentInventoryOptions componentOpts;
    const ComponentInventoryResult components = analyzeComponents(*analysis.image, &analysis.acpi, &analysis.executables, &aml, &analysis.strings, componentOpts, gCliToken);

    ReportInput in;
    in.imageLabel = QFileInfo(path).fileName();
    in.imagePath = QFileInfo(path).absoluteFilePath();
    in.sha256 = analysis.sha256;
    in.image = analysis.image.get();
    in.acpi = &analysis.acpi;
    in.executables = &analysis.executables;
    in.entropy = &analysis.entropy;
    in.strings = &analysis.strings;
    in.signatures = &analysis.signatures;
    in.statistics = &analysis.statistics;
    in.findings = &analysis.findings;
    in.aml = &aml;
    in.securityInventory = &security;
    in.components = &components;

    ReportFormat format = ReportFormat::Html;
    if (!formatStr.isEmpty() && !parseReportFormat(formatStr, format)) {
        printErr(QStringLiteral("Unsupported report format '%1'. Use json, csv, html, pdf or txt.").arg(formatStr), r.json);
        return kExitUsage;
    }
    ReportOptions ropts;
    ropts.maxNodes = static_cast<uint32_t>(std::clamp(maxNodes, 1, 200000));
    QString reportErr;
    const QByteArray bytes = renderReport(in, format, ropts, &reportErr);
    if (!reportErr.isEmpty()) {
        printErr(reportErr, r.json);
        return kExitAnalysis;
    }
    if (outputPath.isEmpty()) {
        if (format == ReportFormat::Pdf) {
            printErr(QStringLiteral("PDF reports require --output FILE."), r.json);
            return kExitUsage;
        }
        std::cout.write(bytes.constData(), bytes.size());
        std::cout.flush();
        return kExitOk;
    }
    if (!writeReportFile(outputPath, bytes, force, &reportErr)) {
        printErr(reportErr, r.json);
        return kExitExport;
    }
    if (r.json) {
        QJsonObject o;
        o.insert(QStringLiteral("ok"), true);
        o.insert(QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath());
        o.insert(QStringLiteral("format"), reportFormatKey(format));
        o.insert(QStringLiteral("bytes"), double(bytes.size()));
        o.insert(QStringLiteral("imageSha256"), analysis.sha256);
        printOut(jsonText(o));
    } else {
        printOut(QStringLiteral("Wrote %1 report (%2 bytes) to %3").arg(reportFormatKey(format)).arg(bytes.size()).arg(QFileInfo(outputPath).absoluteFilePath()));
    }
    return kExitOk;
}

QJsonObject amlToJson(const AmlAnalysisResult &a)
{
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.acpi.aml-analysis.v1"));
    o.insert(QStringLiteral("ok"), a.ok);
    o.insert(QStringLiteral("backend"), a.backend);
    o.insert(QStringLiteral("iaslAvailable"), a.iaslAvailable);
    o.insert(QStringLiteral("usedExternal"), a.usedExternal);
    o.insert(QStringLiteral("iaslVersion"), a.iaslVersion);
    o.insert(QStringLiteral("iaslPath"), a.iaslPath);
    o.insert(QStringLiteral("iaslSha256"), a.iaslSha256);
    o.insert(QStringLiteral("error"), a.error);
    o.insert(QStringLiteral("summary"), a.summary);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(a.warnings));
    o.insert(QStringLiteral("tablesEligible"), a.tablesEligible);
    o.insert(QStringLiteral("disassembledCount"), a.disassembledCount);
    o.insert(QStringLiteral("fallbackCount"), a.fallbackCount);
    o.insert(QStringLiteral("failedCount"), a.failedCount);
    o.insert(QStringLiteral("totalAmlBytes"), static_cast<double>(a.totalAmlBytes));
    o.insert(QStringLiteral("truncated"), a.truncated);
    o.insert(QStringLiteral("powerManagementObjects"), QJsonArray::fromStringList(a.powerManagementObjects));
    o.insert(QStringLiteral("securityRelatedObjects"), QJsonArray::fromStringList(a.securityRelatedObjects));
    QJsonArray objects;
    for (const AmlObject &obj : a.objects) {
        QJsonObject oo;
        oo.insert(QStringLiteral("kind"), obj.kind);
        oo.insert(QStringLiteral("name"), obj.name);
        oo.insert(QStringLiteral("simpleName"), obj.simpleName);
        oo.insert(QStringLiteral("tableSignature"), obj.tableSignature);
        oo.insert(QStringLiteral("tableIndex"), obj.tableIndex);
        oo.insert(QStringLiteral("amlOffset"), QStringLiteral("0x%1").arg(obj.amlOffset, 0, 16));
        oo.insert(QStringLiteral("offsetApproximate"), obj.offsetApproximate);
        oo.insert(QStringLiteral("detail"), obj.detail);
        oo.insert(QStringLiteral("sourceLine"), obj.sourceLine);
        oo.insert(QStringLiteral("references"), QJsonArray::fromStringList(obj.references));
        oo.insert(QStringLiteral("powerRelated"), obj.powerRelated);
        oo.insert(QStringLiteral("securityRelated"), obj.securityRelated);
        oo.insert(QStringLiteral("external"), obj.external);
        oo.insert(QStringLiteral("fromExternalTool"), obj.fromExternalTool);
        oo.insert(QStringLiteral("confidence"), obj.confidence);
        objects.append(oo);
    }
    o.insert(QStringLiteral("objects"), objects);
    QJsonArray refs;
    for (const AmlCrossReference &ref : a.crossReferences) {
        QJsonObject ro;
        ro.insert(QStringLiteral("from"), ref.fromName);
        ro.insert(QStringLiteral("to"), ref.toName);
        ro.insert(QStringLiteral("fromTable"), ref.fromTable);
        ro.insert(QStringLiteral("toTable"), ref.toTable);
        ro.insert(QStringLiteral("kind"), ref.kind);
        ro.insert(QStringLiteral("resolved"), ref.resolved);
        refs.append(ro);
    }
    o.insert(QStringLiteral("crossReferences"), refs);
    QJsonArray tables;
    for (const AcpiTableDisassembly &d : a.disassemblies) {
        QJsonObject to;
        to.insert(QStringLiteral("tableIndex"), d.tableIndex);
        to.insert(QStringLiteral("signature"), d.signature);
        to.insert(QStringLiteral("oemTableId"), d.oemTableId);
        to.insert(QStringLiteral("backend"), d.backend);
        to.insert(QStringLiteral("status"), d.status);
        to.insert(QStringLiteral("error"), d.error);
        to.insert(QStringLiteral("aslSha256"), d.aslSha256);
        to.insert(QStringLiteral("objectCount"), d.objectCount);
        to.insert(QStringLiteral("truncated"), d.truncated);
        to.insert(QStringLiteral("checksumValid"), d.checksumValid);
        to.insert(QStringLiteral("derived"), d.derived);
        to.insert(QStringLiteral("aslText"), d.aslText);
        tables.append(to);
    }
    o.insert(QStringLiteral("disassemblies"), tables);
    return o;
}

int cmdAcpi(OptionReader r, const QString &path, const QString &iaslPath, bool useExternal)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        printErr(err.message, r.json);
        return err.code;
    }
    AmlAnalysisOptions opts;
    opts.iaslPath = iaslPath;
    opts.useExternal = useExternal;
    AmlAnalysisResult aml;
    try {
        aml = analyzeAml(analysis.acpi, opts, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        err = {kExitAnalysis, QStringLiteral("ACPI/AML analysis failed: %1").arg(QString::fromUtf8(e.what()))};
        printErr(err.message, r.json);
        return err.code;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.acpi.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), aml.ok);
        root.insert(QStringLiteral("image"), imageObject(path, *source, analysis.sha256));
        root.insert(QStringLiteral("tableCount"), int(analysis.acpi.tables.size()));
        root.insert(QStringLiteral("aml"), amlToJson(aml));
        printOut(jsonText(root));
        return aml.ok ? kExitOk : kExitAnalysis;
    }
    printOut(QStringLiteral("FirmwareScope ACPI/AML analysis on %1").arg(path));
    printOut(QStringLiteral("Tables discovered: %1").arg(analysis.acpi.tables.size()));
    printOut(aml.summary);
    if (!aml.iaslVersion.isEmpty())
        printOut(QStringLiteral("iASL: %1 (%2)").arg(aml.iaslVersion, aml.iaslPath));
    for (const QString &w : aml.warnings)
        printOut(QStringLiteral("[warning] %1").arg(w));
    int shown = 0;
    for (const AmlObject &obj : aml.objects) {
        if (++shown > 60) {
            printOut(QStringLiteral("... further namespace objects omitted from text output (use --json)"));
            break;
        }
        printOut(QStringLiteral("[%1] %2 %3 · table %4 · AML offset 0x%5%6%7%8")
                     .arg(obj.confidence, obj.kind, obj.name)
                     .arg(obj.tableIndex)
                     .arg(obj.amlOffset, 0, 16)
                     .arg(obj.offsetApproximate ? QStringLiteral("~") : QString())
                     .arg(obj.powerRelated ? QStringLiteral(" · power") : QString())
                     .arg(obj.securityRelated ? QStringLiteral(" · security-related") : QString()));
    }
    return aml.ok ? kExitOk : kExitAnalysis;
}

int cmdSecurity(OptionReader r, const QString &path)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        printErr(err.message, r.json);
        return err.code;
    }
    AmlAnalysisOptions amlOpts;
    AmlAnalysisResult aml;
    try {
        aml = analyzeAml(analysis.acpi, amlOpts, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &) {
        aml.ok = false;
    }
    SecurityInventoryResult inv;
    try {
        inv = buildSecurityInventory(*analysis.image, analysis.acpi, &analysis.executables, &aml, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        printErr(QStringLiteral("Security inventory failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.security.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), inv.ok);
        root.insert(QStringLiteral("image"), imageObject(path, *source, analysis.sha256));
        root.insert(QStringLiteral("acpiTableCount"), int(analysis.acpi.tables.size()));
        root.insert(QStringLiteral("amlBackend"), aml.backend);
        root.insert(QStringLiteral("inventory"), securityInventoryToJson(inv, QFileInfo(path).fileName(), analysis.sha256));
        printOut(jsonText(root));
        return inv.ok ? kExitOk : kExitAnalysis;
    }
    printOut(QStringLiteral("FirmwareScope security inventory on %1").arg(path));
    printOut(inv.summary);
    if (!inv.error.isEmpty())
        printOut(QStringLiteral("[error] %1").arg(inv.error));
    for (const QString &w : inv.warnings)
        printOut(QStringLiteral("[warning] %1").arg(w));
    int shown = 0;
    for (const SecurityInventoryItem &item : inv.items) {
        if (++shown > 60) {
            printOut(QStringLiteral("... further inventory items omitted from text output (use --json)"));
            break;
        }
        printOut(QStringLiteral("[%1] %2 · %3 · %4 · %5")
                     .arg(item.category, item.parseState, item.confidence, item.label.left(120), item.detail.left(160)));
    }
    return inv.ok ? kExitOk : kExitAnalysis;
}

int cmdSbom(OptionReader r, const QString &path, const QString &formatStr, const QString &outputPath, bool force,
            const QString &componentDb, const QString &advisoryDb)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        printErr(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        printErr(err.message, r.json);
        return err.code;
    }
    ComponentInventoryOptions opts;
    opts.userReferenceDbPath = componentDb;
    opts.advisoryDbPath = advisoryDb;
    ComponentInventoryResult inv;
    try {
        inv = analyzeComponents(*analysis.image, &analysis.acpi, &analysis.executables, nullptr, nullptr, opts, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        printErr(QStringLiteral("Component inventory failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (!inv.ok) {
        printErr(inv.error.isEmpty() ? QStringLiteral("Component inventory failed.") : inv.error, r.json);
        return kExitAnalysis;
    }
    const QString fmt = formatStr.trimmed().isEmpty() ? QStringLiteral("spdx") : formatStr.trimmed().toLower();
    SbomOptions sbomOpts;
    QByteArray document;
    if (fmt == QStringLiteral("spdx")) {
        document = exportSpdxSbom(inv, QFileInfo(path).fileName(), analysis.sha256, sbomOpts);
        QString validateErr;
        if (!validateSpdxSbom(document, &validateErr)) {
            printErr(QStringLiteral("Generated SPDX SBOM failed internal validation: %1").arg(validateErr), r.json);
            return kExitAnalysis;
        }
    } else if (fmt == QStringLiteral("cyclonedx")) {
        document = exportCycloneDxSbom(inv, QFileInfo(path).fileName(), analysis.sha256, sbomOpts);
        QString validateErr;
        if (!validateCycloneDxSbom(document, &validateErr)) {
            printErr(QStringLiteral("Generated CycloneDX SBOM failed internal validation: %1").arg(validateErr), r.json);
            return kExitAnalysis;
        }
    } else if (fmt == QStringLiteral("json")) {
        document = QJsonDocument(componentInventoryToJson(inv, QFileInfo(path).fileName(), analysis.sha256)).toJson(QJsonDocument::Indented);
    } else {
        printErr(QStringLiteral("Unsupported SBOM format '%1'. Use spdx, cyclonedx or json.").arg(fmt), r.json);
        return kExitUsage;
    }
    if (outputPath.isEmpty()) {
        if (r.json) {
            QJsonObject root;
            root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.sbom.v1"));
            root.insert(QStringLiteral("tool"), toolObject());
            root.insert(QStringLiteral("ok"), true);
            root.insert(QStringLiteral("format"), fmt);
            root.insert(QStringLiteral("summary"), componentInventorySummaryJson(inv));
            root.insert(QStringLiteral("document"), QString::fromUtf8(document));
            printOut(jsonText(root));
        } else {
            std::cout.write(document.constData(), document.size());
            std::cout.flush();
        }
        return kExitOk;
    }
    QString writeErr;
    if (!writeReportFile(outputPath, document, force, &writeErr)) {
        printErr(writeErr, r.json);
        return kExitExport;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.sbom.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("format"), fmt);
        root.insert(QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath());
        root.insert(QStringLiteral("bytes"), static_cast<double>(document.size()));
        root.insert(QStringLiteral("summary"), componentInventorySummaryJson(inv));
        printOut(jsonText(root));
    } else {
        printOut(QStringLiteral("Wrote %1 %2 SBOM (%3 bytes) to %4").arg(fmt, fmt == QStringLiteral("spdx") ? QStringLiteral("SPDX 2.3") : (fmt == QStringLiteral("cyclonedx") ? QStringLiteral("CycloneDX 1.5") : QStringLiteral("component inventory")), QString::number(document.size()), QFileInfo(outputPath).absoluteFilePath()));
    }
    return kExitOk;
}

int cmdDoctor(OptionReader r)
{
    const DiagnosticsResult d = diagnoseRuntime();
    const ManagedToolScan tools = scanManagedTools(QString(), false);
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.doctor.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), d.ok);
        root.insert(QStringLiteral("application"), d.appName);
        root.insert(QStringLiteral("applicationVersion"), d.appVersion);
        root.insert(QStringLiteral("parserVersion"), d.parserVersion);
        root.insert(QStringLiteral("projectSchemaVersion"), d.schemaVersion);
        root.insert(QStringLiteral("platform"), d.platform);
        root.insert(QStringLiteral("managedToolsRoot"), tools.managedRoot);
        root.insert(QStringLiteral("managedToolsRegistry"), tools.registryPath);
        root.insert(QStringLiteral("managedToolsRegistryOk"), tools.registryOk);
        root.insert(QStringLiteral("managedToolsError"), tools.error);
        root.insert(QStringLiteral("managedTools"), QJsonArray::fromVariantList(tools.toVariantList()));
        QJsonArray checks;
        for (const DiagnosticCheck &c : d.checks) {
            QJsonObject co;
            co.insert(QStringLiteral("id"), c.id);
            co.insert(QStringLiteral("status"), c.status);
            co.insert(QStringLiteral("detail"), c.detail);
            checks.append(co);
        }
        root.insert(QStringLiteral("checks"), checks);
        printOut(jsonText(root));
    } else {
        printOut(QStringLiteral("FirmwareScope %1 (parser %2, project schema v%3) on %4")
                     .arg(d.appVersion, d.parserVersion)
                     .arg(d.schemaVersion)
                     .arg(d.platform));
        for (const DiagnosticCheck &c : d.checks)
            printOut(QStringLiteral("[%1] %2: %3").arg(c.status, c.id, c.detail));
        printOut(QStringLiteral("Managed tools root: %1").arg(tools.managedRoot));
        if (!tools.error.isEmpty())
            printOut(QStringLiteral("[warning] managed-tools: %1").arg(tools.error));
        for (const ManagedToolRecord &t : tools.tools)
            printOut(QStringLiteral("[%1] managed-tool %2 %3: %4").arg(t.status, t.id, t.version, t.statusDetail));
        printOut(d.ok ? QStringLiteral("Required runtime checks passed. Optional tools are reported above.")
                      : QStringLiteral("One or more required runtime checks failed."));
    }
    return d.ok ? kExitOk : kExitAnalysis;
}

} // namespace

int runCli(int argc, char **argv)
{
    gCliToken = CancellationToken{};
    std::signal(SIGINT, handleSignal);
#ifdef SIGTERM
    std::signal(SIGTERM, handleSignal);
#endif
    QStringList args;
    for (int i = 1; i < argc; ++i)
        args << QString::fromLocal8Bit(argv[i]);
    if (args.isEmpty()) {
        printOut(QString::fromLatin1(kHelp));
        return kExitUsage;
    }
    const QString command = args.takeFirst();
    if (command == "--help" || command == "-h" || command == "help") {
        printOut(QString::fromLatin1(kHelp));
        return kExitOk;
    }
    if (command == "--version" || command == "version") {
        printOut(QStringLiteral("FirmwareScope %1").arg(QString::fromLatin1(kAppVersion)));
        return kExitOk;
    }

    const QStringList known = {"inspect", "hash", "strings", "entropy", "validate", "compare", "report", "acpi", "security", "sbom", "doctor"};
    if (!known.contains(command)) {
        printErr(QStringLiteral("Unknown command '%1'. Run 'firmwareScope --help'.").arg(command), false);
        return kExitUsage;
    }

    OptionReader r;
    QStringList positionals;
    bool json = false, force = false, structural = false;
    int maxDepth = 0, maxNodes = 5000;
    uint32_t windowSize = 4096;
    StringOptions stringOptions;
    QString formatStr, outputPath;
    QString iaslPath, componentDb, advisoryDb;
    bool noIasl = false;
    for (int i = 0; i < args.size(); ++i) {
        const QString a = args[i];
        if (a == "--json") {
            json = true;
        } else if (a == "--force") {
            force = true;
        } else if (a == "--no-iasl") {
            noIasl = true;
        } else if (a == "--iasl") {
            if (i + 1 >= args.size()) {
                printErr(QStringLiteral("Option --iasl requires a value."), json);
                return kExitUsage;
            }
            iaslPath = args[++i];
        } else if (a == "--component-db" || a == "--advisory-db") {
            if (i + 1 >= args.size()) {
                printErr(QStringLiteral("Option %1 requires a value.").arg(a), json);
                return kExitUsage;
            }
            if (a == "--component-db")
                componentDb = args[++i];
            else
                advisoryDb = args[++i];
        } else if (a == "--structural") {
            structural = true;
        } else if (a == "--max-depth" || a == "--max-nodes" || a == "--window-size" || a == "--min" || a == "--max-results" || a == "--format" || a == "--output") {
            if (i + 1 >= args.size()) {
                printErr(QStringLiteral("Option %1 requires a value.").arg(a), json);
                return kExitUsage;
            }
            const QString value = args[++i];
            bool ok = false;
            if (a == "--max-depth") {
                maxDepth = value.toInt(&ok);
                if (!ok || maxDepth < 1 || maxDepth > 4096) {
                    printErr(QStringLiteral("--max-depth must be between 1 and 4096."), json);
                    return kExitUsage;
                }
            } else if (a == "--max-nodes") {
                maxNodes = value.toInt(&ok);
                if (!ok || maxNodes < 1 || maxNodes > 1000000) {
                    printErr(QStringLiteral("--max-nodes must be between 1 and 1000000."), json);
                    return kExitUsage;
                }
            } else if (a == "--window-size") {
                const int v = value.toInt(&ok);
                if (!ok || v < 16 || v > 16 * 1024 * 1024) {
                    printErr(QStringLiteral("--window-size must be between 16 and 16777216 bytes."), json);
                    return kExitUsage;
                }
                windowSize = static_cast<uint32_t>(v);
            } else if (a == "--min") {
                const int v = value.toInt(&ok);
                if (!ok || v < 1 || v > 1024) {
                    printErr(QStringLiteral("--min must be between 1 and 1024."), json);
                    return kExitUsage;
                }
                stringOptions.minLength = static_cast<uint32_t>(v);
            } else if (a == "--max-results") {
                const int v = value.toInt(&ok);
                if (!ok || v < 1 || v > 500000) {
                    printErr(QStringLiteral("--max-results must be between 1 and 500000."), json);
                    return kExitUsage;
                }
                stringOptions.maxResults = static_cast<uint32_t>(v);
            } else if (a == "--format") {
                formatStr = value;
            } else if (a == "--output") {
                outputPath = value;
            }
        } else if (a.startsWith("-")) {
            printErr(QStringLiteral("Unknown option '%1'.").arg(a), json);
            return kExitUsage;
        } else {
            positionals << a;
        }
    }
    r.json = json;

    try {
        if (command == "inspect") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("inspect requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdInspect(r, positionals[0], maxDepth, maxNodes, false);
        }
        if (command == "hash") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("hash requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdHash(r, positionals[0]);
        }
        if (command == "strings") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("strings requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdStrings(r, positionals[0], stringOptions);
        }
        if (command == "entropy") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("entropy requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdEntropy(r, positionals[0], windowSize);
        }
        if (command == "validate") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("validate requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdValidate(r, positionals[0]);
        }
        if (command == "compare") {
            if (positionals.size() != 2) {
                printErr(QStringLiteral("compare requires exactly two image paths."), json);
                return kExitUsage;
            }
            return cmdCompare(r, positionals[0], positionals[1], structural, formatStr, outputPath, force, iaslPath, noIasl);
        }
        if (command == "report") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("report requires exactly one image path."), json);
                return kExitUsage;
            }
            if (outputPath.isEmpty() && (formatStr.compare("pdf", Qt::CaseInsensitive) == 0)) {
                printErr(QStringLiteral("PDF reports require --output FILE."), json);
                return kExitUsage;
            }
            return cmdReport(r, positionals[0], formatStr, outputPath, force, windowSize, stringOptions, maxNodes);
        }
        if (command == "acpi") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("acpi requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdAcpi(r, positionals[0], iaslPath, !noIasl);
        }
        if (command == "security") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("security requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdSecurity(r, positionals[0]);
        }
        if (command == "sbom") {
            if (positionals.size() != 1) {
                printErr(QStringLiteral("sbom requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdSbom(r, positionals[0], formatStr, outputPath, force, componentDb, advisoryDb);
        }
        if (command == "doctor") {
            if (!positionals.isEmpty()) {
                printErr(QStringLiteral("doctor does not accept positional arguments."), json);
                return kExitUsage;
            }
            return cmdDoctor(r);
        }
    } catch (const Cancelled &) {
        printErr(QStringLiteral("Operation cancelled."), json);
        return kExitCancelled;
    } catch (const std::exception &e) {
        printErr(QStringLiteral("Unexpected failure: %1").arg(QString::fromUtf8(e.what())), json);
        return kExitAnalysis;
    }
    return kExitUsage;
}

} // namespace fs
