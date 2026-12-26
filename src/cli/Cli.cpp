#include "cli/Cli.h"
#include "cli/ResearchCli.h"
#include "cli/LabCli.h"
#include "cli/DevelopmentCli.h"
#include "cli/IntelligenceCli.h"
#include "cli/ForensicsCli.h"
#include "forensics/InteropExchange.h"
#include "forensics/EvidenceIntegrity.h"
#include "forensics/CaseWorkflow.h"
#include "lab/LabCampaign.h"
#include "lab/LabTooling.h"

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "comparison/UpdateSummary.h"
#include "comparison/ExecutableCompare.h"
#include "comparison/SemanticCompare.h"
#include "formats/EmbeddedFirmware.h"
#include "formats/EmbeddedResearch.h"
#include "formats/DeviceTree.h"
#include "component/ComponentInventory.h"
#include "security/SecurityInventory.h"
#include "security/CryptoVerification.h"
#include "analysis/Analysis.h"
#include "comparison/Compare.h"
#include "core/Diagnostics.h"
#include "core/Hash.h"
#include "core/Version.h"
#include "executables/Executable.h"
#include "firmware/FirmwareParser.h"
#include "firmware/DependencyAnalysis.h"
#include "firmware/StructureScanner.h"
#include "reporting/Reporting.h"
#include "reporting/InvestigationBundle.h"
#include "search/Search.h"
#include "tools/ToolManager.h"
#include "cli/CliOutput.h"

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
  compare <old> <new> --summary [--json] [--format text|json|html] [--output FILE] [--force]
      Summarize a firmware update: modules added, removed or changed, module versions,
      Intel microcode revisions and static protections lost or gained.
  compare <a> <b> [--json] [--structural] [--format json|csv|html] [--output FILE] [--force]
      Compare two images. Raw binary comparison is the default; --structural compares
      parsed UEFI volumes, files and sections.
  report <image> --format html|json|csv|pdf|txt --output FILE [--force]
                 [--min N] [--window-size N] [--max-nodes N]
      Generate a report containing actual analysis results, provenance and limitations.
  intel analyze|report|findings|compare|sbom|preview|list|show|comparisons|rules ...
      Offline firmware intelligence: bounded ingestion, recursive inspection, binary hardening,
      security findings, availability/digest-verified cache, reports, SPDX/CycloneDX SBOM and comparison.
  acpi <image> [--iasl PATH] [--no-iasl] [--json]
      Discover ACPI tables and run optional ACPICA iasl disassembly/namespace analysis.
  security <image> [--json]
      Read-only UEFI security inventory (signature lists, certificates, references, capsule metadata).
  sbom <image> [--format spdx|cyclonedx|json] [--output FILE [--force]]
      [--component-db FILE] [--advisory-db FILE]
      Offline component inventory and validated SPDX 2.3 / CycloneDX 1.5 SBOM export.
  formats <image> [--json]
      Evidence-based multi-format firmware/container/filesystem/external format probe.
  embedded <image> [--json] [--max-nodes N] [--max-depth N]
      Bounded multi-format embedded firmware tree analysis (container/filesystem/archive inventory).
  extract-embedded <image> --output PARENT_DIR [--json]
      Safe bounded extraction of embedded filesystems to a new directory under PARENT_DIR (no mount/overwrite).
  embedded-analyze <image> [--json] [--max-nodes N]
      Analyze embedded Linux filesystem contents (ELF metadata, configs, packages, certificates, references).
  embedded-research <image> [--json] [--max-nodes N] [--max-depth N]
      Unified static research model: artifacts + hashes, address ranges, device-tree semantics,
      IFD/CBFS/partition regions, executable architecture profiles and evidence-classified boot chain.
  layout <image> [--json]
      Flash/address-space layout view (alias of embedded-research with text summary boundaries).
  bootchain <image> [--json]
      Boot-chain components/relationships and device-tree platform topology (static evidence only).
  dt <image> [--json] [--node PATH]
      Device-tree explorer for embedded FDT/DTB/FIT nodes, with semantic memory/bus/interrupt/clock data.
  compare-research <a> <b> [--json]
      Compare two embedded research models (artifacts, ranges, device trees, models, executables).
  compare-dt <a.dtb> <b.dtb> [--json]
      Semantic comparison of two Flattened Device Tree blobs.
  exe-profile <executable> [--json]
      Architecture-aware static ELF/PE/TE metadata, segment/section map and Ghidra hint profile.
  compare-exec <executableA> <executableB> [--json] [--format json|html] [--output FILE] [--force]
      Static normalized ELF/PE/TE section/import/export/build-ID comparison with heuristic classification.
  embedded-components <image> [--format json|spdx|cyclonedx] [--output FILE [--force]]
                     [--component-db FILE] [--json]
      Embedded Linux package/ELF/config evidence with provenance links and validated SPDX/CycloneDX export.
  component-diff <old> <new> [--embedded] [--component-db FILE] [--advisory-db FILE] [--json]
      Cross-version observed component inventory difference (metadata changes only; no vulnerability claim).
  deps <image> [--json]
      Static UEFI module dependency-expression reconstruction, cycle detection and boot-stage projection.
  bundle export <image> --output FILE [--force] [--trust-anchor FILE]... [--component-db FILE]
                       [--advisory-db FILE] [--json]
  bundle inspect <bundle.json> [--json]
      Investigation metadata/evidence bundle export and bounded structural inspection (no firmware bytes).
  corpus create <dir>
  corpus add <dir> <image> [--label T] [--manufacturer T] [--family T] [--model T] [--hardware-rev T]
             [--version-label T] [--release-date T] [--architecture T] [--os T] [--provenance T]
             [--collection T] [--tag T]... [--parent-sha SHA] [--project ID]... [--tool K=V]...
             [--force] [--deterministic-timestamps] [--json]
  corpus update <dir> <sha256> [metadata options] [--json]
  corpus remove <dir> <sha256> --yes [--json]
  corpus list <dir> [--json]
  corpus show <dir> <sha256> [--json]
  corpus summary <dir> [--json]
  corpus verify <dir> [--sha SHA] [--json]
  corpus rebuild <dir> <sha256> [metadata options] [--json]
  corpus integrity <dir> [--json]
  corpus query <dir> [--mode artifacts|components|symbols|strings|firmwares] [--text T] [--kind K]
               [--firmware SHA] [--manufacturer T] [--family T] [--model T] [--version T]
               [--architecture T] [--format-key K] [--collection T] [--tag T] [--artifact-type T]
               [--component-id ID] [--component-name T] [--layer T] [--evidence-class C]
               [--direction import|export|acpi_candidate] [--sha SHA] [--path T] [--guid G]
               [--library T] [--acpi-method T] [--symbol T] [--unresolved] [--limit N] [--offset N] [--json]
      Persistent local multi-firmware research corpus and content-addressed artifact index (metadata only).
  lab tools [--qemu PATH] [--ovmf-dir DIR] [--source DIR] [--iasl PATH] [--json]
  lab ovmf [--dir DIR] [--code FILE] [--vars FILE] [--trust-user-firmware --trust-firmware REASON] [--json]
  lab source register <edk2SourceDir> --workspace DIR [--repository URL] [--commit SHA] [--json]
  lab source list --workspace DIR [--json]
  lab build --kind lab-app|ovmf --workspace DIR [--variant reference|instrumented] [--source DIR]
            [--profile debug|release] [--toolchain GCCNOLTO] [--build-shell] [--corpus DIR] [--output FILE] [--json]
  lab build-compare <leftManifest.json> <rightManifest.json> [--json]
  lab profile create --workspace DIR --name NAME [--code FILE] [--vars FILE] [--variant reference|instrumented]
                     [--application FILE] [--machine q35] [--accel tcg] [--cpu qemu64] [--cpus N] [--memory-mib N]
                     [--timeout-ms N] [--expected FSLAB:...]... [--output FILE] [--json]
  lab profile validate|show <profile.json> [--json]
  lab profile clone <source.json> <destination.json> [--name NAME] [--id ID] [--force] [--json]
  lab run --workspace DIR (--profile FILE | profile options) [--qemu PATH] [--trust-user-firmware --trust-firmware REASON]
          [--corpus DIR] [--output FILE] [--json]
  lab status|recover --workspace DIR [--experiment ID] [--detect-only] [--json]
  lab cancel --workspace DIR --experiment ID [--json]
  lab logs|replay (--workspace DIR --experiment ID | <result.json>) [--raw] [--json]
  lab observe|correlate --firmware FILE [--result FILE] [--iasl PATH] [--no-acpi-iasl] [--json]
  lab export --result FILE --output FILE [--force] [--json]
  lab compare <leftResult.json> <rightResult.json> [--output FILE] [--json]
  lab dossier export --result FILE... [--firmware FILE]... --output FILE [--title T] [--note T]... [--json]
  lab dossier inspect <dossier.json> [--json]
  lab corpus index --corpus DIR --result FILE [--json]
  lab graph --result FILE [--limit N] [--output FILE] [--json]
  interop catalog|validate|export ...      HardwareScope-compatible exchange contract (see --help via ForensicsCli docs)
  workspace demo|health|backup|verify|restore  Synthetic demo, read-only diagnostics and metadata-only backup/restore
  search QUERY... [--project FILE] [--corpus DIR] [--scope S] [--json]
  observation import|export|list|show|convert ...  Metadata-only hardware observation import/export
  platform compare|resolve ...               Explainable identity/discrepancy matrix across domains
  impact --semantic FILE ...                 Firmware change-impact projection
  case create|templates|list|show|update|delete|add-evidence|add-hypothesis|add-finding|link-evidence|unlink-evidence|hypothesis-status|timeline|report|bundle ...
  campaign create|run|status|list|reconcile|regression|compare ...
  evidence digest FILE [--json]
      Isolated virtual UEFI laboratory: managed QEMU/OVMF/EDK II tools, owner-authored lab applications,
      trusted OVMF profiles, QMP/serial capture, NVRAM/ACPI/SMBIOS/memory observations, dossiers (no vendor firmware execution).
  research query <corpusDir> <queryKind> <value> [filters] [--approximate] [--json]
      Structured corpus research queries: artifact, firmware_with_artifact, guid, component_versions,
      certificate, same_content_paths, similar_executables, first_appearance, unresolved_components,
      acpi_method, library_component, component.
  similar <corpusDir> (--target SHA256 | --pairs) [--limit N] [--max-candidates N] [--max-pairs N]
          [--include-same-firmware] [--output FILE [--force]] [--json]
      Evidence-level cross-firmware executable similarity over indexed metadata (bounded candidates).
  function-compare <oldExecutable> <newExecutable> [--max-functions N] [--json]
                   [--output FILE [--force]]
      Static function-level comparison with symbol metadata, bounded Capstone disassembly and evidence lists.
  lineage <corpusDir> [--min-shared N] [--json] [--output FILE [--force]]
      Component lineage, observed revision timeline and explicit versus heuristic firmware relationships.
  fs-diff <oldImage> <newImage> [--max-entries N] [--max-text-bytes N] [--max-diff-lines N]
          [--json] [--output FILE [--force]]
      Embedded filesystem tree evolution: added/removed/modified/renamed/moved/metadata/package changes.
  sbom-diff <corpusDir> <oldSha> <newSha> [--format json|markdown] [--json]
            [--output FILE [--force]]
      Comparative component/package SBOM evolution across two indexed firmware images.
  source-match <corpusDir> --references FILE [--max-matches N] [--json] [--output FILE [--force]]
      Conservative source-to-binary evidence matching against locally authorized reference metadata.
  graph <corpusDir> [--focus NODE] [--depth N] [--node-type T] [--text Q] [--edge-type T]
        [--start NODE] [--limit N] [--only-authoritative] [--json] [--output FILE [--force]]
      Bounded corpus-level research knowledge graph and neighborhood/filter views with provenance.
  dossier export --corpus DIR --firmware SHA... --output FILE [--format json|markdown] [--force]
                 [--title T] [--scope T] [--methodology T] [--note T]... [--unresolved-question T]...
                 [--limitation T]... [--artifact-sha SHA]... [--findings-file FILE]... [--notes-file FILE]...
                 [--comparison-file FILE]... [--include-lineage] [--include-similarity]
                 [--include-sbom-diff] [--references FILE] [--include-graph] [--no-notes] [--json]
  dossier inspect <file> [--json]
      Reproducible research dossier export/inspection as an extended investigation bundle (metadata only).
  binary-features <executable> [--json] [--output FILE [--force]]
      Versioned normalized executable features (format, architecture, sections, imports, exports, libraries, build metadata).
  binary-similar <oldExecutable> <newExecutable> [--json] [--output FILE [--force]]
      Explainable weighted-Jaccard binary similarity with explicit dimensions, exact identity classes and cross-architecture boundaries.
  binary-search <corpusDir> --target SHA256 [--firmware SHA] [--path PATH] [--limit N] [--max-candidates N]
                [--max-comparisons N] [--min-size-ratio R] [--include-cross-architecture] [--json] [--output FILE [--force]]
      Bounded indexed approximate-candidate search over versioned corpus binary features.
  binary-exact <corpusDir> <artifactSha256> [--firmware SHA] [--path PATH] [--json] [--output FILE [--force]]
      Exact full-byte, exact normalized-content and exact supported-section-content match groups with occurrence provenance.
  binary-deps <corpusDir> <firmwareSha256> [--limit N] [--impact NODE] [--depth N] [--json] [--output FILE [--force]]
      Declared executable/package dependency research with candidate resolution states and bounded reverse declared impact projection.
  advisory-match <corpusDir> --advisory-db FILE [--firmware SHA] [--limit N] [--json] [--output FILE [--force]]
      Offline advisory-dataset metadata correlation with explicit dataset identity and unconfirmed-applicability limitations.
  sbom-compare <oldSbom.json> <newSbom.json> [--format json|markdown] [--output FILE [--force]] [--json]
      Compare generated or supplied SPDX 2.3 / CycloneDX 1.5 documents with metadata, license and relationship deltas.
  binary-eval <dataset-manifest.json> [--fixture-dir DIR] [--limit N] [--max-pairs N] [--json] [--output FILE [--force]]
      Execute deterministic labelled binary/function evaluation dataset and report precision/recall/F1, threshold sweep and retrieval recall.
  supply-chain-eval <dataset-manifest.json> [--fixture-dir DIR] [--limit N] [--json] [--output FILE [--force]]
      Execute deterministic labelled component identification, declared dependency resolution and matching ambiguity evaluation.
  verify cert|pkcs7|image <path> [--trust-anchor PEM_OR_DER]... [--content DETACHED_FILE] [--json]
      Offline OpenSSL-backed signature/chain verification using explicit trust anchors only (no system CA store).
      Certificates alone never establish Secure Boot, TPM or runtime state.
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

int cmdInspect(OptionReader r, const QString &path, int maxDepth, int maxNodes, bool dummy)
{
    Q_UNUSED(dummy);
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    ParseOptions opts;
    if (maxDepth > 0)
        opts.maxDepth = maxDepth;
    auto image = parseOrThrow(source, opts, err);
    if (!image) {
        errorOut(err.message, r.json);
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
            outLine(line);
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
        outLine(prettyJson(root));
    } else {
        outLine(QStringLiteral("Image: %1").arg(QFileInfo(path).absoluteFilePath()));
        outLine(QStringLiteral("Size: %1 bytes").arg(source->size()));
        outLine(QStringLiteral("SHA-256: %1").arg(sha));
        outLine(QStringLiteral("Format: %1 [%2] - %3").arg(image->detection.description, QString::fromLatin1(confidenceKey(image->detection.confidence)), image->detection.evidence));
        outLine(QStringLiteral("Parser: FirmwareScope %1, parser %2").arg(QString::fromLatin1(kAppVersion), image->parserVersion));
        outLine(QStringLiteral("Nodes: %1 parsed; tree output capped at %2 nodes").arg(image->stats.nodeCount).arg(maxNodes));
        for (const FirmwareStructure &s : structures.structures) {
            if (s.physicalOffset > 0 && structures.structures.size() > 64)
                break;
            outLine(QStringLiteral("Structure: %1 at %2 size=%3 confidence=%4%5")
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
        errorOut(err.message, r.json);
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
            outLine(prettyJson(root));
        } else {
            outLine(QStringLiteral("SHA-256  %1").arg(sha));
            outLine(QStringLiteral("SHA-1    %1  (legacy correlation only)").arg(sha1s));
            outLine(QStringLiteral("MD5      %1  (legacy correlation only)").arg(md5s));
            outLine(QStringLiteral("Size     %1 bytes  %2").arg(source->size()).arg(path));
        }
        return kExitOk;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Hashing failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
}

int cmdStrings(OptionReader r, const QString &path, const StringOptions &options)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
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
        outLine(prettyJson(root));
    } else {
        for (const auto &s : result.strings)
            outLine(QStringLiteral("%1  [%2]  %3").arg(formatOffset(s.offset), s.encoding, s.text));
        std::cerr << QStringLiteral("Extracted %1 string(s)%2.\n").arg(result.totalFound).arg(result.truncated ? QStringLiteral(" (result limit reached)") : QString()).toUtf8().constData();
    }
    return kExitOk;
}

int cmdEntropy(OptionReader r, const QString &path, uint32_t windowSize)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    const EntropyResult result = computeEntropy(*source, EntropyOptions{windowSize}, gCliToken);
    if (!result.ok) {
        errorOut(result.error, r.json);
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
        outLine(prettyJson(root));
    } else {
        outLine(QStringLiteral("Window size: %1 bytes").arg(result.windowSize));
        outLine(QStringLiteral("Windows: %1").arg(result.points.size()));
        outLine(QStringLiteral("Entropy: mean %1, min %2, max %3 bits/byte")
                    .arg(result.meanEntropy, 0, 'f', 4)
                    .arg(result.minEntropy, 0, 'f', 4)
                    .arg(result.maxEntropy, 0, 'f', 4));
        outLine(QStringLiteral("Windows >= 7.5 bits/byte: %1 (high entropy is not proof of encryption)").arg(result.highEntropyWindows));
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
        errorOut(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        errorOut(err.message, r.json);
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
        outLine(prettyJson(root));
    } else {
        outLine(QStringLiteral("Image: %1").arg(QFileInfo(path).absoluteFilePath()));
        outLine(QStringLiteral("SHA-256: %1").arg(analysis.sha256));
        outLine(QStringLiteral("Detected: %1 [%2]").arg(analysis.image->detection.description, QString::fromLatin1(confidenceKey(analysis.image->detection.confidence))));
        outLine(QStringLiteral("Parsed: %1 nodes, %2 firmware volumes, %3 files, %4 sections")
                    .arg(analysis.image->stats.nodeCount)
                    .arg(analysis.image->stats.firmwareVolumeCount)
                    .arg(analysis.image->stats.fileCount)
                    .arg(analysis.image->stats.sectionCount));
        outLine(QStringLiteral("ACPI: %1 table(s), RSDP present: %2").arg(analysis.acpi.tables.size()).arg(analysis.acpi.rsdpPresent ? "yes" : "no"));
        outLine(QStringLiteral("Executables: %1 validated image(s)").arg(analysis.executables.size()));
        outLine(QStringLiteral("Findings: %1").arg(analysis.findings.size()));
        for (const Finding &f : analysis.findings) {
            outLine(QStringLiteral("[%1] %2/%3 (%4) %5  at %6").arg(f.id, f.severity, f.confidence, f.category, f.title, formatOffset(f.offset)));
            outLine(QStringLiteral("    %1").arg(f.description));
        }
        outLine(QStringLiteral("Note: this is an offline structural review, not an authenticity or security certification."));
    }
    return kExitOk;
}

int writeUpdateSummary(const std::shared_ptr<const ByteSource> &sourceA, const std::shared_ptr<const ByteSource> &sourceB, const QString &pathA,
                       const QString &pathB, const QString &formatStr, const QString &outputPath, bool force, bool json)
{
    ReportFormat fmt = json ? ReportFormat::Json : ReportFormat::Text;
    if (!formatStr.isEmpty() && (!parseReportFormat(formatStr, fmt) || (fmt != ReportFormat::Text && fmt != ReportFormat::Json && fmt != ReportFormat::Html))) {
        errorOut(QStringLiteral("Unsupported summary format '%1'. Use text, json or html.").arg(formatStr), json);
        return kExitUsage;
    }
    CliError err;
    const auto imgA = parseOrThrow(sourceA, ParseOptions{}, err);
    const auto imgB = imgA ? parseOrThrow(sourceB, ParseOptions{}, err) : nullptr;
    if (!imgA || !imgB) {
        errorOut(err.message, json);
        return kExitCompare;
    }
    QString error;
    const UpdateSummary summary = summarizeUpdate(*imgA, *imgB, gCliToken);
    const QByteArray bytes = renderUpdateSummary(summary, fmt, QFileInfo(pathA).fileName(), QFileInfo(pathB).fileName(),
                                                 sha256Hex(*sourceA, gCliToken), sha256Hex(*sourceB, gCliToken), &error);
    if (!error.isEmpty()) {
        errorOut(error, json);
        return kExitCompare;
    }
    if (outputPath.isEmpty()) {
        outLine(QString::fromUtf8(bytes).trimmed());
        return kExitOk;
    }
    if (!writeReportFile(outputPath, bytes, force, &error)) {
        errorOut(error, json);
        return kExitExport;
    }
    if (json)
        outLine(prettyJson(QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("output"), outputPath}, {QStringLiteral("format"), reportFormatKey(fmt)}, {QStringLiteral("headline"), summary.headline()}}));
    else
        outLine(QStringLiteral("Wrote the update summary to %1").arg(outputPath));
    return kExitOk;
}

int cmdCompare(OptionReader r, const QString &pathA, const QString &pathB, bool structural, bool summary, const QString &formatStr,
               const QString &outputPath, bool force, const QString &iaslPath = QString(), bool noIasl = false)
{
    CliError err;
    auto sourceA = loadImage(pathA, err);
    if (!sourceA) {
        errorOut(err.message, r.json);
        return err.code;
    }
    auto sourceB = loadImage(pathB, err);
    if (!sourceB) {
        errorOut(err.message, r.json);
        return err.code;
    }
    if (summary)
        return writeUpdateSummary(sourceA, sourceB, pathA, pathB, formatStr, outputPath, force, r.json);
    const QString shaA = sha256Hex(*sourceA, gCliToken);
    const QString shaB = sha256Hex(*sourceB, gCliToken);
    if (structural) {
        auto imgA = parseOrThrow(sourceA, ParseOptions{}, err);
        auto imgB = imgA ? parseOrThrow(sourceB, ParseOptions{}, err) : nullptr;
        if (!imgA || !imgB) {
            errorOut(err.message, r.json);
            return kExitCompare;
        }
        const StructuralCompareResult cmp = compareStructures(*imgA, *imgB, gCliToken);
        if (!cmp.ok) {
            errorOut(cmp.error, r.json);
            return kExitCompare;
        }
        ReportFormat fmt = ReportFormat::Json;
        if (!formatStr.isEmpty() && !parseReportFormat(formatStr, fmt)) {
            errorOut(QStringLiteral("Unsupported comparison format '%1'. Use json, csv or html.").arg(formatStr), r.json);
            return kExitUsage;
        }
        if (fmt == ReportFormat::Pdf || fmt == ReportFormat::Text) {
            errorOut(QStringLiteral("Structural comparison export supports JSON, CSV and HTML."), r.json);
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
            errorOut(QStringLiteral("Semantic comparison failed: %1").arg(QString::fromUtf8(e.what())), r.json);
            return kExitCompare;
        }
        QString exportErr;
        const QByteArray bytes = renderComparisonExport(cmp, fmt, QFileInfo(pathA).fileName(), QFileInfo(pathB).fileName(), shaA, shaB, &exportErr, &semantic);
        if (!exportErr.isEmpty()) {
            errorOut(exportErr, r.json);
            return kExitCompare;
        }
        if (!outputPath.isEmpty()) {
            if (!writeReportFile(outputPath, bytes, force, &exportErr)) {
                errorOut(exportErr, r.json);
                return kExitExport;
            }
            if (r.json) {
                QJsonObject o;
                o.insert(QStringLiteral("ok"), true);
                o.insert(QStringLiteral("output"), outputPath);
                o.insert(QStringLiteral("format"), reportFormatKey(fmt));
                o.insert(QStringLiteral("entries"), double(cmp.entries.size()));
                o.insert(QStringLiteral("semantic"), semanticComparisonToJson(semantic));
                outLine(prettyJson(o));
            } else {
                outLine(QStringLiteral("Wrote structural comparison (%1 differences) to %2").arg(cmp.entries.size()).arg(outputPath));
            }
        } else {
            outLine(QString::fromUtf8(bytes));
        }
        return kExitOk;
    }

    const RawCompareResult raw = compareRaw(*sourceA, *sourceB, {}, gCliToken);
    if (!raw.ok) {
        errorOut(raw.error, r.json);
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
                errorOut(writeErr, true);
                return kExitExport;
            }
        } else {
            outLine(prettyJson(root));
        }
    } else {
        outLine(QStringLiteral("Raw comparison: %1 vs %2").arg(pathA, pathB));
        outLine(QStringLiteral("A: %1 bytes, SHA-256 %2").arg(raw.sizeA).arg(shaA));
        outLine(QStringLiteral("B: %1 bytes, SHA-256 %2").arg(raw.sizeB).arg(shaB));
        outLine(QStringLiteral("Equal: %1 bytes; changed in A/B: %2/%3; only in A: %4; only in B: %5")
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
                outLine(QStringLiteral("... further difference segments omitted from text output."));
                break;
            }
            outLine(QStringLiteral("%1  A[%2 +%3]  B[%4 +%5]").arg(rawChangeLabel(s.kind), formatOffset(s.offsetA)).arg(s.lengthA).arg(formatOffset(s.offsetB)).arg(s.lengthB));
        }
        outLine(raw.algorithmNote);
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
                errorOut(writeErr, false);
                return kExitExport;
            }
            outLine(QStringLiteral("Wrote comparison report to %1").arg(outputPath));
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
        errorOut(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, entropyWindow, stringOptions, maxNodes, false);
    if (!analysis.image) {
        errorOut(err.message, r.json);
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
    EmbeddedResearchOptions researchOptions;
    researchOptions.probe.limits.maxNodes = 30000;
    const EmbeddedResearchResult embeddedResearch = analyzeEmbeddedResearch(source, researchOptions, gCliToken);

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
    if (embeddedResearch.ok)
        in.embeddedResearch = &embeddedResearch;

    ReportFormat format = ReportFormat::Html;
    if (!formatStr.isEmpty() && !parseReportFormat(formatStr, format)) {
        errorOut(QStringLiteral("Unsupported report format '%1'. Use json, csv, html, pdf or txt.").arg(formatStr), r.json);
        return kExitUsage;
    }
    ReportOptions ropts;
    ropts.maxNodes = static_cast<uint32_t>(std::clamp(maxNodes, 1, 200000));
    QString reportErr;
    const QByteArray bytes = renderReport(in, format, ropts, &reportErr);
    if (!reportErr.isEmpty()) {
        errorOut(reportErr, r.json);
        return kExitAnalysis;
    }
    if (outputPath.isEmpty()) {
        if (format == ReportFormat::Pdf) {
            errorOut(QStringLiteral("PDF reports require --output FILE."), r.json);
            return kExitUsage;
        }
        std::cout.write(bytes.constData(), bytes.size());
        std::cout.flush();
        return kExitOk;
    }
    if (!writeReportFile(outputPath, bytes, force, &reportErr)) {
        errorOut(reportErr, r.json);
        return kExitExport;
    }
    if (r.json) {
        QJsonObject o;
        o.insert(QStringLiteral("ok"), true);
        o.insert(QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath());
        o.insert(QStringLiteral("format"), reportFormatKey(format));
        o.insert(QStringLiteral("bytes"), double(bytes.size()));
        o.insert(QStringLiteral("imageSha256"), analysis.sha256);
        outLine(prettyJson(o));
    } else {
        outLine(QStringLiteral("Wrote %1 report (%2 bytes) to %3").arg(reportFormatKey(format)).arg(bytes.size()).arg(QFileInfo(outputPath).absoluteFilePath()));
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

QByteArray readRegularFileBounded(const QString &path, qsizetype maxBytes, QString &error)
{
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        error = QStringLiteral("File is missing, not a regular file or is a symbolic link: %1").arg(path);
        return {};
    }
    if (fi.size() <= 0 || fi.size() > maxBytes) {
        error = QStringLiteral("File is empty or exceeds the %1-byte bound: %2").arg(maxBytes).arg(path);
        return {};
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        error = QStringLiteral("Cannot open '%1': %2").arg(path, f.errorString());
        return {};
    }
    const QByteArray data = f.read(maxBytes + 1);
    if (data.size() > maxBytes) {
        error = QStringLiteral("File exceeded its bounded read size: %1").arg(path);
        return {};
    }
    return data;
}

int cmdCompareExec(OptionReader r, const QString &pathA, const QString &pathB, const QString &formatStr,
                   const QString &outputPath, bool force)
{
    QString err;
    const QByteArray a = readRegularFileBounded(pathA, 128 * 1024 * 1024, err);
    if (a.isEmpty() && !err.isEmpty()) {
        errorOut(err, r.json);
        return kExitInput;
    }
    const QByteArray b = readRegularFileBounded(pathB, 128 * 1024 * 1024, err);
    if (b.isEmpty() && !err.isEmpty()) {
        errorOut(err, r.json);
        return kExitInput;
    }
    const ExecutableComparisonResult result = compareExecutablePayloads(Bytes(reinterpret_cast<const uint8_t *>(a.constData()), static_cast<size_t>(a.size())), Bytes(reinterpret_cast<const uint8_t *>(b.constData()), static_cast<size_t>(b.size())), gCliToken);
    bool html = false;
    if (!formatStr.isEmpty()) {
        if (formatStr.compare(QStringLiteral("html"), Qt::CaseInsensitive) == 0)
            html = true;
        else if (formatStr.compare(QStringLiteral("json"), Qt::CaseInsensitive) == 0)
            html = false;
        else {
            errorOut(QStringLiteral("Unsupported executable comparison format '%1'. Use json or html.").arg(formatStr), r.json);
            return kExitUsage;
        }
    }
    const QJsonObject json = executableComparisonToJson(result);
    QByteArray payload;
    if (html)
        payload = renderExecutableComparisonHtml(result, QFileInfo(pathA).fileName(), QFileInfo(pathB).fileName());
    else {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.compare-exec.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), result.ok);
        root.insert(QStringLiteral("oldPath"), QFileInfo(pathA).absoluteFilePath());
        root.insert(QStringLiteral("newPath"), QFileInfo(pathB).absoluteFilePath());
        root.insert(QStringLiteral("comparison"), json);
        payload = QJsonDocument(root).toJson(QJsonDocument::Indented);
    }
    if (!outputPath.isEmpty()) {
        if (!writeReportFile(outputPath, payload, force, &err)) {
            errorOut(err, r.json);
            return kExitExport;
        }
        if (r.json) {
            QJsonObject o;
            o.insert(QStringLiteral("ok"), result.ok);
            o.insert(QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath());
            o.insert(QStringLiteral("classification"), executableChangeClassKey(result.classification));
            o.insert(QStringLiteral("summary"), result.summary);
            outLine(prettyJson(o));
        } else {
            outLine(QStringLiteral("Wrote executable comparison (%1): %2").arg(executableChangeClassKey(result.classification), result.summary));
            outLine(QStringLiteral("Output: %1").arg(QFileInfo(outputPath).absoluteFilePath()));
        }
        return result.ok ? kExitOk : kExitCompare;
    }
    if (r.json) {
        outLine(prettyJson(QJsonDocument::fromJson(payload).object()));
    } else if (html) {
        std::cout.write(payload.constData(), payload.size());
        std::cout.flush();
    } else {
        if (!result.ok) {
            errorOut(result.error, false);
            return kExitCompare;
        }
        outLine(QStringLiteral("Executable comparison: %1 vs %2").arg(pathA, pathB));
        outLine(QStringLiteral("Classification: %1 (%2); confidence: %3")
                    .arg(executableChangeClassKey(result.classification), executableChangeClassLabel(result.classification), result.confidence));
        outLine(result.summary);
        for (const auto &d : result.details.mid(0, 60))
            outLine(QStringLiteral("[%1] %2: %3 — %4").arg(d.category, d.name, d.change, d.note));
        outLine(QStringLiteral("Old SHA-256: %1; new SHA-256: %2").arg(result.oldExecutable.rawSha256, result.newExecutable.rawSha256));
        outLine(result.limitation);
    }
    return result.ok ? kExitOk : kExitCompare;
}

int cmdDependencies(OptionReader r, const QString &path)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    std::unique_ptr<FirmwareImage> image;
    FirmwareDependencyResult result;
    try {
        image = parseFirmware(source, ParseOptions{}, gCliToken);
        if (!image) {
            errorOut(QStringLiteral("Firmware parsing did not recognize an image."), r.json);
            return kExitAnalysis;
        }
        result = analyzeFirmwareDependencies(*image, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Dependency analysis failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.dependencies.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), result.ok);
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha256Hex(*source)));
        root.insert(QStringLiteral("dependencyAnalysis"), dependencyAnalysisToJson(result));
        outLine(prettyJson(root));
    } else if (result.ok) {
        outLine(QStringLiteral("FirmwareScope UEFI dependency analysis on %1").arg(path));
        outLine(result.summary);
        for (const DependencyModule &m : result.modules.mid(0, 120)) {
            if (!m.hasDepex && m.resolvedDependencyGuids.isEmpty())
                continue;
            outLine(QStringLiteral("module: %1 [%2/%3] guid=%4 depex=%5 valid=%6 complete=%7")
                        .arg(m.name, m.fileTypeKey, m.moduleRole, m.guid.isEmpty() ? QStringLiteral("none") : m.guid,
                             m.hasDepex ? QStringLiteral("yes") : QStringLiteral("no"),
                             m.depexValid ? QStringLiteral("yes") : QStringLiteral("no"),
                             m.depexComplete ? QStringLiteral("yes") : QStringLiteral("no")));
            if (!m.depexExpressions.isEmpty())
                outLine(QStringLiteral("    expression: %1").arg(m.depexExpressions.front().left(240)));
            if (!m.resolvedDependencyGuids.isEmpty())
                outLine(QStringLiteral("    resolved dependencies: %1").arg(m.resolvedDependencyGuids.join(QStringLiteral(", "))));
            if (!m.unresolvedReferenceGuids.isEmpty())
                outLine(QStringLiteral("    unresolved GUID references: %1").arg(m.unresolvedReferenceGuids.join(QStringLiteral(", "))));
        }
        for (const BootStageProjection &p : result.stages) {
            if (p.moduleGuids.isEmpty())
                continue;
            outLine(QStringLiteral("stage %1: %2 module(s) — %3").arg(p.key).arg(p.moduleGuids.size()).arg(p.moduleNames.mid(0, 12).join(QStringLiteral(", "))));
        }
        for (const DependencyCycle &c : result.cycles)
            outLine(QStringLiteral("cycle candidate: %1").arg(c.moduleNames.join(QStringLiteral(" -> "))));
        for (const QString &w : result.warnings.mid(0, 30))
            outLine(QStringLiteral("[warning] %1").arg(w));
        outLine(result.limitation);
    } else {
        errorOut(result.error, false);
    }
    return result.ok ? kExitOk : kExitAnalysis;
}

int cmdEmbeddedComponents(OptionReader r, const QString &path, const QString &formatStr, const QString &outputPath,
                          bool force, const QString &componentDb)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    EmbeddedProbeOptions opts;
    EmbeddedImageResult embedded;
    EmbeddedAnalysisResult analysis;
    ComponentInventoryResult components;
    try {
        embedded = analyzeEmbeddedImage(source, opts, gCliToken);
        if (!embedded.ok) {
            errorOut(embedded.error.isEmpty() ? QStringLiteral("Embedded analysis failed.") : embedded.error, r.json);
            return kExitAnalysis;
        }
        analysis = analyzeEmbeddedLinux(embedded, opts.limits, gCliToken);
        if (!analysis.ok) {
            errorOut(analysis.error.isEmpty() ? QStringLiteral("Embedded Linux analysis failed.") : analysis.error, r.json);
            return kExitAnalysis;
        }
        EmbeddedComponentOptions copts;
        copts.userReferenceDbPath = componentDb;
        EmbeddedResearchOptions ropts;
        ropts.probe = opts;
        const EmbeddedResearchResult research = analyzeEmbeddedResearch(source, ropts, gCliToken);
        components = analyzeEmbeddedComponents(analysis, copts, gCliToken, {}, research.ok ? &research : nullptr);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Embedded component analysis failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (!components.ok) {
        errorOut(components.error.isEmpty() ? QStringLiteral("Embedded component analysis failed.") : components.error, r.json);
        return kExitAnalysis;
    }
    const QString sha = sha256Hex(*source);
    enum class OutFormat { Json,
                           Spdx,
                           CycloneDx };
    OutFormat fmt = OutFormat::Json;
    if (!formatStr.isEmpty()) {
        if (formatStr.compare(QStringLiteral("json"), Qt::CaseInsensitive) == 0)
            fmt = OutFormat::Json;
        else if (formatStr.compare(QStringLiteral("spdx"), Qt::CaseInsensitive) == 0)
            fmt = OutFormat::Spdx;
        else if (formatStr.compare(QStringLiteral("cyclonedx"), Qt::CaseInsensitive) == 0)
            fmt = OutFormat::CycloneDx;
        else {
            errorOut(QStringLiteral("Unsupported embedded component format '%1'. Use json, spdx or cyclonedx.").arg(formatStr), r.json);
            return kExitUsage;
        }
    }
    SbomOptions sbom;
    const QString label = QFileInfo(path).fileName();
    QByteArray payload;
    if (fmt == OutFormat::Spdx)
        payload = exportSpdxSbom(components, label, sha, sbom);
    else if (fmt == OutFormat::CycloneDx)
        payload = exportCycloneDxSbom(components, label, sha, sbom);
    else {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.embedded-components.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha));
        root.insert(QStringLiteral("embedded"), QJsonObject::fromVariantMap(embeddedImageSummary(embedded)));
        root.insert(QStringLiteral("componentInventory"), componentInventoryToJson(components, label, sha));
        root.insert(QStringLiteral("limitations"), QStringLiteral("Embedded component identities/versions are static evidence observations; package manifest presence does not prove runtime loading or active use, and advisory matches do not confirm vulnerability applicability."));
        payload = QJsonDocument(root).toJson(QJsonDocument::Indented);
    }
    if (!outputPath.isEmpty()) {
        QString err2;
        if (!writeReportFile(outputPath, payload, force, &err2)) {
            errorOut(err2, r.json);
            return kExitExport;
        }
        if (r.json) {
            QJsonObject o;
            o.insert(QStringLiteral("ok"), true);
            o.insert(QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath());
            o.insert(QStringLiteral("componentCount"), components.components.size());
            o.insert(QStringLiteral("summary"), components.summary);
            outLine(prettyJson(o));
        } else {
            outLine(QStringLiteral("Wrote embedded component output to %1").arg(QFileInfo(outputPath).absoluteFilePath()));
            outLine(components.summary);
        }
        return kExitOk;
    }
    if (r.json || fmt != OutFormat::Json) {
        std::cout.write(payload.constData(), payload.size());
        if (!payload.endsWith('\n'))
            std::cout << '\n';
        std::cout.flush();
    } else {
        outLine(QStringLiteral("Embedded component inventory for %1").arg(path));
        outLine(components.summary);
        for (const ComponentFinding &c : components.components.mid(0, 80)) {
            outLine(QStringLiteral("%1 [%2] version=%3 (%4) confidence=%5 sources=%6")
                        .arg(c.name, c.id, c.version.isEmpty() ? QStringLiteral("unknown") : c.version,
                             c.versionConfidence, c.confidence, c.sourcePaths.mid(0, 3).join(QStringLiteral(", "))));
            for (const QString &cf : c.conflicts)
                outLine(QStringLiteral("  [conflict] %1").arg(cf));
            for (const ComponentEvidence &e : c.evidenceDetails.mid(0, 3))
                outLine(QStringLiteral("  evidence %1: %2").arg(e.kind, e.detail.left(220)));
        }
        if (components.components.size() > 80)
            outLine(QStringLiteral("... %1 more component(s) omitted from text output.").arg(components.components.size() - 80));
        outLine(QStringLiteral("Note: static evidence only; no vulnerability, runtime-use or legal-license conclusion is made."));
    }
    return kExitOk;
}

int cmdComponentDiff(OptionReader r, const QString &oldPath, const QString &newPath, bool embeddedMode,
                     const QString &componentDb, const QString &advisoryDb)
{
    auto loadInventory = [&](const QString &path, const QString &label, ComponentInventoryResult &out, QString &errText) -> bool {
        CliError err;
        auto source = loadImage(path, err);
        if (!source) {
            errText = err.message;
            return false;
        }
        try {
            if (embeddedMode) {
                EmbeddedProbeOptions peo;
                const EmbeddedImageResult er = analyzeEmbeddedImage(source, peo, gCliToken);
                if (!er.ok) {
                    errText = er.error;
                    return false;
                }
                const EmbeddedAnalysisResult ea = analyzeEmbeddedLinux(er, peo.limits, gCliToken);
                if (!ea.ok) {
                    errText = ea.error;
                    return false;
                }
                EmbeddedComponentOptions eo;
                eo.userReferenceDbPath = componentDb;
                out = analyzeEmbeddedComponents(ea, eo, gCliToken);
                if (!out.ok) {
                    errText = out.error;
                    return false;
                }
                out.summary = label + QStringLiteral(": ") + out.summary;
                return true;
            }
            auto image = parseFirmware(source, ParseOptions{}, gCliToken);
            if (!image) {
                errText = QStringLiteral("Firmware parsing did not recognize an image.");
                return false;
            }
            const AcpiScanResult acpi = scanAcpiInFirmware(*image, gCliToken);
            const auto exes = discoverFirmwareExecutables(*image, gCliToken);
            ComponentInventoryOptions co;
            co.userReferenceDbPath = componentDb;
            co.advisoryDbPath = advisoryDb;
            out = analyzeComponents(*image, &acpi, &exes, nullptr, nullptr, co, gCliToken);
            if (!out.ok) {
                errText = out.error;
                return false;
            }
            out.summary = label + QStringLiteral(": ") + out.summary;
            return true;
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &e) {
            errText = QString::fromUtf8(e.what());
            return false;
        }
    };
    ComponentInventoryResult oldInv, newInv;
    QString err;
    if (!loadInventory(oldPath, QFileInfo(oldPath).fileName(), oldInv, err) ||
        !loadInventory(newPath, QFileInfo(newPath).fileName(), newInv, err)) {
        errorOut(QStringLiteral("Component inventory failed: %1").arg(err), r.json);
        return kExitAnalysis;
    }
    const ComponentInventoryDiff diff = compareComponentInventories(oldInv, newInv, gCliToken);
    if (!diff.ok) {
        errorOut(diff.error, r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.component-diff.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("mode"), embeddedMode ? QStringLiteral("embedded") : QStringLiteral("uefi"));
        root.insert(QStringLiteral("oldImage"), QFileInfo(oldPath).fileName());
        root.insert(QStringLiteral("newImage"), QFileInfo(newPath).fileName());
        root.insert(QStringLiteral("diff"), componentInventoryDiffToJson(diff));
        outLine(prettyJson(root));
    } else {
        outLine(diff.summary);
        for (const ComponentVersionDelta &d : diff.entries.mid(0, 120)) {
            if (d.change == QStringLiteral("unchanged"))
                continue;
            outLine(QStringLiteral("[%1] %2 (%3): %4 -> %5; state %6 -> %7")
                        .arg(d.change, d.name, d.componentId, d.oldVersion.isEmpty() ? QStringLiteral("-") : d.oldVersion,
                             d.newVersion.isEmpty() ? QStringLiteral("-") : d.newVersion, d.oldIdentificationState, d.newIdentificationState));
            for (const QString &note : d.details.mid(0, 4))
                outLine(QStringLiteral("    %1").arg(note));
        }
        outLine(QStringLiteral("Note: observed metadata differences only; no vulnerability introduction/removal is asserted."));
    }
    return kExitOk;
}

int cmdBundle(OptionReader r, const QString &mode, const QString &path, const QString &outputPath, bool force,
              const QStringList &trustAnchors, const QString &componentDb, const QString &advisoryDb)
{
    if (mode == QStringLiteral("inspect")) {
        const InvestigationBundleInspection inspection = readInvestigationBundleFile(path);
        if (r.json) {
            QJsonObject root;
            root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.bundle.inspect.v1"));
            root.insert(QStringLiteral("tool"), toolObject());
            root.insert(QStringLiteral("inspection"), investigationBundleInspectionToJson(inspection));
            outLine(prettyJson(root));
        } else if (inspection.ok) {
            outLine(QStringLiteral("Investigation bundle: %1").arg(inspection.schema));
            outLine(QStringLiteral("Source: %1 (%2 bytes, SHA-256 %3, format %4)")
                        .arg(inspection.sourceLabel)
                        .arg(inspection.sourceSize)
                        .arg(inspection.sourceSha256, inspection.formatKey));
            outLine(QStringLiteral("Evidence links: %1; components: %2; findings: %3; warnings: %4; truncated: %5")
                        .arg(inspection.evidenceCount)
                        .arg(inspection.componentCount)
                        .arg(inspection.findingCount)
                        .arg(inspection.warningCount)
                        .arg(inspection.truncated ? QStringLiteral("yes") : QStringLiteral("no")));
            outLine(QStringLiteral("Includes: security=%1 components=%2 embedded=%3 embeddedAnalysis=%4 crypto=%5 dependencies=%6")
                        .arg(inspection.hasSecurity ? QStringLiteral("yes") : QStringLiteral("no"),
                             inspection.hasComponents ? QStringLiteral("yes") : QStringLiteral("no"),
                             inspection.hasEmbedded ? QStringLiteral("yes") : QStringLiteral("no"),
                             inspection.hasEmbeddedAnalysis ? QStringLiteral("yes") : QStringLiteral("no"),
                             inspection.hasCryptoVerification ? QStringLiteral("yes") : QStringLiteral("no"),
                             inspection.hasDependencies ? QStringLiteral("yes") : QStringLiteral("no")));
            outLine(QStringLiteral("Inspection validates structure only; no content was extracted or executed."));
        } else {
            errorOut(inspection.error, false);
        }
        return inspection.ok ? kExitOk : kExitAnalysis;
    }
    if (mode != QStringLiteral("export")) {
        errorOut(QStringLiteral("bundle requires mode 'export' or 'inspect'."), r.json);
        return kExitUsage;
    }
    if (outputPath.isEmpty()) {
        errorOut(QStringLiteral("bundle export requires --output FILE."), r.json);
        return kExitUsage;
    }
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    const QString sha = sha256Hex(*source, gCliToken);
    const QString label = QFileInfo(path).fileName();
    try {
        EmbeddedProbeOptions eopts;
        const EmbeddedImageResult embedded = analyzeEmbeddedImage(source, eopts, gCliToken);
        EmbeddedAnalysisResult eanalysis;
        ComponentInventoryResult ecomponents;
        if (embedded.ok) {
            eanalysis = analyzeEmbeddedLinux(embedded, eopts.limits, gCliToken);
            if (eanalysis.ok) {
                EmbeddedComponentOptions eco;
                eco.userReferenceDbPath = componentDb;
                EmbeddedResearchOptions ropts;
                ropts.probe = eopts;
                const EmbeddedResearchResult research = analyzeEmbeddedResearch(source, ropts, gCliToken);
                ecomponents = analyzeEmbeddedComponents(eanalysis, eco, gCliToken, {}, research.ok ? &research : nullptr);
            }
        }
        std::unique_ptr<FirmwareImage> firmware;
        try {
            firmware = parseFirmware(source, ParseOptions{}, gCliToken);
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &) {
            firmware.reset();
        }
        AcpiScanResult acpi;
        std::vector<ExecutableInfo> exes;
        SecurityInventoryResult security;
        ComponentInventoryResult components;
        CryptoImageVerificationResult crypto;
        FirmwareDependencyResult dependencies;
        if (firmware && firmware->root && firmware->detection.kind != FormatKind::Unknown) {
            acpi = scanAcpiInFirmware(*firmware, gCliToken);
            exes = discoverFirmwareExecutables(*firmware, gCliToken);
            security = buildSecurityInventory(*firmware, acpi, &exes, nullptr, gCliToken);
            ComponentInventoryOptions co;
            co.userReferenceDbPath = componentDb;
            co.advisoryDbPath = advisoryDb;
            components = analyzeComponents(*firmware, &acpi, &exes, nullptr, nullptr, co, gCliToken);
            CryptoVerifyOptions vo;
            vo.trustAnchorPaths = trustAnchors;
            crypto = verifyImageCertificates(security, {}, vo, gCliToken);
            dependencies = analyzeFirmwareDependencies(*firmware, gCliToken);
        }
        InvestigationBundleInputs in;
        in.imageLabel = label;
        in.imagePath = path;
        in.imageSha256 = sha;
        in.imageSize = source->size();
        in.formatKey = embedded.ok ? embedded.formatKey : QString();
        in.formatLabel = embedded.ok ? embedded.formatLabel : QString();
        if (firmware) {
            if (in.formatKey.isEmpty()) {
                in.formatKey = firmware->detection.id;
                in.formatLabel = firmware->detection.description;
            }
            in.firmware = firmware.get();
        }
        in.security = security.ok ? &security : nullptr;
        in.components = components.ok ? &components : nullptr;
        in.embedded = embedded.ok ? &embedded : nullptr;
        in.embeddedAnalysis = eanalysis.ok ? &eanalysis : nullptr;
        in.embeddedComponents = ecomponents.ok ? &ecomponents : nullptr;
        in.crypto = crypto.ok ? &crypto : nullptr;
        in.dependencies = dependencies.ok ? &dependencies : nullptr;
        const QJsonObject bundle = buildInvestigationBundle(in, gCliToken);
        const QByteArray bytes = serializeInvestigationBundle(bundle);
        QString werr;
        if (!writeInvestigationBundleFile(outputPath, bytes, force, &werr)) {
            errorOut(werr, r.json);
            return kExitExport;
        }
        InvestigationBundleInspection inspection = readInvestigationBundleFile(outputPath);
        if (r.json) {
            QJsonObject root;
            root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.bundle.export.v1"));
            root.insert(QStringLiteral("tool"), toolObject());
            root.insert(QStringLiteral("ok"), inspection.ok);
            root.insert(QStringLiteral("output"), QFileInfo(outputPath).absoluteFilePath());
            root.insert(QStringLiteral("bytes"), static_cast<double>(bytes.size()));
            root.insert(QStringLiteral("inspection"), investigationBundleInspectionToJson(inspection));
            outLine(prettyJson(root));
        } else {
            outLine(QStringLiteral("Wrote investigation bundle (%1 bytes) to %2").arg(bytes.size()).arg(QFileInfo(outputPath).absoluteFilePath()));
            outLine(QStringLiteral("Evidence links: %1; components: %2; warnings: %3; structural inspection: %4")
                        .arg(inspection.evidenceCount)
                        .arg(inspection.componentCount)
                        .arg(inspection.warningCount)
                        .arg(inspection.ok ? QStringLiteral("ok") : QStringLiteral("failed")));
            outLine(QStringLiteral("No firmware bytes were embedded."));
        }
        return inspection.ok ? kExitOk : kExitExport;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Bundle export failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitExport;
    }
}

int cmdVerify(OptionReader r, const QString &mode, const QString &path, const QStringList &trustAnchors,
              const QString &contentPath)
{
    CryptoVerifyOptions opts;
    opts.trustAnchorPaths = trustAnchors;
    auto readSmall = [](const QString &p, qsizetype maxBytes, QByteArray &out, QString &error) -> bool {
        const QFileInfo fi(p);
        if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
            error = QStringLiteral("File is missing, not a regular file or is a symbolic link: %1").arg(p);
            return false;
        }
        if (fi.size() <= 0 || fi.size() > maxBytes) {
            error = QStringLiteral("File is empty or exceeds the %1-byte bound: %2").arg(maxBytes).arg(p);
            return false;
        }
        QFile f(p);
        if (!f.open(QIODevice::ReadOnly)) {
            error = QStringLiteral("Cannot open '%1': %2").arg(p, f.errorString());
            return false;
        }
        out = f.read(maxBytes + 1);
        if (out.size() > maxBytes) {
            error = QStringLiteral("File exceeded its bounded read size: %1").arg(p);
            return false;
        }
        return true;
    };
    if (!contentPath.isEmpty()) {
        QString err;
        if (!readSmall(contentPath, 64 * 1024 * 1024, opts.detachedContent, err)) {
            errorOut(err, r.json);
            return kExitInput;
        }
    }
    if (mode == QStringLiteral("cert") || mode == QStringLiteral("pkcs7")) {
        QByteArray data;
        QString err;
        if (!readSmall(path, 64 * 1024 * 1024, data, err)) {
            errorOut(err, r.json);
            return kExitInput;
        }
        if (mode == QStringLiteral("cert")) {
            const CertificateVerificationResult cr = verifyCertificate(data, opts, gCliToken);
            if (r.json) {
                QJsonObject root;
                root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.verify.certificate.v1"));
                root.insert(QStringLiteral("tool"), toolObject());
                root.insert(QStringLiteral("ok"), true);
                root.insert(QStringLiteral("verification"), certificateVerificationToJson(cr));
                outLine(prettyJson(root));
            } else {
                outLine(QStringLiteral("Certificate verification state: %1 (%2)").arg(cryptoEvidenceStateKey(cr.state), cryptoEvidenceStateLabel(cr.state)));
                outLine(QStringLiteral("Subject: %1; issuer: %2; serial: %3").arg(cr.subject, cr.issuer, cr.serialHex));
                outLine(QStringLiteral("Signature valid: %1; chain trusted: %2; validity period checked: %3 (ok=%4)")
                            .arg(cr.signatureValid ? QStringLiteral("yes") : QStringLiteral("no"),
                                 cr.chainTrusted ? QStringLiteral("yes") : QStringLiteral("no"),
                                 cr.validityChecked ? QStringLiteral("yes") : QStringLiteral("no"),
                                 cr.validityOk ? QStringLiteral("yes") : QStringLiteral("no")));
                for (const QString &w : cr.warnings)
                    outLine(QStringLiteral("[warning] %1").arg(w));
                for (const QString &e : cr.errors)
                    outLine(QStringLiteral("[error] %1").arg(e));
                outLine(QStringLiteral("Note: only explicit trust anchors are used; no system CA store or runtime Secure Boot state is consulted."));
            }
            return kExitOk;
        }
        const Pkcs7VerificationResult pr = verifyPkcs7(data, opts, gCliToken);
        if (r.json) {
            QJsonObject root;
            root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.verify.pkcs7.v1"));
            root.insert(QStringLiteral("tool"), toolObject());
            root.insert(QStringLiteral("ok"), true);
            root.insert(QStringLiteral("verification"), pkcs7VerificationToJson(pr));
            outLine(prettyJson(root));
        } else {
            outLine(QStringLiteral("PKCS#7 verification state: %1 (%2)").arg(cryptoEvidenceStateKey(pr.state), cryptoEvidenceStateLabel(pr.state)));
            outLine(QStringLiteral("Signature valid: %1; chain trusted: %2; signers: %3; embedded certificates: %4")
                        .arg(pr.signatureValid ? QStringLiteral("yes") : QStringLiteral("no"),
                             pr.chainTrusted ? QStringLiteral("yes") : QStringLiteral("no"))
                        .arg(pr.signerCount)
                        .arg(pr.embeddedCertificateCount));
            for (const QString &w : pr.warnings)
                outLine(QStringLiteral("[warning] %1").arg(w));
            for (const QString &e : pr.errors)
                outLine(QStringLiteral("[error] %1").arg(e));
            outLine(QStringLiteral("Note: no system CA store, revocation service or network lookup is used."));
        }
        return kExitOk;
    }
    if (mode == QStringLiteral("image") || mode == QStringLiteral("firmware")) {
        CliError err;
        auto source = loadImage(path, err);
        if (!source) {
            errorOut(err.message, r.json);
            return err.code;
        }
        std::unique_ptr<FirmwareImage> image;
        try {
            image = parseFirmware(source, ParseOptions{}, gCliToken);
            if (!image) {
                errorOut(QStringLiteral("Firmware parsing did not recognize an image."), r.json);
                return kExitAnalysis;
            }
            AcpiScanResult acpi = scanAcpi(*source, gCliToken);
            const SecurityInventoryResult sec = buildSecurityInventory(*image, acpi, nullptr, nullptr, gCliToken);
            const CryptoImageVerificationResult result = verifyImageCertificates(sec, {}, opts, gCliToken);
            if (r.json) {
                QJsonObject root;
                root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.verify.image.v1"));
                root.insert(QStringLiteral("tool"), toolObject());
                root.insert(QStringLiteral("ok"), result.ok);
                root.insert(QStringLiteral("image"), imageObject(path, *source, sha256Hex(*source)));
                root.insert(QStringLiteral("verification"), cryptoImageVerificationToJson(result));
                outLine(prettyJson(root));
            } else {
                outLine(result.summary);
                for (const auto &c : result.certificates) {
                    outLine(QStringLiteral("%1: %2 | subject=%3 | issuer=%4 | signature=%5 trust=%6")
                                .arg(c.source, cryptoEvidenceStateKey(c.verification.state),
                                     c.verification.subject, c.verification.issuer,
                                     c.verification.signatureValid ? QStringLiteral("valid") : QStringLiteral("not-valid"),
                                     c.verification.chainTrusted ? QStringLiteral("trusted") : QStringLiteral("untrusted")));
                }
                for (const QString &w : result.warnings)
                    outLine(QStringLiteral("[warning] %1").arg(w));
            }
            return result.ok ? kExitOk : kExitAnalysis;
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &e) {
            errorOut(QStringLiteral("Verification failed: %1").arg(QString::fromUtf8(e.what())), r.json);
            return kExitAnalysis;
        }
    }
    errorOut(QStringLiteral("Unsupported verify mode '%1'. Use cert, pkcs7 or image.").arg(mode), r.json);
    return kExitUsage;
}

int cmdEmbeddedAnalyze(OptionReader r, const QString &path, int maxNodes)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    EmbeddedProbeOptions opts;
    if (maxNodes > 0)
        opts.limits.maxNodes = std::clamp(maxNodes, 1, 500000);
    EmbeddedImageResult embedded;
    EmbeddedAnalysisResult analysis;
    try {
        embedded = analyzeEmbeddedImage(source, opts, gCliToken);
        if (!embedded.ok) {
            errorOut(embedded.error.isEmpty() ? QStringLiteral("Embedded analysis failed.") : embedded.error, r.json);
            return kExitAnalysis;
        }
        analysis = analyzeEmbeddedLinux(embedded, opts.limits, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Embedded Linux analysis failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (!analysis.ok) {
        errorOut(analysis.error.isEmpty() ? QStringLiteral("Embedded Linux analysis failed.") : analysis.error, r.json);
        return kExitAnalysis;
    }
    const QString sha = sha256Hex(*source);
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.embedded-analyze.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha));
        root.insert(QStringLiteral("embedded"), QJsonObject::fromVariantMap(embeddedImageSummary(embedded)));
        root.insert(QStringLiteral("analysis"), embeddedAnalysisToJson(analysis));
        outLine(prettyJson(root));
        return kExitOk;
    }
    outLine(QStringLiteral("FirmwareScope embedded Linux analysis on %1").arg(path));
    outLine(embedded.summary);
    outLine(analysis.summary);
    for (const QString &w : analysis.warnings.mid(0, 40))
        outLine(QStringLiteral("[warning] %1").arg(w));
    outLine(QStringLiteral("Kernel version: %1; BusyBox: %2; OS: %3 %4")
                .arg(analysis.kernelVersion.isEmpty() ? QStringLiteral("not observed") : analysis.kernelVersion,
                     analysis.busyboxVersion.isEmpty() ? QStringLiteral("not observed") : analysis.busyboxVersion,
                     analysis.osReleasePrettyName.isEmpty() ? QStringLiteral("not observed") : analysis.osReleasePrettyName,
                     analysis.osReleaseVersion));
    outLine(QStringLiteral("Init-system hints: %1").arg(analysis.initSystemHints.join(QStringLiteral("; "))));
    for (const EmbeddedExecutable &e : analysis.executables.mid(0, 30))
        outLine(QStringLiteral("executable: %1 [%2 %3] %4 bytes%5").arg(e.path, e.format, e.arch).arg(e.size).arg(e.sha256.isEmpty() ? QString() : QStringLiteral(" sha256:") + e.sha256.left(12)));
    for (const EmbeddedExecutable &e : analysis.sharedLibraries.mid(0, 30))
        outLine(QStringLiteral("library: %1 [%2 %3] soname=%4 needed=%5").arg(e.path, e.format, e.arch, e.soname, e.needed.join(QStringLiteral(","))));
    for (const EmbeddedPackageRecord &p : analysis.packages.mid(0, 30))
        outLine(QStringLiteral("package: %1 %2 [%3] via %4").arg(p.name, p.version, p.manager, p.sourcePath));
    for (const EmbeddedCertificateRef &c : analysis.certificates.mid(0, 20))
        outLine(QStringLiteral("certificate: %1 parsed=%2 subject=%3").arg(c.path, c.parsed ? QStringLiteral("yes") : QStringLiteral("no"), c.subject));
    outLine(QStringLiteral("Note: file presence, executable metadata, config text and references are static observations only; no extracted code is executed and no service is assumed active."));
    return kExitOk;
}

int cmdEmbeddedExtract(OptionReader r, const QString &path, const QString &outputParent, bool force)
{
    Q_UNUSED(force);
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    EmbeddedProbeOptions opts;
    EmbeddedImageResult result;
    try {
        result = analyzeEmbeddedImage(source, opts, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Embedded analysis failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Embedded analysis failed.") : result.error, r.json);
        return kExitAnalysis;
    }
    EmbeddedExtractionOptions eopts;
    EmbeddedExtractionResult ex;
    try {
        ex = extractEmbeddedFilesystem(result, outputParent, QFileInfo(path).fileName(), eopts, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Embedded extraction failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitExport;
    }
    QJsonObject o;
    o.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.extract-embedded.v1"));
    o.insert(QStringLiteral("tool"), toolObject());
    o.insert(QStringLiteral("ok"), ex.ok);
    o.insert(QStringLiteral("cancelled"), ex.cancelled);
    o.insert(QStringLiteral("error"), ex.error);
    o.insert(QStringLiteral("destination"), ex.destination);
    o.insert(QStringLiteral("metadataPath"), ex.metadataPath);
    o.insert(QStringLiteral("filesWritten"), ex.filesWritten);
    o.insert(QStringLiteral("directoriesCreated"), ex.directoriesCreated);
    o.insert(QStringLiteral("skippedSymlinks"), ex.skippedSymlinks);
    o.insert(QStringLiteral("skippedSpecial"), ex.skippedSpecial);
    o.insert(QStringLiteral("hardlinksCreated"), ex.hardlinksCreated);
    o.insert(QStringLiteral("duplicateHashes"), ex.duplicateHashes);
    o.insert(QStringLiteral("bytesWritten"), static_cast<double>(ex.bytesWritten));
    o.insert(QStringLiteral("truncated"), ex.truncated);
    o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(ex.warnings));
    if (r.json) {
        outLine(prettyJson(o));
    } else if (ex.ok) {
        outLine(QStringLiteral("Extracted %1 file(s) (%2 bytes), %3 director(ies), %4 hardlink(s) to %5")
                    .arg(ex.filesWritten)
                    .arg(ex.bytesWritten)
                    .arg(ex.directoriesCreated)
                    .arg(ex.hardlinksCreated, 0)
                    .arg(ex.destination));
        for (const QString &w : ex.warnings.mid(0, 30))
            outLine(QStringLiteral("[warning] %1").arg(w));
        outLine(QStringLiteral("Metadata sidecar: %1").arg(ex.metadataPath));
    } else {
        errorOut(ex.error.isEmpty() ? QStringLiteral("Extraction failed.") : ex.error, false);
    }
    return ex.ok ? kExitOk : kExitExport;
}

int cmdFormats(OptionReader r, const QString &path)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    EmbeddedLimits limits;
    const FormatProbeResult probe = probeEmbeddedFormats(*source, limits, gCliToken);
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.formats.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        const QString sha = sha256Hex(*source);
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha));
        QJsonObject primary;
        primary.insert(QStringLiteral("id"), probe.primary.id);
        primary.insert(QStringLiteral("description"), probe.primary.description);
        primary.insert(QStringLiteral("evidence"), probe.primary.evidence);
        primary.insert(QStringLiteral("confidence"), QString::fromLatin1(confidenceKey(probe.primary.confidence)));
        primary.insert(QStringLiteral("offset"), formatOffset(probe.primary.offset));
        primary.insert(QStringLiteral("length"), static_cast<double>(probe.primary.length));
        root.insert(QStringLiteral("primary"), primary);
        QJsonArray arr;
        for (const FormatCandidate &c : probe.candidates) {
            QJsonObject co;
            co.insert(QStringLiteral("id"), c.id);
            co.insert(QStringLiteral("description"), c.description);
            co.insert(QStringLiteral("evidence"), c.evidence);
            co.insert(QStringLiteral("confidence"), QString::fromLatin1(confidenceKey(c.confidence)));
            co.insert(QStringLiteral("offset"), formatOffset(c.offset));
            co.insert(QStringLiteral("length"), static_cast<double>(c.length));
            arr.append(co);
        }
        root.insert(QStringLiteral("candidates"), arr);
        root.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(probe.warnings));
        root.insert(QStringLiteral("truncated"), probe.truncated);
        outLine(prettyJson(root));
        return kExitOk;
    }
    outLine(QStringLiteral("FirmwareScope format probe on %1").arg(path));
    outLine(QStringLiteral("Primary: %1 (%2) [%3] at %4, length %5 — %6")
                .arg(probe.primary.description, probe.primary.id, QString::fromLatin1(confidenceKey(probe.primary.confidence)),
                     formatOffset(probe.primary.offset))
                .arg(probe.primary.length)
                .arg(probe.primary.evidence));
    for (const FormatCandidate &c : probe.candidates) {
        if (c.offset == probe.primary.offset && c.id == probe.primary.id)
            continue;
        outLine(QStringLiteral("Candidate: %1 (%2) [%3] at %4, length %5 — %6")
                    .arg(c.description, c.id, QString::fromLatin1(confidenceKey(c.confidence)), formatOffset(c.offset))
                    .arg(c.length)
                    .arg(c.evidence));
    }
    for (const QString &w : probe.warnings)
        outLine(QStringLiteral("[warning] %1").arg(w));
    outLine(QStringLiteral("Note: format detection uses structural validation and bounds, not filename extensions or isolated magic bytes alone."));
    return kExitOk;
}

int cmdEmbedded(OptionReader r, const QString &path, int maxNodes, int maxDepth)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    EmbeddedProbeOptions opts;
    if (maxNodes > 0)
        opts.limits.maxNodes = std::clamp(maxNodes, 1, 500000);
    if (maxDepth > 0)
        opts.limits.maxDepth = std::clamp(maxDepth, 1, 64);
    EmbeddedImageResult result;
    try {
        result = analyzeEmbeddedImage(source, opts, gCliToken);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Embedded analysis failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Embedded analysis failed.") : result.error, r.json);
        return kExitAnalysis;
    }
    const QString sha = sha256Hex(*source);
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.embedded.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha));
        root.insert(QStringLiteral("result"), embeddedImageToJson(result, QFileInfo(path).fileName(), sha));
        outLine(prettyJson(root));
        return kExitOk;
    }
    outLine(QStringLiteral("FirmwareScope embedded analysis on %1").arg(path));
    outLine(result.summary);
    for (const QString &w : result.warnings.mid(0, 40))
        outLine(QStringLiteral("[warning] %1").arg(w));
    int shown = 0;
    for (const EmbeddedNode &n : result.nodes) {
        if (++shown > 120) {
            outLine(QStringLiteral("... further nodes omitted from text output (use --json)"));
            break;
        }
        QString line = QStringLiteral("%1%2 [%3] %4").arg(QString(n.depth * 2, QLatin1Char(' ')), embeddedNodeKindLabel(n.kind), n.formatId, n.path.isEmpty() ? n.name : n.path);
        if (n.size > 0)
            line += QStringLiteral(" (%1 bytes)").arg(n.size);
        if (!n.sha256.isEmpty())
            line += QStringLiteral(" sha256:%1").arg(n.sha256.left(16));
        if (!n.linkTarget.isEmpty())
            line += QStringLiteral(" -> %1").arg(n.linkTarget);
        outLine(line);
    }
    return kExitOk;
}

EmbeddedResearchOptions researchOptionsFor(int maxNodes, int maxDepth)
{
    EmbeddedResearchOptions opts;
    if (maxNodes > 0) {
        opts.probe.limits.maxNodes = std::clamp(maxNodes, 1, 500000);
        opts.maxArtifacts = std::max(opts.maxArtifacts, 1);
    }
    if (maxDepth > 0)
        opts.probe.limits.maxDepth = std::clamp(maxDepth, 1, 64);
    return opts;
}

int cmdEmbeddedResearch(OptionReader r, const QString &path, bool layoutOnly, int maxNodes, int maxDepth)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    const EmbeddedResearchResult result = analyzeEmbeddedResearch(source, researchOptionsFor(maxNodes, maxDepth), gCliToken);
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Embedded research analysis failed.") : result.error, r.json);
        return kExitAnalysis;
    }
    const QString sha = result.imageSha256;
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), layoutOnly ? QStringLiteral("firmwarescope.cli.layout.v1")
                                                         : QStringLiteral("firmwarescope.cli.embedded-research.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("image"), imageObject(path, *source, sha));
        root.insert(QStringLiteral("result"), embeddedResearchToJson(result));
        outLine(prettyJson(root));
        return kExitOk;
    }
    outLine(QStringLiteral("FirmwareScope %1 on %2").arg(layoutOnly ? QStringLiteral("address-space layout") : QStringLiteral("embedded research"), path));
    outLine(QStringLiteral("Format: %1 [%2]; summary: %3").arg(result.formatLabel, result.formatKey, result.summary));
    if (layoutOnly) {
        outLine(QStringLiteral("Address spaces (%1 range records):").arg(result.addressRanges.size()));
        for (const AddressRangeRecord &range : result.addressRanges.mid(0, 120)) {
            const QString startHex = QStringLiteral("0x%1").arg(range.start, 0, 16);
            const QString lenHex = QStringLiteral("0x%1").arg(range.length, 0, 16);
            QString line = QStringLiteral("  [%1] %2 start=%3 length=%4").arg(range.space, range.kind, startHex, lenHex);
            if (range.overflow)
                line += QStringLiteral(" OVERFLOW");
            if (range.truncated)
                line += QStringLiteral(" truncated");
            line += QStringLiteral(" — ") + range.label;
            outLine(line);
        }
        if (result.addressRanges.size() > 120)
            outLine(QStringLiteral("  ... further ranges omitted from text output (use --json)"));
        return kExitOk;
    }
    outLine(QStringLiteral("Artifacts: %1; address ranges: %2; device trees: %3; IFD descriptors: %4; CBFS images: %5; partition tables: %6; uImages: %7; FIT images: %8; executables: %9")
                .arg(result.artifacts.size())
                .arg(result.addressRanges.size())
                .arg(result.deviceTrees.size())
                .arg(result.intelDescriptors.size())
                .arg(result.cbfsImages.size())
                .arg(result.partitionTables.size())
                .arg(result.uImages.size())
                .arg(result.fitImages.size())
                .arg(result.executables.size()));
    for (const QString &w : result.warnings.mid(0, 40))
        outLine(QStringLiteral("[warning] %1").arg(w));
    for (const BootComponent &c : result.bootComponents.mid(0, 60)) {
        QStringList bits;
        if (!c.architecture.isEmpty())
            bits << QStringLiteral("arch=%1").arg(c.architecture);
        if (!c.loadAddress.isEmpty())
            bits << QStringLiteral("load=%1").arg(c.loadAddress);
        if (!c.entryPoint.isEmpty())
            bits << QStringLiteral("entry=%1").arg(c.entryPoint);
        outLine(QStringLiteral("component [%1] %2 (%3) %4").arg(c.kind, c.name, c.formatKey, bits.join(QStringLiteral(" "))));
    }
    if (result.bootComponents.size() > 60)
        outLine(QStringLiteral("... further boot components omitted from text output (use --json)"));
    for (const QString &lim : result.limitations)
        outLine(QStringLiteral("Limitation: %1").arg(lim));
    return kExitOk;
}

int cmdBootChain(OptionReader r, const QString &path, int maxNodes, int maxDepth)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    const EmbeddedResearchResult result = analyzeEmbeddedResearch(source, researchOptionsFor(maxNodes, maxDepth), gCliToken);
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Boot-chain research analysis failed.") : result.error, r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        const QJsonObject full = embeddedResearchToJson(result, false, false, false);
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.bootchain.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("image"), imageObject(path, *source, result.imageSha256));
        root.insert(QStringLiteral("bootComponents"), full.value(QStringLiteral("bootComponents")));
        root.insert(QStringLiteral("bootRelationships"), full.value(QStringLiteral("bootRelationships")));
        root.insert(QStringLiteral("topologyNodes"), full.value(QStringLiteral("topologyNodes")));
        root.insert(QStringLiteral("topologyEdges"), full.value(QStringLiteral("topologyEdges")));
        root.insert(QStringLiteral("limitations"), full.value(QStringLiteral("limitations")));
        outLine(prettyJson(root));
        return kExitOk;
    }
    outLine(QStringLiteral("Boot-chain and platform topology on %1 (static evidence only)").arg(path));
    outLine(QStringLiteral("Components: %1; relationships: %2; topology nodes: %3; edges: %4")
                .arg(result.bootComponents.size())
                .arg(result.bootRelationships.size())
                .arg(result.topologyNodes.size())
                .arg(result.topologyEdges.size()));
    for (const BootComponent &c : result.bootComponents) {
        outLine(QStringLiteral("component %1 [%2] %3%4%5")
                    .arg(c.id, c.kind, c.name,
                         c.architecture.isEmpty() ? QString() : QStringLiteral(" arch=") + c.architecture,
                         c.limitations.isEmpty() ? QString() : QStringLiteral(" — ") + c.limitations.join(QStringLiteral("; ")).left(200)));
    }
    for (const BootRelationship &rel : result.bootRelationships.mid(0, 200)) {
        outLine(QStringLiteral("relation %1 --%2[%3]--> %4%5%6")
                    .arg(rel.fromId, rel.kind, researchEvidenceKey(rel.evidence),
                         rel.resolved ? rel.toId : QStringLiteral("unresolved:%1").arg(rel.targetName),
                         rel.property.isEmpty() ? QString() : QStringLiteral(" via ") + rel.property,
                         rel.resolved ? QString() : QStringLiteral(" (declared but not resolved)")));
    }
    for (const PlatformTopologyNodeRecord &n : result.topologyNodes.mid(0, 80))
        outLine(QStringLiteral("topology node [%1] %2 %3").arg(n.kind, n.path, n.label));
    for (const QString &lim : result.limitations)
        outLine(QStringLiteral("Limitation: %1").arg(lim));
    return kExitOk;
}

int cmdDeviceTree(OptionReader r, const QString &path, const QString &nodeFilter, int maxNodes, int maxDepth)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    const EmbeddedResearchResult result = analyzeEmbeddedResearch(source, researchOptionsFor(maxNodes, maxDepth), gCliToken);
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Device-tree analysis failed.") : result.error, r.json);
        return kExitAnalysis;
    }
    if (nodeFilter.isEmpty()) {
        if (r.json) {
            const QJsonObject full = embeddedResearchToJson(result, false, false, false);
            QJsonObject root;
            root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.devicetree.v1"));
            root.insert(QStringLiteral("tool"), toolObject());
            root.insert(QStringLiteral("ok"), true);
            root.insert(QStringLiteral("image"), imageObject(path, *source, result.imageSha256));
            root.insert(QStringLiteral("deviceTrees"), full.value(QStringLiteral("deviceTrees")));
            root.insert(QStringLiteral("topologyNodes"), full.value(QStringLiteral("topologyNodes")));
            root.insert(QStringLiteral("topologyEdges"), full.value(QStringLiteral("topologyEdges")));
            root.insert(QStringLiteral("limitations"), full.value(QStringLiteral("limitations")));
            outLine(prettyJson(root));
            return kExitOk;
        }
        if (result.deviceTrees.isEmpty()) {
            errorOut(QStringLiteral("No structurally valid device tree blob was found in this image."), false);
            return kExitAnalysis;
        }
        outLine(QStringLiteral("FirmwareScope device-tree explorer on %1 (%2 tree(s))").arg(path).arg(result.deviceTrees.size()));
        for (int i = 0; i < result.deviceTrees.size(); ++i) {
            const DeviceTreeDocument &doc = result.deviceTrees.at(i);
            outLine(QStringLiteral("Tree %1: %2 node(s), %3 memory range(s), %4 reserved range(s), %5 interrupt(s), %6 clock link(s), %7 reference(s), truncated=%8")
                        .arg(i + 1)
                        .arg(doc.nodes.size())
                        .arg(doc.memoryRanges.size())
                        .arg(doc.reservedRanges.size())
                        .arg(doc.interrupts.size())
                        .arg(doc.clockLinks.size())
                        .arg(doc.references.size())
                        .arg(doc.truncated ? QStringLiteral("yes") : QStringLiteral("no")));
            if (!doc.compatible.isEmpty())
                outLine(QStringLiteral("  root compatible: %1").arg(doc.compatible.join(QStringLiteral(", "))));
            for (const DtNode &n : doc.nodes.mid(0, 120)) {
                QStringList bits;
                if (!n.compatible.isEmpty())
                    bits << n.compatible.join(QStringLiteral(",")).left(100);
                if (n.phandle)
                    bits << QStringLiteral("phandle=0x%1").arg(*n.phandle, 0, 16);
                outLine(QStringLiteral("  %1%2 (%3 properties) %4").arg(QString(n.depth * 2, QLatin1Char(' ')), n.path, QString::number(n.properties.size()), bits.join(QStringLiteral(" "))));
            }
            if (doc.nodes.size() > 120)
                outLine(QStringLiteral("  ... further nodes omitted from text output (use --json or --node PATH)"));
            for (const DtMemoryRange &m : doc.memoryRanges)
                outLine(QStringLiteral("  memory %1 addr=0x%2 size=0x%3").arg(m.path).arg(m.address, 0, 16).arg(m.size, 0, 16));
            for (const DtMemoryRange &m : doc.reservedRanges)
                outLine(QStringLiteral("  reserved %1 addr=0x%2 size=0x%3 no-map=%4 reusable=%5")
                            .arg(m.path)
                            .arg(m.address, 0, 16)
                            .arg(m.size, 0, 16)
                            .arg(m.noMap ? QStringLiteral("yes") : QStringLiteral("no"), m.reusable ? QStringLiteral("yes") : QStringLiteral("no")));
        }
        for (const QString &lim : result.limitations)
            outLine(QStringLiteral("Limitation: %1").arg(lim));
        return kExitOk;
    }
    QJsonArray matches;
    QStringList textLines;
    for (int i = 0; i < result.deviceTrees.size(); ++i) {
        const DeviceTreeDocument &doc = result.deviceTrees.at(i);
        for (const DtNode &n : doc.nodes) {
            if (n.path != nodeFilter)
                continue;
            QJsonObject no;
            no.insert(QStringLiteral("treeIndex"), i);
            no.insert(QStringLiteral("index"), n.index);
            no.insert(QStringLiteral("parent"), n.parent);
            no.insert(QStringLiteral("name"), n.name);
            no.insert(QStringLiteral("path"), n.path);
            no.insert(QStringLiteral("depth"), n.depth);
            no.insert(QStringLiteral("compatible"), QJsonArray::fromStringList(n.compatible));
            no.insert(QStringLiteral("addressCells"), n.addressCells);
            no.insert(QStringLiteral("sizeCells"), n.sizeCells);
            if (n.phandle)
                no.insert(QStringLiteral("phandle"), QStringLiteral("0x%1").arg(*n.phandle, 0, 16));
            QJsonArray props;
            for (const DtProperty &p : n.properties) {
                props.append(QJsonObject{{QStringLiteral("name"), p.name},
                                         {QStringLiteral("length"), static_cast<double>(p.length)},
                                         {QStringLiteral("summary"), p.valueSummary},
                                         {QStringLiteral("rawTruncated"), p.rawTruncated},
                                         {QStringLiteral("rawSha256"), p.rawTruncated ? QString() : sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(p.raw.constData()), static_cast<size_t>(p.raw.size())))}});
                textLines << QStringLiteral("  %1 = %2").arg(p.name, p.valueSummary.isEmpty() ? QStringLiteral("(empty)") : p.valueSummary);
            }
            no.insert(QStringLiteral("properties"), props);
            matches.append(no);
            textLines.prepend(QStringLiteral("Node %1 (%2 property(ies))").arg(n.path).arg(n.properties.size()));
        }
    }
    if (matches.isEmpty()) {
        errorOut(QStringLiteral("Device-tree node path '%1' was not found.").arg(nodeFilter), r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.devicetree-node.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("image"), imageObject(path, *source, result.imageSha256));
        root.insert(QStringLiteral("nodePath"), nodeFilter);
        root.insert(QStringLiteral("matches"), matches);
        outLine(prettyJson(root));
    } else {
        for (const QString &line : textLines)
            outLine(line);
    }
    return kExitOk;
}

int cmdCompareResearch(OptionReader r, const QString &pathA, const QString &pathB, int maxNodes, int maxDepth)
{
    CliError ea, eb;
    auto a = loadImage(pathA, ea);
    if (!a) {
        errorOut(ea.message, r.json);
        return ea.code;
    }
    auto b = loadImage(pathB, eb);
    if (!b) {
        errorOut(eb.message, r.json);
        return eb.code;
    }
    const EmbeddedResearchResult ra = analyzeEmbeddedResearch(a, researchOptionsFor(maxNodes, maxDepth), gCliToken);
    if (!ra.ok) {
        errorOut(ra.error.isEmpty() ? QStringLiteral("Left research analysis failed.") : ra.error, r.json);
        return kExitAnalysis;
    }
    const EmbeddedResearchResult rb = analyzeEmbeddedResearch(b, researchOptionsFor(maxNodes, maxDepth), gCliToken);
    if (!rb.ok) {
        errorOut(rb.error.isEmpty() ? QStringLiteral("Right research analysis failed.") : rb.error, r.json);
        return kExitAnalysis;
    }
    const EmbeddedResearchComparison cmp = compareEmbeddedResearch(ra, rb);
    if (!cmp.ok) {
        errorOut(cmp.error, r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.compare-research.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("left"), imageObject(pathA, *a, ra.imageSha256));
        root.insert(QStringLiteral("right"), imageObject(pathB, *b, rb.imageSha256));
        root.insert(QStringLiteral("comparison"), embeddedResearchComparisonToJson(cmp));
        outLine(prettyJson(root));
        return kExitOk;
    }
    outLine(QStringLiteral("FirmwareScope embedded research comparison"));
    outLine(QStringLiteral("Left: %1 (%2)").arg(pathA, ra.formatKey));
    outLine(QStringLiteral("Right: %1 (%2)").arg(pathB, rb.formatKey));
    outLine(QStringLiteral("Differences: added=%1 removed=%2 changed=%3%4").arg(cmp.added).arg(cmp.removed).arg(cmp.changed).arg(cmp.truncated ? QStringLiteral(" (list truncated)") : QString()));
    for (const ResearchDifference &d : cmp.differences)
        outLine(QStringLiteral("[%1/%2] %3 %4%5").arg(d.category, d.change, d.key, d.left.isEmpty() ? QString() : QStringLiteral(" left=") + d.left.left(120), d.right.isEmpty() ? QString() : QStringLiteral(" right=") + d.right.left(120)));
    return kExitOk;
}

int cmdCompareDeviceTree(OptionReader r, const QString &pathA, const QString &pathB)
{
    CliError ea, eb;
    auto a = loadImage(pathA, ea);
    if (!a) {
        errorOut(ea.message, r.json);
        return ea.code;
    }
    auto b = loadImage(pathB, eb);
    if (!b) {
        errorOut(eb.message, r.json);
        return eb.code;
    }
    DeviceTreeLimits dl;
    const DeviceTreeDocument da = parseDeviceTree(*a, 0, a->size(), dl, gCliToken);
    if (!da.ok) {
        errorOut(QStringLiteral("Left device tree parse failed: %1").arg(da.error), r.json);
        return kExitAnalysis;
    }
    const DeviceTreeDocument db = parseDeviceTree(*b, 0, b->size(), dl, gCliToken);
    if (!db.ok) {
        errorOut(QStringLiteral("Right device tree parse failed: %1").arg(db.error), r.json);
        return kExitAnalysis;
    }
    const DeviceTreeComparison cmp = compareDeviceTrees(da, db);
    if (!cmp.ok) {
        errorOut(cmp.error, r.json);
        return kExitAnalysis;
    }
    if (r.json) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.compare-devicetree.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("left"), imageObject(pathA, *a, sha256Hex(*a)));
        root.insert(QStringLiteral("right"), imageObject(pathB, *b, sha256Hex(*b)));
        root.insert(QStringLiteral("comparison"), deviceTreeComparisonToJson(cmp));
        outLine(prettyJson(root));
        return kExitOk;
    }
    outLine(QStringLiteral("Device-tree semantic comparison"));
    outLine(QStringLiteral("Nodes: %1 -> %2; added=%3 removed=%4; properties added=%5 removed=%6 changed=%7 unchanged=%8")
                .arg(cmp.leftNodeCount)
                .arg(cmp.rightNodeCount)
                .arg(cmp.addedNodes)
                .arg(cmp.removedNodes)
                .arg(cmp.addedProperties)
                .arg(cmp.removedProperties)
                .arg(cmp.changedProperties)
                .arg(cmp.unchangedProperties));
    for (const DtDifference &d : cmp.differences)
        outLine(QStringLiteral("[%1] %2%3%4%5")
                    .arg(d.kindKey, d.path,
                         d.property.isEmpty() ? QString() : QStringLiteral("::") + d.property,
                         d.leftSummary.isEmpty() ? QString() : QStringLiteral(" | left=") + d.leftSummary.left(100),
                         d.rightSummary.isEmpty() ? QString() : QStringLiteral(" | right=") + d.rightSummary.left(100)));
    return kExitOk;
}

int cmdExecutableProfile(OptionReader r, const QString &path)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    const EmbeddedResearchOptions opts = researchOptionsFor(5000, 12);
    const EmbeddedResearchResult result = analyzeEmbeddedResearch(source, opts, gCliToken);
    if (!result.ok) {
        errorOut(result.error.isEmpty() ? QStringLiteral("Executable analysis failed.") : result.error, r.json);
        return kExitAnalysis;
    }
    if (result.executables.isEmpty()) {
        errorOut(QStringLiteral("No valid ELF/PE/TE executable metadata was recognized at the image root or embedded nodes."), r.json);
        return kExitAnalysis;
    }
    const ExecutableResearchRecord &rec = result.executables.front();
    if (r.json) {
        const QJsonObject full = embeddedResearchToJson(result, false, false, false);
        const QJsonArray exes = full.value(QStringLiteral("executables")).toArray();
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.cli.executable-profile.v1"));
        root.insert(QStringLiteral("tool"), toolObject());
        root.insert(QStringLiteral("ok"), true);
        root.insert(QStringLiteral("image"), imageObject(path, *source, result.imageSha256));
        root.insert(QStringLiteral("executable"), exes.isEmpty() ? QJsonObject() : exes.at(0).toObject());
        outLine(prettyJson(root));
        return kExitOk;
    }
    const ExecutableInfo &e = rec.info;
    outLine(QStringLiteral("FirmwareScope architecture-aware executable profile on %1").arg(path));
    outLine(QStringLiteral("Format: %1 (%2); arch=%3 [%4]; bits=%5; endianness=%6; confirmed=%7")
                .arg(e.format, e.formatKey, e.arch, rec.archKey)
                .arg(e.bits)
                .arg(e.endianness, rec.architectureConfirmed ? QStringLiteral("yes") : QStringLiteral("no")));
    outLine(QStringLiteral("Entry point: 0x%1%2; subsystem=%3; parseStatus=%4")
                .arg(e.entryPoint, 0, 16)
                .arg(e.hasImageBase ? QStringLiteral("; imageBase=0x%1").arg(e.imageBase, 0, 16) : QString(),
                     e.subsystem, e.parseStatus));
    outLine(QStringLiteral("ABI: %1 (declared=%2); compilerComment=%3; buildId=%4")
                .arg(rec.abiLabel.isEmpty() ? QStringLiteral("unknown") : rec.abiLabel,
                     rec.abiDeclared ? QStringLiteral("yes") : QStringLiteral("no"),
                     rec.compilerComment.isEmpty() ? QStringLiteral("not observed") : rec.compilerComment.left(120),
                     rec.buildId.isEmpty() ? QStringLiteral("not observed") : rec.buildId));
    outLine(QStringLiteral("Ghidra hint: language=%1 compiler=%2 (hint only; bounds/verification remain authoritative)")
                .arg(rec.ghidraLanguageHint.isEmpty() ? QStringLiteral("unavailable") : rec.ghidraLanguageHint, rec.ghidraCompilerHint));
    outLine(QStringLiteral("Segments: %1; sections: %2; imports: %3; exports: %4")
                .arg(e.segments.size())
                .arg(e.sections.size())
                .arg(e.imports.size())
                .arg(e.exports.size()));
    for (const ExecutableSegment &s : e.segments) {
        outLine(QStringLiteral("  segment type=0x%1 off=0x%2 va=0x%3 filesz=0x%4 memsz=0x%5 flags=%6%7%8")
                    .arg(s.type, 0, 16)
                    .arg(s.offset, 0, 16)
                    .arg(s.virtualAddress, 0, 16)
                    .arg(s.fileSize, 0, 16)
                    .arg(s.memorySize, 0, 16)
                    .arg(s.readable ? QStringLiteral("R") : QStringLiteral("-"), s.writable ? QStringLiteral("W") : QStringLiteral("-"),
                         s.executable ? QStringLiteral("X") : QStringLiteral("-")));
    }
    size_t shownSections = 0;
    for (const ExecutableSection &s : e.sections) {
        if (shownSections++ >= 80) {
            outLine(QStringLiteral("  ... further sections omitted from text output (use --json)"));
            break;
        }
        outLine(QStringLiteral("  section %1 va=0x%2 raw=0x%3 size=0x%4 %5")
                    .arg(s.name.isEmpty() ? QStringLiteral("(unnamed)") : s.name, QString::number(s.virtualAddress, 16),
                         QString::number(s.rawOffset, 16), QString::number(s.rawSize, 16), s.characteristicsText));
    }
    for (const QString &lim : result.limitations)
        outLine(QStringLiteral("Limitation: %1").arg(lim));
    return kExitOk;
}

int cmdAcpi(OptionReader r, const QString &path, const QString &iaslPath, bool useExternal)
{
    CliError err;
    auto source = loadImage(path, err);
    if (!source) {
        errorOut(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        errorOut(err.message, r.json);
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
        errorOut(err.message, r.json);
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
        outLine(prettyJson(root));
        return aml.ok ? kExitOk : kExitAnalysis;
    }
    outLine(QStringLiteral("FirmwareScope ACPI/AML analysis on %1").arg(path));
    outLine(QStringLiteral("Tables discovered: %1").arg(analysis.acpi.tables.size()));
    outLine(aml.summary);
    if (!aml.iaslVersion.isEmpty())
        outLine(QStringLiteral("iASL: %1 (%2)").arg(aml.iaslVersion, aml.iaslPath));
    for (const QString &w : aml.warnings)
        outLine(QStringLiteral("[warning] %1").arg(w));
    int shown = 0;
    for (const AmlObject &obj : aml.objects) {
        if (++shown > 60) {
            outLine(QStringLiteral("... further namespace objects omitted from text output (use --json)"));
            break;
        }
        outLine(QStringLiteral("[%1] %2 %3 · table %4 · AML offset 0x%5%6%7%8")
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
        errorOut(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        errorOut(err.message, r.json);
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
        errorOut(QStringLiteral("Security inventory failed: %1").arg(QString::fromUtf8(e.what())), r.json);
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
        outLine(prettyJson(root));
        return inv.ok ? kExitOk : kExitAnalysis;
    }
    outLine(QStringLiteral("FirmwareScope security inventory on %1").arg(path));
    outLine(inv.summary);
    if (!inv.error.isEmpty())
        outLine(QStringLiteral("[error] %1").arg(inv.error));
    for (const QString &w : inv.warnings)
        outLine(QStringLiteral("[warning] %1").arg(w));
    int shown = 0;
    for (const SecurityInventoryItem &item : inv.items) {
        if (++shown > 60) {
            outLine(QStringLiteral("... further inventory items omitted from text output (use --json)"));
            break;
        }
        outLine(QStringLiteral("[%1] %2 · %3 · %4 · %5")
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
        errorOut(err.message, r.json);
        return err.code;
    }
    auto analysis = runFullAnalysis(path, r, source, err, 4096, {}, 5000, true);
    if (!analysis.image) {
        errorOut(err.message, r.json);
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
        errorOut(QStringLiteral("Component inventory failed: %1").arg(QString::fromUtf8(e.what())), r.json);
        return kExitAnalysis;
    }
    if (!inv.ok) {
        errorOut(inv.error.isEmpty() ? QStringLiteral("Component inventory failed.") : inv.error, r.json);
        return kExitAnalysis;
    }
    const QString fmt = formatStr.trimmed().isEmpty() ? QStringLiteral("spdx") : formatStr.trimmed().toLower();
    SbomOptions sbomOpts;
    QByteArray document;
    if (fmt == QStringLiteral("spdx")) {
        document = exportSpdxSbom(inv, QFileInfo(path).fileName(), analysis.sha256, sbomOpts);
        QString validateErr;
        if (!validateSpdxSbom(document, &validateErr)) {
            errorOut(QStringLiteral("Generated SPDX SBOM failed internal validation: %1").arg(validateErr), r.json);
            return kExitAnalysis;
        }
    } else if (fmt == QStringLiteral("cyclonedx")) {
        document = exportCycloneDxSbom(inv, QFileInfo(path).fileName(), analysis.sha256, sbomOpts);
        QString validateErr;
        if (!validateCycloneDxSbom(document, &validateErr)) {
            errorOut(QStringLiteral("Generated CycloneDX SBOM failed internal validation: %1").arg(validateErr), r.json);
            return kExitAnalysis;
        }
    } else if (fmt == QStringLiteral("json")) {
        document = QJsonDocument(componentInventoryToJson(inv, QFileInfo(path).fileName(), analysis.sha256)).toJson(QJsonDocument::Indented);
    } else {
        errorOut(QStringLiteral("Unsupported SBOM format '%1'. Use spdx, cyclonedx or json.").arg(fmt), r.json);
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
            outLine(prettyJson(root));
        } else {
            std::cout.write(document.constData(), document.size());
            std::cout.flush();
        }
        return kExitOk;
    }
    QString writeErr;
    if (!writeReportFile(outputPath, document, force, &writeErr)) {
        errorOut(writeErr, r.json);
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
        outLine(prettyJson(root));
    } else {
        outLine(QStringLiteral("Wrote %1 %2 SBOM (%3 bytes) to %4").arg(fmt, fmt == QStringLiteral("spdx") ? QStringLiteral("SPDX 2.3") : (fmt == QStringLiteral("cyclonedx") ? QStringLiteral("CycloneDX 1.5") : QStringLiteral("component inventory")), QString::number(document.size()), QFileInfo(outputPath).absoluteFilePath()));
    }
    return kExitOk;
}

int cmdDoctor(OptionReader r)
{
    const DiagnosticsResult d = diagnoseRuntime();
    const ManagedToolScan tools = scanManagedTools(QString(), false);
    const LabQemuCapabilities labQemu = discoverLabQemu();
    const LabOvmfCatalog labOvmf = discoverLabOvmf();
    const LabToolchainInfo labToolchain = discoverLabToolchain();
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
        root.insert(QStringLiteral("forensics"), QJsonObject{
                                                     {QStringLiteral("schema"), QStringLiteral("firmwarescope.forensics.doctor.v1")},
                                                     {QStringLiteral("exchangeContract"), QStringLiteral("firmwarescope.hardwarescope.exchange.v1")},
                                                     {QStringLiteral("exchangeContractVersion"), 1},
                                                     {QStringLiteral("exchangeDocumentTypes"), QJsonArray::fromStringList(exchangeSupportedDocumentTypes())},
                                                     {QStringLiteral("observationDomains"), QJsonArray::fromStringList(observationDomains())},
                                                     {QStringLiteral("corpusSchemaVersion"), CorpusIndex::kSchemaVersion},
                                                     {QStringLiteral("evidenceManifestSchema"), QString::fromLatin1(kEvidenceManifestSchema)},
                                                     {QStringLiteral("evidenceSignatureAlgorithm"), QStringLiteral("ed25519")},
                                                     {QStringLiteral("caseBundleSchema"), QString::fromLatin1(kInvestigationBundleSchema)},
                                                     {QStringLiteral("campaignSchema"), QString::fromLatin1(kCampaignSchema)},
                                                     {QStringLiteral("campaignMaxExperiments"), 64},
                                                     {QStringLiteral("campaignMaxConcurrency"), 4},
                                                     {QStringLiteral("exchangeMaxBytes"), 16 * 1024 * 1024},
                                                     {QStringLiteral("bundleMaxBytes"), 64 * 1024 * 1024},
                                                 });
        root.insert(QStringLiteral("laboratory"), QJsonObject{
                                                      {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.doctor.v1")},
                                                      {QStringLiteral("qemuAvailable"), labQemu.found},
                                                      {QStringLiteral("qemuVersion"), labQemu.version},
                                                      {QStringLiteral("qemuQmpSupported"), labQemu.qmpSupported},
                                                      {QStringLiteral("qemuSoftwareEmulation"), labQemu.softwareEmulationAvailable},
                                                      {QStringLiteral("qemuSandboxSupported"), labQemu.sandboxSupported},
                                                      {QStringLiteral("trustedOvmfCount"), [&]() { int n = 0; for (const LabOvmfEntry &e : labOvmf.entries) if (e.trusted) ++n; return n; }()},
                                                      {QStringLiteral("ovmfEntries"), labOvmf.toJson().value(QStringLiteral("entries"))},
                                                      {QStringLiteral("toolchainAvailable"), labToolchain.mingwAppToolchainAvailable},
                                                      {QStringLiteral("edk2BuildToolchainAvailable"), labToolchain.edk2BuildToolchainAvailable},
                                                      {QStringLiteral("x86_64"), true}});
        QJsonArray checks;
        for (const DiagnosticCheck &c : d.checks) {
            QJsonObject co;
            co.insert(QStringLiteral("id"), c.id);
            co.insert(QStringLiteral("status"), c.status);
            co.insert(QStringLiteral("detail"), c.detail);
            checks.append(co);
        }
        root.insert(QStringLiteral("checks"), checks);
        outLine(prettyJson(root));
    } else {
        outLine(QStringLiteral("FirmwareScope %1 (parser %2, project schema v%3) on %4")
                    .arg(d.appVersion, d.parserVersion)
                    .arg(d.schemaVersion)
                    .arg(d.platform));
        for (const DiagnosticCheck &c : d.checks)
            outLine(QStringLiteral("[%1] %2: %3").arg(c.status, c.id, c.detail));
        outLine(QStringLiteral("Managed tools root: %1").arg(tools.managedRoot));
        if (!tools.error.isEmpty())
            outLine(QStringLiteral("[warning] managed-tools: %1").arg(tools.error));
        for (const ManagedToolRecord &t : tools.tools)
            outLine(QStringLiteral("[%1] managed-tool %2 %3: %4").arg(t.status, t.id, t.version, t.statusDetail));
        outLine(d.ok ? QStringLiteral("Required runtime checks passed. Optional tools are reported above.")
                     : QStringLiteral("One or more required runtime checks failed."));
    }
    return d.ok ? kExitOk : kExitAnalysis;
}

} // namespace

CancellationToken cliCancellationToken()
{
    return gCliToken;
}

const QStringList &cliCommandNames()
{
    static const QStringList names = {"inspect", "hash", "strings", "entropy", "validate", "compare", "report", "acpi", "security", "sbom", "formats", "embedded", "extract-embedded", "embedded-analyze", "embedded-research", "layout", "bootchain", "dt", "compare-research", "compare-dt", "exe-profile", "verify", "compare-exec", "embedded-components", "component-diff", "deps", "bundle", "doctor", "corpus", "research", "similar", "function-compare", "lineage", "fs-diff", "sbom-diff", "source-match", "graph", "dossier", "binary-features", "binary-similar", "binary-search", "binary-exact", "binary-deps", "advisory-match", "sbom-compare", "binary-eval", "supply-chain-eval", "dev", "intel", "lab", "interop", "observation", "platform", "impact", "case", "campaign", "evidence", "workspace", "search"};
    return names;
}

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
        outLine(QString::fromLatin1(kHelp));
        return kExitUsage;
    }
    const QString command = args.takeFirst();
    if (command == "--help" || command == "-h" || command == "help") {
        outLine(QString::fromLatin1(kHelp));
        return kExitOk;
    }
    if (command == "--version" || command == "version") {
        outLine(QStringLiteral("FirmwareScope %1").arg(QString::fromLatin1(kAppVersion)));
        return kExitOk;
    }

    if (!cliCommandNames().contains(command)) {
        errorOut(QStringLiteral("Unknown command '%1'. Run 'firmwareScope --help'.").arg(command), false);
        return kExitUsage;
    }
    if (command == "lab")
        return runLabCli(command, args);
    if (command == "dev")
        return runDevelopmentCli(args);
    if (command == "intel")
        return runIntelligenceCli(args);
    if (command == "interop" || command == "observation" || command == "platform" || command == "impact" ||
        command == "case" || command == "campaign" || command == "evidence" || command == "workspace" || command == "search")
        return runForensicsCli(command, args);
    if (command == "corpus" || command == "research" || command == "similar" || command == "function-compare" ||
        command == "lineage" || command == "fs-diff" || command == "sbom-diff" || command == "source-match" ||
        command == "graph" || command == "dossier" || command == "binary-features" || command == "binary-similar" ||
        command == "binary-search" || command == "binary-exact" || command == "binary-deps" ||
        command == "advisory-match" || command == "sbom-compare" || command == "binary-eval" ||
        command == "supply-chain-eval") {
        return runResearchCli(command, args);
    }

    OptionReader r;
    QStringList positionals;
    bool json = false, force = false, structural = false, updateSummary = false;
    int maxDepth = 0, maxNodes = 5000;
    bool maxNodesProvided = false;
    uint32_t windowSize = 4096;
    StringOptions stringOptions;
    QString formatStr, outputPath;
    QString iaslPath, componentDb, advisoryDb, contentPath, nodePath;
    QStringList trustAnchors;
    bool noIasl = false, embeddedMode = false;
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
                errorOut(QStringLiteral("Option --iasl requires a value."), json);
                return kExitUsage;
            }
            iaslPath = args[++i];
        } else if (a == "--trust-anchor" || a == "--content") {
            if (i + 1 >= args.size()) {
                errorOut(QStringLiteral("Option %1 requires a value.").arg(a), json);
                return kExitUsage;
            }
            if (a == "--trust-anchor")
                trustAnchors.append(args[++i]);
            else
                contentPath = args[++i];
        } else if (a == "--component-db" || a == "--advisory-db") {
            if (i + 1 >= args.size()) {
                errorOut(QStringLiteral("Option %1 requires a value.").arg(a), json);
                return kExitUsage;
            }
            if (a == "--component-db")
                componentDb = args[++i];
            else
                advisoryDb = args[++i];
        } else if (a == "--node") {
            if (i + 1 >= args.size()) {
                errorOut(QStringLiteral("Option --node requires a device-tree path value."), json);
                return kExitUsage;
            }
            nodePath = args[++i];
        } else if (a == "--embedded") {
            embeddedMode = true;
        } else if (a == "--structural") {
            structural = true;
        } else if (a == "--summary") {
            updateSummary = true;
        } else if (a == "--max-depth" || a == "--max-nodes" || a == "--window-size" || a == "--min" || a == "--max-results" || a == "--format" || a == "--output") {
            if (i + 1 >= args.size()) {
                errorOut(QStringLiteral("Option %1 requires a value.").arg(a), json);
                return kExitUsage;
            }
            const QString value = args[++i];
            bool ok = false;
            if (a == "--max-depth") {
                maxDepth = value.toInt(&ok);
                if (!ok || maxDepth < 1 || maxDepth > 4096) {
                    errorOut(QStringLiteral("--max-depth must be between 1 and 4096."), json);
                    return kExitUsage;
                }
            } else if (a == "--max-nodes") {
                maxNodes = value.toInt(&ok);
                if (!ok || maxNodes < 1 || maxNodes > 1000000) {
                    errorOut(QStringLiteral("--max-nodes must be between 1 and 1000000."), json);
                    return kExitUsage;
                }
                maxNodesProvided = true;
            } else if (a == "--window-size") {
                const int v = value.toInt(&ok);
                if (!ok || v < 16 || v > 16 * 1024 * 1024) {
                    errorOut(QStringLiteral("--window-size must be between 16 and 16777216 bytes."), json);
                    return kExitUsage;
                }
                windowSize = static_cast<uint32_t>(v);
            } else if (a == "--min") {
                const int v = value.toInt(&ok);
                if (!ok || v < 1 || v > 1024) {
                    errorOut(QStringLiteral("--min must be between 1 and 1024."), json);
                    return kExitUsage;
                }
                stringOptions.minLength = static_cast<uint32_t>(v);
            } else if (a == "--max-results") {
                const int v = value.toInt(&ok);
                if (!ok || v < 1 || v > 500000) {
                    errorOut(QStringLiteral("--max-results must be between 1 and 500000."), json);
                    return kExitUsage;
                }
                stringOptions.maxResults = static_cast<uint32_t>(v);
            } else if (a == "--format") {
                formatStr = value;
            } else if (a == "--output") {
                outputPath = value;
            }
        } else if (a.startsWith("-")) {
            errorOut(QStringLiteral("Unknown option '%1'.").arg(a), json);
            return kExitUsage;
        } else {
            positionals << a;
        }
    }
    r.json = json;

    try {
        if (command == "inspect") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("inspect requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdInspect(r, positionals[0], maxDepth, maxNodes, false);
        }
        if (command == "hash") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("hash requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdHash(r, positionals[0]);
        }
        if (command == "strings") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("strings requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdStrings(r, positionals[0], stringOptions);
        }
        if (command == "entropy") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("entropy requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdEntropy(r, positionals[0], windowSize);
        }
        if (command == "validate") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("validate requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdValidate(r, positionals[0]);
        }
        if (command == "compare") {
            if (positionals.size() != 2) {
                errorOut(QStringLiteral("compare requires exactly two image paths."), json);
                return kExitUsage;
            }
            if (structural && updateSummary) {
                errorOut(QStringLiteral("Use either --structural or --summary."), json);
                return kExitUsage;
            }
            return cmdCompare(r, positionals[0], positionals[1], structural, updateSummary, formatStr, outputPath, force, iaslPath, noIasl);
        }
        if (command == "report") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("report requires exactly one image path."), json);
                return kExitUsage;
            }
            if (outputPath.isEmpty() && (formatStr.compare("pdf", Qt::CaseInsensitive) == 0)) {
                errorOut(QStringLiteral("PDF reports require --output FILE."), json);
                return kExitUsage;
            }
            return cmdReport(r, positionals[0], formatStr, outputPath, force, windowSize, stringOptions, maxNodes);
        }
        if (command == "compare-exec") {
            if (positionals.size() != 2) {
                errorOut(QStringLiteral("compare-exec requires exactly two executable paths."), json);
                return kExitUsage;
            }
            return cmdCompareExec(r, positionals[0], positionals[1], formatStr, outputPath, force);
        }
        if (command == "embedded-components") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("embedded-components requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdEmbeddedComponents(r, positionals[0], formatStr, outputPath, force, componentDb);
        }
        if (command == "component-diff") {
            if (positionals.size() != 2) {
                errorOut(QStringLiteral("component-diff requires exactly two image paths."), json);
                return kExitUsage;
            }
            return cmdComponentDiff(r, positionals[0], positionals[1], embeddedMode, componentDb, advisoryDb);
        }
        if (command == "deps") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("deps requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdDependencies(r, positionals[0]);
        }
        if (command == "bundle") {
            if (positionals.size() != 2) {
                errorOut(QStringLiteral("bundle requires a mode (export|inspect) and one path."), json);
                return kExitUsage;
            }
            return cmdBundle(r, positionals[0], positionals[1], outputPath, force, trustAnchors, componentDb, advisoryDb);
        }
        if (command == "verify") {
            if (positionals.size() != 2) {
                errorOut(QStringLiteral("verify requires a mode (cert|pkcs7|image) and one path."), json);
                return kExitUsage;
            }
            return cmdVerify(r, positionals[0], positionals[1], trustAnchors, contentPath);
        }
        if (command == "embedded-analyze") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("embedded-analyze requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdEmbeddedAnalyze(r, positionals[0], maxNodesProvided ? maxNodes : 30000);
        }
        if (command == "extract-embedded") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("extract-embedded requires exactly one image path."), json);
                return kExitUsage;
            }
            if (outputPath.isEmpty()) {
                errorOut(QStringLiteral("extract-embedded requires --output PARENT_DIR."), json);
                return kExitUsage;
            }
            return cmdEmbeddedExtract(r, positionals[0], outputPath, force);
        }
        if (command == "formats") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("formats requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdFormats(r, positionals[0]);
        }
        if (command == "embedded") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("embedded requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdEmbedded(r, positionals[0], maxNodesProvided ? maxNodes : 30000, maxDepth > 0 ? maxDepth : 12);
        }
        if (command == "embedded-research" || command == "layout") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("%1 requires exactly one image path.").arg(command), json);
                return kExitUsage;
            }
            return cmdEmbeddedResearch(r, positionals[0], command == "layout", maxNodesProvided ? maxNodes : 0, maxDepth);
        }
        if (command == "bootchain") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("bootchain requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdBootChain(r, positionals[0], maxNodesProvided ? maxNodes : 0, maxDepth);
        }
        if (command == "dt") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("dt requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdDeviceTree(r, positionals[0], nodePath, maxNodesProvided ? maxNodes : 0, maxDepth);
        }
        if (command == "compare-research") {
            if (positionals.size() != 2) {
                errorOut(QStringLiteral("compare-research requires exactly two image paths."), json);
                return kExitUsage;
            }
            return cmdCompareResearch(r, positionals[0], positionals[1], maxNodesProvided ? maxNodes : 0, maxDepth);
        }
        if (command == "compare-dt") {
            if (positionals.size() != 2) {
                errorOut(QStringLiteral("compare-dt requires exactly two device-tree blob paths."), json);
                return kExitUsage;
            }
            return cmdCompareDeviceTree(r, positionals[0], positionals[1]);
        }
        if (command == "exe-profile") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("exe-profile requires exactly one executable path."), json);
                return kExitUsage;
            }
            return cmdExecutableProfile(r, positionals[0]);
        }
        if (command == "acpi") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("acpi requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdAcpi(r, positionals[0], iaslPath, !noIasl);
        }
        if (command == "security") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("security requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdSecurity(r, positionals[0]);
        }
        if (command == "sbom") {
            if (positionals.size() != 1) {
                errorOut(QStringLiteral("sbom requires exactly one image path."), json);
                return kExitUsage;
            }
            return cmdSbom(r, positionals[0], formatStr, outputPath, force, componentDb, advisoryDb);
        }
        if (command == "doctor") {
            if (!positionals.isEmpty()) {
                errorOut(QStringLiteral("doctor does not accept positional arguments."), json);
                return kExitUsage;
            }
            return cmdDoctor(r);
        }
    } catch (const Cancelled &) {
        errorOut(QStringLiteral("Operation cancelled."), json);
        return kExitCancelled;
    } catch (const std::exception &e) {
        errorOut(QStringLiteral("Unexpected failure: %1").arg(QString::fromUtf8(e.what())), json);
        return kExitAnalysis;
    }
    return kExitUsage;
}

} // namespace fs
