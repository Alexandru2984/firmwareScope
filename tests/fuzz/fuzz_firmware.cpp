#include "acpi/Acpi.h"
#include "ai/Ai.h"
#include "analysis/Analysis.h"
#include "comparison/Compare.h"
#include "executables/Disassembler.h"
#include "executables/Executable.h"
#include "firmware/Depex.h"
#include "firmware/DependencyAnalysis.h"
#include "comparison/ExecutableCompare.h"
#include "firmware/FirmwareParser.h"
#include "formats/EmbeddedFirmware.h"
#include "firmware/StructureScanner.h"
#include "firmware/UefiDecompress.h"
#include "search/Search.h"
#include "lab/LabCommon.h"
#include "lab/LabEvidence.h"
#include "lab/LabVirtualMachine.h"

#include <QCoreApplication>
#include <QByteArray>

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <cstdlib>
#include <new>
#include <vector>

// libFuzzer entry point. The harness treats input strictly as untrusted bytes:
// no parsed string is executed, no files are written and all recursion, node,
// decompression and disassembly limits are bounded tightly for fuzzing speed.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!data || size == 0 || size > 64 * 1024)
        return 0;

    // Qt translations are not required for parser behaviour; avoid needing an application object
    // for every fuzz iteration. QCoreApplication is created lazily in case a translator is queried.
    static int argc = 1;
    static char arg0[] = "fuzz_firmware";
    static char *argv[] = {arg0, nullptr};
    static QCoreApplication *app = nullptr;
    if (!app && qEnvironmentVariableIsSet("FS_FUZZ_QT_APP")) {
        app = new QCoreApplication(argc, argv);
    }

    try {
        const QByteArray bytes(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size));
        // Laboratory parsers are pure bounded metadata readers; fuzz QMP lines, serial traces
        // (with hostile guest text) and variable-store/NVRAM records without writing or executing.
        (void)fs::parseLabQmpLine(bytes.left(2048), 0, QStringLiteral("2026-12-19T00:00:00Z"));
        (void)fs::parseLabSerialTrace(bytes, 64, 128);
        (void)fs::parseLabNvramStore(bytes.left(8192), QStringLiteral("fuzz"));
        auto source = std::make_shared<fs::VectorByteSource>(bytes, "fuzz-input");

        fs::ParseOptions options;
        options.maxDepth = 12;
        options.maxNodes = 4000;
        options.maxFilesPerVolume = 512;
        options.maxFirmwareVolumes = 16;
        options.maxDecompressedPerStream = 512 * 1024;
        options.maxTotalDecompressed = 1024 * 1024;
        options.maxDecompressionRatio = 64;
        fs::CancellationToken token;
        auto image = fs::parseFirmware(source, options, token);
        fs::StructureScanOptions structureOptions;
        structureOptions.maxMicrocodeScanBytes = 4096;
        structureOptions.maxMicrocodes = 8;
        structureOptions.maxAmdDirectories = 8;
        (void)fs::scanFirmwareStructures(*source, structureOptions, token);
        if (image && image->root) {
            // ACPI embedded scan is bounded by the fixture size.
            fs::scanAcpi(*source, token);

            std::vector<fs::ExecutableInfo> executables = fs::discoverFirmwareExecutables(*image, token);
            fs::EntropyResult entropy;
            if (size >= 16) {
                fs::EntropyOptions eo;
                eo.windowSize = static_cast<uint32_t>(std::min<size_t>(size, 512));
                if (eo.windowSize >= 16)
                    entropy = fs::computeEntropy(*source, eo, token);
            }
            fs::ReviewInputs review;
            review.image = image.get();
            if (entropy.ok)
                review.entropy = &entropy;
            if (executables.size() <= 64)
                review.executables = &executables;
            (void)fs::buildSecurityReview(review);

            // Dependency expression parsing over raw bytes is itself an attack surface.
            fs::parseDepex(fs::Bytes(data, std::min<size_t>(size, 4096)));
            (void)fs::analyzeFirmwareDependencies(*image, token);
            // Multi-format embedded probing/parsing with tight bounds; no extraction writes or execution.
            fs::EmbeddedProbeOptions embeddedOptions;
            embeddedOptions.limits.maxDepth = 6;
            embeddedOptions.limits.maxNodes = 512;
            embeddedOptions.limits.maxFiles = 256;
            embeddedOptions.limits.maxFilesystemEntries = 256;
            embeddedOptions.limits.maxNestedImages = 8;
            embeddedOptions.limits.maxSingleDecompressedBytes = 128 * 1024;
            embeddedOptions.limits.maxTotalDecompressedBytes = 256 * 1024;
            embeddedOptions.limits.maxDecompressionRatio = 64;
            embeddedOptions.limits.maxCpuTimeMs = 50;
            embeddedOptions.limits.maxReadBytes = 256 * 1024;
            embeddedOptions.limits.maxHashBytes = 128 * 1024;
            const fs::EmbeddedImageResult embedded = fs::analyzeEmbeddedImage(source, embeddedOptions, token);
            if (embedded.ok) {
                (void)fs::analyzeEmbeddedLinux(embedded, embeddedOptions.limits, token);
                for (const fs::EmbeddedNode &node : embedded.nodes) {
                    if (node.content && node.content->size <= 256)
                        (void)fs::readEmbeddedNodeAll(node, nullptr, token, 256);
                }
            }
            // Normalized executable comparison of two bounded slices.
            const fs::Bytes slice(data, std::min<size_t>(size, 2048));
            (void)fs::compareExecutablePayloads(slice, slice, token);
            // Exercise both UEFI standard and Tiano compressed bitstream decoders with tight bounds.
            fs::UefiDecompressLimits uefiLimits;
            uefiLimits.maxInput = 64 * 1024;
            uefiLimits.maxOutput = 256 * 1024;
            uefiLimits.maxRatio = 64;
            uefiLimits.maxTimeMs = 25;
            (void)fs::decompressUefi(fs::Bytes(data, size), fs::UefiCompressionVersion::UefiStandard, uefiLimits, token);
            (void)fs::decompressUefi(fs::Bytes(data, size), fs::UefiCompressionVersion::Tiano, uefiLimits, token);
            // Disassemble a bounded window for each major architecture supported by Capstone.
            fs::DisasmOptions d;
            d.length = std::min<size_t>(size, 256);
            d.maxInstructions = 64;
            for (const char *arch : {"x86-16", "x86-32", "x64", "arm", "thumb", "arm64"}) {
                d.arch = QString::fromLatin1(arch);
                (void)fs::disassemble(fs::Bytes(data, size), d, token);
            }
            // Context builder must keep hostile evidence inside JSON strings.
            QList<fs::AiContextSection> sections;
            sections.append({QStringLiteral("fuzz:input"), QStringLiteral("fuzz"),
                             QString::fromUtf8(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size)).left(2048), 10});
            const auto bundle = fs::buildAssistantContext(QStringLiteral("summary"), QStringLiteral("fuzz"), QString(), sections, 256);
            (void)fs::validateEvidenceReferences(bundle.text.left(256), bundle);
        }
    } catch (const fs::Cancelled &) {
        // Cancellation is a valid bounded outcome for this harness.
    } catch (const std::bad_alloc &) {
        // Allocation failure on a hostile declared size must not crash the fuzzer; the application
        // treats such failures as recoverable worker errors.
    } catch (...) {
        // Parsers are designed not to throw on malformed input. Swallow only to keep libFuzzer
        // exploring; any assertion or sanitizer finding still terminates the process.
    }
    return 0;
}
