#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "core/Cancellation.h"
#include "core/Hash.h"

#include "Fixtures.h"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QString writeFakeIasl(const QString &dir, const QString &body, bool executable = true)
{
    REQUIRE(QDir().mkpath(dir));
    const QString path = dir + QStringLiteral("/iasl");
    REQUIRE(writeFile(path, body.toUtf8()));
    REQUIRE(::chmod(QFile::encodeName(path).constData(), executable ? 0755 : 0644) == 0);
    return path;
}

const QString kFakeIasl = QStringLiteral(R"SH(#!/bin/sh
if [ "$1" = "-v" ]; then
  echo "Intel ACPI Component Architecture"
  echo "ASL+ Optimizing Compiler/Disassembler version 20261217"
  exit 0
fi
prefix=""
input=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-p" ]; then prefix="$a"; fi
  prev="$a"
  input="$a"
done
if [ -z "$prefix" ] || [ ! -f "$input" ]; then
  echo "missing output prefix or input" >&2
  exit 2
fi
cat > "${prefix}.dsl" <<'ASL'
/*
 * Fake ACPICA disassembly for deterministic unit tests
 */
{
    Scope (_SB)
    {
    0010: 10 41 04 5F 53 42 5F  // .A._SB_
        Device (DEV0)
        {
    001B: 08 5F 48 49 44 0D 46 53 54 30 30 30 31 00 // .._HID.FST0001.
            Name (_HID, "FST0001")
    0029: 14 09 5F 53 54 41 00  // .._STA.
            Method (_STA, 0, NotSerialized)
            {
                Return (0x0F)
            }
            OperationRegion (GNVS, SystemMemory, 0x12340000, 0x0100)
            Field (GNVS, AnyAcc, Lock, Preserve)
            {
                VER0,   16
            }
            Method (PMET, 0, Serialized)
            {
                Return (VER0)
            }
            Method (_DSM, 4, Serialized)
            {
                Return (PMET)
            }
        }
    }
}
ASL
echo "Disassembly completed"
exit 0
)SH");

QByteArray syntheticAml()
{
    // Minimal ScopeOp expression bytes; external disassembly comes from fake iasl, internal
    // fallback scans these opcodes for candidate metadata.
    QByteArray aml;
    const unsigned char bytes[] = {0x10, 0x1A, 0x5F, 'S', 'B', '_', 0x14, 0x09, '_', 'S', 'T', 'A', 0x00, 0x00,
                                   0x5B, 0x82, 0x05, 'D', 'E', 'V', '0', 0x00};
    aml.append(reinterpret_cast<const char *>(bytes), sizeof(bytes));
    return aml;
}

std::shared_ptr<VectorByteSource> syntheticSource()
{
    const QByteArray table = makeAcpiTable("DSDT", 2, syntheticAml(), true, "FSTEST", "DSDT0001");
    return std::make_shared<VectorByteSource>(table);
}

} // namespace

TEST_CASE("ACPICA iasl discovery rejects symlinks and validates version", "[acpica][aml]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString dir = temp.filePath(QStringLiteral("iasl-tool"));
    const QString path = writeFakeIasl(dir, kFakeIasl);
    const IaslInfo info = discoverIasl(path);
    REQUIRE(info.valid);
    REQUIRE(info.path == path);
    REQUIRE(info.version == QStringLiteral("20261217"));
    REQUIRE(info.sha256.size() == 64);
    REQUIRE_THAT(info.provenance.toStdString(), ContainsSubstring("ACPICA iasl"));

    // A symlink candidate is never followed.
    const QString link = temp.filePath(QStringLiteral("iasl-link"));
    REQUIRE(::symlink(QFile::encodeName(path).constData(), QFile::encodeName(link).constData()) == 0);
    const IaslInfo linked = discoverIasl(link);
    REQUIRE_FALSE(linked.valid);
    REQUIRE_THAT(linked.error.toStdString(), ContainsSubstring("symbolic link"));

    // Non-executable and malformed-version candidates fail explicitly.
    const QString nonExecDir = temp.filePath(QStringLiteral("nonexec"));
    const QString nonExec = writeFakeIasl(nonExecDir, kFakeIasl, false);
    REQUIRE_FALSE(discoverIasl(nonExec).valid);
    const QString badDir = temp.filePath(QStringLiteral("badver"));
    const QString bad = writeFakeIasl(badDir, QStringLiteral("#!/bin/sh\necho not-a-version\nexit 0\n"));
    const IaslInfo badInfo = discoverIasl(bad);
    REQUIRE_FALSE(badInfo.valid);
    REQUIRE_THAT(badInfo.error.toStdString(), ContainsSubstring("version"));
}

TEST_CASE("ACPICA disassembly parses ASL namespace, fields, references and power objects", "[acpica][aml]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString path = writeFakeIasl(temp.filePath(QStringLiteral("tool")), kFakeIasl);
    auto source = syntheticSource();
    const AcpiScanResult scan = scanAcpiOwned(source);
    REQUIRE(scan.tables.size() == 1);
    REQUIRE(scan.tables.front().source == source);
    QByteArray extracted;
    QString extractErr;
    REQUIRE(extractAcpiTableBytes(scan.tables.front(), extracted, &extractErr));
    REQUIRE(extracted.startsWith("DSDT"));

    AmlAnalysisOptions options;
    options.iaslPath = path;
    options.tempDir = temp.filePath(QStringLiteral("scratch"));
    const AmlAnalysisResult result = analyzeAml(scan, options);
    REQUIRE(result.ok);
    REQUIRE(result.iaslAvailable);
    REQUIRE(result.usedExternal);
    REQUIRE(result.iaslVersion == QStringLiteral("20261217"));
    REQUIRE(result.backend == QStringLiteral("acpica-iasl"));
    REQUIRE(result.disassembledCount == 1);
    REQUIRE(result.fallbackCount == 0);
    REQUIRE(result.disassemblies.size() == 1);
    REQUIRE(result.disassemblies.front().status == QStringLiteral("ok"));
    REQUIRE(result.disassemblies.front().aslText.contains(QStringLiteral("Device (DEV0)")));
    REQUIRE(result.disassemblies.front().aslSha256.size() == 64);
    REQUIRE(result.disassemblies.front().truncated == false);
    REQUIRE_THAT(result.summary.toStdString(), ContainsSubstring("acpica-iasl"));

    auto findObject = [&](const QString &kind, const QString &name) -> const AmlObject * {
        for (const AmlObject &o : result.objects) {
            if (o.kind == kind && o.name.contains(name))
                return &o;
        }
        return nullptr;
    };
    const AmlObject *dev = findObject(QStringLiteral("Device"), QStringLiteral("DEV0"));
    REQUIRE(dev != nullptr);
    REQUIRE(dev->name == QStringLiteral("\\_SB.DEV0"));
    REQUIRE(dev->fromExternalTool);
    REQUIRE(dev->confidence == QStringLiteral("tool_interpretation"));
    REQUIRE(dev->amlOffset == 0x1B);
    const AmlObject *method = findObject(QStringLiteral("Method"), QStringLiteral("_STA"));
    REQUIRE(method != nullptr);
    REQUIRE(method->amlOffset == 0x29);
    const AmlObject *region = findObject(QStringLiteral("OperationRegion"), QStringLiteral("GNVS"));
    REQUIRE(region != nullptr);
    const AmlObject *field = findObject(QStringLiteral("FieldUnit"), QStringLiteral("VER0"));
    REQUIRE(field != nullptr);
    REQUIRE_THAT(field->detail.toStdString(), ContainsSubstring("GNVS"));
    const AmlObject *pmet = findObject(QStringLiteral("Method"), QStringLiteral("PMET"));
    REQUIRE(pmet != nullptr);
    REQUIRE(pmet->references.contains(QStringLiteral("VER0")));
    bool foundUse = false;
    for (const AmlCrossReference &ref : result.crossReferences) {
        if (ref.fromName.contains(QStringLiteral("PMET")) && ref.toName.contains(QStringLiteral("VER0")))
            foundUse = true;
    }
    REQUIRE(foundUse);
    REQUIRE(result.powerManagementObjects.contains(QStringLiteral("\\_SB.DEV0.PMET")) == false);
    REQUIRE(result.securityRelatedObjects.contains(QStringLiteral("\\_SB.DEV0._DSM")));

    // Output is bounded and the per-table ASL cap is reported rather than silently exceeding memory.
    AmlAnalysisOptions tight = options;
    tight.maxAslBytesPerTable = 64;
    const AmlAnalysisResult limited = analyzeAml(scan, tight);
    REQUIRE(limited.truncated);
    REQUIRE(limited.disassemblies.front().truncated);
    REQUIRE(limited.disassemblies.front().aslText.size() == 64);

    // Pre-cancelled analysis does not spawn tools and leaves no result requirement.
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(analyzeAml(scan, options, cancelled), Cancelled);
}

TEST_CASE("AML analysis falls back to bounded internal heuristic metadata when iasl is unavailable or fails", "[acpica][aml]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    auto source = syntheticSource();
    const AcpiScanResult scan = scanAcpiOwned(source);
    REQUIRE(scan.tables.size() == 1);
    REQUIRE_FALSE(scan.tables.front().amlCandidates.isEmpty());

    AmlAnalysisOptions options;
    options.useExternal = false;
    options.tempDir = temp.path();
    const AmlAnalysisResult fallback = analyzeAml(scan, options);
    REQUIRE(fallback.ok);
    REQUIRE_FALSE(fallback.iaslAvailable);
    REQUIRE_FALSE(fallback.usedExternal);
    REQUIRE(fallback.backend == QStringLiteral("internal-heuristic"));
    REQUIRE(fallback.fallbackCount == 1);
    REQUIRE(fallback.objects.size() >= 1);
    for (const AmlObject &o : fallback.objects) {
        REQUIRE_FALSE(o.fromExternalTool);
        REQUIRE(o.confidence == QStringLiteral("heuristic"));
        REQUIRE_THAT(o.detail.toStdString(), ContainsSubstring("heuristic"));
    }
    REQUIRE(fallback.disassemblies.front().backend == QStringLiteral("internal-heuristic"));

    // A failing external tool degrades to fallback with an explicit warning, never a fabricated ASL result.
    const QString failing = writeFakeIasl(temp.filePath(QStringLiteral("failtool")),
                                          QStringLiteral("#!/bin/sh\nif [ \"$1\" = \"-v\" ]; then echo 'version 20261217'; exit 0; fi\necho failed >&2\nexit 7\n"));
    AmlAnalysisOptions withFail = options;
    withFail.useExternal = true;
    withFail.iaslPath = failing;
    const AmlAnalysisResult failed = analyzeAml(scan, withFail);
    REQUIRE(failed.ok);
    REQUIRE(failed.failedCount == 0); // fallback retained after per-table iasl failure
    REQUIRE(failed.fallbackCount == 1);
    REQUIRE(failed.usedExternal == false);
    REQUIRE(failed.disassemblies.front().status == QStringLiteral("fallback"));
    REQUIRE_THAT(failed.disassemblies.front().error.toStdString(), ContainsSubstring("exit code 7"));
    REQUIRE(failed.disassemblies.front().aslText.isEmpty());
    REQUIRE(failed.warnings.size() >= 1);

    // Unsupported table signatures are skipped without invoking iasl.
    const QByteArray facp = makeAcpiTable("FACP", 6, QByteArray(80, '\0'), true, "FSTEST", "FACP0001");
    auto facpSource = std::make_shared<VectorByteSource>(facp);
    const AcpiScanResult facpScan = scanAcpiOwned(facpSource);
    const AmlAnalysisResult skipped = analyzeAml(facpScan, options);
    REQUIRE(skipped.tablesEligible == 0);
    REQUIRE(skipped.disassemblies.size() == 1);
    REQUIRE(skipped.disassemblies.front().status == QStringLiteral("skipped"));
}
