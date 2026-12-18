#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "core/Hash.h"
#include "ghidra/Ghidra.h"
#include "tools/ToolManager.h"

#include "Fixtures.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

QString shaOfText(const QString &text)
{
    const QByteArray bytes = text.toUtf8();
    return sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
}

QJsonObject manifestFor(const QString &root, const QString &version, const QString &source = QStringLiteral("synthetic test archive"))
{
    const QString props = QStringLiteral("application.version=%1\n").arg(version);
    const QString launcher = QStringLiteral("#!/bin/sh\nexit 0\n");
    REQUIRE(QDir().mkpath(root + QStringLiteral("/Ghidra")));
    REQUIRE(QDir().mkpath(root + QStringLiteral("/support")));
    REQUIRE(writeFile(root + QStringLiteral("/Ghidra/application.properties"), props.toUtf8()));
    REQUIRE(writeFile(root + QStringLiteral("/support/analyzeHeadless"), launcher.toUtf8()));
    REQUIRE(::chmod(QFile::encodeName(root + QStringLiteral("/support/analyzeHeadless")).constData(), 0755) == 0);
    REQUIRE(writeFile(root + QStringLiteral("/ghidraRun"), "#!/bin/sh\nexit 0\n"));
    REQUIRE(::chmod(QFile::encodeName(root + QStringLiteral("/ghidraRun")).constData(), 0755) == 0);
    QJsonArray files;
    files.append(QJsonObject{{QStringLiteral("path"), QStringLiteral("Ghidra/application.properties")},
                             {QStringLiteral("sha256"), shaOfText(props)}});
    files.append(QJsonObject{{QStringLiteral("path"), QStringLiteral("support/analyzeHeadless")},
                             {QStringLiteral("sha256"), shaOfText(launcher)}});
    QJsonObject m;
    m.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.tool-manifest.v1"));
    m.insert(QStringLiteral("id"), QStringLiteral("ghidra"));
    m.insert(QStringLiteral("name"), QStringLiteral("Managed Ghidra"));
    m.insert(QStringLiteral("version"), version);
    m.insert(QStringLiteral("archiveSha256"), QString(64, QLatin1Char('a')));
    m.insert(QStringLiteral("source"), source);
    m.insert(QStringLiteral("provenance"), QStringLiteral("Synthetic unit-test managed tool with recorded checksums."));
    m.insert(QStringLiteral("installedAt"), QStringLiteral("2026-01-01T00:00:00Z"));
    m.insert(QStringLiteral("files"), files);
    return m;
}

bool writeManifest(const QString &root, const QJsonObject &manifest)
{
    return writeFile(root + QStringLiteral("/.firmwarescope-tool.json"),
                     QJsonDocument(manifest).toJson(QJsonDocument::Indented));
}

const ManagedToolRecord *findTool(const ManagedToolScan &scan, const QString &relativePath)
{
    for (const ManagedToolRecord &r : scan.tools) {
        if (r.relativePath == relativePath)
            return &r;
    }
    return nullptr;
}

} // namespace

TEST_CASE("managed tool registry verifies persistent user-space installations", "[tools][registry]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString root = temp.filePath(QStringLiteral("managed-tools"));
    REQUIRE(QDir().mkpath(root));
    const QString ghidraDir = root + QStringLiteral("/ghidra");
    const QJsonObject manifest = manifestFor(ghidraDir, QStringLiteral("10.4.2-FAKE"));
    REQUIRE(writeManifest(ghidraDir, manifest));

    // An unrelated directory without a FirmwareScope manifest must never be recorded or modified.
    const QString unrelatedDir = root + QStringLiteral("/unrelated");
    REQUIRE(QDir().mkpath(unrelatedDir));
    const QByteArray unrelatedBytes("user data");
    REQUIRE(writeFile(unrelatedDir + QStringLiteral("/keep.txt"), unrelatedBytes));

    ManagedToolScan first = scanManagedTools(root, true);
    REQUIRE(first.error.isEmpty());
    REQUIRE(first.registryOk);
    REQUIRE(first.registryWritten);
    REQUIRE(QFileInfo::exists(first.registryPath));
    const ManagedToolRecord *ghidra = findTool(first, QStringLiteral("ghidra"));
    REQUIRE(ghidra != nullptr);
    const GhidraInstallationInfo install = discoverGhidra(ghidraDir);
    if (install.valid) {
        REQUIRE(ghidra->status == QStringLiteral("ok"));
        REQUIRE(ghidra->version == QStringLiteral("10.4.2-FAKE"));
    } else {
        REQUIRE(ghidra->status == QStringLiteral("incompatible"));
        REQUIRE_THAT(ghidra->statusDetail.toStdString(), ContainsSubstring("Java"));
    }
    REQUIRE(ghidra->archiveSha256 == QString(64, QLatin1Char('a')));
    REQUIRE(ghidra->recordedFiles.size() == 2);
    REQUIRE_FALSE(ghidra->manifestSha256.isEmpty());
    const ManagedToolRecord *unmanaged = findTool(first, QStringLiteral("unrelated"));
    REQUIRE(unmanaged != nullptr);
    REQUIRE(unmanaged->status == QStringLiteral("unmanaged"));
    {
        QFile f(unrelatedDir + QStringLiteral("/keep.txt"));
        REQUIRE(f.open(QIODevice::ReadOnly));
        REQUIRE(f.readAll() == unrelatedBytes);
    }
    // Registry contains managed entries (and missing tracked entries), never the unmanaged directory.
    {
        QFile reg(first.registryPath);
        REQUIRE(reg.open(QIODevice::ReadOnly));
        const QJsonObject regRoot = QJsonDocument::fromJson(reg.readAll()).object();
        REQUIRE(regRoot.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.tool-registry.v1"));
        const QJsonArray entries = regRoot.value(QStringLiteral("entries")).toArray();
        REQUIRE(entries.size() == 1);
        REQUIRE(entries.first().toObject().value(QStringLiteral("relativePath")).toString() == QStringLiteral("ghidra"));
        REQUIRE(entries.first().toObject().value(QStringLiteral("status")).toString() != QStringLiteral("unmanaged"));
    }

    // Tampering with a recorded file is detected as modified, without modifying the tool.
    REQUIRE(writeFile(ghidraDir + QStringLiteral("/support/analyzeHeadless"), QByteArray("#!/bin/sh\necho changed\n")));
    ManagedToolScan tampered = scanManagedTools(root, true);
    const ManagedToolRecord *tamperedTool = findTool(tampered, QStringLiteral("ghidra"));
    REQUIRE(tamperedTool != nullptr);
    REQUIRE(tamperedTool->status == QStringLiteral("modified"));
    REQUIRE_THAT(tamperedTool->statusDetail.toStdString(), ContainsSubstring("checksum mismatch"));

    // Missing recorded files and deleted directories remain explicit.
    REQUIRE(QFile::remove(ghidraDir + QStringLiteral("/Ghidra/application.properties")));
    ManagedToolScan missingFile = scanManagedTools(root, true);
    const ManagedToolRecord *missingFileTool = findTool(missingFile, QStringLiteral("ghidra"));
    REQUIRE(missingFileTool != nullptr);
    REQUIRE(missingFileTool->status == QStringLiteral("modified"));
    REQUIRE_THAT(missingFileTool->statusDetail.toStdString(), ContainsSubstring("missing"));
    REQUIRE(QDir(ghidraDir).removeRecursively());
    ManagedToolScan missingDir = scanManagedTools(root, true);
    const ManagedToolRecord *missingTool = findTool(missingDir, QStringLiteral("ghidra"));
    REQUIRE(missingTool != nullptr);
    REQUIRE(missingTool->status == QStringLiteral("missing"));
    REQUIRE_FALSE(QFileInfo::exists(ghidraDir));
    {
        QFile f(unrelatedDir + QStringLiteral("/keep.txt"));
        REQUIRE(f.open(QIODevice::ReadOnly));
        REQUIRE(f.readAll() == unrelatedBytes);
    }

    // Invalid/unsafe manifests are rejected rather than guessed or followed.
    const QString unsafeDir = root + QStringLiteral("/unsafe");
    QJsonObject unsafe = manifestFor(unsafeDir, QStringLiteral("10.4.2-FAKE"));
    QJsonArray unsafeFiles;
    unsafeFiles.append(QJsonObject{{QStringLiteral("path"), QStringLiteral("../escape")},
                                   {QStringLiteral("sha256"), QString(64, QLatin1Char('0'))}});
    unsafe.insert(QStringLiteral("files"), unsafeFiles);
    REQUIRE(writeManifest(unsafeDir, unsafe));
    ManagedToolScan unsafeScan = scanManagedTools(root, false);
    const ManagedToolRecord *unsafeTool = findTool(unsafeScan, QStringLiteral("unsafe"));
    REQUIRE(unsafeTool != nullptr);
    REQUIRE(unsafeTool->status == QStringLiteral("modified"));
    REQUIRE_THAT(unsafeTool->statusDetail.toStdString(), ContainsSubstring("unsafe"));

    // Version mismatch between manifest and discovered installation is incompatible.
    const QString mismatchDir = root + QStringLiteral("/version-mismatch");
    const QJsonObject mismatch = manifestFor(mismatchDir, QStringLiteral("10.4.2-FAKE"));
    if (discoverGhidra(mismatchDir).valid) {
        QJsonObject bogus = mismatch;
        bogus.insert(QStringLiteral("version"), QStringLiteral("9.9.9-FAKE"));
        REQUIRE(writeManifest(mismatchDir, bogus));
        ManagedToolScan mismatchScan = scanManagedTools(root, false);
        const ManagedToolRecord *mismatchTool = findTool(mismatchScan, QStringLiteral("version-mismatch"));
        REQUIRE(mismatchTool != nullptr);
        REQUIRE(mismatchTool->status == QStringLiteral("incompatible"));
        REQUIRE_THAT(mismatchTool->statusDetail.toStdString(), ContainsSubstring("does not match"));
    }

    // A symlinked registry or managed root is refused; no external target is overwritten.
    const QString symlinkRoot = temp.filePath(QStringLiteral("symlink-tools"));
    REQUIRE(QDir().mkpath(symlinkRoot));
    REQUIRE(writeManifest(symlinkRoot + QStringLiteral("/ghidra"),
                          manifestFor(symlinkRoot + QStringLiteral("/ghidra"), QStringLiteral("10.4.2-FAKE"))));
    const QString outsideRegistry = temp.filePath(QStringLiteral("outside-registry.json"));
    REQUIRE(writeFile(outsideRegistry, QByteArray("{\"keep\":true}")));
    REQUIRE(::symlink(QFile::encodeName(outsideRegistry).constData(),
                      QFile::encodeName(symlinkRoot + QStringLiteral("/registry.json")).constData()) == 0);
    ManagedToolScan symlinkScan = scanManagedTools(symlinkRoot, true);
    REQUIRE_FALSE(symlinkScan.registryOk);
    REQUIRE_FALSE(symlinkScan.registryWritten);
    REQUIRE_FALSE(symlinkScan.error.isEmpty());
    QFile outside(outsideRegistry);
    REQUIRE(outside.open(QIODevice::ReadOnly));
    REQUIRE(outside.readAll() == QByteArray("{\"keep\":true}"));
}
