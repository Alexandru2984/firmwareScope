#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "component/ComponentInventory.h"
#include "core/Cancellation.h"
#include "core/Hash.h"
#include "formats/EmbeddedFirmware.h"
#include "research/ComponentLineage.h"
#include "research/CorpusIndex.h"
#include "research/ExecutableSimilarity.h"
#include "research/FilesystemEvolution.h"
#include "research/FunctionCompare.h"
#include "research/ResearchDossier.h"
#include "research/ResearchGraph.h"
#include "research/ResearchQueries.h"
#include "research/SbomEvolution.h"
#include "research/SourceProvenance.h"

#include "Fixtures.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <chrono>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

CancellationToken cliCancellationTokenForTest()
{
    return CancellationToken{};
}

QString fixtureFile(const QString &name)
{
    return QStringLiteral(FIRMWARESCOPE_TEST_FIXTURE_DIR) + QStringLiteral("/") + name;
}

QString researchO0()
{
    return QStringLiteral(FIRMWARESCOPE_RESEARCH_O0);
}
QString researchO2()
{
    return QStringLiteral(FIRMWARESCOPE_RESEARCH_O2);
}
QString researchRenamed()
{
    return QStringLiteral(FIRMWARESCOPE_RESEARCH_RENAMED);
}
QString researchLib()
{
    return QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB);
}
QString researchLibStripped()
{
    return QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB_STRIPPED);
}
QString researchLibDiffdeps()
{
    return QStringLiteral(FIRMWARESCOPE_RESEARCH_LIB_DIFFDEPS);
}

QByteArray readBytes(const QString &path)
{
    QFile f(path);
    REQUIRE(f.open(QIODevice::ReadOnly));
    return f.readAll();
}

Bytes bytesOf(const QByteArray &bytes)
{
    return Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size()));
}

QString sha256Of(const QByteArray &bytes)
{
    return sha256Hex(bytesOf(bytes));
}

QString sha256OfFile(const QString &path)
{
    return sha256Of(readBytes(path));
}

struct CpioEntry {
    QString name;
    quint32 mode = 0100644;
    QByteArray data;
    quint32 ino = 1;
    quint32 nlink = 1;
    quint32 uid = 0;
    quint32 gid = 0;
    quint32 mtime = 1700000000;
};

QByteArray cpioHex(quint64 v)
{
    return QByteArray::number(v, 16).rightJustified(8, '0');
}

QByteArray makeCpio(const QVector<CpioEntry> &entries)
{
    QByteArray out;
    auto appendRecord = [&](const CpioEntry &e) {
        const QByteArray name = e.name.toUtf8() + QByteArray(1, '\0');
        QByteArray h;
        h += "070701";
        h += cpioHex(e.ino);
        h += cpioHex(e.mode);
        h += cpioHex(e.uid);
        h += cpioHex(e.gid);
        h += cpioHex(e.nlink);
        h += cpioHex(e.mtime);
        h += cpioHex(static_cast<quint32>(e.data.size()));
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(0);
        h += cpioHex(static_cast<quint32>(name.size()));
        h += cpioHex(0);
        out += h;
        out += name;
        while (out.size() % 4 != 0)
            out.append('\0');
        out += e.data;
        while (out.size() % 4 != 0)
            out.append('\0');
    };
    for (const CpioEntry &e : entries)
        appendRecord(e);
    CpioEntry trailer;
    trailer.name = QStringLiteral("TRAILER!!!");
    trailer.mode = 0;
    trailer.ino = 0;
    trailer.nlink = 1;
    trailer.mtime = 0;
    appendRecord(trailer);
    return out;
}

QByteArray opkgStatus(const QString &entries)
{
    return entries.toUtf8();
}

QByteArray makeRevisionOneImage()
{
    QVector<CpioEntry> e;
    e.append({QStringLiteral("./etc/lua.conf"), 0100644, QByteArrayLiteral("Lua 5.4 embedded runtime reference\n"), 2, 1, 0, 0});
    e.append({QStringLiteral("./etc/vendor.txt"), 0100644, QByteArrayLiteral("Intel Corporation reference notice\n"), 3, 1, 0, 0});
    e.append({QStringLiteral("./etc/edk.conf"), 0100644, QByteArrayLiteral("EDK II 2024.1 firmware reference\n"), 20, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/opkg/status"), 0100644,
              opkgStatus(QStringLiteral("Package: openssl\nVersion: 1.1.1k\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc, zlib\n\n"
                                        "Package: zlib\nVersion: 1.2.11\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: coreboot\nVersion: 4.19\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: libc\nVersion: 1.0\nArchitecture: x86_64\nStatus: install user installed\nDepends: \n\n")),
              4, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/libcrypto.so"), 0100755, readBytes(researchLib()), 5, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/libz.so"), 0100755, readBytes(researchLib()), 6, 1, 0, 0});
    e.append({QStringLiteral("./etc/config.conf"), 0100644, QByteArrayLiteral("setting=one\nmode=old\n"), 7, 1, 0, 0});
    e.append({QStringLiteral("./etc/mode-only.txt"), 0100644, QByteArrayLiteral("mode and owner change only\n"), 22, 1, 0, 0});
    e.append({QStringLiteral("./etc/rename-old.txt"), 0100644, QByteArrayLiteral("rename payload preserved\n"), 8, 1, 0, 0});
    e.append({QStringLiteral("./etc/move-old.txt"), 0100644, QByteArrayLiteral("move payload preserved\n"), 9, 1, 0, 0});
    e.append({QStringLiteral("./usr/bin/app"), 0100755, readBytes(researchO0()), 10, 1, 0, 0});
    e.append({QStringLiteral("./etc/link"), 0120777, QByteArrayLiteral("target-old"), 11, 1, 0, 0});
    e.append({QStringLiteral("./etc/hard-a"), 0100644, QByteArrayLiteral("hardlink payload\n"), 12, 2, 0, 0});
    e.append({QStringLiteral("./etc/hard-b"), 0100644, QByteArrayLiteral("hardlink payload\n"), 12, 2, 0, 0});
    e.append({QStringLiteral("./etc/cert.pem"), 0100644, readBytes(fixtureFile(QStringLiteral("crypto/leaf.pem"))), 13, 1, 0, 0});
    e.append({QStringLiteral("./etc/removed.txt"), 0100644, QByteArrayLiteral("removed only in revision one\n"), 14, 1, 0, 0});
    return makeCpio(e);
}

QByteArray makeRevisionTwoImage()
{
    QVector<CpioEntry> e;
    e.append({QStringLiteral("./etc/lua-runtime.conf"), 0100644, QByteArrayLiteral("Lua 5.4 embedded runtime reference\n"), 2, 1, 0, 0});
    e.append({QStringLiteral("./etc/vendor.txt"), 0100644, QByteArrayLiteral("Intel Corporation reference notice\n"), 3, 1, 0, 0});
    e.append({QStringLiteral("./etc/edk.conf"), 0100644, QByteArrayLiteral("EDK II 2024.1 firmware reference\n"), 20, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/opkg/status"), 0100644,
              opkgStatus(QStringLiteral("Package: openssl\nVersion: 3.0.13\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc, zlib, libatomic\n\n"
                                        "Package: zlib\nVersion: 1.2.11\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: xz-utils\nVersion: 5.4.3\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: libc\nVersion: 1.0\nArchitecture: x86_64\nStatus: install user installed\nDepends: \n\n")),
              4, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/libcrypto.so"), 0100755, readBytes(researchLibDiffdeps()), 5, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/libz.so"), 0100755, readBytes(researchLib()), 6, 1, 0, 0});
    e.append({QStringLiteral("./etc/xz.conf"), 0100644, QByteArrayLiteral("XZ Utils 5.4.3 reference\n"), 21, 1, 0, 0});
    e.append({QStringLiteral("./etc/config.conf"), 0100600, QByteArrayLiteral("setting=two\nmode=new\nadded=line\n"), 7, 1, 1001, 0});
    e.append({QStringLiteral("./etc/mode-only.txt"), 0100600, QByteArrayLiteral("mode and owner change only\n"), 22, 1, 1002, 0});
    e.append({QStringLiteral("./etc/rename-new.txt"), 0100644, QByteArrayLiteral("rename payload preserved\n"), 8, 1, 0, 0});
    e.append({QStringLiteral("./var/moved.txt"), 0100644, QByteArrayLiteral("move payload preserved\n"), 9, 1, 0, 0});
    e.append({QStringLiteral("./usr/bin/app"), 0100755, readBytes(researchO2()), 10, 1, 0, 0});
    e.append({QStringLiteral("./etc/link"), 0120777, QByteArrayLiteral("target-new"), 11, 1, 0, 0});
    e.append({QStringLiteral("./etc/hard-a"), 0100644, QByteArrayLiteral("hardlink payload\n"), 12, 1, 0, 0});
    e.append({QStringLiteral("./etc/hard-b"), 0100644, QByteArrayLiteral("hardlink payload\n"), 15, 1, 0, 0});
    e.append({QStringLiteral("./etc/cert.pem"), 0100644, readBytes(fixtureFile(QStringLiteral("crypto/leaf.pem"))), 13, 1, 0, 0});
    e.append({QStringLiteral("./etc/added.txt"), 0100644, QByteArrayLiteral("new file in revision two\n"), 16, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/duplicate-a.bin"), 0100644, QByteArrayLiteral("duplicate payload bytes for path query\n"), 17, 1, 0, 0});
    e.append({QStringLiteral("./opt/duplicate-b.bin"), 0100644, QByteArrayLiteral("duplicate payload bytes for path query\n"), 18, 1, 0, 0});
    e.append({QStringLiteral("./etc/unused.txt"), 0100644, QByteArrayLiteral("config line only reference\n"), 19, 1, 0, 0});
    return makeCpio(e);
}

QByteArray makeRevisionThreeBranchImage()
{
    QVector<CpioEntry> e;
    e.append({QStringLiteral("./etc/lua-runtime.conf"), 0100644, QByteArrayLiteral("Lua 5.4 embedded runtime reference\n"), 2, 1, 0, 0});
    e.append({QStringLiteral("./etc/vendor.txt"), 0100644, QByteArrayLiteral("Intel Corporation reference notice\n"), 3, 1, 0, 0});
    e.append({QStringLiteral("./etc/edk.conf"), 0100644, QByteArrayLiteral("EDK II 2024.1 firmware reference\n"), 20, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/opkg/status"), 0100644,
              opkgStatus(QStringLiteral("Package: openssl\nVersion: 3.0.13\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc, zlib, libatomic\n\n"
                                        "Package: zlib\nVersion: 1.2.11\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: xz-utils\nVersion: 5.4.3\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: libc\nVersion: 1.0\nArchitecture: x86_64\nStatus: install user installed\nDepends: \n\n")),
              4, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/libcrypto.so"), 0100755, readBytes(researchLibDiffdeps()), 5, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/libz.so"), 0100755, readBytes(researchLib()), 6, 1, 0, 0});
    e.append({QStringLiteral("./usr/share/xz.conf"), 0100644, QByteArrayLiteral("XZ Utils 5.4.3 reference\n"), 21, 1, 0, 0});
    e.append({QStringLiteral("./usr/bin/app"), 0100755, readBytes(researchO2()), 10, 1, 0, 0});
    e.append({QStringLiteral("./etc/config.conf"), 0100600, QByteArrayLiteral("setting=two\nmode=new\n"), 7, 1, 1001, 0});
    return makeCpio(e);
}

struct TwoRevisionFiles {
    QString v1;
    QString v2;
    QString v3;
};

bool writeThreeRevisionFiles(QTemporaryDir &temp, TwoRevisionFiles &files)
{
    files.v1 = temp.filePath(QStringLiteral("revision1.cpio"));
    files.v2 = temp.filePath(QStringLiteral("revision2.cpio"));
    files.v3 = temp.filePath(QStringLiteral("revision3.cpio"));
    return writeFile(files.v1, makeRevisionOneImage()) && writeFile(files.v2, makeRevisionTwoImage()) &&
           writeFile(files.v3, makeRevisionThreeBranchImage());
}

CorpusAddOptions revisionOptions(const QString &label, const QString &version, const QString &releaseDate,
                                 const QString &parentSha = {})
{
    CorpusAddOptions o;
    o.label = label;
    o.manufacturer = QStringLiteral("SyntheticVendor");
    o.deviceFamily = QStringLiteral("ResearchFamily");
    o.deviceModel = QStringLiteral("ModelR1");
    o.versionLabel = version;
    o.releaseDate = releaseDate;
    o.provenance = QStringLiteral("synthetic test fixture generated locally");
    o.collection = QStringLiteral("research-fixtures");
    o.tags = {QStringLiteral("synthetic"), QStringLiteral("revision")};
    o.parentSha = parentSha;
    o.deterministicTimestamp = true;
    return o;
}

CorpusArtifactRecord artifactRecord(const QString &sha, uint64_t size, QJsonObject metadata,
                                    CorpusArtifactRecord *out = nullptr)
{
    CorpusArtifactRecord a;
    a.sha256 = sha;
    a.firmwareSha = sha.left(8) + QString(56, QLatin1Char('0'));
    a.size = size;
    a.kind = QStringLiteral("executable.elf");
    a.metadata = std::move(metadata);
    if (out)
        *out = a;
    return a;
}

QJsonObject section(const QString &name, const QString &sha, double size, bool executable = false, bool metadata = false)
{
    return QJsonObject{{QStringLiteral("name"), name}, {QStringLiteral("sha256"), sha}, {QStringLiteral("size"), size}, {QStringLiteral("executable"), executable}, {QStringLiteral("metadata"), metadata}};
}

} // namespace

TEST_CASE("persistent corpus stores content-addressed metadata, deduplicates and verifies sources", "[research][corpus]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    TwoRevisionFiles files;
    REQUIRE(writeThreeRevisionFiles(temp, files));
    const QString corpusDir = temp.filePath(QStringLiteral("corpus"));
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(corpusDir, &err));
    REQUIRE(idx.isOpen());
    REQUIRE(idx.schemaVersion() == CorpusIndex::kSchemaVersion);
    REQUIRE_FALSE(idx.createNew(corpusDir, &err));
    REQUIRE_FALSE(err.isEmpty());
    QStringList indexPaths(2);
    CorpusFirmwareRecord r1;
    bool inserted = false;
    REQUIRE(idx.addFirmware(files.v1, revisionOptions(QStringLiteral("rev-1"), QStringLiteral("1.0"), QStringLiteral("2025-01-01")),
                            &r1, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(inserted);
    REQUIRE(r1.sha256.size() == 64);
    REQUIRE(r1.importStatus == QStringLiteral("indexed"));
    REQUIRE(r1.artifactCount > 0);
    REQUIRE(r1.fileCount > 0);
    REQUIRE(r1.packageCount >= 3);
    REQUIRE(r1.parserVersion == QString::fromLatin1(kParserVersion));
    REQUIRE(r1.manufacturer == QStringLiteral("SyntheticVendor"));
    REQUIRE(r1.releaseDate == QStringLiteral("2025-01-01"));
    REQUIRE(r1.tags.contains(QStringLiteral("synthetic")));
    REQUIRE(idx.integrityCheck(&err));

    // Duplicate import updates explicit metadata only and keeps one firmware row.
    const bool existed = !inserted;
    REQUIRE_FALSE(existed);
    CorpusFirmwareRecord r1b;
    bool insertedAgain = true;
    CorpusAddOptions updateOpts;
    updateOpts.label = QStringLiteral("rev-1-renamed-label");
    updateOpts.versionLabel = QStringLiteral("1.0");
    updateOpts.deterministicTimestamp = true;
    REQUIRE(idx.addFirmware(files.v1, updateOpts, &r1b, &insertedAgain, &err, cliCancellationTokenForTest()));
    REQUIRE_FALSE(insertedAgain);
    REQUIRE(r1b.sha256 == r1.sha256);
    REQUIRE(r1b.label == QStringLiteral("rev-1-renamed-label"));
    REQUIRE(r1b.artifactCount == r1.artifactCount);
    REQUIRE(idx.firmwares().size() == 1);

    // Force reindex replaces indexed data transactionally.
    CorpusAddOptions forceOpts = revisionOptions(QStringLiteral("rev-1"), QStringLiteral("1.0"), QStringLiteral("2025-01-01"));
    forceOpts.forceReindex = true;
    CorpusFirmwareRecord r1c;
    bool insertedForce = true;
    REQUIRE(idx.addFirmware(files.v1, forceOpts, &r1c, &insertedForce, &err, cliCancellationTokenForTest()));
    REQUIRE_FALSE(insertedForce);
    REQUIRE(r1c.artifactCount == r1.artifactCount);

    CorpusFirmwareRecord r2;
    REQUIRE(idx.addFirmware(files.v2, revisionOptions(QStringLiteral("rev-2"), QStringLiteral("2.0"), QStringLiteral("2025-02-01"), r1.sha256),
                            &r2, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(inserted);
    REQUIRE(r2.fileCount > 0);
    REQUIRE(r2.packageCount >= 3);

    const CorpusSummary summary = idx.summary(&err);
    REQUIRE(summary.ok);
    REQUIRE(summary.firmwareCount == 2);
    REQUIRE(summary.artifactOccurrenceCount > summary.uniqueArtifactCount);
    REQUIRE(summary.sharedArtifactCount > 0);
    REQUIRE(summary.sharedArtifactOccurrences > 0);
    REQUIRE(summary.genealogyLinkCount >= 1);
    REQUIRE(summary.databaseSizeBytes > 0);
    REQUIRE(summary.artifactMetadataBytes > 0);
    const QString pairKey = (r1.sha256 < r2.sha256 ? r1.sha256 + QLatin1Char('|') + r2.sha256 : r2.sha256 + QLatin1Char('|') + r1.sha256);
    REQUIRE(idx.sharedArtifactCounts(&err).value(pairKey) > 0);

    // Shared content identity and deduplicated artifact content rows.
    const QVector<CorpusArtifactRecord> occurrences = idx.occurrencesForHash(sha256OfFile(researchLib()), &err);
    REQUIRE(occurrences.size() >= 2);
    int firmwareCount = 0;
    for (const QString &sha : {r1.sha256, r2.sha256}) {
        bool found = false;
        for (const CorpusArtifactRecord &a : occurrences) {
            if (a.firmwareSha == sha)
                found = true;
        }
        if (found)
            ++firmwareCount;
    }
    REQUIRE(firmwareCount == 2);
    REQUIRE(idx.artifactsForFirmware(r1.sha256, 10000).size() == r1.artifactCount);

    // Project-style metadata update and invalid parent rejection.
    REQUIRE_FALSE(idx.addFirmware(files.v3, revisionOptions(QStringLiteral("bad-parent"), QStringLiteral("3.0"), QStringLiteral("2025-03-01"), QStringLiteral("not-a-sha")), nullptr, nullptr, &err, cliCancellationTokenForTest()));
    REQUIRE_FALSE(err.isEmpty());
    CorpusAddOptions metaUpdate;
    metaUpdate.manufacturer = QStringLiteral("UpdatedVendor");
    metaUpdate.linkedProjects = {QStringLiteral("project-1")};
    metaUpdate.tags = {QStringLiteral("curated")};
    REQUIRE(idx.updateFirmwareMetadata(r1.sha256, metaUpdate, &err));
    const auto updated = idx.firmware(r1.sha256, &err);
    REQUIRE(updated.has_value());
    REQUIRE(updated->manufacturer == QStringLiteral("UpdatedVendor"));
    REQUIRE(updated->linkedProjects.contains(QStringLiteral("project-1")));
    REQUIRE(updated->tags.contains(QStringLiteral("curated")));

    // Transactional cancellation leaves no partial rows.
    QTemporaryDir cancelTemp;
    REQUIRE(cancelTemp.isValid());
    CorpusIndex cancelled;
    REQUIRE(cancelled.createNew(cancelTemp.filePath(QStringLiteral("cancel-corpus")), &err));
    CancellationToken token;
    token.cancel();
    REQUIRE_THROWS_AS(cancelled.addFirmware(files.v1, revisionOptions(QStringLiteral("cancelled"), QStringLiteral("1"), QStringLiteral("2025-01-01")),
                                            nullptr, nullptr, &err, token),
                      Cancelled);
    REQUIRE(cancelled.firmwares().isEmpty());
    REQUIRE(cancelled.summary().artifactOccurrenceCount == 0);

    // Bounds: tiny artifact cap produces explicit partial state and limitations.
    CorpusIndex bounded;
    REQUIRE(bounded.createNew(cancelTemp.filePath(QStringLiteral("bounded-corpus")), &err));
    CorpusAddOptions tiny = revisionOptions(QStringLiteral("tiny"), QStringLiteral("1"), QStringLiteral("2025-01-01"));
    tiny.maxArtifacts = 2;
    CorpusFirmwareRecord tinyRec;
    REQUIRE(bounded.addFirmware(files.v1, tiny, &tinyRec, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(tinyRec.truncated);
    REQUIRE(tinyRec.importStatus == QStringLiteral("partial"));
    REQUIRE(tinyRec.artifactCount <= 2);
    REQUIRE_FALSE(tinyRec.limitations.isEmpty());
    CorpusAddOptions invalidOpts = revisionOptions(QStringLiteral("invalid"), {}, {});
    invalidOpts.maxArtifacts = 0;
    REQUIRE_FALSE(bounded.addFirmware(files.v2, invalidOpts, nullptr, nullptr, &err, cliCancellationTokenForTest()));
    REQUIRE(err.contains(QStringLiteral("limits")));

    // Persistence and verification: copy, modify, missing and symlink handling.
    QTemporaryDir verifyTemp;
    REQUIRE(verifyTemp.isValid());
    const QString verifyPath = verifyTemp.filePath(QStringLiteral("image.bin"));
    REQUIRE(writeFile(verifyPath, makeRevisionOneImage()));
    CorpusIndex verifier;
    REQUIRE(verifier.createNew(verifyTemp.filePath(QStringLiteral("verify-corpus")), &err));
    CorpusFirmwareRecord vr;
    REQUIRE(verifier.addFirmware(verifyPath, revisionOptions(QStringLiteral("verify"), QStringLiteral("1"), QStringLiteral("2025-01-01")),
                                 &vr, &inserted, &err, cliCancellationTokenForTest()));
    CorpusVerifyResult ok = verifier.verifyFirmware(vr.sha256, cliCancellationTokenForTest());
    REQUIRE(ok.ok);
    REQUIRE(ok.status == QStringLiteral("ok"));
    REQUIRE(writeFile(verifyPath, makeRevisionOneImage() + QByteArrayLiteral("tamper")));
    CorpusVerifyResult modified = verifier.verifyFirmware(vr.sha256, cliCancellationTokenForTest());
    REQUIRE_FALSE(modified.ok);
    REQUIRE(modified.status == QStringLiteral("modified"));
    REQUIRE(modified.actualSha256 != modified.expectedSha256);
    REQUIRE(::unlink(QFile::encodeName(verifyPath).constData()) == 0);
    CorpusVerifyResult missing = verifier.verifyFirmware(vr.sha256, cliCancellationTokenForTest());
    REQUIRE_FALSE(missing.ok);
    REQUIRE(missing.status == QStringLiteral("missing"));
    QVector<CorpusVerifyResult> allResults;
    REQUIRE(verifier.verifyAll(&allResults, cliCancellationTokenForTest()) == 0);
    REQUIRE(allResults.size() == 1);
    const QString linkPath = verifyTemp.filePath(QStringLiteral("link.bin"));
    REQUIRE(::symlink(QFile::encodeName(verifyPath).constData(), QFile::encodeName(linkPath).constData()) == 0);
    REQUIRE_FALSE(verifier.addFirmware(linkPath, revisionOptions(QStringLiteral("link"), QStringLiteral("1"), QStringLiteral("2025-01-01")),
                                       nullptr, nullptr, &err, cliCancellationTokenForTest()));
    REQUIRE(err.contains(QStringLiteral("symbolic link")));

    // Explicit removal: source file remains, shared content survives for the other firmware.
    const QByteArray v2Bytes = readBytes(files.v2);
    REQUIRE(idx.removeFirmware(r2.sha256, &err));
    REQUIRE(QFileInfo::exists(files.v2));
    REQUIRE(readBytes(files.v2) == v2Bytes);
    REQUIRE_FALSE(idx.removeFirmware(r2.sha256, &err));
    REQUIRE(idx.firmwares().size() == 1);
    for (const CorpusArtifactRecord &a : idx.occurrencesForHash(sha256OfFile(researchLib()), &err))
        REQUIRE(a.firmwareSha == r1.sha256);
    REQUIRE(idx.summary().sharedArtifactCount == 0);

    // Close/reopen and stale schema rejection.
    idx.close();
    CorpusIndex reopened;
    REQUIRE(reopened.open(corpusDir, &err));
    REQUIRE(reopened.firmwares().size() == 1);
    REQUIRE(reopened.integrityCheck(&err));
    QTemporaryDir openTemp;
    REQUIRE(openTemp.isValid());
    QDir().mkpath(openTemp.filePath(QStringLiteral("empty")));
    REQUIRE_FALSE(reopened.open(openTemp.filePath(QStringLiteral("empty")), &err));
    REQUIRE_FALSE(err.isEmpty());
    REQUIRE(reopened.open(corpusDir, &err));
    REQUIRE(reopened.summary(&err).ok);
}

TEST_CASE("cross-firmware executable similarity reports explicit evidence levels without unsupported claims", "[research][similarity]")
{
    const QByteArray o0 = readBytes(researchO0());
    const QByteArray o2 = readBytes(researchO2());
    const QByteArray renamed = readBytes(researchRenamed());
    const QByteArray lib = readBytes(researchLib());
    const QByteArray libStripped = readBytes(researchLibStripped());
    const QByteArray libDiff = readBytes(researchLibDiffdeps());
    const QByteArray peFixture = readBytes(fixtureFile(QStringLiteral("embedded/pe-sample.exe")));

    const ExecutableSimilarityResult same = compareExecutablePayloadsSimilarity(o0, o0);
    REQUIRE(same.ok);
    REQUIRE(same.levelKey == QStringLiteral("exact_content"));
    REQUIRE(same.byteIdentical);
    REQUIRE_FALSE(same.instructionComparisonPerformed);
    REQUIRE(same.sharedExports == 0);
    REQUIRE(same.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("identical")));

    const ExecutableSimilarityResult norm = compareExecutablePayloadsSimilarity(o0, renamed);
    REQUIRE(norm.ok);
    REQUIRE(norm.levelKey == QStringLiteral("exact_normalized_content"));
    REQUIRE_FALSE(norm.byteIdentical);
    REQUIRE(norm.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Normalized content")));

    const ExecutableSimilarityResult structural = compareExecutablePayloadsSimilarity(lib, libStripped);
    REQUIRE(structural.ok);
    REQUIRE((structural.levelKey == QStringLiteral("structural_similarity") ||
             structural.levelKey == QStringLiteral("exact_normalized_content")));
    REQUIRE(structural.matchedContentSections > 0);
    REQUIRE(structural.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Section '")));

    const ExecutableSimilarityResult libDep = compareExecutablePayloadsSimilarity(lib, libDiff);
    REQUIRE(libDep.ok);
    REQUIRE((libDep.levelKey == QStringLiteral("structural_similarity") ||
             libDep.levelKey == QStringLiteral("imported_function_similarity")));
    REQUIRE(libDep.sharedExports > 0);
    REQUIRE(libDep.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Shared exported symbol")));

    const ExecutableSimilarityResult optimized = compareExecutablePayloadsSimilarity(o0, o2);
    REQUIRE(optimized.ok);
    REQUIRE(optimized.levelKey == QStringLiteral("imported_function_similarity"));
    REQUIRE(optimized.sharedExports > 0);
    REQUIRE(optimized.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Shared exported symbol")));

    const ExecutableSimilarityResult cross = compareExecutablePayloadsSimilarity(o0, peFixture);
    REQUIRE(cross.ok);
    REQUIRE(cross.sameArchitecture == false);
    REQUIRE_FALSE(cross.instructionComparisonPerformed);
    REQUIRE(cross.levelKey != QStringLiteral("exact_content"));
    REQUIRE(cross.levelKey != QStringLiteral("structural_similarity"));

    // Synthetic metadata-only levels: cross-architecture metadata, partial layout and inconclusive.
    CorpusArtifactRecord archA;
    archA.sha256 = QString(64, QLatin1Char('a'));
    archA.size = 512;
    archA.metadata = QJsonObject{
        {QStringLiteral("formatKey"), QStringLiteral("elf64")},
        {QStringLiteral("architecture"), QStringLiteral("x86-64")},
        {QStringLiteral("bits"), 64},
        {QStringLiteral("endianness"), QStringLiteral("little")},
        {QStringLiteral("exportedSymbols"), QJsonArray{QStringLiteral("semantic_compare_entry")}},
        {QStringLiteral("sections"), QJsonArray{section(QStringLiteral(".text"), QString(64, QLatin1Char('1')), 400, true)}},
    };
    CorpusArtifactRecord archB;
    archB.sha256 = QString(64, QLatin1Char('b'));
    archB.size = 512;
    archB.metadata = QJsonObject{
        {QStringLiteral("formatKey"), QStringLiteral("elf64")},
        {QStringLiteral("architecture"), QStringLiteral("aarch64")},
        {QStringLiteral("bits"), 64},
        {QStringLiteral("endianness"), QStringLiteral("little")},
        {QStringLiteral("exportedSymbols"), QJsonArray{QStringLiteral("semantic_compare_entry")}},
        {QStringLiteral("sections"), QJsonArray{section(QStringLiteral(".text"), QString(64, QLatin1Char('2')), 400, true)}},
    };
    const ExecutableSimilarityResult crossArch = compareExecutableMetadata(archA, archB);
    REQUIRE(crossArch.ok);
    REQUIRE(crossArch.levelKey == QStringLiteral("metadata_similarity"));
    REQUIRE(crossArch.sameArchitecture == false);
    REQUIRE_FALSE(crossArch.instructionComparisonPerformed);
    REQUIRE((crossArch.limitation.contains(QStringLiteral("cross-architecture"), Qt::CaseInsensitive) ||
             crossArch.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Cross-architecture"))));

    CorpusArtifactRecord partialA;
    partialA.sha256 = QString(64, QLatin1Char('c'));
    partialA.size = 600;
    partialA.metadata = QJsonObject{
        {QStringLiteral("formatKey"), QStringLiteral("elf64")},
        {QStringLiteral("architecture"), QStringLiteral("x86-64")},
        {QStringLiteral("bits"), 64},
        {QStringLiteral("endianness"), QStringLiteral("little")},
        {QStringLiteral("sections"), QJsonArray{section(QStringLiteral(".text"), QString(64, QLatin1Char('3')), 400, true),
                                                section(QStringLiteral(".rodata"), QString(64, QLatin1Char('4')), 100)}},
    };
    CorpusArtifactRecord partialB = partialA;
    partialB.sha256 = QString(64, QLatin1Char('d'));
    partialB.metadata.insert(QStringLiteral("sections"), QJsonArray{section(QStringLiteral(".text"), QString(64, QLatin1Char('5')), 400, true),
                                                                    section(QStringLiteral(".rodata"), QString(64, QLatin1Char('4')), 100)});
    const ExecutableSimilarityResult partial = compareExecutableMetadata(partialA, partialB);
    REQUIRE(partial.ok);
    REQUIRE(partial.levelKey == QStringLiteral("partial_match_evidence"));
    REQUIRE_FALSE(partial.instructionComparisonPerformed);

    CorpusArtifactRecord otherA = partialA;
    otherA.sha256 = QString(64, QLatin1Char('e'));
    CorpusArtifactRecord otherB = partialB;
    otherB.sha256 = QString(64, QLatin1Char('f'));
    otherB.metadata.insert(QStringLiteral("sections"), QJsonArray{section(QStringLiteral(".text"), QString(64, QLatin1Char('6')), 123, true)});
    otherB.size = 123;
    const ExecutableSimilarityResult inconclusive = compareExecutableMetadata(otherA, otherB);
    REQUIRE(inconclusive.ok);
    REQUIRE(inconclusive.levelKey == QStringLiteral("inconclusive_relationship"));
    REQUIRE(inconclusive.limitation.contains(QStringLiteral("does not prove unrelated origin")));

    // Corpus integration: bounded candidate search and pair discovery.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QStringList fixturePaths = {researchO0(), researchO2(), researchRenamed(), researchLib(), researchLibStripped(), researchLibDiffdeps()};
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(temp.filePath(QStringLiteral("sim-corpus")), &err));
    int i = 0;
    for (const QString &path : fixturePaths) {
        CorpusAddOptions opts;
        opts.label = QFileInfo(path).fileName();
        opts.manufacturer = QStringLiteral("FixtureVendor");
        opts.deviceFamily = QStringLiteral("FixtureFamily");
        opts.deviceModel = QStringLiteral("FixtureModel");
        opts.versionLabel = QStringLiteral("v%1").arg(++i);
        opts.releaseDate = QStringLiteral("2025-01-%1").arg(i, 2, 10, QLatin1Char('0'));
        opts.deterministicTimestamp = true;
        REQUIRE(idx.addFirmware(path, opts, nullptr, nullptr, &err, cliCancellationTokenForTest()));
    }
    const QVector<ExecutableSimilarityResult> pairs = findSimilarExecutablePairs(idx, ExecutableSimilarityOptions{}, &err, cliCancellationTokenForTest());
    REQUIRE(err.isEmpty());
    REQUIRE_FALSE(pairs.empty());
    QSet<QString> levels;
    for (const ExecutableSimilarityResult &r : pairs) {
        levels.insert(r.levelKey);
        REQUIRE_FALSE(r.levelKey.isEmpty());
        REQUIRE_FALSE(r.evidence.isEmpty());
        REQUIRE_FALSE(r.evidenceDetails.isEmpty());
        REQUIRE(r.oldFirmwareSha != r.newFirmwareSha);
        const QJsonObject json = executableSimilarityToJson(r);
        REQUIRE(json.value(QStringLiteral("schema")).toString().isEmpty()); // per-result object has no schema; report carries schema
        REQUIRE(json.value(QStringLiteral("level")).toString() == r.levelKey);
        REQUIRE(json.value(QStringLiteral("evidenceDetails")).toArray().size() == r.evidenceDetails.size());
    }
    REQUIRE(levels.contains(QStringLiteral("exact_normalized_content")));
    REQUIRE(levels.contains(QStringLiteral("structural_similarity")));
    REQUIRE(levels.contains(QStringLiteral("imported_function_similarity")));
    const QJsonObject report = executableSimilarityReportToJson(pairs);
    REQUIRE(report.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.executable-similarity.v1"));
    REQUIRE(report.value(QStringLiteral("resultCount")).toInt() == pairs.size());
    REQUIRE(report.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("not behavioral equivalence")));

    ExecutableSimilarityOptions bounded;
    bounded.maxCandidates = 2;
    bounded.maxResults = 2;
    const QVector<ExecutableSimilarityResult> targeted = findSimilarExecutables(idx, sha256Of(o0), bounded, &err, cliCancellationTokenForTest());
    REQUIRE(err.isEmpty());
    REQUIRE(targeted.size() <= 2);
    bool sawRenamedOrOptimized = false;
    for (const ExecutableSimilarityResult &r : targeted) {
        REQUIRE(r.oldSha256 == sha256Of(o0));
        REQUIRE_FALSE(r.newSha256.isEmpty());
        if (r.levelKey == QStringLiteral("exact_normalized_content") || r.levelKey == QStringLiteral("imported_function_similarity"))
            sawRenamedOrOptimized = true;
    }
    REQUIRE_FALSE(targeted.isEmpty());
    Q_UNUSED(sawRenamedOrOptimized);
    const QVector<ExecutableSimilarityResult> unknown = findSimilarExecutables(idx, QString(64, QLatin1Char('0')), bounded, &err, cliCancellationTokenForTest());
    REQUIRE(unknown.isEmpty());
    REQUIRE(err.contains(QStringLiteral("not indexed")));
}

TEST_CASE("function-level comparison distinguishes exact, plausible, renamed and stripped function evidence", "[research][functions]")
{
    const QByteArray o0 = readBytes(researchO0());
    const QByteArray o2 = readBytes(researchO2());
    const QByteArray renamed = readBytes(researchRenamed());
    const QByteArray lib = readBytes(researchLib());
    const QByteArray libStripped = readBytes(researchLibStripped());
    const QByteArray peFixture = readBytes(fixtureFile(QStringLiteral("embedded/pe-sample.exe")));

    const FunctionInventory inv = analyzeFunctions(o0);
    REQUIRE(inv.ok);
    REQUIRE(inv.symbolsAvailable);
    REQUIRE(inv.architecture == QStringLiteral("x64"));
    REQUIRE(inv.functions.size() >= 10);
    bool sawCompute = false;
    for (const FunctionFeature &f : inv.functions) {
        if (f.name == QStringLiteral("compute_checksum")) {
            sawCompute = true;
            REQUIRE(f.disassembled);
            REQUIRE(f.instructionCount > 10);
            REQUIRE(f.basicBlockCount > 1);
            REQUIRE_FALSE(f.rawSha256.isEmpty());
            REQUIRE_FALSE(f.normalizedHash.isEmpty());
            REQUIRE_FALSE(f.structureHash.isEmpty());
            REQUIRE(f.exported);
            REQUIRE((f.callees.contains(QStringLiteral("mix_step")) || !f.callees.isEmpty()));
        }
        if (f.name == QStringLiteral("format_label")) {
            REQUIRE(f.disassembled);
            REQUIRE(f.referencedStrings.join(QStringLiteral(" ")).contains(QStringLiteral("record:")));
        }
    }
    REQUIRE(sawCompute);

    const FunctionCompareResult self = compareFunctions(o0, o0, FunctionCompareOptions{}, cliCancellationTokenForTest());
    REQUIRE(self.ok);
    REQUIRE(self.sameArchitecture);
    REQUIRE(self.exactContentMatches == self.oldFunctionCount);
    REQUIRE(self.plausibleMatches == 0);
    REQUIRE(self.onlyOld == 0);
    REQUIRE(self.onlyNew == 0);
    for (const FunctionMatch &m : self.entries) {
        REQUIRE(m.kind == FunctionMatchKind::ExactContent);
        REQUIRE(m.symbolIdentity);
        REQUIRE_FALSE(m.evidence.isEmpty());
    }

    const FunctionCompareResult opt = compareFunctions(o0, o2, FunctionCompareOptions{}, cliCancellationTokenForTest());
    REQUIRE(opt.ok);
    REQUIRE(opt.sameArchitecture);
    REQUIRE(opt.plausibleMatches >= 3);
    REQUIRE(opt.onlyNew == 0);
    bool sawChecksumPlausible = false;
    for (const FunctionMatch &m : opt.entries) {
        if (m.oldName == QStringLiteral("compute_checksum") && m.newName == QStringLiteral("compute_checksum") &&
            m.kind == FunctionMatchKind::PlausibleMatch) {
            sawChecksumPlausible = true;
            REQUIRE(m.symbolIdentity);
            REQUIRE(m.instructionContentChanged);
            REQUIRE(m.evidence.size() >= 2);
            REQUIRE(m.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Normalized instruction sequence differs")));
            REQUIRE(m.classificationKey == QStringLiteral("symbol_identity_changed_content"));
            REQUIRE(m.limitation.contains(QStringLiteral("not semantic equivalence")));
        }
    }
    REQUIRE(sawChecksumPlausible);
    const QJsonObject optJson = functionCompareToJson(opt);
    REQUIRE(optJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.function-compare.v1"));
    REQUIRE(optJson.value(QStringLiteral("entries")).toArray().size() == opt.entries.size());

    const FunctionCompareResult renameCmp = compareFunctions(o0, renamed, FunctionCompareOptions{}, cliCancellationTokenForTest());
    REQUIRE(renameCmp.ok);
    bool sawRenamedChecksum = false;
    for (const FunctionMatch &m : renameCmp.entries) {
        if (m.oldName == QStringLiteral("compute_checksum") && m.newName == QStringLiteral("checksum_v2")) {
            sawRenamedChecksum = true;
            REQUIRE((m.kind == FunctionMatchKind::ExactContent || m.kind == FunctionMatchKind::ExactNormalizedContent));
            REQUIRE(m.renamedFunction);
            REQUIRE_FALSE(m.symbolIdentity);
            REQUIRE(m.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("differ")));
        }
    }
    REQUIRE(sawRenamedChecksum);
    REQUIRE(renameCmp.onlyOld == 0);
    REQUIRE(renameCmp.onlyNew == 0);

    const FunctionInventory strippedInv = analyzeFunctions(libStripped);
    REQUIRE(strippedInv.ok);
    REQUIRE(strippedInv.symbolsAvailable);
    REQUIRE(strippedInv.stripped);
    REQUIRE(strippedInv.functions.size() >= 8);
    bool sawProviderEncode = false;
    for (const FunctionFeature &f : strippedInv.functions) {
        if (f.name == QStringLiteral("provider_encode"))
            sawProviderEncode = true;
    }
    REQUIRE(sawProviderEncode);

    const FunctionCompareResult stripCmp = compareFunctions(lib, libStripped, FunctionCompareOptions{}, cliCancellationTokenForTest());
    REQUIRE(stripCmp.ok);
    REQUIRE(stripCmp.exactContentMatches >= 8);
    bool sawProviderInit = false;
    for (const FunctionMatch &m : stripCmp.entries) {
        if (m.oldName == QStringLiteral("provider_init") && m.newName == QStringLiteral("provider_init")) {
            sawProviderInit = true;
            REQUIRE(m.kind == FunctionMatchKind::ExactContent);
            REQUIRE(m.symbolIdentity);
        }
    }
    REQUIRE(sawProviderInit);
    REQUIRE(stripCmp.onlyNew == 0);

    const FunctionCompareResult mismatch = compareFunctions(o0, peFixture, FunctionCompareOptions{}, cliCancellationTokenForTest());
    REQUIRE_FALSE(mismatch.ok);
    REQUIRE(mismatch.error.contains(QStringLiteral("refused")));
    REQUIRE(mismatch.entries.isEmpty());

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(analyzeFunctions(o0, FunctionCompareOptions{}, cancelled), Cancelled);
    REQUIRE_THROWS_AS(compareFunctions(o0, o2, FunctionCompareOptions{}, cancelled), Cancelled);
}

TEST_CASE("embedded filesystem evolution classifies content, layout, metadata, links and package changes", "[research][filesystem]")
{
    const QByteArray oldBytes = makeRevisionOneImage();
    const QByteArray newBytes = makeRevisionTwoImage();
    auto oldSource = std::make_shared<VectorByteSource>(oldBytes);
    auto newSource = std::make_shared<VectorByteSource>(newBytes);
    const EmbeddedImageResult oldImage = analyzeEmbeddedImage(oldSource);
    const EmbeddedImageResult newImage = analyzeEmbeddedImage(newSource);
    REQUIRE(oldImage.ok);
    REQUIRE(newImage.ok);
    const EmbeddedAnalysisResult oldAnalysis = analyzeEmbeddedLinux(oldImage);
    const EmbeddedAnalysisResult newAnalysis = analyzeEmbeddedLinux(newImage);
    REQUIRE(oldAnalysis.ok);
    REQUIRE(newAnalysis.ok);
    FilesystemEvolutionOptions options;
    options.maxEntries = 5000;
    const FilesystemEvolutionResult result = compareEmbeddedFilesystems(oldImage, newImage, options, cliCancellationTokenForTest(), &oldAnalysis, &newAnalysis);
    REQUIRE(result.ok);
    REQUIRE(result.oldFileCount >= 15);
    REQUIRE(result.newFileCount >= 18);
    REQUIRE(result.added >= 3);
    REQUIRE(result.removed >= 1);
    REQUIRE(result.modified >= 4);
    REQUIRE(result.renamed >= 2);
    REQUIRE(result.moved >= 1);
    REQUIRE(result.metadataOnly >= 2);
    REQUIRE(result.contentChangedCount == result.modified);
    REQUIRE_FALSE(result.directories.isEmpty());
    REQUIRE_FALSE(result.summary.isEmpty());

    auto findNew = [&](const QString &suffix) -> const FsEntryChange * {
        for (const FsEntryChange &c : result.entries) {
            if (c.newPath.endsWith(suffix))
                return &c;
        }
        return nullptr;
    };
    auto findOld = [&](const QString &suffix) -> const FsEntryChange * {
        for (const FsEntryChange &c : result.entries) {
            if (c.oldPath.endsWith(suffix))
                return &c;
        }
        return nullptr;
    };
    const FsEntryChange *renamed = findNew(QStringLiteral("rename-new.txt"));
    REQUIRE(renamed != nullptr);
    REQUIRE(renamed->change == QStringLiteral("renamed"));
    REQUIRE(renamed->oldPath.endsWith(QStringLiteral("rename-old.txt")));
    REQUIRE_FALSE(renamed->contentChanged);
    REQUIRE_FALSE(renamed->evidence.isEmpty());
    REQUIRE(renamed->limitation.contains(QStringLiteral("inferred"), Qt::CaseInsensitive));

    const FsEntryChange *moved = findNew(QStringLiteral("moved.txt"));
    REQUIRE(moved != nullptr);
    REQUIRE(moved->change == QStringLiteral("moved"));
    REQUIRE(moved->oldPath.endsWith(QStringLiteral("move-old.txt")));
    REQUIRE_FALSE(moved->contentChanged);

    const FsEntryChange *removed = findOld(QStringLiteral("removed.txt"));
    REQUIRE(removed != nullptr);
    REQUIRE(removed->change == QStringLiteral("removed"));

    const FsEntryChange *added = findNew(QStringLiteral("added.txt"));
    REQUIRE(added != nullptr);
    REQUIRE(added->change == QStringLiteral("added"));

    const FsEntryChange *config = findNew(QStringLiteral("config.conf"));
    REQUIRE(config != nullptr);
    REQUIRE(config->change == QStringLiteral("modified_content"));
    REQUIRE(config->contentChanged);
    REQUIRE(config->configChanged);
    REQUIRE(config->category == QStringLiteral("config"));
    REQUIRE(config->modeChanged);
    REQUIRE(config->ownershipChanged);
    REQUIRE(config->textDiff.join(QLatin1Char('\n')).contains(QStringLiteral("setting=one")));
    REQUIRE(config->textDiff.join(QLatin1Char('\n')).contains(QStringLiteral("setting=two")));
    REQUIRE(config->textDiff.join(QLatin1Char('\n')).contains(QStringLiteral("+ setting=two")));
    REQUIRE_FALSE(config->textDiffTruncated);

    const FsEntryChange *modeOnly = findNew(QStringLiteral("mode-only.txt"));
    REQUIRE(modeOnly != nullptr);
    REQUIRE(modeOnly->change == QStringLiteral("metadata_only"));
    REQUIRE_FALSE(modeOnly->contentChanged);
    REQUIRE(modeOnly->modeChanged);
    REQUIRE(modeOnly->ownershipChanged);
    REQUIRE(modeOnly->metadataOnly);

    const FsEntryChange *link = findNew(QStringLiteral("etc/link"));
    REQUIRE(link != nullptr);
    REQUIRE(link->change == QStringLiteral("modified_content"));
    REQUIRE(link->category == QStringLiteral("symlink"));
    REQUIRE(link->linkTargetChanged);
    REQUIRE(link->oldLinkTarget == QStringLiteral("target-old"));
    REQUIRE(link->newLinkTarget == QStringLiteral("target-new"));

    const FsEntryChange *hardlink = findNew(QStringLiteral("hard-b"));
    REQUIRE(hardlink != nullptr);
    REQUIRE(hardlink->change == QStringLiteral("metadata_only"));
    REQUIRE(hardlink->hardlinkRelationshipChanged);

    const FsEntryChange *app = findNew(QStringLiteral("usr/bin/app"));
    REQUIRE(app != nullptr);
    REQUIRE(app->change == QStringLiteral("modified_content"));
    REQUIRE(app->category == QStringLiteral("executable"));
    REQUIRE_FALSE(app->executableClassification.isEmpty());
    REQUIRE(app->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Executable classification")));

    const FsEntryChange *libCrypto = findNew(QStringLiteral("libcrypto.so"));
    REQUIRE(libCrypto != nullptr);
    REQUIRE(libCrypto->change == QStringLiteral("modified_content"));
    REQUIRE(libCrypto->category == QStringLiteral("library"));
    REQUIRE(libCrypto->libraryDependencyChanged);
    REQUIRE_FALSE(libCrypto->libraryChanges.isEmpty());
    REQUIRE(libCrypto->libraryChanges.join(QStringLiteral(" ")).contains(QStringLiteral("+ libm")));

    REQUIRE(result.addedPackages.join(QStringLiteral(" ")).contains(QStringLiteral("xz-utils 5.4.3")));
    REQUIRE(result.removedPackages.join(QStringLiteral(" ")).contains(QStringLiteral("coreboot 4.19")));
    REQUIRE(result.changedPackages.join(QStringLiteral(" ")).contains(QStringLiteral("openssl")));
    REQUIRE(result.changedPackages.join(QStringLiteral(" ")).contains(QStringLiteral("1.1.1k -> 3.0.13")));
    const QJsonObject json = filesystemEvolutionToJson(result);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.filesystem-evolution.v1"));
    REQUIRE(json.value(QStringLiteral("entries")).toArray().size() == result.entries.size());

    // Layout-only repackaging: identical content at a new path, no content modifications.
    QVector<CpioEntry> layoutOld = {{QStringLiteral("./etc/alpha.txt"), 0100644, QByteArrayLiteral("layout payload\n"), 2, 1, 0, 0, 1700000000}};
    QVector<CpioEntry> layoutNew = {{QStringLiteral("./etc/beta.txt"), 0100644, QByteArrayLiteral("layout payload\n"), 2, 1, 0, 0, 1700000000}};
    const QByteArray oldLayoutBytes = makeCpio(layoutOld);
    const QByteArray newLayoutBytes = makeCpio(layoutNew);
    const EmbeddedImageResult oldLayout = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(oldLayoutBytes));
    const EmbeddedImageResult newLayout = analyzeEmbeddedImage(std::make_shared<VectorByteSource>(newLayoutBytes));
    REQUIRE(oldLayout.ok);
    REQUIRE(newLayout.ok);
    const FilesystemEvolutionResult layoutResult = compareEmbeddedFilesystems(oldLayout, newLayout, options, cliCancellationTokenForTest());
    REQUIRE(layoutResult.ok);
    REQUIRE(layoutResult.layoutOnlyRepackaging);
    REQUIRE(layoutResult.contentChangedCount == 0);
    REQUIRE(layoutResult.renamed == 1);
    REQUIRE(layoutResult.modified == 0);

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(compareEmbeddedFilesystems(oldImage, newImage, options, cancelled), Cancelled);
}

TEST_CASE("component lineage tracks observed evolution, timelines, explicit parent metadata and heuristic content candidates", "[research][lineage]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    TwoRevisionFiles files;
    REQUIRE(writeThreeRevisionFiles(temp, files));
    const QString corpusDir = temp.filePath(QStringLiteral("lineage-corpus"));
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(corpusDir, &err));
    CorpusFirmwareRecord r1, r2, r3;
    bool inserted = false;
    REQUIRE(idx.addFirmware(files.v1, revisionOptions(QStringLiteral("rev-1"), QStringLiteral("1.0"), QStringLiteral("2025-01-01")),
                            &r1, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(idx.addFirmware(files.v2, revisionOptions(QStringLiteral("rev-2"), QStringLiteral("2.0"), QStringLiteral("2025-02-01"), r1.sha256),
                            &r2, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(idx.addFirmware(files.v3, revisionOptions(QStringLiteral("rev-3-branch"), QStringLiteral("2.1"), QStringLiteral("2025-03-01"), r1.sha256),
                            &r3, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(idx.componentsForFirmware(r1.sha256).size() >= 5);
    REQUIRE(idx.componentsForFirmware(r2.sha256).size() >= 5);

    const ComponentLineageResult result = analyzeComponentLineage(idx, LineageOptions{}, cliCancellationTokenForTest());
    REQUIRE(result.ok);
    REQUIRE(result.timelineBasis == QStringLiteral("documented_release_date"));
    REQUIRE(result.timeline.size() == 3);
    REQUIRE(result.timeline[0].sha256 == r1.sha256);
    REQUIRE(result.timeline[1].sha256 == r2.sha256);
    REQUIRE(result.timeline[2].sha256 == r3.sha256);
    REQUIRE(result.timeline[0].chronologyBasis == QStringLiteral("documented_release_date"));
    REQUIRE(result.explicitRelations == 2);
    REQUIRE(result.heuristicRelations >= 1);
    int explicitLinks = 0;
    int heuristicLinks = 0;
    bool sawSiblingHeuristic = false;
    for (const LineageRelation &rel : result.relations) {
        if (rel.relation == QStringLiteral("explicit_parent")) {
            ++explicitLinks;
            REQUIRE(rel.parentSha == r1.sha256);
            REQUIRE((rel.childSha == r2.sha256 || rel.childSha == r3.sha256));
            REQUIRE(rel.confidence == QStringLiteral("confirmed_user_metadata"));
            REQUIRE_FALSE(rel.inferredAncestry);
            REQUIRE(rel.limitation.contains(QStringLiteral("not independently verified")));
        } else if (rel.relation == QStringLiteral("shared_content_candidate")) {
            ++heuristicLinks;
            REQUIRE(rel.confidence == QStringLiteral("heuristic_shared_content_only"));
            REQUIRE_FALSE(rel.inferredAncestry);
            REQUIRE(rel.sharedArtifacts >= 2);
            REQUIRE(rel.evidence.join(QStringLiteral(" ")).contains(QStringLiteral("not proof of direct firmware descent")));
            if ((rel.parentSha == r2.sha256 && rel.childSha == r3.sha256) || (rel.parentSha == r3.sha256 && rel.childSha == r2.sha256))
                sawSiblingHeuristic = true;
        }
    }
    REQUIRE(explicitLinks == 2);
    REQUIRE(heuristicLinks >= 1);
    REQUIRE(sawSiblingHeuristic);
    REQUIRE(result.explicitRelations + result.heuristicRelations == result.relations.size());

    auto history = [&](const QString &componentId) -> const LineageComponentHistory * {
        for (const LineageComponentHistory &h : result.components) {
            if (h.componentId == componentId)
                return &h;
        }
        return nullptr;
    };
    const LineageComponentHistory *edk = history(QStringLiteral("edk2"));
    REQUIRE(edk != nullptr);
    REQUIRE(edk->state == QStringLiteral("exact_preserved_content"));
    REQUIRE(edk->confidence == QStringLiteral("observed"));
    REQUIRE(edk->appearances.size() == 3);
    REQUIRE(edk->contentEvidenceAvailable);
    REQUIRE(edk->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Identical artifact content")));

    const LineageComponentHistory *lua = history(QStringLiteral("lua"));
    REQUIRE(lua != nullptr);
    REQUIRE(lua->state == QStringLiteral("renamed_artifact"));
    REQUIRE(lua->appearances.size() == 3);
    REQUIRE(lua->firstObservedVersion.isEmpty());

    const LineageComponentHistory *xz = history(QStringLiteral("xz-utils"));
    REQUIRE(xz != nullptr);
    REQUIRE(xz->state == QStringLiteral("moved_artifact"));
    REQUIRE(xz->firstSeenAfterTimelineStart);
    REQUIRE_FALSE(xz->notObservedInLaterFirmware);
    REQUIRE(xz->appearances.size() == 2);

    const LineageComponentHistory *openssl = history(QStringLiteral("openssl"));
    REQUIRE(openssl != nullptr);
    REQUIRE(openssl->state == QStringLiteral("rebuilt_component"));
    REQUIRE(openssl->versionChanged);
    REQUIRE(openssl->firstObservedVersion == QStringLiteral("1.1.1k"));
    REQUIRE(openssl->lastObservedVersion == QStringLiteral("3.0.13"));
    REQUIRE(openssl->appearances.size() == 3);
    REQUIRE(openssl->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("version metadata differs")));

    const LineageComponentHistory *zlib = history(QStringLiteral("zlib"));
    REQUIRE(zlib != nullptr);
    REQUIRE(zlib->state == QStringLiteral("modified_content"));
    REQUIRE_FALSE(zlib->versionChanged);
    REQUIRE(zlib->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("disjoint")));

    const LineageComponentHistory *intel = history(QStringLiteral("reference-intel"));
    REQUIRE(intel != nullptr);
    REQUIRE(intel->state == QStringLiteral("referenced_only"));
    REQUIRE(intel->confidence == QStringLiteral("reference_only"));
    REQUIRE(intel->limitation.contains(QStringLiteral("not established")));

    const LineageComponentHistory *coreboot = history(QStringLiteral("coreboot"));
    REQUIRE(coreboot != nullptr);
    REQUIRE(coreboot->state == QStringLiteral("single_observation"));
    REQUIRE(coreboot->notObservedInLaterFirmware);
    REQUIRE(result.addedCandidates == 1);
    REQUIRE(result.removedCandidates == 1);
    REQUIRE(result.referencedOnly >= 1);
    REQUIRE(result.exactPreserved >= 1);
    REQUIRE(result.renamedArtifacts >= 1);
    REQUIRE(result.movedArtifacts >= 1);
    REQUIRE(result.rebuilt >= 1);
    REQUIRE(result.modified >= 1);
    REQUIRE(result.singleObservation >= 1);

    const QJsonObject json = componentLineageToJson(result);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.component-lineage.v1"));
    REQUIRE(json.value(QStringLiteral("timeline")).toArray().size() == 3);
    REQUIRE(json.value(QStringLiteral("components")).toArray().size() == result.components.size());
    REQUIRE(json.value(QStringLiteral("relations")).toArray().size() == result.relations.size());
    REQUIRE(json.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("do not prove")));

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(analyzeComponentLineage(idx, LineageOptions{}, cancelled), Cancelled);
}

TEST_CASE("SBOM evolution reports added, removed, version, evidence and declared dependency changes", "[research][sbom]")
{
    auto component = [](const QString &id, const QString &version, const QString &state, const QString &confidence,
                        const QString &versionConfidence, const QStringList &evidence, const QStringList &conflicts = {}) {
        CorpusComponentRecord c;
        c.firmwareSha = QStringLiteral("fw");
        c.layer = QStringLiteral("embedded");
        c.componentId = id;
        c.name = id.toUpper();
        c.version = version;
        c.versionConfidence = versionConfidence;
        c.identificationState = state;
        c.confidence = confidence;
        c.evidenceIds = evidence;
        c.conflicts = conflicts;
        return c;
    };
    QVector<CorpusComponentRecord> oldC;
    QVector<CorpusComponentRecord> newC;
    oldC.append(component(QStringLiteral("changed-version"), QStringLiteral("1.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("changed-version"), QStringLiteral("2.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    oldC.append(component(QStringLiteral("newly-resolved-version"), QString(), QStringLiteral("probable_identification"), QStringLiteral("probable"), QStringLiteral("unknown"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("newly-resolved-version"), QStringLiteral("1.2"), QStringLiteral("probable_identification"), QStringLiteral("probable"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    oldC.append(component(QStringLiteral("became-unresolved-version"), QStringLiteral("2.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("became-unresolved-version"), QString(), QStringLiteral("confirmed_present"), QStringLiteral("probable"), QStringLiteral("unknown"), {QStringLiteral("e1")}));
    oldC.append(component(QStringLiteral("newly-resolved-identity"), QString(), QStringLiteral("referenced_only"), QStringLiteral("reference_only"), QStringLiteral("unknown"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("newly-resolved-identity"), QString(), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("unknown"), {QStringLiteral("e1")}));
    oldC.append(component(QStringLiteral("became-uncertain"), QStringLiteral("1.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("became-uncertain"), QStringLiteral("1.0"), QStringLiteral("referenced_only"), QStringLiteral("reference_only"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    oldC.append(component(QStringLiteral("conflict-appeared"), QStringLiteral("5.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("conflict-appeared"), QStringLiteral("5.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}, {QStringLiteral("conflicting explicit version 5.1")}));
    newC.append(component(QStringLiteral("new-comp"), QStringLiteral("1.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e9")}));
    oldC.append(component(QStringLiteral("removed-comp"), QStringLiteral("1.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    oldC.append(component(QStringLiteral("evidence-changed"), QStringLiteral("3.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("evidence-changed"), QStringLiteral("3.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1"), QStringLiteral("e2")}));
    oldC.append(component(QStringLiteral("unchanged"), QStringLiteral("4.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));
    newC.append(component(QStringLiteral("unchanged"), QStringLiteral("4.0"), QStringLiteral("confirmed_present"), QStringLiteral("confirmed"), QStringLiteral("confirmed"), {QStringLiteral("e1")}));

    auto package = [](const QString &name, const QString &version, const QString &depends) {
        CorpusPackageRecord p;
        p.firmwareSha = QStringLiteral("fw");
        p.manager = QStringLiteral("opkg");
        p.name = name;
        p.version = version;
        p.depends = depends;
        p.sourcePath = QStringLiteral("usr/lib/opkg/status");
        return p;
    };
    const QVector<CorpusPackageRecord> oldP = {
        package(QStringLiteral("openssl"), QStringLiteral("1.1.1k"), QStringLiteral("libc, zlib")),
        package(QStringLiteral("zlib"), QStringLiteral("1.2.11"), QStringLiteral("libc")),
        package(QStringLiteral("samepkg"), QStringLiteral("1.0"), QStringLiteral("libc")),
        package(QStringLiteral("versionpkg"), QStringLiteral("1.0"), QStringLiteral("libc")),
        package(QStringLiteral("removedpkg"), QStringLiteral("1.0"), QStringLiteral("libc")),
    };
    const QVector<CorpusPackageRecord> newP = {
        package(QStringLiteral("openssl"), QStringLiteral("3.0.13"), QStringLiteral("libc, zlib, libatomic")),
        package(QStringLiteral("zlib"), QStringLiteral("1.2.11"), QStringLiteral("libc")),
        package(QStringLiteral("samepkg"), QStringLiteral("1.0"), QStringLiteral("libc, libatomic")),
        package(QStringLiteral("versionpkg"), QStringLiteral("2.0"), QStringLiteral("libc")),
        package(QStringLiteral("addedpkg"), QStringLiteral("1.0"), QStringLiteral("libc")),
    };
    const SbomEvolutionResult result = compareSbomInventories(oldC, newC, oldP, newP, SbomEvolutionOptions{}, cliCancellationTokenForTest());
    REQUIRE(result.ok);
    REQUIRE(result.added == 1);
    REQUIRE(result.removed == 1);
    REQUIRE(result.versionChanged == 1);
    REQUIRE(result.newlyResolvedVersions == 1);
    REQUIRE(result.nowUnresolvedVersions == 1);
    REQUIRE(result.newlyResolvedIdentities == 1);
    REQUIRE(result.becameUncertain == 1);
    REQUIRE(result.conflicting == 1);
    REQUIRE(result.evidenceChanged == 1);
    REQUIRE(result.unchanged == 1);
    REQUIRE(result.addedComponents.join(QStringLiteral(",")).contains(QStringLiteral("new-comp")));
    REQUIRE(result.removedComponents.join(QStringLiteral(",")).contains(QStringLiteral("removed-comp")));
    REQUIRE(result.changedVersions.join(QStringLiteral(",")).contains(QStringLiteral("changed-version 1.0 -> 2.0")));
    REQUIRE(result.newlyResolved.join(QStringLiteral("|")).contains(QStringLiteral("newly-resolved-version")));
    REQUIRE(result.newlyResolved.join(QStringLiteral("|")).contains(QStringLiteral("newly-resolved-identity")));
    REQUIRE(result.becameUncertainComponents.join(QStringLiteral("|")).contains(QStringLiteral("became-uncertain")));
    REQUIRE_FALSE(result.unresolvedVersions.isEmpty());
    REQUIRE(result.packageAdded == 1);
    REQUIRE(result.packageRemoved == 1);
    REQUIRE(result.packageVersionChanged == 2);
    REQUIRE(result.dependencyDeclarationChanged == 1);
    REQUIRE(result.addedPackages.join(QStringLiteral("|")).contains(QStringLiteral("addedpkg")));
    REQUIRE(result.removedPackages.join(QStringLiteral("|")).contains(QStringLiteral("removedpkg")));
    REQUIRE(result.changedPackages.join(QStringLiteral("|")).contains(QStringLiteral("openssl 1.1.1k -> 3.0.13")));
    REQUIRE(result.changedPackages.join(QStringLiteral("|")).contains(QStringLiteral("versionpkg 1.0 -> 2.0")));
    REQUIRE(result.dependencyChanges.join(QStringLiteral("|")).contains(QStringLiteral("samepkg declared dependency metadata changed")));
    REQUIRE(result.limitation.contains(QStringLiteral("no dependency is inferred"), Qt::CaseInsensitive));
    for (const SbomComponentDelta &d : result.components) {
        if (d.componentId == QStringLiteral("changed-version")) {
            REQUIRE(d.change == QStringLiteral("version_changed"));
            REQUIRE(d.oldVersion == QStringLiteral("1.0"));
            REQUIRE(d.newVersion == QStringLiteral("2.0"));
        }
        if (d.componentId == QStringLiteral("conflict-appeared"))
            REQUIRE(d.change == QStringLiteral("conflicting_evidence"));
        if (d.componentId == QStringLiteral("newly-resolved-identity"))
            REQUIRE(d.change == QStringLiteral("identification_newly_resolved"));
        if (d.componentId == QStringLiteral("became-uncertain"))
            REQUIRE(d.change == QStringLiteral("identification_became_uncertain"));
        if (d.componentId == QStringLiteral("evidence-changed"))
            REQUIRE(d.change == QStringLiteral("evidence_changed"));
    }
    const QJsonObject json = sbomEvolutionToJson(result);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.sbom-evolution.v1"));
    const QByteArray serialized = QJsonDocument(json).toJson(QJsonDocument::Indented);
    QString verr;
    REQUIRE(validateSbomEvolutionDocument(serialized, &verr));
    REQUIRE(verr.isEmpty());
    REQUIRE_FALSE(validateSbomEvolutionDocument(QByteArrayLiteral("{}"), &verr));
    REQUIRE_FALSE(verr.isEmpty());
    QJsonObject bad = json;
    bad.insert(QStringLiteral("schema"), QStringLiteral("wrong"));
    REQUIRE_FALSE(validateSbomEvolutionDocument(QJsonDocument(bad).toJson(), &verr));
    const QByteArray md = renderSbomEvolutionMarkdown(result);
    REQUIRE(md.contains("FirmwareScope comparative SBOM report"));
    REQUIRE(md.contains("changed-version"));
    REQUIRE(md.contains("Limitation"));

    // Corpus-integrated SBOM evolution.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    TwoRevisionFiles files;
    REQUIRE(writeThreeRevisionFiles(temp, files));
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(temp.filePath(QStringLiteral("sbom-corpus")), &err));
    CorpusFirmwareRecord r1, r2;
    bool inserted = false;
    REQUIRE(idx.addFirmware(files.v1, revisionOptions(QStringLiteral("s1"), QStringLiteral("1"), QStringLiteral("2025-01-01")),
                            &r1, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(idx.addFirmware(files.v2, revisionOptions(QStringLiteral("s2"), QStringLiteral("2"), QStringLiteral("2025-02-01"), r1.sha256),
                            &r2, &inserted, &err, cliCancellationTokenForTest()));
    const SbomEvolutionResult corpusResult = compareCorpusSbomEvolution(idx, r1.sha256, r2.sha256, SbomEvolutionOptions{}, cliCancellationTokenForTest(), &err);
    REQUIRE(corpusResult.ok);
    REQUIRE(corpusResult.oldFirmwareSha == r1.sha256);
    REQUIRE(corpusResult.newFirmwareSha == r2.sha256);
    REQUIRE(corpusResult.changedVersions.join(QStringLiteral("|")).contains(QStringLiteral("openssl 1.1.1k -> 3.0.13")));
    REQUIRE(corpusResult.addedComponents.join(QStringLiteral("|")).contains(QStringLiteral("xz-utils")));
    REQUIRE(corpusResult.removedComponents.join(QStringLiteral("|")).contains(QStringLiteral("coreboot")));
    REQUIRE(corpusResult.changedPackages.join(QStringLiteral("|")).contains(QStringLiteral("openssl 1.1.1k -> 3.0.13")));
    REQUIRE(corpusResult.dependencyChanges.join(QStringLiteral("|")).contains(QStringLiteral("openssl")));
    REQUIRE(validateSbomEvolutionDocument(QJsonDocument(sbomEvolutionToJson(corpusResult)).toJson()));
    REQUIRE_FALSE(compareCorpusSbomEvolution(idx, r1.sha256, QString(64, QLatin1Char('0')), SbomEvolutionOptions{}, cliCancellationTokenForTest(), &err).ok);
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(compareSbomInventories(oldC, newC, oldP, newP, SbomEvolutionOptions{}, cancelled), Cancelled);
}

namespace {

QByteArray makeSourceProvenanceImage()
{
    QVector<CpioEntry> e;
    e.append({QStringLiteral("./etc/config-only.txt"), 0100644, QByteArrayLiteral("ConfigOnly 7.7\n"), 2, 1, 0, 0});
    e.append({QStringLiteral("./etc/provider-refs.txt"), 0100644,
              QByteArrayLiteral("ProviderLib 2.4.1\nCopyright (c) 2024 Synthetic Provider Project\nMIT License\nprovider/src/core.c\n"), 3, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/libprovider.so"), 0100755, readBytes(researchLib()), 4, 1, 0, 0});
    e.append({QStringLiteral("./usr/lib/opkg/status"), 0100644,
              opkgStatus(QStringLiteral("Package: providerpkg\nVersion: 2.4.1\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: conflictpkg\nVersion: 1.0.0\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n"
                                        "Package: probablepkg\nVersion: 0.9\nArchitecture: x86_64\nStatus: install user installed\nDepends: libc\n\n")),
              5, 1, 0, 0});
    return makeCpio(e);
}

QJsonObject referenceEntry(const QString &id, const QString &componentName, const QString &project, const QString &version)
{
    return QJsonObject{{QStringLiteral("id"), id},
                       {QStringLiteral("componentName"), componentName},
                       {QStringLiteral("sourceProject"), project},
                       {QStringLiteral("sourceVersion"), version},
                       {QStringLiteral("provenance"), QStringLiteral("locally authored synthetic test reference")}};
}

SourceReferenceDatabase referenceDb(const QVector<QJsonObject> &entries, QString *error = nullptr)
{
    QJsonArray arr;
    for (const QJsonObject &o : entries)
        arr.append(o);
    const QJsonObject root{{QStringLiteral("schema"), QStringLiteral("firmwarescope.source-references.v1")},
                           {QStringLiteral("sourceLabel"), QStringLiteral("Synthetic test reference metadata")},
                           {QStringLiteral("provenance"), QStringLiteral("fixture-authored metadata, never downloaded")},
                           {QStringLiteral("entries"), arr}};
    return parseSourceReferencesJson(QJsonDocument(root).toJson(QJsonDocument::Compact), error);
}

const SourceEvidenceMatch *findMatch(const SourceProvenanceResult &r, const QString &referenceId, const QString &pathSuffix = {})
{
    for (const SourceEvidenceMatch &m : r.matches) {
        if (m.referenceId == referenceId && (pathSuffix.isEmpty() || m.artifactPath.endsWith(pathSuffix)))
            return &m;
    }
    return nullptr;
}

} // namespace

TEST_CASE("source-to-binary evidence matching distinguishes metadata, hashes, strong evidence, references and conflicts", "[research][provenance]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString imagePath = temp.filePath(QStringLiteral("provider.cpio"));
    REQUIRE(writeFile(imagePath, makeSourceProvenanceImage()));
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(temp.filePath(QStringLiteral("provenance-corpus")), &err));
    CorpusAddOptions opts = revisionOptions(QStringLiteral("provider-image"), QStringLiteral("2.4.1"), QStringLiteral("2025-05-01"));
    opts.manufacturer = QStringLiteral("ProviderTest");
    REQUIRE(idx.addFirmware(imagePath, opts, nullptr, nullptr, &err, cliCancellationTokenForTest()));
    const QString libSha = sha256Of(readBytes(researchLib()));
    const QString imageSha = idx.firmwares().first().sha256;

    SourceMatchOptions matchOpts;

    // 1. Strong component identification from multiple independent static signals.
    QJsonObject strong = referenceEntry(QStringLiteral("strong"), QStringLiteral("ProviderLib"), QStringLiteral("Synthetic Provider"), QStringLiteral("2.4.1"));
    strong.insert(QStringLiteral("licenseMetadata"), QStringLiteral("MIT License"));
    strong.insert(QStringLiteral("copyrightNotices"), QJsonArray{QStringLiteral("Copyright (c) 2024 Synthetic Provider Project")});
    strong.insert(QStringLiteral("versionStrings"), QJsonArray{QStringLiteral("ProviderLib 2.4.1")});
    strong.insert(QStringLiteral("sourcePaths"), QJsonArray{QStringLiteral("provider/src/core.c")});
    strong.insert(QStringLiteral("exportedSymbols"), QJsonArray{QStringLiteral("provider_init"), QStringLiteral("provider_close"), QStringLiteral("provider_encode")});
    SourceReferenceDatabase db = referenceDb({strong}, &err);
    REQUIRE(db.ok);
    REQUIRE(db.entries.size() == 1);
    const SourceProvenanceResult strongResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(strongResult.ok);
    const SourceEvidenceMatch *strongLib = findMatch(strongResult, QStringLiteral("strong"), QStringLiteral("libprovider.so"));
    REQUIRE(strongLib != nullptr);
    REQUIRE(strongLib->associationClass == SourceAssociationClass::StrongComponentIdentification);
    REQUIRE(strongLib->associationKey == QStringLiteral("strong_component_identification"));
    REQUIRE(strongLib->artifactSha == libSha);
    REQUIRE(strongLib->firmwareSha == imageSha);
    REQUIRE(strongLib->componentPresenceEstablished);
    REQUIRE_FALSE(strongLib->exactBinaryMatch);
    REQUIRE_FALSE(strongLib->explicitMetadataMatch);
    REQUIRE(strongLib->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Exported symbol")));
    REQUIRE(strongLib->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Version string")));
    REQUIRE(strongLib->limitation.contains(QStringLiteral("not proof"), Qt::CaseInsensitive));
    const SourceEvidenceMatch *strongText = findMatch(strongResult, QStringLiteral("strong"), QStringLiteral("provider-refs.txt"));
    REQUIRE(strongText != nullptr);
    REQUIRE(strongText->associationClass == SourceAssociationClass::ExternalReferenceOnly);
    REQUIRE_FALSE(strongText->componentPresenceEstablished);

    // 2. Exact reproducible reference binary hash.
    QJsonObject exact = referenceEntry(QStringLiteral("exact"), QStringLiteral("Exact Binary Component"), QStringLiteral("Synthetic Provider"), QStringLiteral("2.4.1"));
    exact.insert(QStringLiteral("binarySha256"), QJsonArray{libSha});
    db = referenceDb({exact}, &err);
    REQUIRE(db.ok);
    const SourceProvenanceResult exactResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(exactResult.ok);
    const SourceEvidenceMatch *exactLib = findMatch(exactResult, QStringLiteral("exact"), QStringLiteral("libprovider.so"));
    REQUIRE(exactLib != nullptr);
    REQUIRE(exactLib->associationClass == SourceAssociationClass::ExactReproducibleBinary);
    REQUIRE(exactLib->exactBinaryMatch);
    REQUIRE(exactLib->artifactSha == libSha);
    REQUIRE(exactLib->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("matches authorized reference binary hash")));
    REQUIRE(exactLib->limitation.contains(QStringLiteral("registered reference build")));

    // 3. Explicit authoritative package metadata identity.
    QJsonObject explicitRef = referenceEntry(QStringLiteral("explicit"), QStringLiteral("providerpkg"), QStringLiteral("Synthetic Provider"), QStringLiteral("2.4.1"));
    explicitRef.insert(QStringLiteral("licenseMetadata"), QStringLiteral("MIT License"));
    db = referenceDb({explicitRef}, &err);
    REQUIRE(db.ok);
    const SourceProvenanceResult explicitResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(explicitResult.ok);
    const SourceEvidenceMatch *explicitMatch = findMatch(explicitResult, QStringLiteral("explicit"), QStringLiteral("usr/lib/opkg/status"));
    REQUIRE(explicitMatch != nullptr);
    REQUIRE(explicitMatch->associationClass == SourceAssociationClass::SourceExplicitlyIdentified);
    REQUIRE(explicitMatch->explicitMetadataMatch);
    REQUIRE(explicitMatch->componentPresenceEstablished);
    REQUIRE(explicitMatch->evidence.join(QStringLiteral(" ")).contains(QStringLiteral("Package metadata name and version exactly match")));
    REQUIRE(explicitMatch->limitation.contains(QStringLiteral("Declared metadata")));

    // 4. Conflicting explicit package version.
    QJsonObject conflict = referenceEntry(QStringLiteral("conflict"), QStringLiteral("conflictpkg"), QStringLiteral("Conflict Project"), QStringLiteral("2.0.0"));
    db = referenceDb({conflict}, &err);
    REQUIRE(db.ok);
    const SourceProvenanceResult conflictResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(conflictResult.ok);
    const SourceEvidenceMatch *conflictMatch = findMatch(conflictResult, QStringLiteral("conflict"), QStringLiteral("usr/lib/opkg/status"));
    REQUIRE(conflictMatch != nullptr);
    REQUIRE(conflictMatch->associationClass == SourceAssociationClass::ConflictingEvidence);
    REQUIRE_FALSE(conflictMatch->contradictions.isEmpty());
    REQUIRE(conflictMatch->contradictions.join(QStringLiteral(" ")).contains(QStringLiteral("conflicting with reference sourceVersion")));
    REQUIRE_FALSE(conflictMatch->explicitMetadataMatch);

    // 5. Probable association from matching package name without a reference version.
    QJsonObject probable = referenceEntry(QStringLiteral("probable"), QStringLiteral("probablepkg"), QStringLiteral("Probable Project"), QString());
    db = referenceDb({probable}, &err);
    REQUIRE(db.ok);
    const SourceProvenanceResult probableResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(probableResult.ok);
    const SourceEvidenceMatch *probableMatch = findMatch(probableResult, QStringLiteral("probable"), QStringLiteral("usr/lib/opkg/status"));
    REQUIRE(probableMatch != nullptr);
    REQUIRE(probableMatch->associationClass == SourceAssociationClass::ProbableSourceAssociation);
    REQUIRE(probableMatch->componentPresenceEstablished);
    REQUIRE(probableMatch->limitation.contains(QStringLiteral("probable source association candidate")));

    // 6. External reference-only string mention in a text/config artifact.
    QJsonObject external = referenceEntry(QStringLiteral("external"), QStringLiteral("ConfigOnly"), QStringLiteral("Config Only Project"), QStringLiteral("7.7"));
    external.insert(QStringLiteral("versionStrings"), QJsonArray{QStringLiteral("ConfigOnly 7.7")});
    db = referenceDb({external}, &err);
    REQUIRE(db.ok);
    const SourceProvenanceResult externalResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(externalResult.ok);
    const SourceEvidenceMatch *externalMatch = findMatch(externalResult, QStringLiteral("external"), QStringLiteral("config-only.txt"));
    REQUIRE(externalMatch != nullptr);
    REQUIRE(externalMatch->associationClass == SourceAssociationClass::ExternalReferenceOnly);
    REQUIRE_FALSE(externalMatch->componentPresenceEstablished);
    REQUIRE(externalMatch->limitation.contains(QStringLiteral("not established")));

    // 7. Insufficient evidence for a registered but absent component.
    QJsonObject missing = referenceEntry(QStringLiteral("missing"), QStringLiteral("MissingComponentXYZ"), QStringLiteral("Missing Project"), QStringLiteral("1.0"));
    db = referenceDb({missing}, &err);
    REQUIRE(db.ok);
    const SourceProvenanceResult missingResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(missingResult.ok);
    const SourceEvidenceMatch *missingMatch = findMatch(missingResult, QStringLiteral("missing"));
    REQUIRE(missingMatch != nullptr);
    REQUIRE(missingMatch->associationClass == SourceAssociationClass::InsufficientEvidence);
    REQUIRE(missingMatch->artifactSha.isEmpty());
    REQUIRE(missingMatch->limitation.contains(QStringLiteral("No indexed artifact")));

    // 8. Cross-reference conflicting identities for the same artifact.
    QJsonObject conflictA = referenceEntry(QStringLiteral("cross-a"), QStringLiteral("ProviderLib"), QStringLiteral("Provider Alpha"), QStringLiteral("1.0"));
    conflictA.insert(QStringLiteral("versionStrings"), QJsonArray{QStringLiteral("ProviderLib 2.4.1")});
    conflictA.insert(QStringLiteral("exportedSymbols"), QJsonArray{QStringLiteral("provider_init"), QStringLiteral("provider_close"), QStringLiteral("provider_encode")});
    QJsonObject conflictB = referenceEntry(QStringLiteral("cross-b"), QStringLiteral("ProviderLib"), QStringLiteral("Provider Beta"), QStringLiteral("9.9"));
    conflictB.insert(QStringLiteral("copyrightNotices"), QJsonArray{QStringLiteral("Copyright (c) 2024 Synthetic Provider Project")});
    conflictB.insert(QStringLiteral("exportedSymbols"), QJsonArray{QStringLiteral("provider_init"), QStringLiteral("provider_close"), QStringLiteral("provider_encode")});
    db = referenceDb({conflictA, conflictB}, &err);
    REQUIRE(db.ok);
    const SourceProvenanceResult crossResult = matchSourceReferences(idx, db, matchOpts, cliCancellationTokenForTest());
    REQUIRE(crossResult.ok);
    const SourceEvidenceMatch *crossA = findMatch(crossResult, QStringLiteral("cross-a"), QStringLiteral("libprovider.so"));
    const SourceEvidenceMatch *crossB = findMatch(crossResult, QStringLiteral("cross-b"), QStringLiteral("libprovider.so"));
    REQUIRE(crossA != nullptr);
    REQUIRE(crossB != nullptr);
    REQUIRE(crossA->associationClass == SourceAssociationClass::ConflictingEvidence);
    REQUIRE(crossB->associationClass == SourceAssociationClass::ConflictingEvidence);
    REQUIRE(crossA->contradictions.join(QStringLiteral(" ")).contains(QStringLiteral("differing project/version")));
    REQUIRE(crossA->contradictions.join(QStringLiteral(" ")).contains(QStringLiteral("also matches other authorized reference")));

    // JSON output and parser validation.
    const QJsonObject json = sourceProvenanceResultToJson(strongResult);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.source-provenance.v1"));
    REQUIRE(json.value(QStringLiteral("matches")).toArray().size() == strongResult.matches.size());
    REQUIRE(json.value(QStringLiteral("classCounts")).toObject().value(QStringLiteral("strong_component_identification")).toInt() >= 1);
    REQUIRE(json.value(QStringLiteral("limitation")).toString().contains(QStringLiteral("never establish")));

    QString parseErr;
    REQUIRE_FALSE(parseSourceReferencesJson(QByteArrayLiteral("{}"), &parseErr).ok);
    REQUIRE_FALSE(parseErr.isEmpty());
    QJsonObject badSha = exact;
    badSha.insert(QStringLiteral("binarySha256"), QJsonArray{QStringLiteral("not-a-sha")});
    REQUIRE_FALSE(referenceDb({badSha}, &parseErr).ok);
    parseErr.clear();
    QJsonObject good = exact;
    good.insert(QStringLiteral("id"), QStringLiteral("file-ref"));
    const QByteArray validBytes = QJsonDocument(QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.source-references.v1")},
                                                            {QStringLiteral("entries"), QJsonArray{good}}})
                                      .toJson();
    const QString refPath = temp.filePath(QStringLiteral("refs.json"));
    REQUIRE(writeFile(refPath, validBytes));
    const SourceReferenceDatabase loaded = loadSourceReferencesFile(refPath, &parseErr);
    REQUIRE(loaded.ok);
    REQUIRE(loaded.entries.size() == 1);
    REQUIRE(loaded.entries.first().sourceProject == QStringLiteral("Synthetic Provider"));
    const QString linkRef = temp.filePath(QStringLiteral("refs-link.json"));
    REQUIRE(::symlink(QFile::encodeName(refPath).constData(), QFile::encodeName(linkRef).constData()) == 0);
    const SourceReferenceDatabase linked = loadSourceReferencesFile(linkRef, &parseErr);
    REQUIRE_FALSE(linked.ok);
    REQUIRE(parseErr.contains(QStringLiteral("Symbolic links")));

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(matchSourceReferences(idx, db, matchOpts, cancelled), Cancelled);
}

namespace {

struct UefiQueryImages {
    QByteArray fw1;
    QByteArray fw2;
    QString sharedGuid = QStringLiteral("AA000000-1111-2222-3333-444444444444");
    QString changedGuid = QStringLiteral("BB000000-1111-2222-3333-444444444444");
    QString removedGuid = QStringLiteral("CC000000-1111-2222-3333-444444444444");
    QString addedGuid = QStringLiteral("DD000000-1111-2222-3333-444444444444");
    QString acpiGuid = QStringLiteral("AC000000-1111-2222-3333-444444444444");
};

UefiQueryImages makeUefiQueryImages()
{
    UefiQueryImages out;
    QByteArray aml(160, '\0');
    const unsigned char bytes[] = {0x14, 0x09, 'M', 'T', 'H', 'D', 0x00};
    std::memcpy(aml.data(), bytes, sizeof(bytes));
    const QByteArray table = makeAcpiTable("DSDT", 2, aml, true, "FSTEST", "DSDT0001");
    const QByteArray nested = makeSection(0x19, makeRsdp(2) + table);
    const QByteArray fileAcpi = makeFfsFile(out.acpiGuid.toLatin1().constData(), 0x02, 0x00, makeLzmaGuidSection(nested));
    auto module = [](const QString &guid, const char *name, const QByteArray &payload) {
        return makeFfsFile(guid.toLatin1().constData(), 0x07, 0x00,
                           makeUiSection(QString::fromLatin1(name)) + makeSection(0x19, payload));
    };
    const QByteArray fileA = module(out.sharedGuid, "Alpha Driver", QByteArrayLiteral("SHARED-UEFI-PAYLOAD-CONTENT-0123456789"));
    const QByteArray fileB1 = module(out.changedGuid, "Beta Driver", QByteArrayLiteral("CHANGED-MODULE-REVISION-ONE"));
    const QByteArray fileB2 = module(out.changedGuid, "Beta Driver", QByteArrayLiteral("CHANGED-MODULE-REVISION-TWO"));
    const QByteArray fileC = module(out.removedGuid, "Removed Driver", QByteArrayLiteral("REMOVED-MODULE-ONLY-REV-ONE"));
    const QByteArray fileD = module(out.addedGuid, "Added Driver", QByteArrayLiteral("ADDED-MODULE-ONLY-REV-TWO"));
    out.fw1 = makeFirmwareVolume({fileA, fileB1, fileC, fileAcpi});
    out.fw2 = makeFirmwareVolume({fileAcpi, fileD, fileB2, fileA});
    return out;
}

} // namespace

TEST_CASE("advanced research queries span UEFI GUIDs, ACPI methods, certificates, content paths and component history", "[research][queries]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const UefiQueryImages images = makeUefiQueryImages();
    const QString fw1Path = temp.filePath(QStringLiteral("uefi1.bin"));
    const QString fw2Path = temp.filePath(QStringLiteral("uefi2.bin"));
    REQUIRE(writeFile(fw1Path, images.fw1));
    REQUIRE(writeFile(fw2Path, images.fw2));
    TwoRevisionFiles rev;
    REQUIRE(writeThreeRevisionFiles(temp, rev));
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(temp.filePath(QStringLiteral("query-corpus")), &err));
    auto uefiOptions = [](const QString &label, const QString &version, const QString &date, const QString &parent = {}) {
        CorpusAddOptions o;
        o.label = label;
        o.manufacturer = QStringLiteral("UEFIVendor");
        o.deviceFamily = QStringLiteral("UEFIFamily");
        o.deviceModel = QStringLiteral("Board1");
        o.versionLabel = version;
        o.releaseDate = date;
        o.parentSha = parent;
        o.deterministicTimestamp = true;
        return o;
    };
    CorpusFirmwareRecord fw1Rec, fw2Rec, rev1Rec, rev2Rec;
    bool inserted = false;
    REQUIRE(idx.addFirmware(fw1Path, uefiOptions(QStringLiteral("uefi-1"), QStringLiteral("1.0"), QStringLiteral("2025-01-01")),
                            &fw1Rec, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(inserted);
    REQUIRE(idx.addFirmware(rev.v1, revisionOptions(QStringLiteral("rev-1"), QStringLiteral("1.0"), QStringLiteral("2025-01-15")),
                            &rev1Rec, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(inserted);
    REQUIRE(idx.addFirmware(fw2Path, uefiOptions(QStringLiteral("uefi-2"), QStringLiteral("1.1"), QStringLiteral("2025-02-01"), fw1Rec.sha256),
                            &fw2Rec, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(inserted);
    REQUIRE(idx.addFirmware(rev.v2, revisionOptions(QStringLiteral("rev-2"), QStringLiteral("2.0"), QStringLiteral("2025-02-15"), rev1Rec.sha256),
                            &rev2Rec, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(inserted);

    // GUID query across UEFI revisions and exact shared artifact query.
    CorpusQuery guidQuery;
    guidQuery.mode = QStringLiteral("artifacts");
    guidQuery.guid = images.sharedGuid;
    guidQuery.limit = 50;
    const CorpusQueryResult guidResult = idx.query(guidQuery, &err, cliCancellationTokenForTest());
    REQUIRE(guidResult.ok);
    REQUIRE(guidResult.total >= 2);
    QSet<QString> guidFirmwares;
    QString sharedFileSha;
    for (const CorpusArtifactRecord &a : guidResult.artifacts) {
        if (a.kind == QStringLiteral("uefi.file")) {
            guidFirmwares.insert(a.firmwareSha);
            if (a.firmwareSha == fw1Rec.sha256)
                sharedFileSha = a.sha256;
        }
    }
    REQUIRE(guidFirmwares.contains(fw1Rec.sha256));
    REQUIRE(guidFirmwares.contains(fw2Rec.sha256));
    REQUIRE(sharedFileSha.size() == 64);
    const QVector<CorpusArtifactRecord> sharedOccurrences = idx.findExactArtifact(sharedFileSha, &err);
    REQUIRE(sharedOccurrences.size() >= 2);
    QSet<QString> sharedFirmwares;
    for (const CorpusArtifactRecord &a : sharedOccurrences)
        sharedFirmwares.insert(a.firmwareSha);
    REQUIRE(sharedFirmwares.contains(fw1Rec.sha256));
    REQUIRE(sharedFirmwares.contains(fw2Rec.sha256));
    // Offsets moved for the unchanged module while content stayed identical.
    uint64_t offset1 = kInvalidOffset;
    uint64_t offset2 = kInvalidOffset;
    for (const CorpusArtifactRecord &a : sharedOccurrences) {
        if (a.firmwareSha == fw1Rec.sha256)
            offset1 = a.sourceOffset;
        if (a.firmwareSha == fw2Rec.sha256)
            offset2 = a.sourceOffset;
    }
    REQUIRE(offset1 != offset2);

    ResearchQueryRequest req;
    req.kind = QStringLiteral("firmware_with_artifact");
    req.value = sharedFileSha;
    req.limit = 20;
    const ResearchQueryResponse fwWith = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(fwWith.ok);
    REQUIRE(fwWith.result.value(QStringLiteral("firmwareCount")).toInt() == 2);
    REQUIRE(fwWith.result.value(QStringLiteral("firmwares")).toArray().size() == 2);
    const QJsonObject fwWithJson = researchQueryResponseToJson(fwWith);
    REQUIRE(fwWithJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.research-query.v1"));
    REQUIRE(fwWithJson.value(QStringLiteral("result")).toObject().value(QStringLiteral("artifactSha256")).toString() == sharedFileSha);

    // Derived ACPI table AML method candidate query across revisions.
    req = ResearchQueryRequest{};
    req.kind = QStringLiteral("acpi_method");
    req.value = QStringLiteral("MTHD");
    const ResearchQueryResponse acpiResp = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(acpiResp.ok);
    const QJsonArray symbols = acpiResp.result.value(QStringLiteral("symbols")).toArray();
    REQUIRE(symbols.size() >= 2);
    REQUIRE(acpiResp.result.value(QStringLiteral("firmwareCount")).toInt() == 2);
    bool sawDerivedOccurrence = false;
    CorpusQuery acpiQuery;
    acpiQuery.mode = QStringLiteral("artifacts");
    acpiQuery.firmwareSha = fw1Rec.sha256;
    acpiQuery.artifactType = QStringLiteral("acpi");
    const CorpusQueryResult acpiArtifacts = idx.query(acpiQuery, &err, cliCancellationTokenForTest());
    for (const CorpusArtifactRecord &a : acpiArtifacts.artifacts) {
        if (a.kind == QStringLiteral("acpi.table")) {
            sawDerivedOccurrence = true;
            REQUIRE(a.derived);
            REQUIRE(a.sourceOffset == kInvalidOffset); // derived stream is not a physical source offset
            REQUIRE(a.metadata.value(QStringLiteral("signature")).toString() == QStringLiteral("DSDT"));
        }
    }
    REQUIRE(sawDerivedOccurrence);

    // Certificate artifact query by indexed content hash.
    CorpusQuery certQuery;
    certQuery.mode = QStringLiteral("artifacts");
    certQuery.firmwareSha = rev1Rec.sha256;
    certQuery.artifactType = QStringLiteral("certificate");
    const CorpusQueryResult certArtifacts = idx.query(certQuery, &err, cliCancellationTokenForTest());
    REQUIRE(certArtifacts.ok);
    REQUIRE(certArtifacts.artifacts.size() == 1);
    const QString certSha = certArtifacts.artifacts.first().sha256;
    req = ResearchQueryRequest{};
    req.kind = QStringLiteral("certificate");
    req.value = certSha;
    const ResearchQueryResponse certResp = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(certResp.ok);
    REQUIRE(certResp.result.value(QStringLiteral("total")).toInt() >= 1);

    // Same content observed at different paths in a single firmware.
    CorpusQuery dupQuery;
    dupQuery.mode = QStringLiteral("artifacts");
    dupQuery.firmwareSha = rev2Rec.sha256;
    dupQuery.path = QStringLiteral("duplicate-a.bin");
    const CorpusQueryResult dupMatches = idx.query(dupQuery, &err, cliCancellationTokenForTest());
    REQUIRE(dupMatches.artifacts.size() == 1);
    req = ResearchQueryRequest{};
    req.kind = QStringLiteral("same_content_paths");
    req.value = dupMatches.artifacts.first().sha256;
    const ResearchQueryResponse sameResp = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(sameResp.ok);
    REQUIRE(sameResp.result.value(QStringLiteral("distinctPathCount")).toInt() >= 2);
    REQUIRE(sameResp.result.value(QStringLiteral("sameContentAtDifferentPaths")).toBool());

    // Component versions, unresolved components and first appearance.
    req = ResearchQueryRequest{};
    req.kind = QStringLiteral("component_versions");
    req.value = QStringLiteral("openssl");
    const ResearchQueryResponse versionsResp = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(versionsResp.ok);
    const QJsonArray versionRecords = versionsResp.result.value(QStringLiteral("componentVersions")).toArray();
    REQUIRE_FALSE(versionRecords.isEmpty());
    const QJsonArray observedVersions = versionRecords.first().toObject().value(QStringLiteral("versions")).toArray();
    QStringList versionList;
    for (const QJsonValue &v : observedVersions)
        versionList.append(v.toString());
    REQUIRE(versionList.contains(QStringLiteral("1.1.1k")));
    REQUIRE(versionList.contains(QStringLiteral("3.0.13")));

    req = ResearchQueryRequest{};
    req.kind = QStringLiteral("first_appearance");
    req.value = QStringLiteral("openssl");
    const ResearchQueryResponse firstResp = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(firstResp.ok);
    REQUIRE(firstResp.result.value(QStringLiteral("timelineBasis")).toString() == QStringLiteral("documented_release_date"));
    const QJsonArray firstComponents = firstResp.result.value(QStringLiteral("components")).toArray();
    REQUIRE_FALSE(firstComponents.isEmpty());
    REQUIRE(firstComponents.first().toObject().value(QStringLiteral("firstSeenFirmware")).toString() == rev1Rec.sha256);
    REQUIRE(firstComponents.first().toObject().value(QStringLiteral("state")).toString() == QStringLiteral("rebuilt_component"));

    req = ResearchQueryRequest{};
    req.kind = QStringLiteral("unresolved_components");
    const ResearchQueryResponse unresolvedResp = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(unresolvedResp.ok);
    REQUIRE(unresolvedResp.result.value(QStringLiteral("total")).toInt() >= 1);

    req = ResearchQueryRequest{};
    req.kind = QStringLiteral("library_component");
    req.value = QStringLiteral("libcrypto");
    const ResearchQueryResponse libraryResp = executeResearchQuery(idx, req, cliCancellationTokenForTest());
    REQUIRE(libraryResp.ok);
    REQUIRE(libraryResp.result.value(QStringLiteral("total")).toInt() >= 1);

    // Bounded pagination and filter combinations.
    CorpusQuery pageQuery;
    pageQuery.mode = QStringLiteral("artifacts");
    pageQuery.firmwareSha = rev1Rec.sha256;
    pageQuery.limit = 2;
    pageQuery.offset = 0;
    const CorpusQueryResult page1 = idx.query(pageQuery, &err, cliCancellationTokenForTest());
    REQUIRE(page1.ok);
    REQUIRE(page1.artifacts.size() == 2);
    REQUIRE(page1.total > 2);
    REQUIRE(page1.hasMore);
    pageQuery.offset = 2;
    const CorpusQueryResult page2 = idx.query(pageQuery, &err, cliCancellationTokenForTest());
    REQUIRE(page2.artifacts.size() == 2);
    REQUIRE(page2.artifacts.first().occurrenceId != page1.artifacts.first().occurrenceId);
    CorpusQuery firmwareQuery;
    firmwareQuery.mode = QStringLiteral("firmwares");
    firmwareQuery.manufacturer = QStringLiteral("UEFIVendor");
    firmwareQuery.text = QStringLiteral("Board1");
    const CorpusQueryResult fwPage = idx.query(firmwareQuery, &err, cliCancellationTokenForTest());
    REQUIRE(fwPage.ok);
    REQUIRE(fwPage.firmwares.size() == 2);
    CorpusQuery badMode;
    badMode.mode = QStringLiteral("unsupported");
    REQUIRE_FALSE(idx.query(badMode, &err, cliCancellationTokenForTest()).ok);
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(idx.query(pageQuery, &err, cancelled), Cancelled);
    REQUIRE_THROWS_AS(executeResearchQuery(idx, req, cancelled), Cancelled);
}

TEST_CASE("corpus knowledge graph exposes typed provenance-labelled nodes, bounded neighborhoods and deterministic ids", "[research][graph]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const UefiQueryImages images = makeUefiQueryImages();
    const QString fw1Path = temp.filePath(QStringLiteral("g-uefi1.bin"));
    const QString fw2Path = temp.filePath(QStringLiteral("g-uefi2.bin"));
    REQUIRE(writeFile(fw1Path, images.fw1));
    REQUIRE(writeFile(fw2Path, images.fw2));
    TwoRevisionFiles rev;
    REQUIRE(writeThreeRevisionFiles(temp, rev));
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(temp.filePath(QStringLiteral("graph-corpus")), &err));
    CorpusFirmwareRecord u1, r1, u2, r2;
    CorpusAddOptions uOpts;
    uOpts.label = QStringLiteral("uefi-1");
    uOpts.manufacturer = QStringLiteral("UEFIVendor");
    uOpts.deviceFamily = QStringLiteral("UEFIFamily");
    uOpts.deviceModel = QStringLiteral("Board1");
    uOpts.versionLabel = QStringLiteral("1.0");
    uOpts.releaseDate = QStringLiteral("2025-01-01");
    uOpts.deterministicTimestamp = true;
    bool inserted = false;
    REQUIRE(idx.addFirmware(fw1Path, uOpts, &u1, &inserted, &err, cliCancellationTokenForTest()));
    REQUIRE(idx.addFirmware(rev.v1, revisionOptions(QStringLiteral("rev-1"), QStringLiteral("1.0"), QStringLiteral("2025-01-15")), &r1, &inserted, &err, cliCancellationTokenForTest()));
    CorpusAddOptions u2Opts = uOpts;
    u2Opts.label = QStringLiteral("uefi-2");
    u2Opts.versionLabel = QStringLiteral("1.1");
    u2Opts.releaseDate = QStringLiteral("2025-02-01");
    u2Opts.parentSha = u1.sha256;
    REQUIRE(idx.addFirmware(fw2Path, u2Opts, &u2, &inserted, &err, cliCancellationTokenForTest()));
    CorpusAddOptions r2Opts = revisionOptions(QStringLiteral("rev-2"), QStringLiteral("2.0"), QStringLiteral("2025-02-15"), r1.sha256);
    REQUIRE(idx.addFirmware(rev.v2, r2Opts, &r2, &inserted, &err, cliCancellationTokenForTest()));

    // Source provenance evidence on the same corpus (exact binary hash matches libz/libcrypto fixture content).
    QJsonObject entry = referenceEntry(QStringLiteral("libref"), QStringLiteral("ProviderLib"), QStringLiteral("Synthetic Provider"), QStringLiteral("2.4.1"));
    entry.insert(QStringLiteral("binarySha256"), QJsonArray{sha256Of(readBytes(researchLib()))});
    const SourceReferenceDatabase refDb = referenceDb({entry}, &err);
    REQUIRE(refDb.ok);
    const SourceProvenanceResult provenance = matchSourceReferences(idx, refDb, SourceMatchOptions{}, cliCancellationTokenForTest());
    REQUIRE(provenance.ok);
    REQUIRE(provenance.matchesProduced >= 1);
    const ComponentLineageResult lineage = analyzeComponentLineage(idx, LineageOptions{}, cliCancellationTokenForTest());
    REQUIRE(lineage.ok);

    // Dossier finding/evidence linked to an indexed UEFI artifact.
    QVector<CorpusArtifactRecord> uefiFiles = idx.artifactsForFirmware(u1.sha256, 5000);
    QString uefiArtifactSha;
    for (const CorpusArtifactRecord &a : uefiFiles) {
        if (a.kind == QStringLiteral("uefi.file")) {
            uefiArtifactSha = a.sha256;
            break;
        }
    }
    REQUIRE(uefiArtifactSha.size() == 64);
    QVector<DossierEvidenceRef> evidence;
    DossierEvidenceRef ev;
    ev.id = QStringLiteral("ev-uefi");
    ev.kind = QStringLiteral("artifact");
    ev.description = QStringLiteral("UEFI module artifact indexed by content hash");
    ev.firmwareSha = u2.sha256;
    ev.artifactSha = uefiArtifactSha;
    ev.classification = QStringLiteral("confirmed_observation");
    evidence.append(ev);
    QVector<DossierFinding> findings;
    DossierFinding finding;
    finding.id = QStringLiteral("f1");
    finding.title = QStringLiteral("Shared module content preserved");
    finding.statement = QStringLiteral("Module content hash occurs in both revisions after layout movement.");
    finding.classification = QStringLiteral("probable");
    finding.evidenceRefs = {QStringLiteral("ev-uefi")};
    finding.contradictions = {QStringLiteral("None observed; layout differs.")};
    findings.append(finding);

    ResearchGraphInputs inputs;
    inputs.corpus = &idx;
    inputs.sourceProvenance = &provenance;
    inputs.lineage = &lineage;
    inputs.findings = &findings;
    inputs.evidence = &evidence;
    ResearchGraphOptions options;
    options.maxNodes = 1500;
    options.maxEdges = 4000;
    options.maxFunctionsPerExecutable = 4;
    const ResearchGraphResult graph = buildResearchKnowledgeGraph(inputs, options, cliCancellationTokenForTest());
    REQUIRE(graph.ok);
    REQUIRE(graph.nodeCount > 20);
    REQUIRE(graph.edgeCount > 20);
    REQUIRE(graph.totalKnownFirmwares == 4);
    REQUIRE(graph.authoritativeEdges >= 1);
    REQUIRE(graph.observedMetadataEdges >= 1);
    REQUIRE(graph.toolOutputEdges >= 1);
    REQUIRE(graph.heuristicEdges >= 1);
    REQUIRE(graph.userDefinedEdges >= 2); // derived_from + replaced_by for each explicit parent
    REQUIRE_FALSE(graph.limitation.isEmpty());

    QSet<QString> nodeTypes;
    for (const ResearchGraphNode &n : graph.nodes)
        nodeTypes.insert(n.type);
    REQUIRE(nodeTypes.contains(QStringLiteral("firmware")));
    REQUIRE(nodeTypes.contains(QStringLiteral("firmware_revision")));
    REQUIRE(nodeTypes.contains(QStringLiteral("device_model")));
    REQUIRE(nodeTypes.contains(QStringLiteral("container")));
    REQUIRE(nodeTypes.contains(QStringLiteral("filesystem")));
    REQUIRE(nodeTypes.contains(QStringLiteral("executable")));
    REQUIRE(nodeTypes.contains(QStringLiteral("function")));
    REQUIRE(nodeTypes.contains(QStringLiteral("component")));
    REQUIRE(nodeTypes.contains(QStringLiteral("source_reference")));
    REQUIRE(nodeTypes.contains(QStringLiteral("certificate")));
    REQUIRE(nodeTypes.contains(QStringLiteral("acpi_object")));
    REQUIRE(nodeTypes.contains(QStringLiteral("finding")));
    REQUIRE(nodeTypes.contains(QStringLiteral("analysis_artifact")));
    QSet<QString> edgeTypes;
    for (const ResearchGraphEdge &e : graph.edges) {
        edgeTypes.insert(e.type);
        REQUIRE_FALSE(e.provenance.isEmpty());
        REQUIRE_FALSE(e.evidenceClass.isEmpty());
        REQUIRE_FALSE(e.source == e.target);
        if (e.authoritative)
            REQUIRE(e.evidenceClass == QStringLiteral("authoritative_structural"));
        if (e.userDefined)
            REQUIRE(e.evidenceClass == QStringLiteral("user_defined"));
    }
    REQUIRE(edgeTypes.contains(QStringLiteral("contains")));
    REQUIRE(edgeTypes.contains(QStringLiteral("derived_from")));
    REQUIRE(edgeTypes.contains(QStringLiteral("replaced_by")));
    REQUIRE(edgeTypes.contains(QStringLiteral("associated_with_device_model")));
    REQUIRE(edgeTypes.contains(QStringLiteral("represents_revision")));
    REQUIRE(edgeTypes.contains(QStringLiteral("observed_in")));
    REQUIRE(edgeTypes.contains(QStringLiteral("depends_on")));
    REQUIRE(edgeTypes.contains(QStringLiteral("associated_with_source_metadata")));
    REQUIRE(edgeTypes.contains(QStringLiteral("supported_by_evidence")));
    REQUIRE((edgeTypes.contains(QStringLiteral("exports")) || edgeTypes.contains(QStringLiteral("imports"))));
    REQUIRE(edgeTypes.contains(QStringLiteral("has_analysis_artifact")));

    // Focused neighborhood extraction around one firmware.
    ResearchGraphOptions focused = options;
    focused.focusNodeId = QStringLiteral("firmware:") + u1.sha256;
    focused.focusDepth = 1;
    focused.maxNeighborhoodNodes = 100;
    const ResearchGraphResult neighborhood = buildResearchKnowledgeGraph(inputs, focused, cliCancellationTokenForTest());
    REQUIRE(neighborhood.ok);
    REQUIRE(neighborhood.focusNodeId == focused.focusNodeId);
    REQUIRE(neighborhood.nodeCount >= 3);
    REQUIRE(neighborhood.nodeCount < graph.nodeCount);
    bool sawFocus = false;
    for (const ResearchGraphNode &n : neighborhood.nodes) {
        if (n.id == focused.focusNodeId)
            sawFocus = true;
    }
    REQUIRE(sawFocus);

    // Query filters and authoritative-only traversal.
    ResearchGraphQuery query;
    query.nodeType = QStringLiteral("component");
    query.text = QStringLiteral("openssl");
    query.maxNodes = 30;
    const ResearchGraphResult componentView = queryResearchKnowledgeGraph(graph, query, cliCancellationTokenForTest());
    REQUIRE(componentView.ok);
    REQUIRE_FALSE(componentView.nodes.isEmpty());
    for (const ResearchGraphNode &n : componentView.nodes) {
        REQUIRE(n.type == QStringLiteral("component"));
        REQUIRE((n.id.contains(QStringLiteral("openssl"), Qt::CaseInsensitive) || n.label.contains(QStringLiteral("openssl"), Qt::CaseInsensitive)));
    }
    ResearchGraphQuery findingQuery;
    findingQuery.startNodeId = QStringLiteral("finding:f1");
    findingQuery.depth = 1;
    findingQuery.maxNodes = 50;
    const ResearchGraphResult findingView = queryResearchKnowledgeGraph(graph, findingQuery, cliCancellationTokenForTest());
    REQUIRE(findingView.ok);
    bool sawFindingNode = false;
    bool sawEvidenceEdge = false;
    for (const ResearchGraphNode &n : findingView.nodes)
        if (n.id == QStringLiteral("finding:f1"))
            sawFindingNode = true;
    for (const ResearchGraphEdge &e : findingView.edges)
        if (e.type == QStringLiteral("supported_by_evidence"))
            sawEvidenceEdge = true;
    REQUIRE(sawFindingNode);
    REQUIRE(sawEvidenceEdge);
    ResearchGraphQuery authQuery = findingQuery;
    authQuery.onlyAuthoritative = true;
    const ResearchGraphResult authView = queryResearchKnowledgeGraph(graph, authQuery, cliCancellationTokenForTest());
    REQUIRE(authView.ok);
    for (const ResearchGraphEdge &e : authView.edges)
        REQUIRE(e.authoritative);
    REQUIRE_FALSE(authView.edges.size() == findingView.edges.size());
    ResearchGraphQuery unknownStart;
    unknownStart.startNodeId = QStringLiteral("does-not-exist");
    const ResearchGraphResult unknownView = queryResearchKnowledgeGraph(graph, unknownStart, cliCancellationTokenForTest());
    REQUIRE(unknownView.ok);
    REQUIRE(unknownView.nodes.isEmpty());
    REQUIRE_FALSE((unknownView.ok && !unknownView.nodes.isEmpty()));

    // Graph bounds and determinism.
    ResearchGraphOptions tiny;
    tiny.maxNodes = 20;
    tiny.maxEdges = 30;
    const ResearchGraphResult bounded = buildResearchKnowledgeGraph(inputs, tiny, cliCancellationTokenForTest());
    REQUIRE(bounded.ok);
    REQUIRE(bounded.nodeCount <= 20);
    REQUIRE(bounded.edgeCount <= 30);
    REQUIRE(bounded.truncated);
    REQUIRE_FALSE(bounded.warnings.isEmpty());
    const ResearchGraphResult graphAgain = buildResearchKnowledgeGraph(inputs, options, cliCancellationTokenForTest());
    REQUIRE(graphAgain.ok);
    const QByteArray json1 = QJsonDocument(researchKnowledgeGraphToJson(graph)).toJson(QJsonDocument::Compact);
    const QByteArray json2 = QJsonDocument(researchKnowledgeGraphToJson(graphAgain)).toJson(QJsonDocument::Compact);
    REQUIRE(json1 == json2);
    const QJsonObject graphJson = researchKnowledgeGraphToJson(graph);
    REQUIRE(graphJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.research-graph.v1"));
    REQUIRE(graphJson.value(QStringLiteral("nodes")).toArray().size() == graph.nodes.size());
    REQUIRE(graphJson.value(QStringLiteral("edges")).toArray().size() == graph.edges.size());
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(buildResearchKnowledgeGraph(inputs, options, cancelled), Cancelled);
}

TEST_CASE("reproducible research dossiers extend investigation bundles, validate untrusted input and stay metadata-only", "[research][dossier]")
{
    const QByteArray image = makeRevisionTwoImage();
    const QString imageSha = sha256Of(image);
    const QString artifactSha = sha256Of(readBytes(researchLib()));
    ResearchDossierInput input;
    input.title = QStringLiteral("Synthetic revision research dossier");
    input.scope = QStringLiteral("Compare synthetic firmware revisions and record provenance evidence.");
    input.createdAt = QStringLiteral("2026-01-02T03:04:05Z");
    input.corpusFingerprint = QStringLiteral("synthetic-corpus-fingerprint");
    input.toolVersions = {QStringLiteral("ghidra test-profile 1.0")};
    DossierFirmwareRef fw;
    fw.sha256 = imageSha;
    fw.label = QStringLiteral("rev-2");
    fw.manufacturer = QStringLiteral("SyntheticVendor");
    fw.deviceFamily = QStringLiteral("ResearchFamily");
    fw.deviceModel = QStringLiteral("ModelR1");
    fw.versionLabel = QStringLiteral("2.0");
    fw.architecture = QStringLiteral("x86-64");
    fw.formatKey = QStringLiteral("archive.cpio-newc");
    fw.provenance = QStringLiteral("synthetic test fixture");
    fw.size = image.size();
    fw.parserVersion = QStringLiteral("0.8.0");
    fw.limitations = {QStringLiteral("static analysis only")};
    input.firmwares.append(fw);
    DossierEvidenceRef ev1;
    ev1.id = QStringLiteral("ev-fw");
    ev1.kind = QStringLiteral("firmware_image");
    ev1.description = QStringLiteral("Indexed firmware metadata only");
    ev1.firmwareSha = imageSha;
    ev1.classification = QStringLiteral("confirmed_observation");
    input.evidence.append(ev1);
    DossierEvidenceRef ev2;
    ev2.id = QStringLiteral("ev-artifact");
    ev2.kind = QStringLiteral("artifact");
    ev2.description = QStringLiteral("Indexed executable artifact hash");
    ev2.firmwareSha = imageSha;
    ev2.artifactSha = artifactSha;
    ev2.artifactPath = QStringLiteral("usr/lib/libz.so");
    ev2.classification = QStringLiteral("confirmed_observation");
    input.evidence.append(ev2);
    input.evidence.append(ev1); // duplicate id renamed
    DossierFinding good;
    good.id = QStringLiteral("finding-1");
    good.title = QStringLiteral("Library content preserved");
    good.statement = QStringLiteral("The library content hash is identical across revisions.");
    good.classification = QStringLiteral("confirmed");
    good.evidenceRefs = {QStringLiteral("ev-fw"), QStringLiteral("ev-artifact")};
    good.contradictions = {QStringLiteral("None observed within indexed bounds.")};
    good.limitations = {QStringLiteral("Absence/presence conclusions are bounded by parsing coverage.")};
    good.details = QJsonObject{{QStringLiteral("basis"), QStringLiteral("sha256 equality")}};
    input.findings.append(good);
    DossierFinding withUnknownRef;
    withUnknownRef.id = QStringLiteral("finding-2");
    withUnknownRef.title = QStringLiteral("Referenced evidence missing");
    withUnknownRef.statement = QStringLiteral("Uses an evidence id not supplied directly.");
    withUnknownRef.classification = QStringLiteral("probable");
    withUnknownRef.evidenceRefs = {QStringLiteral("ev-missing")};
    input.findings.append(withUnknownRef);
    DossierFinding badClass;
    badClass.id = QStringLiteral("finding-3");
    badClass.title = QStringLiteral("Invalid classification normalized");
    badClass.statement = QStringLiteral("Unsupported classification falls back to unresolved.");
    badClass.classification = QStringLiteral("certain");
    input.findings.append(badClass);
    DossierComparison cmp;
    cmp.id = QStringLiteral("cmp-1");
    cmp.kind = QStringLiteral("executable_similarity");
    cmp.title = QStringLiteral("Similarity summary");
    cmp.payload = QJsonObject{{QStringLiteral("summary"), QStringLiteral("exact normalized match")}, {QStringLiteral("resultCount"), 1}};
    cmp.limitation = QStringLiteral("static evidence only");
    input.comparisons.append(cmp);
    DossierComparison huge;
    huge.id = QStringLiteral("cmp-huge");
    huge.kind = QStringLiteral("oversized_payload");
    huge.title = QStringLiteral("Oversized payload bounded");
    huge.payload = QJsonObject{{QStringLiteral("summary"), QStringLiteral("bounded summary retained")},
                               {QStringLiteral("blob"), QString(2200 * 1024, QLatin1Char('x'))}};
    input.comparisons.append(huge);
    input.notes.append(DossierNote{QStringLiteral("note-1"), QStringLiteral("Verify library hash preservation with next revision."), {}, QStringLiteral("analyst")});
    input.knownLimitations = {QStringLiteral("Synthetic fixture is not a real firmware image.")};
    input.unresolvedQuestions = {QStringLiteral("Is the same library compiled from an upstream source revision?")};

    const ResearchDossier dossier = buildResearchDossier(input, cliCancellationTokenForTest());
    REQUIRE(dossier.ok);
    REQUIRE(dossier.schema == QStringLiteral("firmwarescope.research-dossier.v1"));
    REQUIRE(dossier.firmwares.size() == 1);
    REQUIRE(dossier.evidence.size() == 4); // duplicate evidence id renamed plus unknown-reference placeholder added
    REQUIRE(dossier.warnings.size() >= 4);
    REQUIRE_FALSE(dossier.toolVersions.isEmpty());
    REQUIRE(dossier.toolVersions.join(QStringLiteral("|")).contains(QStringLiteral("FirmwareScope ") + QString::fromLatin1(kAppVersion)));
    REQUIRE(dossier.contradictions.join(QStringLiteral("|")).contains(QStringLiteral("None observed")));
    bool sawSyntheticEvidence = false;
    for (const DossierEvidenceRef &e : dossier.evidence) {
        if (e.kind == QStringLiteral("unresolved_reference"))
            sawSyntheticEvidence = true;
    }
    REQUIRE(sawSyntheticEvidence);
    for (const DossierFinding &f : dossier.findings) {
        if (f.id == QStringLiteral("finding-3"))
            REQUIRE(f.classification == QStringLiteral("unresolved"));
    }
    for (const DossierComparison &c : dossier.comparisons) {
        if (c.id == QStringLiteral("cmp-huge"))
            REQUIRE(c.payload.value(QStringLiteral("truncated")).toBool());
    }
    REQUIRE(dossier.knownLimitations.join(QStringLiteral(" ")).contains(QStringLiteral("firmware bytes")));

    const QByteArray bytes = serializeResearchDossier(dossier);
    REQUIRE_FALSE(bytes.isEmpty());
    const QJsonObject envelope = QJsonDocument::fromJson(bytes).object();
    REQUIRE(envelope.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.investigation-bundle.v1"));
    REQUIRE(envelope.value(QStringLiteral("bundleKind")).toString() == QStringLiteral("research-dossier"));
    REQUIRE(envelope.value(QStringLiteral("researchDossier")).isObject());
    const QJsonObject dossierJson = envelope.value(QStringLiteral("researchDossier")).toObject();
    REQUIRE(dossierJson.value(QStringLiteral("privacy")).toObject().value(QStringLiteral("containsFirmwareBytes")).toBool(true) == false);
    REQUIRE(dossierJson.value(QStringLiteral("privacy")).toObject().value(QStringLiteral("containsExtractedExecutables")).toBool(true) == false);
    // Envelope contains metadata/hashes only, not embedded binary payload markers.
    REQUIRE_FALSE(bytes.contains("ELF"));
    REQUIRE_FALSE(bytes.contains("070701"));

    QString err;
    const DossierInspection inspection = inspectResearchDossier(bytes, &err);
    REQUIRE(inspection.ok);
    REQUIRE(err.isEmpty());
    REQUIRE(inspection.bundleSchema == QStringLiteral("firmwarescope.investigation-bundle.v1"));
    REQUIRE(inspection.dossierSchema == QStringLiteral("firmwarescope.research-dossier.v1"));
    REQUIRE(inspection.firmwareCount == 1);
    REQUIRE(inspection.evidenceCount == 4);
    REQUIRE(inspection.findingCount == 3);
    REQUIRE(inspection.comparisonCount == 2);
    REQUIRE(inspection.noteCount == 1);
    REQUIRE(inspection.contradictionCount >= 1);
    REQUIRE(inspection.limitationCount >= 1);
    REQUIRE(inspection.unresolvedQuestionCount == 1);
    REQUIRE(inspection.classifications.contains(QStringLiteral("confirmed")));
    REQUIRE(inspection.classifications.contains(QStringLiteral("probable")));
    REQUIRE(inspection.classifications.contains(QStringLiteral("unresolved")));
    REQUIRE(inspection.safetyNote.contains(QStringLiteral("untrusted")));
    const QJsonObject inspectionJson = dossierInspectionToJson(inspection);
    REQUIRE(inspectionJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.research-dossier-inspection.v1"));
    REQUIRE(inspectionJson.value(QStringLiteral("ok")).toBool());

    const QString markdown = QString::fromUtf8(renderResearchDossierMarkdown(dossier));
    REQUIRE(markdown.contains("# Synthetic revision research dossier"));
    REQUIRE(markdown.contains("## Scope"));
    REQUIRE(markdown.contains("## Methodology"));
    REQUIRE(markdown.contains("## Firmware scope"));
    REQUIRE(markdown.contains("## Findings"));
    REQUIRE(markdown.contains("## Research comparisons"));
    REQUIRE(markdown.contains("## Supporting evidence index"));
    REQUIRE(markdown.contains("## Notes"));
    REQUIRE(markdown.contains("## Known limitations"));
    REQUIRE(markdown.contains("## Unresolved questions"));
    REQUIRE(markdown.contains("Library content preserved"));
    REQUIRE(markdown.contains("Verify library hash"));
    REQUIRE(markdown.contains(imageSha));

    // No-notes privacy mode.
    ResearchDossierInput noNotesInput = input;
    noNotesInput.containsUserNotes = false;
    const ResearchDossier noNotes = buildResearchDossier(noNotesInput, cliCancellationTokenForTest());
    REQUIRE(noNotes.ok);
    REQUIRE(noNotes.containsUserNotes == false);
    for (const DossierNote &n : noNotes.notes)
        REQUIRE(n.text.contains(QStringLiteral("excluded")));

    // Safe no-clobber writing.
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString outPath = temp.filePath(QStringLiteral("dossier.json"));
    REQUIRE(writeResearchDossierFile(outPath, bytes, false, &err));
    REQUIRE(readBytes(outPath) == bytes);
    REQUIRE_FALSE(writeResearchDossierFile(outPath, bytes, false, &err));
    REQUIRE((err.contains(QStringLiteral("already exists")) || err.contains(QStringLiteral("refusing"), Qt::CaseInsensitive)));
    REQUIRE(writeResearchDossierFile(outPath, bytes + QByteArrayLiteral("\n"), true, &err));
    const DossierInspection readInspection = readResearchDossierFile(outPath);
    REQUIRE(readInspection.ok);
    const QString linkPath = temp.filePath(QStringLiteral("dossier-link.json"));
    REQUIRE(::symlink(QFile::encodeName(outPath).constData(), QFile::encodeName(linkPath).constData()) == 0);
    const DossierInspection linked = readResearchDossierFile(linkPath);
    REQUIRE_FALSE(linked.ok);
    REQUIRE(linked.error.contains(QStringLiteral("symbolic link")));
    REQUIRE_FALSE(inspectResearchDossier(QByteArrayLiteral("not-json"), &err).ok);
    REQUIRE_FALSE(inspectResearchDossier(QByteArray(33 * 1024 * 1024, 'x'), &err).ok);

    // Tamper tests: invalid schema, embedded firmware bytes, bad references and missing methodology.
    auto tamperedBytes = [&](const std::function<void(QJsonObject &, QJsonObject &)> &mutate) {
        QJsonObject root = envelope;
        QJsonObject d = dossierJson;
        mutate(root, d);
        root.insert(QStringLiteral("researchDossier"), d);
        return QJsonDocument(root).toJson(QJsonDocument::Indented);
    };
    REQUIRE_FALSE(inspectResearchDossier(tamperedBytes([](QJsonObject &, QJsonObject &d) {
                                             d.insert(QStringLiteral("schema"), QStringLiteral("wrong.schema"));
                                         }),
                                         &err)
                      .ok);
    REQUIRE_FALSE(inspectResearchDossier(tamperedBytes([](QJsonObject &, QJsonObject &d) {
                                             d.insert(QStringLiteral("privacy"), QJsonObject{{QStringLiteral("containsFirmwareBytes"), true}});
                                         }),
                                         &err)
                      .ok);
    REQUIRE(err.contains(QStringLiteral("firmware bytes")));
    REQUIRE_FALSE(inspectResearchDossier(tamperedBytes([](QJsonObject &, QJsonObject &d) {
                                             QJsonArray findings = d.value(QStringLiteral("findings")).toArray();
                                             QJsonObject f = findings.first().toObject();
                                             f.insert(QStringLiteral("evidenceRefs"), QJsonArray{QStringLiteral("no-such-evidence")});
                                             findings.replace(0, f);
                                             d.insert(QStringLiteral("findings"), findings);
                                         }),
                                         &err)
                      .ok);
    REQUIRE(err.contains(QStringLiteral("unknown evidence")));
    REQUIRE_FALSE(inspectResearchDossier(tamperedBytes([](QJsonObject &, QJsonObject &d) {
                                             d.remove(QStringLiteral("methodology"));
                                         }),
                                         &err)
                      .ok);
    REQUIRE_FALSE(inspectResearchDossier(tamperedBytes([](QJsonObject &, QJsonObject &d) {
                                             QJsonObject f = d.value(QStringLiteral("findings")).toArray().first().toObject();
                                             f.insert(QStringLiteral("classification"), QStringLiteral("certain"));
                                             QJsonArray arr;
                                             arr.append(f);
                                             d.insert(QStringLiteral("findings"), arr);
                                         }),
                                         &err)
                      .ok);
    REQUIRE(err.contains(QStringLiteral("unsupported classification")));
    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(buildResearchDossier(input, cancelled), Cancelled);
}
