#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "binary/Binary.h"
#include "core/Cancellation.h"
#include "core/FormatDetection.h"
#include "core/Guid.h"
#include "core/Hash.h"
#include "core/ProcessRunner.h"
#include "extraction/Extraction.h"
#include "guid/GuidDatabase.h"
#include "reporting/Reporting.h"
#include "firmware/Decompress.h"

#include "Fixtures.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QThread>

#include <chrono>
#include <cstring>
#include <thread>

#include <sys/stat.h>
#include <unistd.h>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

std::shared_ptr<VectorByteSource> src(const QByteArray &b)
{
    return std::make_shared<VectorByteSource>(b);
}

class SlowByteSource final : public ByteSource {
public:
    SlowByteSource(QByteArray data, std::chrono::milliseconds delay)
        : data_(std::move(data)), delay_(delay) {}
    [[nodiscard]] uint64_t size() const noexcept override { return static_cast<uint64_t>(data_.size()); }
    [[nodiscard]] std::string name() const override { return "slow-source"; }
    [[nodiscard]] Bytes read(uint64_t offset, uint64_t length) const override
    {
        if (!inRange(offset, length))
            throw BinaryError("SlowByteSource out-of-range read");
        std::this_thread::sleep_for(delay_);
        return Bytes(reinterpret_cast<const uint8_t *>(data_.constData() + offset), static_cast<size_t>(length));
    }

private:
    QByteArray data_;
    std::chrono::milliseconds delay_;
};

} // namespace

TEST_CASE("SHA-256 validation accepts only 64 lowercase hexadecimal characters", "[core]")
{
    const QString digest = QString(32, QLatin1Char('0')) + QString(32, QLatin1Char('f'));
    REQUIRE(isSha256Hex(digest));
    REQUIRE_FALSE(isSha256Hex(QString()));
    REQUIRE_FALSE(isSha256Hex(digest.left(63)));
    REQUIRE_FALSE(isSha256Hex(digest + QLatin1Char('\n')));
    REQUIRE_FALSE(isSha256Hex(digest.toUpper()));
    REQUIRE_FALSE(isSha256Hex(digest.left(63) + QLatin1Char('g')));
}

TEST_CASE("checked arithmetic and endian readers", "[core][binary]")
{
    uint64_t out = 0;
    REQUIRE(checkedAdd(1, 2, out));
    REQUIRE(out == 3);
    REQUIRE_FALSE(checkedAdd(UINT64_MAX, 1, out));
    REQUIRE(checkedMul(6, 7, out));
    REQUIRE(out == 42);
    REQUIRE_FALSE(checkedMul(UINT64_MAX, 2, out));
    REQUIRE(alignUp(0, 8) == 0);
    REQUIRE(alignUp(1, 8) == 8);
    REQUIRE(alignUp(8, 8) == 8);
    REQUIRE_FALSE(checkedRange(10, 6, 15));
    REQUIRE(checkedRange(10, 6, 17));

    const std::vector<uint8_t> bytes = {0x78, 0x56, 0x34, 0x12, 0xEF, 0xCD, 0xAB, 0x90};
    ByteReader r(bytes);
    REQUIRE(r.u16(0, Endian::Little) == 0x5678);
    REQUIRE(r.u16(0, Endian::Big) == 0x7856);
    REQUIRE(r.u32(0, Endian::Little) == 0x12345678u);
    REQUIRE(r.u32(0, Endian::Big) == 0x78563412u);
    REQUIRE(r.u64(0, Endian::Little) == 0x90ABCDEF12345678ULL);
    REQUIRE(r.u64(0, Endian::Big) == 0x78563412EFCDAB90ULL);
    REQUIRE_THROWS_AS(r.u32(5), BinaryError);
    REQUIRE_THROWS_AS(r.slice(4, 5), BinaryError);
    REQUIRE(r.ascii(0, 0).empty());
}

TEST_CASE("byte sources enforce bounds", "[core][binary]")
{
    QByteArray data("0123456789");
    VectorByteSource v(data);
    REQUIRE(v.size() == 10);
    REQUIRE(toQByteArray(v.read(2, 3)) == QByteArray("234"));
    REQUIRE_THROWS_AS(v.read(9, 2), BinaryError);
    REQUIRE_THROWS_AS(v.read(UINT64_MAX, 2), BinaryError);
    REQUIRE(v.inRange(10, 0));
    REQUIRE_FALSE(v.inRange(11, 0));
    REQUIRE(v.byteAt(0) == uint8_t('0'));
    REQUIRE_FALSE(v.byteAt(10).has_value());

    SliceByteSource slice(src(data), 3, 4);
    REQUIRE(slice.size() == 4);
    REQUIRE(slice.read(0, 2)[0] == uint8_t('3'));
    REQUIRE_THROWS_AS(slice.read(3, 2), BinaryError);
    REQUIRE_THROWS_AS(SliceByteSource(src(data), 8, 5), BinaryError);

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString path = temp.filePath(QStringLiteral("sample.bin"));
    REQUIRE(writeFile(path, data));
    auto mapped = FileByteSource::open(path);
    REQUIRE(mapped->size() == 10);
    REQUIRE(mapped->read(5, 2)[0] == uint8_t('5'));
    REQUIRE_THROWS_AS(mapped->read(10, 1), BinaryError);

    // Releasing mapped pages is only a residency hint: subsequent reads and hashes stay intact.
    const QByteArray largeData = QByteArray(64 * 1024, 'Q');
    const QString largePath = temp.filePath(QStringLiteral("large-map.bin"));
    REQUIRE(writeFile(largePath, largeData));
    auto largeMap = FileByteSource::open(largePath);
    const QString beforeReleaseHash = sha256Hex(*largeMap);
    REQUIRE(beforeReleaseHash == sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(largeData.constData()), static_cast<size_t>(largeData.size()))));
    largeMap->releaseRange(0, largeMap->size());
    REQUIRE(toQByteArray(largeMap->read(12345, 32)) == largeData.mid(12345, 32));
    REQUIRE(sha256Hex(*largeMap) == beforeReleaseHash);
    SliceByteSource largeSlice(largeMap, 4096, 4096);
    largeSlice.releaseRange(0, largeSlice.size());
    REQUIRE(largeSlice.read(0, 4)[0] == uint8_t('Q'));
    mapped->releaseRange(0, mapped->size());
    REQUIRE(mapped->read(5, 2)[0] == uint8_t('5'));

    const QString empty = temp.filePath(QStringLiteral("empty.bin"));
    REQUIRE(writeFile(empty, QByteArray()));
    auto emptyMap = FileByteSource::open(empty);
    REQUIRE(emptyMap->size() == 0);
    REQUIRE(emptyMap->read(0, 0).empty());
    REQUIRE_THROWS_AS(emptyMap->read(0, 1), BinaryError);
    REQUIRE_THROWS_AS(FileByteSource::open(temp.filePath(QStringLiteral("missing.bin"))), BinaryError);
    REQUIRE_THROWS_AS(FileByteSource::open(temp.path()), BinaryError);
}

TEST_CASE("file byte source uses immutable snapshots across source lifecycle faults", "[core][source][lifecycle]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QByteArray original(256 * 1024, 'A');
    for (qsizetype i = 0; i < original.size(); i += 4096)
        original[i] = static_cast<char>('0' + (i / 4096) % 10);
    const QString path = temp.filePath(QStringLiteral("snapshot-source.bin"));
    REQUIRE(writeFile(path, original));
    const QString originalHash = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(original.constData()), static_cast<size_t>(original.size())));

    auto mapped = FileByteSource::open(path);
    REQUIRE(mapped->isImmutableSnapshot());
    REQUIRE(mapped->size() == static_cast<uint64_t>(original.size()));
    REQUIRE(mapped->originalSize() == static_cast<uint64_t>(original.size()));
    REQUIRE(mapped->originalInode() != 0);
    QString reason;
    REQUIRE(mapped->originalIdentityUnchanged(&reason));
    REQUIRE(reason.isEmpty());
    REQUIRE(sha256Hex(*mapped) == originalHash);

    // Concurrent readers keep observing the immutable snapshot even while the source is modified,
    // truncated, renamed and finally deleted. No SIGBUS or torn bytes may occur.
    QFile source(path);
    REQUIRE(source.open(QIODevice::ReadWrite));
    REQUIRE(source.seek(0));
    REQUIRE(source.write(QByteArray(128 * 1024, 'X')) == 128 * 1024);
    source.flush();
    REQUIRE_FALSE(mapped->originalIdentityUnchanged(&reason));
    REQUIRE((reason.contains(QStringLiteral("size"), Qt::CaseInsensitive) || reason.contains(QStringLiteral("metadata"), Qt::CaseInsensitive) ||
             reason.contains(QStringLiteral("identity"), Qt::CaseInsensitive)));
    REQUIRE(sha256Hex(*mapped) == originalHash);
    REQUIRE(source.resize(7));
    source.close();
    REQUIRE_FALSE(mapped->originalIdentityUnchanged(&reason));
    REQUIRE(reason.contains(QStringLiteral("size"), Qt::CaseInsensitive));
    REQUIRE(toQByteArray(mapped->read(0, 16)) == original.left(16));
    REQUIRE(sha256Hex(*mapped) == originalHash);

    // A rename/move is observable as identity/path drift but never changes mapped bytes.
    const QString movedPath = temp.filePath(QStringLiteral("snapshot-moved.bin"));
    REQUIRE(::rename(QFile::encodeName(path).constData(), QFile::encodeName(movedPath).constData()) == 0);
    REQUIRE_FALSE(mapped->originalIdentityUnchanged(&reason));
    REQUIRE(reason.contains(QStringLiteral("no longer accessible"), Qt::CaseInsensitive));
    REQUIRE(sha256Hex(*mapped) == originalHash);

    // Replacement at the original path is detected; the old snapshot remains independent.
    REQUIRE(writeFile(path, QByteArray("replacement bytes")));
    REQUIRE_FALSE(mapped->originalIdentityUnchanged(&reason));
    REQUIRE(reason.contains(QStringLiteral("different file identity")));

    std::vector<uint64_t> lengths(4, 0);
    std::vector<QString> hashes(4);
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&, t]() {
            Bytes all = mapped->read(0, mapped->size());
            lengths[static_cast<size_t>(t)] = static_cast<uint64_t>(all.size());
            hashes[static_cast<size_t>(t)] = sha256Hex(all);
        });
    }
    REQUIRE(::unlink(QFile::encodeName(path).constData()) == 0);
    for (std::thread &t : readers)
        t.join();
    for (int t = 0; t < 4; ++t) {
        REQUIRE(lengths[static_cast<size_t>(t)] == static_cast<uint64_t>(original.size()));
        REQUIRE(hashes[static_cast<size_t>(t)] == originalHash);
    }

    // Special files, symlinks and unreadable permissions fail explicitly.
    const QString linkPath = temp.filePath(QStringLiteral("source-link.bin"));
    REQUIRE(writeFile(movedPath, original));
    REQUIRE(::symlink(QFile::encodeName(movedPath).constData(), QFile::encodeName(linkPath).constData()) == 0);
    REQUIRE_THROWS_WITH(FileByteSource::open(linkPath), Catch::Matchers::ContainsSubstring("symbolic link"));

    const QString fifoPath = temp.filePath(QStringLiteral("source.fifo"));
    REQUIRE(::mkfifo(QFile::encodeName(fifoPath).constData(), 0600) == 0);
    REQUIRE_THROWS_WITH(FileByteSource::open(fifoPath), Catch::Matchers::ContainsSubstring("regular file"));
    REQUIRE_THROWS_WITH(FileByteSource::open(QStringLiteral("/dev/null")), Catch::Matchers::ContainsSubstring("regular file"));

    const QString unreadablePath = temp.filePath(QStringLiteral("unreadable.bin"));
    REQUIRE(writeFile(unreadablePath, QByteArray("secret")));
    REQUIRE(::chmod(QFile::encodeName(unreadablePath).constData(), 0000) == 0);
    if (::geteuid() != 0)
        REQUIRE_THROWS_AS(FileByteSource::open(unreadablePath), BinaryError);
    ::chmod(QFile::encodeName(unreadablePath).constData(), 0600);

    // Empty snapshots keep stable identity and range checks.
    const QString emptyPath = temp.filePath(QStringLiteral("empty-snapshot.bin"));
    REQUIRE(writeFile(emptyPath, QByteArray()));
    auto empty = FileByteSource::open(emptyPath);
    REQUIRE(empty->size() == 0);
    REQUIRE(empty->originalIdentityUnchanged(&reason));
    REQUIRE_THROWS_AS(empty->read(0, 1), BinaryError);

    // Page-release strategies are semantic hints only: they never alter bytes and expose
    // the documented residency/refault trade-off.
    const PageReleaseStrategy previousStrategy = pageReleaseStrategy();
    const QByteArray strategyData(1024 * 1024, 'S');
    const QString strategyPath = temp.filePath(QStringLiteral("strategy.bin"));
    REQUIRE(writeFile(strategyPath, strategyData));
    auto strategySource = FileByteSource::open(strategyPath);
    setPageReleaseStrategy(PageReleaseStrategy::Off);
    REQUIRE(pageReleaseStrategy() == PageReleaseStrategy::Off);
    uint64_t checksum = 0;
    const Bytes allStrategy = strategySource->read(0, strategySource->size());
    for (uint64_t off = 0; off < allStrategy.size(); off += 4096)
        checksum += allStrategy[static_cast<size_t>(off)];
    REQUIRE(checksum == 0x53ULL * 256ULL);
    const uint64_t residentOff = strategySource->residentBytes();
    REQUIRE(residentOff > 0);
    strategySource->releaseRange(0, strategySource->size());
    REQUIRE(strategySource->residentBytes() >= residentOff / 2);
    setPageReleaseStrategy(PageReleaseStrategy::Adaptive);
    REQUIRE(pageReleaseStrategy() == PageReleaseStrategy::Adaptive);
    strategySource->releaseRange(0, strategySource->size());
    const uint64_t residentAdaptive = strategySource->residentBytes();
    REQUIRE(residentAdaptive <= residentOff);
    REQUIRE(toQByteArray(strategySource->read(123, 16)) == strategyData.mid(123, 16));
    setPageReleaseStrategy(PageReleaseStrategy::Aggressive);
    REQUIRE(pageReleaseStrategy() == PageReleaseStrategy::Aggressive);
    REQUIRE(toQByteArray(strategySource->read(0, 16)) == strategyData.left(16));
    setPageReleaseStrategy(previousStrategy);
}

TEST_CASE("GUID on-disk mixed endianness and canonical text", "[core][guid]")
{
    const auto parsed = Guid::parse("00112233-4455-6677-8899-aabbccddeeff");
    REQUIRE(parsed.has_value());
    const auto &b = parsed->bytes();
    REQUIRE(b[0] == 0x33);
    REQUIRE(b[1] == 0x22);
    REQUIRE(b[2] == 0x11);
    REQUIRE(b[3] == 0x00);
    REQUIRE(b[4] == 0x55);
    REQUIRE(b[5] == 0x44);
    REQUIRE(b[6] == 0x77);
    REQUIRE(b[7] == 0x66);
    REQUIRE(b[8] == 0x88);
    REQUIRE(parsed->toString() == "00112233-4455-6677-8899-AABBCCDDEEFF");
    REQUIRE(Guid::parse("{00112233-4455-6677-8899-aabbccddeeff}").has_value());
    REQUIRE_FALSE(Guid::parse("00112233-4455-6677-8899-aabbccddeef").has_value());
    REQUIRE_FALSE(Guid::parse("00112233-4455-6677-8899-aabbccddeegg").has_value());
    REQUIRE(Guid::parse("00000000-0000-0000-0000-000000000000")->isNil());
    REQUIRE(Guid::parse("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")->isErased());
    REQUIRE(guidBytes("8C8CE578-8A3D-4F1C-9935-896185C32DD3").size() == 16);

    const GuidDatabase &db = GuidDatabase::builtin();
    REQUIRE(db.lookup(*Guid::parse("8C8CE578-8A3D-4F1C-9935-896185C32DD3")).has_value());
    REQUIRE(db.search("LZMA").size() >= 2);
    REQUIRE(db.search("does-not-exist").empty());
    REQUIRE(db.all().size() >= 7);
}

TEST_CASE("SHA-256 known answer and file hashing", "[core][hash]")
{
    const QByteArray abc("abc");
    const Bytes b(reinterpret_cast<const uint8_t *>(abc.constData()), 3);
    REQUIRE(sha256Hex(b) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    REQUIRE(sha1Hex(b) == "a9993e364706816aba3e25717850c26c9cd0d89d");
    REQUIRE(md5Hex(b) == "900150983cd24fb0d6963f7d28e17f72");
    VectorByteSource s(abc);
    int progressCalls = 0;
    REQUIRE(sha256Hex(s, {}, [&](uint64_t, uint64_t) { ++progressCalls; }) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    REQUIRE(progressCalls >= 1);
    CancellationToken token;
    token.cancel();
    REQUIRE_THROWS_AS(sha256Hex(s, token), Cancelled);
}

TEST_CASE("format detection is evidence based", "[core][detect]")
{
    REQUIRE(detectFormat(*src(QByteArray())).kind == FormatKind::Unknown);
    REQUIRE(detectFormat(*src(QByteArray("random bytes here"))).kind == FormatKind::Unknown);

    const QByteArray fv = makeFirmwareVolume({});
    const auto fvDet = detectFormat(*src(fv));
    REQUIRE(fvDet.kind == FormatKind::FirmwareVolume);
    REQUIRE(fvDet.confidence == Confidence::Confirmed);
    REQUIRE(fvDet.id == "uefi.fv");

    QByteArray badFv = makeFirmwareVolume({}, "8C8CE578-8A3D-4F1C-9935-896185C32DD3", false);
    const auto badFvDet = detectFormat(*src(badFv));
    REQUIRE(badFvDet.kind == FormatKind::FirmwareVolume);
    REQUIRE(badFvDet.confidence == Confidence::Probable);

    // Raw firmware with descriptor bytes before an aligned firmware volume.
    QByteArray raw(0x1000, static_cast<char>(0xEE));
    raw.replace(0x200, fv.size(), fv);
    const auto rawDet = detectFormat(*src(raw));
    REQUIRE(rawDet.kind == FormatKind::RawFirmware);
    REQUIRE(rawDet.confidence == Confidence::Probable);
    REQUIRE(rawDet.embeddedFvOffset == 0x200);

    REQUIRE(detectFormat(*src(makePe64())).kind == FormatKind::Pe);
    REQUIRE(detectFormat(*src(makePe64())).confidence == Confidence::Confirmed);
    REQUIRE(detectFormat(*src(makeTeImage())).kind == FormatKind::Te);
    REQUIRE(detectFormat(*src(makeElf64())).kind == FormatKind::Elf);
    REQUIRE(detectFormat(*src(makeRsdp(2))).kind == FormatKind::AcpiRsdp);
    REQUIRE(detectFormat(*src(makeMadt())).kind == FormatKind::AcpiTable);
    REQUIRE(detectFormat(*src(makeMadt())).confidence == Confidence::Confirmed);

    // Bare magic strings must not be confirmed.
    QByteArray mz(64, '\0');
    mz[0] = 'M';
    mz[1] = 'Z';
    REQUIRE(detectFormat(*src(mz)).kind == FormatKind::Unknown);
    QByteArray elf(64, '\0');
    std::memcpy(elf.data(), "\x7F"
                            "ELF",
                4);
    REQUIRE(detectFormat(*src(elf)).kind == FormatKind::Unknown);

    // FMP capsule.
    QByteArray fmp;
    fmp.append(guidBytes("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A"));
    fmp.resize(16 + 12);
    putU32(fmp, 16, 28);
    putU32(fmp, 20, 0x00010000);
    fmp.append("DATA");
    putU32(fmp, 24, static_cast<quint32>(fmp.size())); // CapsuleImageSize includes the header
    const auto capDet = detectFormat(*src(fmp));
    REQUIRE(capDet.kind == FormatKind::FmpCapsule);
    REQUIRE(capDet.confidence == Confidence::Confirmed);

    // Generic capsule with a vendor GUID and consistent sizes.
    QByteArray vendor = fmp;
    const QByteArray vg = guidBytes("11111111-2222-3333-4444-555555555555");
    for (int i = 0; i < 16; ++i)
        vendor[i] = vg[i];
    const auto vendorDet = detectFormat(*src(vendor));
    REQUIRE(vendorDet.kind == FormatKind::Capsule);
    REQUIRE(vendorDet.confidence == Confidence::Probable);

    // LZMA-alone candidate is only heuristic.
    QByteArray lz = makeLzmaGuidSection(makeSection(0x19, QByteArray("abc")));
    QByteArray stream = lzmaAloneCompress(QByteArray("hello hello hello"));
    REQUIRE_FALSE(stream.isEmpty());
    const auto lzDet = detectFormat(*src(stream));
    REQUIRE(lzDet.kind == FormatKind::CompressedCandidate);
    REQUIRE(lzDet.confidence == Confidence::Heuristic);
}

TEST_CASE("LZMA decompression limits and failure modes", "[core][decompress]")
{
    const QByteArray plain = QByteArray("FirmwareScope compression fixture ").repeated(64);
    const QByteArray compressed = lzmaAloneCompress(plain);
    REQUIRE_FALSE(compressed.isEmpty());
    const Bytes compBytes(reinterpret_cast<const uint8_t *>(compressed.constData()), static_cast<size_t>(compressed.size()));
    DecompressLimits limits;
    limits.maxOutput = 1024 * 1024;
    auto ok = decompressLzma(compBytes, limits);
    REQUIRE(ok.ok);
    REQUIRE(QByteArray(reinterpret_cast<const char *>(ok.data.data()), static_cast<qsizetype>(ok.data.size())) == plain);
    REQUIRE_FALSE(ok.trailingData);

    auto small = limits;
    small.maxOutput = 256;
    auto limited = decompressLzma(compBytes, small);
    REQUIRE_FALSE(limited.ok);
    REQUIRE(limited.limitExceeded);
    REQUIRE(limited.data.empty());

    auto tight = limits;
    tight.maxRatio = 2;
    tight.maxInput = compBytes.size();
    auto ratio = decompressLzma(compBytes, tight);
    REQUIRE_FALSE(ratio.ok);
    REQUIRE(ratio.limitExceeded);

    QByteArray corrupt = compressed;
    corrupt[corrupt.size() / 2] = static_cast<char>(corrupt[corrupt.size() / 2] ^ 0xFF);
    const Bytes corruptBytes(reinterpret_cast<const uint8_t *>(corrupt.constData()), static_cast<size_t>(corrupt.size()));
    auto bad = decompressLzma(corruptBytes, limits);
    REQUIRE_FALSE(bad.ok);
    REQUIRE_FALSE(bad.error.isEmpty());

    QByteArray trailing = compressed;
    trailing.append("XYZ");
    const Bytes trailingBytes(reinterpret_cast<const uint8_t *>(trailing.constData()), static_cast<size_t>(trailing.size()));
    auto tr = decompressLzma(trailingBytes, limits);
    REQUIRE_FALSE(tr.ok);
    REQUIRE(tr.trailingData);

    REQUIRE_FALSE(decompressLzma(Bytes{}, limits).ok);
    auto trunc = decompressLzma(compBytes.first(compBytes.size() / 2), limits);
    REQUIRE_FALSE(trunc.ok);

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(decompressLzma(compBytes, limits, cancelled), Cancelled);

    // Ratio protection must use the complete compressed input budget rather than rejecting
    // valid output produced from liblzma's internal buffer after only a few input bytes.
    QByteArray structured(2 * 1024 * 1024, '\0');
    uint32_t lcg = 0x12345678u;
    for (qsizetype i = 1024 * 1024; i < structured.size(); ++i) {
        lcg = lcg * 1664525u + 1013904223u;
        structured[i] = static_cast<char>(lcg >> 24);
    }
    const QByteArray compressedStructured = lzmaAloneCompress(structured, 0);
    REQUIRE_FALSE(compressedStructured.isEmpty());
    const Bytes structuredBytes(reinterpret_cast<const uint8_t *>(compressedStructured.constData()), static_cast<size_t>(compressedStructured.size()));
    DecompressLimits ratioLimits;
    ratioLimits.maxInput = 8 * 1024 * 1024;
    ratioLimits.maxOutput = 8 * 1024 * 1024;
    ratioLimits.maxRatio = 512;
    const DecompressResult structuredResult = decompressLzma(structuredBytes, ratioLimits);
    INFO(structuredResult.error.toStdString());
    REQUIRE(structuredResult.ok);
    REQUIRE(structuredResult.data.size() == static_cast<size_t>(structured.size()));
    REQUIRE(std::memcmp(structuredResult.data.data(), structured.constData(), static_cast<size_t>(structured.size())) == 0);
}

TEST_CASE("ZLIB decompression limits and failure modes", "[core][decompress]")
{
    const QByteArray plain = QByteArray("FirmwareScope zlib fixture ").repeated(128);
    const QByteArray compressed = zlibCompress(plain, 9);
    REQUIRE_FALSE(compressed.isEmpty());
    const Bytes compBytes(reinterpret_cast<const uint8_t *>(compressed.constData()), static_cast<size_t>(compressed.size()));
    DecompressLimits limits;
    limits.maxOutput = 1024 * 1024;
    const DecompressResult ok = decompressZlib(compBytes, limits);
    INFO(ok.error.toStdString());
    REQUIRE(ok.ok);
    REQUIRE(QByteArray(reinterpret_cast<const char *>(ok.data.data()), static_cast<qsizetype>(ok.data.size())) == plain);
    REQUIRE_FALSE(ok.trailingData);

    auto small = limits;
    small.maxOutput = 256;
    const DecompressResult limited = decompressZlib(compBytes, small);
    REQUIRE_FALSE(limited.ok);
    REQUIRE(limited.limitExceeded);
    REQUIRE(limited.data.empty());

    auto tight = limits;
    tight.maxRatio = 2;
    tight.maxInput = compBytes.size();
    const DecompressResult ratio = decompressZlib(compBytes, tight);
    REQUIRE_FALSE(ratio.ok);
    REQUIRE(ratio.limitExceeded);

    QByteArray corrupt = compressed;
    corrupt[corrupt.size() / 2] = static_cast<char>(corrupt[corrupt.size() / 2] ^ 0xFF);
    const Bytes corruptBytes(reinterpret_cast<const uint8_t *>(corrupt.constData()), static_cast<size_t>(corrupt.size()));
    const DecompressResult bad = decompressZlib(corruptBytes, limits);
    REQUIRE_FALSE(bad.ok);
    REQUIRE_FALSE(bad.error.isEmpty());

    QByteArray trailing = compressed;
    trailing.append("XYZ");
    const Bytes trailingBytes(reinterpret_cast<const uint8_t *>(trailing.constData()), static_cast<size_t>(trailing.size()));
    const DecompressResult tr = decompressZlib(trailingBytes, limits);
    REQUIRE_FALSE(tr.ok);
    REQUIRE(tr.trailingData);

    // Erased-flash zero padding after the stream is tolerated like the LZMA decoder.
    QByteArray zeroPadded = compressed;
    zeroPadded.append(QByteArray(16, '\0'));
    const DecompressResult padded = decompressZlib(
        Bytes(reinterpret_cast<const uint8_t *>(zeroPadded.constData()), static_cast<size_t>(zeroPadded.size())), limits);
    REQUIRE(padded.ok);
    REQUIRE_FALSE(padded.trailingData);

    REQUIRE_FALSE(decompressZlib(Bytes{}, limits).ok);
    const DecompressResult trunc = decompressZlib(compBytes.first(compBytes.size() / 2), limits);
    REQUIRE_FALSE(trunc.ok);

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(decompressZlib(compBytes, limits, cancelled), Cancelled);
}

TEST_CASE("safe extraction filenames and publication", "[core][extraction]")
{
    REQUIRE(sanitizeFileName("../../etc/passwd") == "passwd");
    REQUIRE(sanitizeFileName("C:\\Windows\\evil.dll") == "evil.dll");
    REQUIRE(sanitizeFileName("CON.txt") == "_CON.txt");
    REQUIRE(sanitizeFileName("..") == "extracted");
    REQUIRE(sanitizeFileName("   ") == "extracted");
    REQUIRE(sanitizeFileName(QStringLiteral("bad\x01name?.bin")) == "bad_name_.bin");
    REQUIRE(sanitizeFileName(".hidden") == "hidden");
    REQUIRE_FALSE(sanitizeFileName(QString(300, QLatin1Char('A'))).size() > 120);
    // A dot early in a hostile long name must not defeat truncation; short extensions survive it.
    REQUIRE(sanitizeFileName(QString(40, QLatin1Char('A')) + QLatin1Char('.') + QString(900, QLatin1Char('B'))).size() == 120);
    const QString longWithExtension = sanitizeFileName(QString(300, QLatin1Char('A')) + QStringLiteral(".efi"));
    REQUIRE(longWithExtension.size() == 120);
    REQUIRE(longWithExtension.endsWith(QStringLiteral(".efi")));

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QByteArray data("extract me safely");
    VectorByteSource source(data);
    CancellationToken token;
    auto r = extractBytes(source, 0, static_cast<uint64_t>(data.size()), temp.path(), "../../report.bin", {}, token);
    REQUIRE(r.ok);
    REQUIRE(r.path == QDir(temp.path()).filePath("report.bin"));
    QFile written(r.path);
    REQUIRE(written.open(QIODevice::ReadOnly));
    REQUIRE(written.readAll() == data);
    written.close();

    // No silent overwrite.
    auto collision = extractBytes(source, 0, static_cast<uint64_t>(data.size()), temp.path(), "report.bin", {}, token);
    REQUIRE_FALSE(collision.ok);
    REQUIRE_THAT(collision.error.toStdString(), ContainsSubstring("already exists"));
    REQUIRE(written.open(QIODevice::ReadOnly));
    REQUIRE(written.readAll() == data);
    written.close();

    auto tooBig = extractBytes(source, 0, static_cast<uint64_t>(data.size()), temp.path(), "big.bin", ExtractionOptions{4}, token);
    REQUIRE_FALSE(tooBig.ok);
    REQUIRE_FALSE(QFile::exists(temp.filePath("big.bin")));

    auto outside = extractBytes(source, 0, 1000, temp.path(), "range.bin", {}, token);
    REQUIRE_FALSE(outside.ok);
    REQUIRE_FALSE(QFile::exists(temp.filePath("range.bin")));

    // Cancellation must not publish a partial file or leave temporary files behind.
    CancellationToken cancelled;
    cancelled.cancel();
    auto cancelledResult = extractBytes(source, 0, static_cast<uint64_t>(data.size()), temp.path(), "cancelled.bin", {}, cancelled);
    REQUIRE_FALSE(cancelledResult.ok);
    REQUIRE_FALSE(QFile::exists(temp.filePath("cancelled.bin")));
    REQUIRE(QDir(temp.path()).entryList(QStringList() << "*.part" << ".firmwareScope-*", QDir::Files | QDir::Hidden).isEmpty());

    // Symlinked destination directory is rejected.
    QTemporaryDir outsideDir;
    REQUIRE(outsideDir.isValid());
    const QString linkPath = temp.filePath("linkdir");
    REQUIRE(::symlink(QDir(outsideDir.path()).absolutePath().toLocal8Bit().constData(), linkPath.toLocal8Bit().constData()) == 0);
    auto linked = extractBytes(source, 0, static_cast<uint64_t>(data.size()), linkPath, "escape.bin", {}, token);
    REQUIRE_FALSE(linked.ok);
    REQUIRE_THAT(linked.error.toStdString(), ContainsSubstring("symbolic link"));
    REQUIRE_FALSE(QFile::exists(QDir(outsideDir.path()).filePath("escape.bin")));

    auto missingDir = extractBytes(source, 0, static_cast<uint64_t>(data.size()), temp.filePath("nope"), "x.bin", {}, token);
    REQUIRE_FALSE(missingDir.ok);

    // Mid-write cancellation through a slow source must remove the temporary partial file.
    QTemporaryDir slowTemp;
    REQUIRE(slowTemp.isValid());
    QByteArray slowData(8 * 1024 * 1024, 'Z');
    SlowByteSource slowSource(slowData, std::chrono::milliseconds(8));
    CancellationToken midCancel;
    std::thread canceller([&midCancel]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(18));
        midCancel.cancel();
    });
    const ExtractionResult midResult = extractBytes(slowSource, 0, static_cast<uint64_t>(slowData.size()), slowTemp.path(),
                                                    "mid-cancel.bin", {}, midCancel);
    canceller.join();
    REQUIRE_FALSE(midResult.ok);
    REQUIRE_THAT(midResult.error.toStdString(), ContainsSubstring("cancelled"));
    REQUIRE_FALSE(QFile::exists(slowTemp.filePath("mid-cancel.bin")));
    REQUIRE(QDir(slowTemp.path()).entryList(QStringList() << "*.part" << ".firmwareScope-*", QDir::Files | QDir::Hidden).isEmpty());
}

TEST_CASE("CSV injection protection and report formats", "[core][report]")
{
    REQUIRE(csvCell("=1+1") == "\"'=1+1\"");
    REQUIRE(csvCell("+cmd") == "\"'+cmd\"");
    REQUIRE(csvCell("-2") == "\"'-2\"");
    REQUIRE(csvCell("@SUM(A1)") == "\"'@SUM(A1)\"");
    REQUIRE(csvCell("normal\"quote") == "\"normal\"\"quote\"");
    REQUIRE(csvCell("safe") == "\"safe\"");

    QTemporaryDir temp;
    REQUIRE(temp.isValid());

    // Minimal report with no image.
    ReportInput emptyInput;
    emptyInput.imageLabel = QStringLiteral("empty");
    emptyInput.sha256 = QString(64, QLatin1Char('0'));
    QString err;
    QByteArray json = renderReport(emptyInput, ReportFormat::Json, {}, &err);
    REQUIRE(err.isEmpty());
    REQUIRE_THAT(json.toStdString(), ContainsSubstring("firmwarescope.report.v1"));
    const auto doc = QJsonDocument::fromJson(json);
    REQUIRE(doc.isObject());
    REQUIRE(doc.object().value("image").toObject().value("sha256").toString() == QString(64, QLatin1Char('0')));

    QByteArray html = renderReport(emptyInput, ReportFormat::Html, {}, &err);
    REQUIRE(html.contains("<!DOCTYPE html>"));
    REQUIRE(html.contains("FirmwareScope"));

    QByteArray pdf = renderReport(emptyInput, ReportFormat::Pdf, {}, &err);
    REQUIRE(pdf.startsWith("%PDF-1.4"));
    REQUIRE(pdf.trimmed().endsWith("%%EOF"));
    REQUIRE(pdf.contains("/Type /Catalog"));

    QByteArray txt = renderReport(emptyInput, ReportFormat::Text, {}, &err);
    REQUIRE_THAT(txt.toStdString(), ContainsSubstring("FirmwareScope Analysis Report"));
    QByteArray csv = renderReport(emptyInput, ReportFormat::Csv, {}, &err);
    REQUIRE_THAT(csv.toStdString(), ContainsSubstring("\"section\",\"item\",\"field\",\"value\""));

    // HTML escaping of hostile strings.
    ReportInput hostile;
    hostile.imageLabel = QStringLiteral("<script>alert('x')</script>");
    hostile.sha256 = QString(64, QLatin1Char('a'));
    std::vector<Finding> findings;
    Finding f;
    f.id = "F-0001";
    f.category = "test";
    f.severity = "info";
    f.confidence = "confirmed";
    f.title = QStringLiteral("<img src=x onerror=alert(1)>");
    f.description = QStringLiteral("5 < 6 & \"quoted\"");
    f.offset = 16;
    findings.push_back(f);
    hostile.findings = &findings;
    QByteArray hostileHtml = renderReport(hostile, ReportFormat::Html, {}, &err);
    REQUIRE_FALSE(hostileHtml.contains("<script>alert"));
    REQUIRE_FALSE(hostileHtml.contains("<img src=x"));
    REQUIRE(hostileHtml.contains("&lt;script&gt;"));
    REQUIRE(hostileHtml.contains("&lt;img src=x"));

    ReportOptions options;
    options.maxNodes = 0;
    QByteArray invalid = renderReport(emptyInput, ReportFormat::Json, options, &err);
    REQUIRE(invalid.isEmpty());
    REQUIRE_FALSE(err.isEmpty());

    REQUIRE(reportFormatKey(ReportFormat::Pdf) == "pdf");
    ReportFormat parsedFormat = ReportFormat::Json;
    REQUIRE(parseReportFormat("HTML", parsedFormat));
    REQUIRE(parsedFormat == ReportFormat::Html);
    REQUIRE_FALSE(parseReportFormat("docx", parsedFormat));

    // Atomic report writer: no overwrite by default, overwrite when explicitly requested.
    const QString outPath = temp.filePath("report.html");
    REQUIRE(writeReportFile(outPath, QByteArray("first"), false, &err));
    REQUIRE(QFile::exists(outPath));
    REQUIRE_FALSE(writeReportFile(outPath, QByteArray("second"), false, &err));
    QFile f1(outPath);
    REQUIRE(f1.open(QIODevice::ReadOnly));
    REQUIRE(f1.readAll() == "first");
    f1.close();
    REQUIRE(writeReportFile(outPath, QByteArray("second"), true, &err));
    QFile f2(outPath);
    REQUIRE(f2.open(QIODevice::ReadOnly));
    REQUIRE(f2.readAll() == "second");
    f2.close();

    // Failed publication (target is a directory) leaves no temp file and does not disturb other files.
    const QString dirTarget = temp.filePath("report-dir");
    REQUIRE(QDir().mkdir(dirTarget));
    REQUIRE_FALSE(writeReportFile(dirTarget, QByteArray("cannot replace directory"), true, &err));
    REQUIRE_FALSE(err.isEmpty());
    REQUIRE(QDir(temp.path()).entryList(QStringList() << ".firmwareScope-report-*.part", QDir::Files | QDir::Hidden).isEmpty());
    REQUIRE(QDir(dirTarget).exists());
    REQUIRE_FALSE(writeReportFile(temp.filePath("missing-dir/out.txt"), QByteArray("x"), false, &err));
    REQUIRE_FALSE(err.isEmpty());
}

TEST_CASE("child processes leave no descendants behind", "[core][process]")
{
    const auto running = [](const QByteArray &pid) {
        QFile stat(QStringLiteral("/proc/%1/stat").arg(QString::fromLatin1(pid)));
        if (!stat.open(QIODevice::ReadOnly))
            return false;
        // The read is empty when the process ends after the file was opened.
        const QByteArray state = stat.readAll().split(')').last().trimmed().left(1);
        return !state.isEmpty() && state != "Z" && state != "X";
    };
    // The first helper detaches from the pipes, the second one keeps them open.
    for (const char *script : {"sleep 60 >/dev/null 2>&1 & echo $!; exit 3", "sleep 60 & echo $!; exit 3"}) {
        QElapsedTimer timer;
        timer.start();
        const ChildProcessResult r = runChildProcess("/bin/sh", {"-c", QString::fromLatin1(script)}, {}, {}, {}, 20000);
        REQUIRE(r.normalExit);
        REQUIRE(r.exitCode == 3);
        REQUIRE(timer.elapsed() < 10000);
        const QByteArray helper = r.stdoutBytes.trimmed();
        REQUIRE(helper.toLongLong() > 0);
        for (int i = 0; i < 200 && running(helper); ++i)
            QThread::msleep(10);
        REQUIRE_FALSE(running(helper));
    }
    // Output written shortly after the leader exits is still collected.
    const ChildProcessResult late = runChildProcess("/bin/sh", {"-c", "(sleep 0.05; echo late) &"}, {}, {}, {}, 20000);
    REQUIRE(late.stdoutBytes == "late\n");
}
