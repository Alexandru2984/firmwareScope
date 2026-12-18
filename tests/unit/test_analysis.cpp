#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "acpi/Acpi.h"
#include "analysis/Analysis.h"
#include "comparison/Compare.h"
#include "executables/Disassembler.h"
#include "executables/Executable.h"
#include "search/Search.h"

#include "Fixtures.h"

#include <QByteArray>
#include <QString>
#include <QTemporaryDir>

#include <cmath>
#include <cstring>

using namespace fs;
using namespace fs::test;
using Catch::Matchers::ContainsSubstring;

namespace {

std::shared_ptr<VectorByteSource> vs(const QByteArray &b)
{
    return std::make_shared<VectorByteSource>(b);
}

} // namespace

TEST_CASE("entropy analyzer computes Shannon entropy over bounded windows", "[analysis][entropy]")
{
    QByteArray zeros(4096, '\0');
    REQUIRE(shannonEntropy(Bytes(reinterpret_cast<const uint8_t *>(zeros.constData()), 4096)) == 0.0);
    REQUIRE(shannonEntropy(Bytes{}) == 0.0);

    QByteArray allBytes(256, '\0');
    for (int i = 0; i < 256; ++i)
        allBytes[i] = static_cast<char>(i);
    REQUIRE(std::abs(shannonEntropy(Bytes(reinterpret_cast<const uint8_t *>(allBytes.constData()), 256)) - 8.0) < 1e-9);

    QByteArray data = zeros + allBytes.repeated(4) + QByteArray(1500, 'A') + QByteArray(1000, '\0');
    EntropyOptions opts;
    opts.windowSize = 1024;
    int progressCalls = 0;
    const EntropyResult r = computeEntropy(*vs(data), opts, {}, [&](uint64_t, uint64_t) { ++progressCalls; });
    REQUIRE(r.ok);
    REQUIRE(r.windowSize == 1024);
    REQUIRE(r.totalBytes == static_cast<uint64_t>(data.size()));
    REQUIRE(r.points.size() == 8); // 7620 bytes / 1024 -> 8 windows (last partial)
    REQUIRE(r.minEntropy == 0.0);
    REQUIRE(r.maxEntropy > 7.9);
    REQUIRE(r.highEntropyWindows >= 1);
    REQUIRE(r.meanEntropy > 0.0);
    REQUIRE(progressCalls >= 1);
    REQUIRE(r.points.front().offset == 0);
    REQUIRE(r.points.back().offset + r.points.back().length == static_cast<uint64_t>(data.size()));

    EntropyOptions tooSmall;
    tooSmall.windowSize = 4;
    REQUIRE_FALSE(computeEntropy(*vs(data), tooSmall).ok);
    EntropyOptions huge;
    huge.windowSize = 4 * 1024 * 1024;
    REQUIRE_FALSE(computeEntropy(*vs(QByteArray()), huge).ok); // empty
    EntropyResult empty = computeEntropy(*vs(QByteArray()), opts);
    REQUIRE_FALSE(empty.ok);
    REQUIRE_FALSE(empty.error.isEmpty());

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(computeEntropy(*vs(data), opts, cancelled), Cancelled);
}

TEST_CASE("string extraction handles ASCII, UTF-8 and UTF-16 with bounds", "[analysis][strings]")
{
    QByteArray payload;
    payload.append("ABC\0", 4);
    payload.append("Hello, FirmwareScope!\n\0", 24);
    payload.append(QByteArray::fromHex("636166c3a920776f726c64") + QByteArray("\0", 1)); // "café world"
    auto appendUtf16 = [&](const QString &s, bool little) {
        const ushort *u = s.utf16();
        for (qsizetype i = 0; i < s.size(); ++i) {
            if (little) {
                payload.append(static_cast<char>(u[i] & 0xFF));
                payload.append(static_cast<char>(u[i] >> 8));
            } else {
                payload.append(static_cast<char>(u[i] >> 8));
                payload.append(static_cast<char>(u[i] & 0xFF));
            }
        }
        payload.append('\0');
        payload.append('\0');
    };
    payload.append(QByteArray(8, '\0')); // ensure even alignment for the next UTF-16 run
    appendUtf16(QStringLiteral("WideString"), true);
    payload.append(QByteArray(8, '\0'));
    appendUtf16(QStringLiteral("BigEndianWide"), false);

    StringOptions opts;
    opts.minLength = 4;
    auto r = extractStrings(*vs(payload), opts);
    REQUIRE(r.totalFound == r.strings.size());
    QStringList encodings;
    QStringList texts;
    for (const auto &s : r.strings) {
        encodings << s.encoding;
        texts << s.text;
    }
    REQUIRE(texts.contains("Hello, FirmwareScope!"));
    REQUIRE(texts.count(QStringLiteral("Hello, FirmwareScope!")) == 1);
    REQUIRE(encodings.contains("UTF-8"));
    REQUIRE(texts.contains(QString::fromUtf8("café world")));
    REQUIRE(encodings.contains("UTF-16LE"));
    REQUIRE(texts.contains("WideString"));
    REQUIRE(encodings.contains("UTF-16BE"));
    REQUIRE(texts.contains("BigEndianWide"));
    REQUIRE_FALSE(texts.contains("ABC")); // shorter than minLength

    StringOptions onlyAscii = opts;
    onlyAscii.utf8 = false;
    onlyAscii.utf16le = false;
    onlyAscii.utf16be = false;
    auto asciiOnly = extractStrings(*vs(payload), onlyAscii);
    for (const auto &s : asciiOnly.strings)
        REQUIRE(s.encoding == "ASCII");

    StringOptions tinyCap = opts;
    tinyCap.maxResults = 1;
    auto capped = extractStrings(*vs(payload), tinyCap);
    REQUIRE(capped.truncated);
    REQUIRE(capped.strings.size() == 1);

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(extractStrings(*vs(payload), opts, cancelled), Cancelled);
}

TEST_CASE("signature scan validates structures and labels candidates", "[analysis][signatures]")
{
    QByteArray data(0x1000, '\0');
    const QByteArray pe = makePe64();
    data.replace(0x100, pe.size(), pe);
    const QByteArray madt = makeMadt();
    data.replace(0x800, madt.size(), madt);
    // Bare MZ without PE signature must not be reported as validated.
    data[0x80] = 'M';
    data[0x81] = 'Z';
    // GZIP candidate.
    data[0x900] = static_cast<char>(0x1F);
    data[0x901] = static_cast<char>(0x8B);
    data[0x902] = static_cast<char>(0x08);
    // GUID byte pattern.
    const QByteArray ffs2 = guidBytes("8C8CE578-8A3D-4F1C-9935-896185C32DD3");
    data.replace(0xB00, ffs2.size(), ffs2);

    const SignatureScanResult r = scanSignatures(*vs(data));
    bool peFound = false, madtFound = false, gzipFound = false, guidFound = false;
    for (const auto &h : r.hits) {
        if (h.name == "PE/COFF image") {
            peFound = true;
            REQUIRE(h.offset == 0x100);
            REQUIRE(h.confidence == "validated");
            REQUIRE(h.category == "executable");
        }
        if (h.name.contains("APIC")) {
            madtFound = true;
            REQUIRE(h.offset == 0x800);
            REQUIRE(h.confidence == "validated");
            REQUIRE(h.category == "acpi");
        }
        if (h.name.contains("GZIP")) {
            gzipFound = true;
            REQUIRE(h.offset == 0x900);
            REQUIRE(h.confidence == "heuristic");
            REQUIRE_THAT(h.detail.toStdString(), ContainsSubstring("not decompressed"));
        }
        if (h.name.contains("Firmware File System 2")) {
            guidFound = true;
            REQUIRE(h.offset == 0xB00);
            REQUIRE(h.confidence == "heuristic");
        }
        REQUIRE(h.offset < static_cast<uint64_t>(data.size()));
    }
    REQUIRE(peFound);
    REQUIRE(madtFound);
    REQUIRE(gzipFound);
    REQUIRE(guidFound);
    for (const auto &h : r.hits) {
        if (h.offset == 0x80)
            REQUIRE(h.confidence != "validated");
    }

    SignatureOptions cap;
    cap.maxHits = 2;
    auto limited = scanSignatures(*vs(data), cap);
    REQUIRE(limited.truncated);
    REQUIRE(limited.hits.size() == 2);

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(scanSignatures(*vs(data), {}, cancelled), Cancelled);
}

TEST_CASE("statistics identify runs, frequency and duplicate blocks", "[analysis][statistics]")
{
    QByteArray data;
    data.append(QByteArray(4096, '\0')); // block 0: all zeros
    data.append(QByteArray("ABCD").repeated(1024)); // block 1: 4096 bytes
    data.append(QByteArray(4096, static_cast<char>(0xFF))); // block 2: erased
    data.append(QByteArray("ABCD").repeated(1024)); // block 3: duplicate of block 1
    data.append(QByteArray(24, static_cast<char>(0xFF)));
    StatisticsResult s = computeStatistics(*vs(data));
    REQUIRE(s.totalBytes == static_cast<uint64_t>(data.size()));
    REQUIRE(s.zeroBytes == 4096);
    REQUIRE(s.erasedBytes == 4096 + 24);
    REQUIRE(s.zeroRunCount == 1);
    REQUIRE(s.erasedRunCount == 2);
    REQUIRE(s.zeroRuns.size() == 1);
    REQUIRE(s.erasedRuns.size() == 2);
    REQUIRE(s.printableRatio > 0.0);
    REQUIRE(s.printableRatio < 1.0);
    REQUIRE(s.duplicateBlockSize == 4096);
    REQUIRE(s.duplicateGroups >= 1);
    bool foundAbcdDup = false;
    for (const auto &g : s.duplicates) {
        if (g.sha256Hex == sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(data.constData() + 4096), 4096))) {
            foundAbcdDup = true;
            REQUIRE(g.occurrences == 2);
            REQUIRE(g.offsets.size() == 2);
            REQUIRE(g.offsets[0] == 4096);
            REQUIRE(g.offsets[1] == 4096 + 4096 + 4096);
        }
    }
    REQUIRE(foundAbcdDup);
    REQUIRE(s.byteFrequency[0] == 4096);

    StatisticsResult empty = computeStatistics(*vs(QByteArray()));
    REQUIRE(empty.totalBytes == 0);
    REQUIRE(empty.duplicateGroups == 0);
}

TEST_CASE("hex inspection provides integer, float, GUID, bit and hash views", "[analysis][hex]")
{
    // 16 bytes: 01 00 00 00 | 00 00 80 3F (float 1.0) | 33 22 11 00 55 44 77 66
    const QByteArray raw = QByteArray::fromHex("010000000000803f3322110055447766");
    const Bytes b(reinterpret_cast<const uint8_t *>(raw.constData()), static_cast<size_t>(raw.size()));
    const HexInspection h = inspectBytes(b, 0x100);
    REQUIRE(h.offset == 0x100);
    REQUIRE(h.availableLength == 16);
    REQUIRE(h.bytes == raw);
    REQUIRE(h.sha256 == sha256Raw(b));
    auto field = [&](const QString &name) -> QString {
        for (const auto &f : h.fields) {
            if (f.name == name)
                return f.value;
        }
        return {};
    };
    REQUIRE(field("Unsigned 8-bit").startsWith("1 "));
    REQUIRE(field("Signed 8-bit") == "1");
    REQUIRE(field("Unsigned 32-bit LE / BE").startsWith("1 / 16777216"));
    REQUIRE(field("Bits (first 8 byte(s), MSB first)").startsWith("00000001 00000000"));
    REQUIRE(field("Length") == "16 byte(s)");

    // GUID interpretation uses the first 16 bytes of the selection (EFI mixed endianness).
    const QByteArray guidRaw = QByteArray::fromHex("33221100554477668899aabbccddeeff");
    const HexInspection gh = inspectBytes(Bytes(reinterpret_cast<const uint8_t *>(guidRaw.constData()), 16));
    bool sawGuid = false;
    for (const auto &f : gh.fields) {
        if (f.name == "GUID (EFI mixed-endian)") {
            sawGuid = true;
            REQUIRE(f.value == "00112233-4455-6677-8899-AABBCCDDEEFF");
        }
    }
    REQUIRE(sawGuid);

    // Float interpretation uses the first four bytes of the selection (little-endian 1.0f).
    const QByteArray floatBytes = QByteArray::fromHex("0000803f");
    const HexInspection fl = inspectBytes(Bytes(reinterpret_cast<const uint8_t *>(floatBytes.constData()), 4));
    bool sawFloat = false;
    for (const auto &f : fl.fields) {
        if (f.name == "Float32 LE") {
            sawFloat = true;
            REQUIRE(f.value == "1");
        }
    }
    REQUIRE(sawFloat);

    const HexInspection small = inspectBytes(Bytes{}, 0);
    REQUIRE(small.fields.isEmpty());
    QByteArray one = QByteArray::fromHex("ff");
    const HexInspection s8 = inspectBytes(Bytes(reinterpret_cast<const uint8_t *>(one.constData()), 1));
    for (const auto &f : s8.fields) {
        if (f.name == "Signed 8-bit")
            REQUIRE(f.value == "-1");
    }
}

TEST_CASE("wildcard byte search is bounded and reports overlapping hits", "[analysis][search]")
{
    BytePattern p = parseBytePattern("4D 5A ?? ?? 50 45");
    REQUIRE(p.valid);
    REQUIRE(p.bytes.size() == 6);
    REQUIRE(static_cast<uint8_t>(p.mask[0]) == 0xFF);
    REQUIRE(static_cast<uint8_t>(p.mask[2]) == 0x00);

    BytePattern nibble = parseBytePattern("A? ?F");
    REQUIRE(nibble.valid);
    REQUIRE(static_cast<uint8_t>(nibble.mask[0]) == 0xF0);
    REQUIRE(static_cast<uint8_t>(nibble.mask[1]) == 0x0F);

    REQUIRE_FALSE(parseBytePattern("").valid);
    REQUIRE_FALSE(parseBytePattern("GG").valid);
    REQUIRE_FALSE(parseBytePattern("ABC").valid);
    REQUIRE_FALSE(parseBytePattern("?? ?? ??").valid);

    QByteArray data(2000, '\0');
    data[100] = 'M';
    data[101] = 'Z';
    data[102] = 1;
    data[103] = 2;
    data[104] = 'P';
    data[105] = 'E';
    data[500] = 'M';
    data[501] = 'Z';
    data[502] = 9;
    data[503] = 9;
    data[504] = 'P';
    data[505] = 'E';
    data[900] = 'M';
    data[901] = 'Z';
    data[902] = 1;
    data[903] = 2;
    data[904] = 'P';
    data[905] = 'X'; // no match

    auto r = searchBytes(*vs(data), p, 0, 100);
    REQUIRE(r.ok);
    REQUIRE(r.hits.size() == 2);
    REQUIRE(r.hits[0] == 100);
    REQUIRE(r.hits[1] == 500);
    REQUIRE_FALSE(r.truncated);

    auto limited = searchBytes(*vs(data), p, 0, 1);
    REQUIRE(limited.ok);
    REQUIRE(limited.truncated);
    REQUIRE(limited.hits.size() == 1);
    REQUIRE(limited.hits[0] == 100);

    auto fromMiddle = searchBytes(*vs(data), p, 200, 100);
    REQUIRE(fromMiddle.hits.size() == 1);
    REQUIRE(fromMiddle.hits[0] == 500);

    // Overlapping hits.
    QByteArray overlaps("AAAAAA");
    BytePattern aa = parseBytePattern("41 41");
    auto ov = searchBytes(*vs(overlaps), aa, 0, 100);
    REQUIRE(ov.hits.size() == 5);

    BytePattern bad = parseBytePattern("ZZ");
    auto invalid = searchBytes(*vs(data), bad);
    REQUIRE_FALSE(invalid.ok);
    REQUIRE_FALSE(invalid.error.isEmpty());

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(searchBytes(*vs(data), p, 0, 100, cancelled), Cancelled);
}

TEST_CASE("PE32+, TE and ELF static executable inspection", "[executables]")
{
    const QByteArray peBytes = makePe64();
    const ExecutableInfo pe = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(peBytes.constData()), static_cast<size_t>(peBytes.size())));
    REQUIRE(pe.valid);
    REQUIRE(pe.recognizedMagic);
    REQUIRE(pe.format == "PE32+");
    REQUIRE(pe.formatKey == "pe32plus");
    REQUIRE(pe.arch == "x86-64");
    REQUIRE(pe.archKey == "x64");
    REQUIRE(pe.bits == 64);
    REQUIRE(pe.entryPoint == 0x1000);
    REQUIRE(pe.entryPointOffset == 0x200);
    REQUIRE(pe.imageBase == 0x180000000ULL);
    REQUIRE(pe.hasImageBase);
    REQUIRE(pe.sections.size() == 2);
    REQUIRE(pe.sections[0].name == ".text");
    REQUIRE(pe.sections[0].executable);
    REQUIRE_FALSE(pe.sections[0].writable);
    REQUIRE(pe.sections[0].rawOffset == 0x200);
    REQUIRE(pe.sections[1].name == ".rdata");
    REQUIRE(pe.imports.size() == 1);
    REQUIRE(pe.imports[0].library == "KERNEL32.dll");
    REQUIRE(pe.imports[0].name == "ExitProcess");
    REQUIRE_FALSE(pe.imports[0].byOrdinal);
    REQUIRE(pe.exports.size() == 1);
    REQUIRE(pe.exports[0].name == "DummyExport");
    REQUIRE(pe.exports[0].rva == 0x1000);
    REQUIRE(pe.hasCertificateTable);
    REQUIRE(pe.certificateOffset == 0x600);
    REQUIRE(pe.certificateSize == 0x10);
    REQUIRE(pe.parseStatus == "valid");
    REQUIRE(pe.linkerVersionMajor == 14);
    REQUIRE(pe.linkerVersionMinor == 30);
    REQUIRE(pe.timeDateStamp == 0x12345678u);
    REQUIRE(pe.baseOfCode == 0x1000);
    REQUIRE(pe.sectionAlignment == 0x1000);
    REQUIRE(pe.fileAlignment == 0x200);
    REQUIRE(pe.sizeOfImage == 0x3000);
    REQUIRE(pe.sizeOfHeaders == 0x200);
    REQUIRE(pe.subsystemRaw == 10);
    REQUIRE(pe.dllCharacteristics == 0x8160);
    REQUIRE(pe.dllCharacteristicsLabels.contains("dynamic base / ASLR"));
    REQUIRE(pe.dllCharacteristicsLabels.contains("NX compatible"));
    REQUIRE(pe.coffCharacteristicsLabels.contains("executable image"));
    REQUIRE(pe.coffCharacteristicsLabels.contains("large address aware"));
    REQUIRE(pe.imports[0].hasHint);
    REQUIRE(pe.imports[0].hint == 42);
    REQUIRE(pe.relocationTablePresent);
    REQUIRE(pe.relocationBlockCount == 1);
    REQUIRE(pe.relocationCount == 4);
    REQUIRE(pe.relocationTypeCounts.at(10) == 2);
    REQUIRE(pe.relocationTypeCounts.at(3) == 1);
    REQUIRE(pe.relocationTypeCounts.at(4) == 1);
    REQUIRE(pe.debugPresent);
    REQUIRE(pe.debugEntryCount == 1);
    REQUIRE(pe.warnings.isEmpty());
    REQUIRE(pe.rvaToOffset(0x1000) == 0x200);
    REQUIRE(pe.rvaToOffset(0x2100) == 0x500);
    REQUIRE(pe.rvaToOffset(0x9000) == std::nullopt);
    REQUIRE(pe.vaToOffset(0x180001000ULL) == 0x200);

    const QByteArray teBytes = makeTeImage();
    const ExecutableInfo te = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(teBytes.constData()), static_cast<size_t>(teBytes.size())));
    REQUIRE(te.valid);
    REQUIRE(te.format == "TE");
    REQUIRE(te.formatKey == "te");
    REQUIRE(te.arch == "x86-64");
    REQUIRE(te.sections.size() == 1);
    REQUIRE(te.sections[0].name == ".text");
    REQUIRE(te.sections[0].virtualAddress == 0xE38);
    REQUIRE(te.sections[0].rawOffset == 0x50);
    REQUIRE(te.entryPoint == 0xE38);
    REQUIRE(te.entryPointOffset == 0x50);
    REQUIRE(te.imageBase == 0x140000000ULL);
    REQUIRE(te.subsystem == "EFI application");
    REQUIRE(te.warnings.isEmpty());

    const QByteArray elfBytes = makeElf64();
    const ExecutableInfo elf = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(elfBytes.constData()), static_cast<size_t>(elfBytes.size())));
    REQUIRE(elf.valid);
    REQUIRE(elf.format == "ELF64");
    REQUIRE(elf.formatKey == "elf64");
    REQUIRE(elf.arch == "x86-64");
    REQUIRE(elf.archKey == "x64");
    REQUIRE(elf.entryPoint == 0x401000);
    REQUIRE(elf.entryPointOffset == 0x100);
    REQUIRE(elf.sections.size() == 3);
    REQUIRE(elf.sections[1].name == ".text");
    REQUIRE(elf.sections[1].executable);
    REQUIRE(elf.sections[1].rawOffset == 0x100);
    REQUIRE_FALSE(elf.hasImageBase);
    REQUIRE(elf.parseStatus == "valid");
    REQUIRE(elf.elfType == 2);
    REQUIRE(elf.elfOsAbi == 0);
    REQUIRE(elf.elfOsAbiLabel == "System V");
    REQUIRE(elf.segments.size() == 1);
    REQUIRE(elf.segments[0].type == 1);
    REQUIRE(elf.segments[0].readable);
    REQUIRE(elf.segments[0].executable);
    REQUIRE_FALSE(elf.segments[0].writable);
    REQUIRE(elf.segments[0].offset == 0x100);
    REQUIRE(elf.segments[0].fileSize == 7);

    const QByteArray elfRelBytes = makeElf64WithRelocations();
    const ExecutableInfo elfRel = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(elfRelBytes.constData()), static_cast<size_t>(elfRelBytes.size())));
    REQUIRE(elfRel.valid);
    REQUIRE(elfRel.sections.size() == 4);
    REQUIRE(elfRel.sections[3].name == ".rela.text");
    REQUIRE(elfRel.relocationTablePresent);
    REQUIRE(elfRel.relocationBlockCount == 1);
    REQUIRE(elfRel.relocationCount == 1);
    REQUIRE(elfRel.relocationTypeCounts.at(8) == 1);
    REQUIRE(elfRel.warnings.isEmpty());

    // Malformed inputs are rejected with warnings, never crashes.
    QByteArray badPe = peBytes;
    putU32(badPe, 0x3C, 0xFFFF0000u);
    const ExecutableInfo bad = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(badPe.constData()), static_cast<size_t>(badPe.size())));
    REQUIRE_FALSE(bad.valid);
    REQUIRE_FALSE(bad.recognizedMagic); // e_lfanew is unusable, so no PE signature was validated
    REQUIRE(bad.parseStatus == "malformed");
    REQUIRE_FALSE(bad.warnings.isEmpty());

    // Unsupported optional-header magic is distinct from malformed input.
    QByteArray unsupportedPe = peBytes;
    putU16(unsupportedPe, 0x58, 0x9999);
    const ExecutableInfo unsupported = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(unsupportedPe.constData()), static_cast<size_t>(unsupportedPe.size())));
    REQUIRE_FALSE(unsupported.valid);
    REQUIRE(unsupported.recognizedMagic);
    REQUIRE(unsupported.parseStatus == "unsupported");

    QByteArray unsupportedElf = elfBytes;
    unsupportedElf[4] = 3; // invalid ELF class
    const ExecutableInfo unsupportedElfInfo = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(unsupportedElf.constData()), static_cast<size_t>(unsupportedElf.size())));
    REQUIRE_FALSE(unsupportedElfInfo.valid);
    REQUIRE(unsupportedElfInfo.parseStatus == "unsupported");

    QByteArray truncPe = peBytes.left(80);
    const ExecutableInfo trunc = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(truncPe.constData()), static_cast<size_t>(truncPe.size())));
    REQUIRE_FALSE(trunc.valid);
    REQUIRE(trunc.parseStatus == "malformed");

    QByteArray badElf = elfBytes.left(40);
    const ExecutableInfo badElfInfo = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(badElf.constData()), static_cast<size_t>(badElf.size())));
    REQUIRE_FALSE(badElfInfo.valid);
    REQUIRE(badElfInfo.parseStatus == "malformed");
    REQUIRE_FALSE(badElfInfo.warnings.isEmpty());

    // Plain MZ garbage is not a recognized executable.
    QByteArray mz(100, '\0');
    mz[0] = 'M';
    mz[1] = 'Z';
    const ExecutableInfo notPe = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(mz.constData()), static_cast<size_t>(mz.size())));
    REQUIRE_FALSE(notPe.valid);
    REQUIRE_FALSE(notPe.recognizedMagic);
    REQUIRE(notPe.parseStatus == "malformed");
    const ExecutableInfo empty = inspectExecutable(Bytes());
    REQUIRE_FALSE(empty.valid);
    REQUIRE(empty.parseStatus == "unrecognized");
}

TEST_CASE("Capstone static disassembly is architecture-aware and bounded", "[executables][disassembly]")
{
    const QByteArray codeBytes = QByteArray::fromHex("48895c2408574883ec20488bd9e8000000004883c4205fc3");
    const Bytes code(reinterpret_cast<const uint8_t *>(codeBytes.constData()), static_cast<size_t>(codeBytes.size()));
    DisasmOptions opts;
    opts.arch = "x64";
    opts.baseAddress = 0x1000;
    opts.maxInstructions = 64;
    const DisasmResult r = disassemble(code, opts);
    REQUIRE(r.ok);
    REQUIRE(r.archUsed == "x64");
    REQUIRE(r.instructions.size() >= 8);
    REQUIRE(r.bytesConsumed == static_cast<uint64_t>(codeBytes.size()));
    REQUIRE_FALSE(r.truncated);
    REQUIRE(r.instructions.front().address == 0x1000);
    REQUIRE(r.instructions.front().offset == 0);
    bool hasCall = false, hasRet = false;
    for (const auto &ins : r.instructions) {
        REQUIRE_FALSE(ins.mnemonic.isEmpty());
        REQUIRE_FALSE(ins.bytes.isEmpty());
        if (ins.call) {
            hasCall = true;
            REQUIRE(ins.branch);
            REQUIRE(ins.hasTarget);
            REQUIRE(ins.targetResolved);
            REQUIRE(ins.target == 0x1000 + ins.offset + static_cast<uint64_t>(ins.bytes.size()));
        }
        if (ins.returnInstruction)
            hasRet = true;
    }
    REQUIRE(hasCall);
    REQUIRE(hasRet);

    DisasmOptions limited = opts;
    limited.maxInstructions = 3;
    const DisasmResult lim = disassemble(code, limited);
    REQUIRE(lim.ok);
    REQUIRE(lim.instructions.size() == 3);
    REQUIRE(lim.truncated);
    REQUIRE_THAT(lim.error.toStdString(), ContainsSubstring("limit"));

    DisasmOptions offsetOpts = opts;
    offsetOpts.offset = 2;
    offsetOpts.length = 4;
    const DisasmResult off = disassemble(code, offsetOpts);
    REQUIRE(off.ok);
    REQUIRE(off.sourceOffset == 2);
    REQUIRE(off.bytesConsumed <= 4);

    // AArch64 RET encoding.
    const QByteArray arm64 = QByteArray::fromHex("c0035fd6");
    DisasmOptions armOpts;
    armOpts.arch = "arm64";
    const DisasmResult ret = disassemble(Bytes(reinterpret_cast<const uint8_t *>(arm64.constData()), static_cast<size_t>(arm64.size())), armOpts);
    REQUIRE(ret.ok);
    REQUIRE(ret.instructions.size() == 1);
    REQUIRE(ret.instructions[0].mnemonic == "ret");
    REQUIRE(ret.instructions[0].returnInstruction);

    // ARM32 BX LR.
    const QByteArray arm = QByteArray::fromHex("1eff2fe1");
    DisasmOptions arm32;
    arm32.arch = "arm";
    const DisasmResult bx = disassemble(Bytes(reinterpret_cast<const uint8_t *>(arm.constData()), static_cast<size_t>(arm.size())), arm32);
    REQUIRE(bx.ok);
    REQUIRE_FALSE(bx.instructions.empty());

    DisasmOptions unsupported;
    unsupported.arch = "sparc";
    REQUIRE_FALSE(disassemble(code, unsupported).ok);
    DisasmOptions outOfRange = opts;
    outOfRange.offset = 9999;
    REQUIRE_FALSE(disassemble(code, outOfRange).ok);
    REQUIRE(capstoneSupportSummary().contains("x86"));

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(disassemble(code, opts, cancelled), Cancelled);
}

TEST_CASE("ACPI discovery validates checksums and parses documented tables", "[acpi]")
{
    const QByteArray rsdp = makeRsdp(2, true);
    const QByteArray madt = makeMadt();
    QByteArray blob(0x40, '\0');
    blob.append(rsdp);
    blob.append(QByteArray(8, '\0'));
    blob.append(madt);
    QByteArray fadtPayload(148 - 36, '\0');
    putU32(fadtPayload, 40 - 36, 0x12345678u);
    fadtPayload[45 - 36] = 2;
    putU16(fadtPayload, 46 - 36, 9);
    putU32(fadtPayload, 64 - 36, 0x1800);
    putU32(fadtPayload, 140 - 36, 0x01000000u);
    putU32(fadtPayload, 144 - 36, 0x0);
    const QByteArray fadt = makeAcpiTable("FACP", 6, fadtPayload, true, "FSTEST", "FADT0001");
    blob.append(fadt);
    const QByteArray badTable = makeAcpiTable("SSDT", 2, QByteArray(16, '\0'), false, "FSTEST", "BADSST01");
    blob.append(badTable);
    QByteArray slitPayload(8 + 4, '\0'); // localities = 2, matrix 2x2 = 4
    slitPayload[0] = 2;
    slitPayload[8] = 10;
    slitPayload[9] = 20;
    slitPayload[10] = 20;
    slitPayload[11] = 10;
    const QByteArray slit = makeAcpiTable("SLIT", 1, slitPayload, true, "FSTEST", "SLIT0001");
    blob.append(slit);
    const QByteArray dsdt = makeAcpiTable("DSDT", 2, QByteArray(20, '\0'), true, "FSTEST", "DSDT0001");
    blob.append(dsdt);

    const AcpiScanResult scan = scanAcpi(*vs(blob));
    REQUIRE(scan.rsdpPresent);
    REQUIRE(scan.rsdpChecksumValid);
    auto findSig = [&](const QString &sig) -> const AcpiTable * {
        for (const auto &t : scan.tables) {
            if (t.signature == sig)
                return &t;
        }
        return nullptr;
    };
    const AcpiTable *rsdpFound = findSig("RSDP");
    REQUIRE(rsdpFound != nullptr);
    REQUIRE(rsdpFound->checksumValid);
    REQUIRE(rsdpFound->revision == 2);

    const AcpiTable *madtFound = findSig("APIC");
    REQUIRE(madtFound != nullptr);
    REQUIRE(madtFound->checksumValid);
    REQUIRE(madtFound->summary.contains("APIC"));
    auto hasField = [](const AcpiTable &t, const QString &name, const QString &contains) {
        for (const auto &f : t.fields) {
            if (f.name == name && f.value.contains(contains))
                return true;
        }
        return false;
    };
    REQUIRE(hasField(*madtFound, "Processor Local APIC entries", "2"));
    REQUIRE(hasField(*madtFound, "I/O APIC entries", "1"));
    REQUIRE(hasField(*madtFound, "Processors enabled by entry flags", "1"));

    const AcpiTable *fadtFound = findSig("FACP");
    REQUIRE(fadtFound != nullptr);
    REQUIRE(fadtFound->checksumValid);
    REQUIRE(fadtFound->declaredLength == 148);
    REQUIRE(hasField(*fadtFound, "SCI interrupt", "9"));
    REQUIRE(hasField(*fadtFound, "X_DSDT", "0x0000000001000000"));

    // The invalid SSDT is discovered as an embedded table only if its checksum validates;
    // it must not appear as a confirmed table.
    const AcpiTable *badFound = findSig("SSDT");
    REQUIRE(badFound == nullptr);

    const AcpiTable *slitFound = findSig("SLIT");
    REQUIRE(slitFound != nullptr);
    REQUIRE(hasField(*slitFound, "Locality count", "2"));
    REQUIRE(hasField(*slitFound, "Relative distance range", "10..20"));

    const AcpiTable *dsdtFound = findSig("DSDT");
    REQUIRE(dsdtFound != nullptr);
    REQUIRE(hasField(*dsdtFound, "AML decoding", "never executed"));

    // Explicit offset-zero table is parsed even with an invalid checksum and flagged.
    const auto badStandalone = scanAcpi(*vs(makeAcpiTable("FACP", 6, QByteArray(80, '\0'), false)));
    REQUIRE(badStandalone.tables.size() >= 1);
    REQUIRE(badStandalone.tables.front().signature == "FACP");
    REQUIRE_FALSE(badStandalone.tables.front().checksumValid);
    REQUIRE_FALSE(badStandalone.tables.front().warnings.isEmpty());

    // Arbitrary bytes with just a signature are not accepted.
    // Put a signature-like sequence in the middle without valid checksum.
    QByteArray fakeBlob(128, '\0');
    std::memcpy(fakeBlob.data() + 40, "SSDT", 4);
    putU32(fakeBlob, 44, 80);
    const auto none = scanAcpi(*vs(fakeBlob));
    REQUIRE(none.tables.empty());

    CancellationToken cancelled;
    cancelled.cancel();
    REQUIRE_THROWS_AS(scanAcpi(*vs(blob), cancelled), Cancelled);
}

TEST_CASE("ACPI scanning reaches decoded streams and extracts bounded AML metadata", "[analysis][acpi][nested]")
{
    QByteArray payload(160, '\0');
    qsizetype pos = 0;
    auto put = [&](std::initializer_list<uint8_t> bytes) {
        for (uint8_t b : bytes)
            payload[pos++] = static_cast<char>(b);
    };
    put({0x08, '_', 'S', 'B', '_', 0x00}); // Name candidate
    put({0x14, 0x09, 'M', 'T', 'H', 'D', 0x00}); // Method candidate
    put({0x10, 0x09, 'S', 'C', 'P', 'E', 0x00}); // Scope candidate
    put({0x5B, 0x82, 0x09, 'D', 'E', 'V', '0'}); // Device candidate
    put({0x5B, 0x80, 'R', 'E', 'G', '0'}); // OperationRegion candidate
    const QByteArray amlTable = makeAcpiTable("DSDT", 2, payload, true, "FSTEST", "AML00001");
    // Include an RSDP and DSDT only inside an LZMA-decoded raw section: the raw image contains
    // no plaintext ACPI table headers.
    const QByteArray nested = makeSection(0x19, makeRsdp(2) + amlTable);
    const QByteArray file = makeFfsFile("CC000000-1111-2222-3333-444444444444", 0x02, 0x00, makeLzmaGuidSection(nested));
    const QByteArray fvBytes = makeFirmwareVolume({file});
    auto source = vs(fvBytes);
    const AcpiScanResult rawOnly = scanAcpi(*source);
    REQUIRE(rawOnly.tables.empty());
    auto image = parseFirmware(source);
    REQUIRE(image != nullptr);
    const AcpiScanResult nestedScan = scanAcpiInFirmware(*image);
    REQUIRE(nestedScan.rsdpPresent);
    REQUIRE(nestedScan.rsdpChecksumValid);
    const AcpiTable *dsdt = nullptr;
    for (const auto &t : nestedScan.tables) {
        if (t.signature == QStringLiteral("DSDT"))
            dsdt = &t;
    }
    REQUIRE(dsdt != nullptr);
    REQUIRE(dsdt->derived);
    REQUIRE(dsdt->sourceKind == QStringLiteral("derived"));
    REQUIRE(dsdt->provenance.contains(QStringLiteral("LZMA")));
    REQUIRE(dsdt->physicalOffset != 0);
    REQUIRE(dsdt->offset == dsdt->logicalOffset);
    REQUIRE(dsdt->physicalOffset != dsdt->logicalOffset);
    QString candidateField;
    QString scanField;
    for (const auto &f : dsdt->fields) {
        if (f.name.contains(QStringLiteral("AML namespace/container candidates")))
            candidateField = f.value;
        if (f.name == QStringLiteral("AML structural scan"))
            scanField = f.value;
    }
    REQUIRE(scanField.contains(QStringLiteral("never executed")));
    REQUIRE(candidateField.contains(QStringLiteral("Name")));
    REQUIRE(candidateField.contains(QStringLiteral("Method MTHD")));
    REQUIRE(candidateField.contains(QStringLiteral("Scope SCPE")));
    REQUIRE(candidateField.contains(QStringLiteral("Device DEV0")));
    REQUIRE(candidateField.contains(QStringLiteral("OperationRegion REG0")));
    REQUIRE(dsdt->amlCandidates.size() >= 5);

    // Cancellation is honored by nested scanning.
    CancellationToken token;
    token.cancel();
    REQUIRE_THROWS_AS(scanAcpiInFirmware(*image, token), Cancelled);
}

TEST_CASE("integrity and security review is evidence based and honest", "[analysis][findings]")
{
    REQUIRE(buildSecurityReview({}).size() == 1);
    REQUIRE(buildSecurityReview({}).front().category == "scope-note");

    // Build an image with an invalid FV checksum.
    QByteArray fv = makeFirmwareVolume({makeFfsFile("91000000-1111-2222-3333-444444444444", 0x01, 0x00, QByteArray("DATA"))},
                                       "8C8CE578-8A3D-4F1C-9935-896185C32DD3", false);
    auto img = parseFirmware(std::make_shared<VectorByteSource>(fv));

    AcpiScanResult acpi;
    AcpiTable badAcpi;
    badAcpi.signature = "FACP";
    badAcpi.offset = 0x40;
    badAcpi.declaredLength = 116;
    badAcpi.checksumValid = false;
    badAcpi.warnings << "ACPI table checksum mismatch across the declared 116-byte table.";
    acpi.tables.push_back(badAcpi);

    const QByteArray peBytes = makePe64();
    ExecutableInfo exe = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(peBytes.constData()), static_cast<size_t>(peBytes.size())));
    REQUIRE(exe.valid);
    std::vector<ExecutableInfo> exes = {exe};

    QByteArray highEntropy(8192, '\0');
    for (int i = 0; i < highEntropy.size(); ++i)
        highEntropy[i] = static_cast<char>((i * 131 + 17) & 0xFF);
    EntropyOptions eo;
    eo.windowSize = 2048;
    EntropyResult entropy = computeEntropy(*vs(highEntropy), eo);
    REQUIRE(entropy.ok);
    REQUIRE(entropy.highEntropyWindows >= 1);

    ReviewInputs inputs;
    inputs.image = img.get();
    inputs.acpi = &acpi;
    inputs.executables = &exes;
    inputs.entropy = &entropy;
    const auto findings = buildSecurityReview(inputs);
    REQUIRE(findings.size() >= 4);
    bool foundStructural = false, foundAcpi = false, foundEntropy = false, foundCert = false, foundWx = false;
    for (const auto &f : findings) {
        REQUIRE_FALSE(f.id.isEmpty());
        REQUIRE_FALSE(f.title.isEmpty());
        REQUIRE_FALSE(f.description.isEmpty());
        if (f.category == "structural-integrity") {
            foundStructural = true;
            REQUIRE(f.confidence == "confirmed");
            REQUIRE(f.severity == "high");
            REQUIRE_FALSE(f.evidence.isEmpty());
            REQUIRE_FALSE(f.specRef.isEmpty());
            REQUIRE(f.offset == 0);
        }
        if (f.category == "acpi-integrity") {
            foundAcpi = true;
            REQUIRE(f.severity == "medium");
            REQUIRE(f.offset == 0x40);
        }
        if (f.category == "entropy-observation") {
            foundEntropy = true;
            REQUIRE(f.confidence == "heuristic");
            REQUIRE(f.severity == "info");
            REQUIRE_THAT(f.description.toStdString(), ContainsSubstring("not proof"));
        }
        if (f.category == "signature-status") {
            foundCert = true;
            REQUIRE(f.confidence == "confirmed");
            REQUIRE_THAT(f.description.toStdString(), ContainsSubstring("not validated"));
        }
    }
    REQUIRE(foundStructural);
    REQUIRE(foundAcpi);
    REQUIRE(foundEntropy);
    REQUIRE(foundCert);

    // Writable + executable section is only a heuristic observation.
    ExecutableInfo wx = exe;
    for (auto &s : wx.sections) {
        if (s.name == ".text") {
            s.writable = true;
            s.executable = true;
            s.characteristicsText = "0xE0000020 (execute, read, write)";
        }
    }
    std::vector<ExecutableInfo> wxExes = {wx};
    ReviewInputs wxInputs;
    wxInputs.executables = &wxExes;
    const auto wxFindings = buildSecurityReview(wxInputs);
    for (const auto &f : wxFindings) {
        if (f.title.contains("writable and executable")) {
            foundWx = true;
            REQUIRE(f.confidence == "heuristic");
            REQUIRE(f.severity == "info");
            REQUIRE_THAT(f.description.toStdString(), ContainsSubstring("not proof"));
        }
    }
    REQUIRE(foundWx);

    // Findings are sorted with higher severity first.
    auto rank = [](const QString &s) { return s == "high" ? 0 : s == "medium" ? 1
                                                            : s == "low"      ? 2
                                                                              : 3; };
    for (size_t i = 1; i < findings.size(); ++i)
        REQUIRE(rank(findings[i - 1].severity) <= rank(findings[i].severity));
}
