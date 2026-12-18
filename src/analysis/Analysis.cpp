#include "analysis/Analysis.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QStringDecoder>
#include <QtEndian>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <map>
#include <unordered_map>

namespace fs {
namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Analysis", text);
}

QString qtr(const char *text)
{
    return QCoreApplication::translate("Findings", text);
}

QString aqtr(const char *text)
{
    return QCoreApplication::translate("Analysis", text);
}

void reportProgress(const ProgressFn &progress, uint64_t done, uint64_t total)
{
    if (progress)
        progress(done, total);
}

int utf8SequenceLength(uint8_t lead)
{
    if (lead < 0x80)
        return 1;
    if ((lead & 0xE0) == 0xC0)
        return 2;
    if ((lead & 0xF0) == 0xE0)
        return 3;
    if ((lead & 0xF8) == 0xF0)
        return 4;
    return 0;
}

bool decodeUtf8(Bytes data, uint64_t pos, char32_t &cp, int &len)
{
    if (pos >= data.size())
        return false;
    const uint8_t lead = data[static_cast<size_t>(pos)];
    len = utf8SequenceLength(lead);
    if (len <= 0 || pos + static_cast<uint64_t>(len) > data.size())
        return false;
    if (len == 1) {
        cp = lead;
        return true;
    }
    uint32_t value = lead & (len == 2 ? 0x1F : (len == 3 ? 0x0F : 0x07));
    for (int k = 1; k < len; ++k) {
        const uint8_t c = data[static_cast<size_t>(pos + k)];
        if ((c & 0xC0) != 0x80)
            return false;
        value = (value << 6) | (c & 0x3F);
    }
    static constexpr uint32_t mins[5] = {0, 0, 0x80, 0x800, 0x10000};
    if (value < mins[len] || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF))
        return false;
    cp = static_cast<char32_t>(value);
    return true;
}

bool isPrintableCodepoint(char32_t cp)
{
    if (cp < 0x20 || cp == 0x7F)
        return false;
    if (cp >= 0x80 && cp < 0xA0)
        return false;
    return QChar::isPrint(static_cast<uint>(cp));
}

bool validAcpiAt(const ByteSource &src, uint64_t off, uint32_t &lenOut)
{
    if (!checkedRange(off, 36, src.size()))
        return false;
    const Bytes h = src.read(off, 36);
    static const char *sigs[] = {"FACP", "APIC", "MCFG", "SRAT", "SLIT", "DSDT", "SSDT", "RSDT", "XSDT", "HPET", "DMAR"};
    bool known = false;
    for (const char *s : sigs) {
        if (std::memcmp(h.data(), s, 4) == 0) {
            known = true;
            break;
        }
    }
    if (!known)
        return false;
    const uint32_t len = loadU32(h.data() + 4, Endian::Little);
    if (len < 36 || len > 16u * 1024u * 1024u || !src.inRange(off, len))
        return false;
    const uint8_t rev = h[8];
    if (rev == 0 || rev > 6)
        return false;
    for (uint64_t i = 10; i < 24; ++i) {
        const uint8_t c = h[static_cast<size_t>(i)];
        if (i < 16 && c == 0)
            continue;
        if (c == 0)
            continue;
        if (c < 0x20 || c > 0x7E)
            return false;
    }
    const Bytes table = src.read(off, len);
    uint32_t sum = 0;
    for (uint8_t b : table)
        sum += b;
    if ((sum & 0xFFu) != 0)
        return false;
    lenOut = len;
    return true;
}

bool validFvAt(const ByteSource &src, uint64_t fvOff, uint64_t &lenOut)
{
    if (!checkedRange(fvOff, 0x38, src.size()))
        return false;
    const Bytes h = src.read(fvOff, 0x38);
    if (std::memcmp(h.data() + 0x28, "_FVH", 4) != 0)
        return false;
    const Guid fsGuid = Guid::fromRaw(h.data() + 0x10);
    if (fsGuid.isNil() || fsGuid.isErased())
        return false;
    const uint64_t fvLen = loadU64(h.data() + 0x20, Endian::Little);
    const uint64_t headerLen = loadU16(h.data() + 0x30, Endian::Little);
    if (headerLen < 0x38 || headerLen > 0x10000 || fvLen < headerLen || !src.inRange(fvOff, fvLen))
        return false;
    // Check the first block map pair and the header checksum as structural evidence.
    const uint32_t blocks = loadU32(h.data() + 0x38, Endian::Little);
    const uint32_t blockLen = loadU32(h.data() + 0x3C, Endian::Little);
    if (blocks == 0 || blockLen == 0 || (blockLen & (blockLen - 1)) != 0)
        return false;
    uint64_t mapped = 0;
    if (!checkedMul(blocks, blockLen, mapped) || mapped > fvLen)
        return false;
    const Bytes header = src.read(fvOff, headerLen);
    uint32_t sum = 0;
    for (uint64_t i = 0; i + 1 < headerLen; i += 2)
        sum += uint16_t(header[static_cast<size_t>(i)] | (uint16_t(header[static_cast<size_t>(i + 1)]) << 8));
    if ((sum & 0xFFFFu) != 0)
        return false;
    lenOut = fvLen;
    return true;
}

QString fileDisplay(FirmwareNode *node)
{
    QString label = nodeTypeLabel(node->type);
    if (node->guid)
        return label + QStringLiteral(" ") + QString::fromStdString(node->guid->toString());
    if (!node->name.isEmpty())
        return label + QStringLiteral(" \"") + node->name + QStringLiteral("\"");
    return label;
}

QString specRefForNode(const FirmwareNode *node)
{
    switch (node->type) {
    case NodeType::FirmwareVolume:
        return aqtr("UEFI Platform Initialization Specification, Volume 3: Firmware Volume");
    case NodeType::File:
        return aqtr("UEFI Platform Initialization Specification, Volume 3: Firmware File System");
    case NodeType::Section:
    case NodeType::CompressedSection:
    case NodeType::GuidDefinedSection:
        return aqtr("UEFI Platform Initialization Specification, Volume 3: Firmware File System Sections");
    case NodeType::Capsule:
    case NodeType::FmpImage:
        return aqtr("UEFI Specification, capsule and FMP capsule structures");
    default:
        return {};
    }
}

QString severityRank(const QString &s)
{
    if (s == QStringLiteral("high"))
        return QStringLiteral("0");
    if (s == QStringLiteral("medium"))
        return QStringLiteral("1");
    if (s == QStringLiteral("low"))
        return QStringLiteral("2");
    return QStringLiteral("3");
}

} // namespace

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------

double shannonEntropy(Bytes bytes)
{
    if (bytes.empty())
        return 0.0;
    std::array<uint64_t, 256> counts{};
    for (uint8_t b : bytes)
        ++counts[b];
    const double total = static_cast<double>(bytes.size());
    double entropy = 0.0;
    for (uint64_t c : counts) {
        if (c == 0)
            continue;
        const double p = static_cast<double>(c) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

EntropyResult computeEntropy(const ByteSource &source, const EntropyOptions &options, const CancellationToken &token,
                             const ProgressFn &progress)
{
    EntropyResult result;
    const uint32_t window = options.windowSize;
    if (window < 16 || window > 16u * 1024u * 1024u) {
        result.error = tr("Entropy window size must be between 16 bytes and 16 MiB.");
        return result;
    }
    const uint64_t total = source.size();
    if (total == 0) {
        result.error = tr("The input is empty; there is no data for entropy analysis.");
        return result;
    }
    const uint64_t windowCount = (total + window - 1) / window;
    if (windowCount > 200000) {
        result.error = tr("The selected window would produce %1 windows; the bounded maximum is 200000. Increase the window size.")
                           .arg(windowCount);
        return result;
    }
    result.windowSize = window;
    result.totalBytes = total;
    result.points.reserve(static_cast<size_t>(windowCount));
    double sum = 0.0;
    double minE = 9.0;
    double maxE = 0.0;
    uint64_t highCount = 0;
    const uint64_t progressStep = std::max<uint64_t>(1, windowCount / 128);
    for (uint64_t offset = 0; offset < total; offset += window) {
        token.throwIfCancelled();
        const uint32_t len = static_cast<uint32_t>(std::min<uint64_t>(window, total - offset));
        const Bytes bytes = source.read(offset, len);
        std::array<uint64_t, 256> counts{};
        for (uint8_t b : bytes)
            ++counts[b];
        double entropy = 0.0;
        const double n = static_cast<double>(len);
        for (uint64_t c : counts) {
            if (c != 0) {
                const double p = static_cast<double>(c) / n;
                entropy -= p * std::log2(p);
            }
        }
        result.points.push_back({offset, len, entropy});
        sum += entropy;
        minE = std::min(minE, entropy);
        maxE = std::max(maxE, entropy);
        if (len == window && entropy >= 7.5)
            ++highCount;
        if ((result.points.size() % progressStep) == 0)
            reportProgress(progress, offset + len, total);
    }
    result.ok = true;
    result.meanEntropy = sum / static_cast<double>(result.points.size());
    result.minEntropy = minE;
    result.maxEntropy = maxE;
    result.highEntropyWindows = highCount;
    reportProgress(progress, total, total);
    return result;
}

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

StringScanResult extractStrings(const ByteSource &source, const StringOptions &options, const CancellationToken &token,
                                const ProgressFn &progress)
{
    StringScanResult result;
    const Bytes data = source.all();
    const uint64_t n = data.size();
    result.scannedBytes = n;
    if (n == 0)
        return result;
    const uint32_t minLength = std::clamp<uint32_t>(options.minLength, 1, 1024);
    const uint32_t maxLen = std::clamp<uint32_t>(options.maxStringLength, minLength, 65536);
    const uint32_t maxResults = std::clamp<uint32_t>(options.maxResults, 1, 500000);

    auto emitString = [&](uint64_t offset, uint64_t byteLen, const QString &encoding, const QString &text) -> bool {
        if (result.strings.size() >= maxResults) {
            result.truncated = true;
            return false;
        }
        if (text.size() < static_cast<qsizetype>(minLength))
            return true;
        ExtractedString s;
        s.offset = offset;
        s.byteLength = static_cast<uint32_t>(std::min<uint64_t>(byteLen, 0xFFFFFFFFu));
        s.encoding = encoding;
        s.text = text.left(static_cast<qsizetype>(maxLen));
        result.strings.push_back(std::move(s));
        return true;
    };

    if (options.ascii || options.utf8) {
        uint64_t i = 0;
        while (i < n) {
            if ((i & 0x3FFFFF) == 0) {
                token.throwIfCancelled();
                reportProgress(progress, i, n * 3);
            }
            const uint8_t first = data[static_cast<size_t>(i)];
            const bool asciiStart = first >= 0x20 && first <= 0x7E;
            const bool utf8Start = options.utf8 && first >= 0x80;
            if (!asciiStart && !utf8Start) {
                ++i;
                continue;
            }
            const uint64_t start = i;
            uint64_t j = i;
            int chars = 0;
            bool hasMultiByte = false;
            QString text;
            while (j < n) {
                const uint8_t c = data[static_cast<size_t>(j)];
                if (c >= 0x20 && c <= 0x7E) {
                    if (chars < static_cast<int>(maxLen))
                        text.append(QChar(c));
                    ++chars;
                    ++j;
                    continue;
                }
                if (options.utf8 && c >= 0x80) {
                    char32_t cp = 0;
                    int len = 0;
                    if (decodeUtf8(data, j, cp, len) && isPrintableCodepoint(cp)) {
                        if (chars < static_cast<int>(maxLen)) {
                            if (cp <= 0xFFFF) {
                                text.append(QChar(static_cast<ushort>(cp)));
                            } else {
                                const char32_t arr[1] = {cp};
                                text.append(QString::fromUcs4(arr, 1));
                            }
                        }
                        ++chars;
                        j += static_cast<uint64_t>(len);
                        hasMultiByte = true;
                        continue;
                    }
                }
                break;
            }
            if (chars >= static_cast<int>(minLength)) {
                if (hasMultiByte) {
                    if (!emitString(start, j - start, QStringLiteral("UTF-8"), text))
                        break;
                } else if (options.ascii) {
                    if (!emitString(start, j - start, QStringLiteral("ASCII"), text))
                        break;
                }
            }
            if (j > start)
                i = j;
            else
                ++i;
        }
    }

    if (!result.truncated && (options.utf16le || options.utf16be)) {
        auto scanUtf16 = [&](bool little) -> bool {
            for (uint64_t i = 0; i + 1 < n;) {
                if ((i & 0x3FFFFF) == 0) {
                    token.throwIfCancelled();
                    reportProgress(progress, n + (i / 2), n * 3);
                }
                if ((i & 1u) != 0) {
                    ++i;
                    continue;
                }
                auto unitAt = [&](uint64_t p) -> uint16_t {
                    const uint8_t a = data[static_cast<size_t>(p)];
                    const uint8_t b = data[static_cast<size_t>(p + 1)];
                    return little ? uint16_t(a | (uint16_t(b) << 8)) : uint16_t((uint16_t(a) << 8) | b);
                };
                const uint64_t start = i;
                QString text;
                int chars = 0;
                uint64_t j = i;
                while (j + 1 < n) {
                    const uint16_t u = unitAt(j);
                    if (u >= 0xD800 && u <= 0xDBFF) {
                        if (j + 3 >= n)
                            break;
                        const uint16_t lo = unitAt(j + 2);
                        if (lo < 0xDC00 || lo > 0xDFFF)
                            break;
                        const char32_t cp = 0x10000 + ((char32_t(u - 0xD800) << 10) | (lo - 0xDC00));
                        if (chars < static_cast<int>(maxLen))
                            text.append(QString::fromUcs4(&cp, 1));
                        ++chars;
                        j += 4;
                        continue;
                    }
                    if (u >= 0xDC00 && u <= 0xDFFF)
                        break;
                    if (u < 0x20 || u == 0x7F || (u >= 0x80 && u < 0xA0) || !QChar::isPrint(u))
                        break;
                    if (chars < static_cast<int>(maxLen))
                        text.append(QChar(u));
                    ++chars;
                    j += 2;
                }
                if (chars >= static_cast<int>(minLength)) {
                    if (!emitString(start, j - start, little ? QStringLiteral("UTF-16LE") : QStringLiteral("UTF-16BE"), text))
                        return false;
                    i = j > start ? j : start + 2;
                } else {
                    i = start + 2;
                }
            }
            return true;
        };
        if (options.utf16le && !scanUtf16(true))
            result.truncated = true;
        if (!result.truncated && options.utf16be)
            scanUtf16(false);
    }
    result.totalFound = result.strings.size();
    reportProgress(progress, n * 3, n * 3);
    return result;
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

SignatureScanResult scanSignatures(const ByteSource &source, const SignatureOptions &options, const CancellationToken &token,
                                   const ProgressFn &progress)
{
    SignatureScanResult result;
    const Bytes data = source.all();
    const uint64_t n = data.size();
    const uint32_t maxHits = std::clamp<uint32_t>(options.maxHits, 1, 100000);
    auto addHit = [&](uint64_t off, const QString &name, const QString &category, const QString &confidence,
                      const QString &detail, uint32_t length) -> bool {
        if (result.hits.size() >= maxHits) {
            result.truncated = true;
            return false;
        }
        result.hits.push_back({off, name, category, confidence, detail, length});
        return true;
    };
    auto match = [&](uint64_t pos, std::initializer_list<uint8_t> pat) -> bool {
        if (pos + pat.size() > n)
            return false;
        size_t k = 0;
        for (uint8_t b : pat) {
            if (data[static_cast<size_t>(pos + k)] != b)
                return false;
            ++k;
        }
        return true;
    };
    auto matchGuid = [&](uint64_t pos, const std::array<uint8_t, 16> &pat) -> bool {
        if (pos + 16 > n)
            return false;
        return std::memcmp(data.data() + pos, pat.data(), 16) == 0;
    };

    struct GuidPattern {
        std::array<uint8_t, 16> bytes;
        const char *name;
    };
    const auto guidBytes = [](const char *canonical) {
        const Guid g = *Guid::parse(canonical);
        return g.bytes();
    };
    const std::array<GuidPattern, 6> guidPatterns = {{
        {guidBytes("8C8CE578-8A3D-4F1C-9935-896185C32DD3"), "EFI Firmware File System 2 GUID byte pattern"},
        {guidBytes("5473C07A-3DCB-4DCA-BD6F-1E9689E7349A"), "EFI Firmware File System 3 GUID byte pattern"},
        {guidBytes("7A9354D9-0468-444A-81CE-0BF617D890DF"), "EFI Firmware File System (FFS1) GUID byte pattern"},
        {guidBytes("EE4E5898-3914-4259-9D6E-DC7BD79403CF"), "LZMA GUID-defined section GUID byte pattern"},
        {guidBytes("A31280AD-481E-41B6-95E8-127F4C984779"), "Tiano custom decompression GUID byte pattern"},
        {guidBytes("6DCBD5ED-E82D-4C44-BDA1-7194199AD92A"), "FMP capsule GUID byte pattern"},
    }};

    uint64_t nextProgress = 0;
    for (uint64_t i = 0; i < n; ++i) {
        if (i >= nextProgress) {
            token.throwIfCancelled();
            reportProgress(progress, i, n);
            nextProgress = i + 4 * 1024 * 1024;
        }
        const uint8_t b = data[static_cast<size_t>(i)];
        if (b == 'M') {
            if (match(i, {'M', 'Z'}) && i + 64 <= n) {
                const uint32_t peOff = loadU32(data.data() + i + 0x3C, Endian::Little);
                if (peOff >= 64 && i + uint64_t(peOff) + 24 <= n && std::memcmp(data.data() + i + peOff, "PE\0\0", 4) == 0) {
                    const uint16_t machine = loadU16(data.data() + i + peOff + 4, Endian::Little);
                    const uint16_t sections = loadU16(data.data() + i + peOff + 6, Endian::Little);
                    const uint16_t optSize = loadU16(data.data() + i + peOff + 20, Endian::Little);
                    if (sections > 0 && sections <= 96 && optSize >= 64 && i + uint64_t(peOff) + 24 + optSize <= n) {
                        const uint16_t magic = loadU16(data.data() + i + peOff + 24, Endian::Little);
                        if (magic == 0x10B || magic == 0x20B) {
                            if (!addHit(i, QStringLiteral("PE/COFF image"), QStringLiteral("executable"),
                                        QStringLiteral("validated"),
                                        tr("MZ stub, PE signature, %1 sections, machine 0x%2, optional header magic 0x%3.")
                                            .arg(sections)
                                            .arg(machine, 4, 16, QLatin1Char('0'))
                                            .arg(magic, 4, 16, QLatin1Char('0')),
                                        0))
                                break;
                        }
                    }
                }
            }
        } else if (b == 'V') {
            if (match(i, {'V', 'Z'}) && i + 40 <= n) {
                const uint8_t sections = data[static_cast<size_t>(i + 4)];
                const uint16_t machine = loadU16(data.data() + i + 2, Endian::Little);
                if (sections > 0 && sections <= 96 && i + 40 + uint64_t(sections) * 40 <= n && machine != 0) {
                    if (!addHit(i, QStringLiteral("UEFI TE image"), QStringLiteral("executable"), QStringLiteral("validated"),
                                tr("VZ signature, %1 sections, machine 0x%2.").arg(sections).arg(machine, 4, 16, QLatin1Char('0')), 0))
                        break;
                }
            }
        } else if (b == 0x7F) {
            if (match(i, {0x7F, 'E', 'L', 'F'}) && i + 52 <= n) {
                const uint8_t cls = data[static_cast<size_t>(i + 4)];
                const uint8_t enc = data[static_cast<size_t>(i + 5)];
                if ((cls == 1 || cls == 2) && (enc == 1 || enc == 2) && data[static_cast<size_t>(i + 6)] == 1 && i + (cls == 2 ? 64u : 52u) <= n) {
                    const Endian e = enc == 1 ? Endian::Little : Endian::Big;
                    const uint16_t type = loadU16(data.data() + i + 16, e);
                    const uint16_t machine = loadU16(data.data() + i + 18, e);
                    if (type != 0 && machine != 0) {
                        if (!addHit(i, QStringLiteral("ELF image"), QStringLiteral("executable"), QStringLiteral("validated"),
                                    tr("ELF%1 header, %2 endian, type %3, machine %4.").arg(cls == 2 ? 64 : 32).arg(enc == 1 ? QStringLiteral("little") : QStringLiteral("big")).arg(type).arg(machine), 0))
                            break;
                    }
                }
            }
        } else if (b == '_') {
            if (i >= 0x28 && match(i, {'_', 'F', 'V', 'H'})) {
                const uint64_t fvOff = i - 0x28;
                uint64_t fvLen = 0;
                if ((fvOff & 7u) == 0 && validFvAt(source, fvOff, fvLen)) {
                    const Guid fsGuid = Guid::fromRaw(data.data() + fvOff + 0x10);
                    if (!addHit(fvOff, QStringLiteral("UEFI firmware volume"), QStringLiteral("firmware"),
                                QStringLiteral("validated"),
                                tr("_FVH signature, validated block map and header checksum, file-system GUID %1.")
                                    .arg(QString::fromStdString(fsGuid.toString())),
                                static_cast<uint32_t>(std::min<uint64_t>(fvLen, 0xFFFFFFFFu))))
                        break;
                }
            }
        } else if (b == 'R') {
            if (match(i, {'R', 'S', 'D', ' ', 'P', 'T', 'R', ' '}) && i + 20 <= n) {
                const uint8_t rev = data[static_cast<size_t>(i + 15)];
                uint32_t len = 20;
                bool ok = rev <= 2;
                if (rev == 2) {
                    if (i + 36 <= n) {
                        len = loadU32(data.data() + i + 20, Endian::Little);
                        if (len < 36 || len > 4096 || i + len > n)
                            ok = false;
                    } else {
                        ok = false;
                    }
                }
                if (ok) {
                    uint32_t sum = 0;
                    for (uint32_t k = 0; k < 20; ++k)
                        sum += data[static_cast<size_t>(i + k)];
                    ok = (sum & 0xFFu) == 0;
                    if (ok && rev == 2) {
                        uint32_t sum2 = 0;
                        for (uint32_t k = 0; k < len; ++k)
                            sum2 += data[static_cast<size_t>(i + k)];
                        ok = (sum2 & 0xFFu) == 0;
                    }
                }
                if (ok) {
                    if (!addHit(i, QStringLiteral("ACPI RSDP"), QStringLiteral("acpi"), QStringLiteral("validated"),
                                tr("RSD PTR signature with valid checksum(s), revision %1.").arg(rev), len))
                        break;
                }
            }
        } else if (b == 'F' || b == 'A' || b == 'S' || b == 'D' || b == 'H' || b == 'X') {
            if (i + 36 <= n) {
                static const char *sigs[] = {"FACP", "APIC", "MCFG", "SRAT", "SLIT", "DSDT", "SSDT", "RSDT", "XSDT", "HPET", "DMAR"};
                bool known = false;
                const char *matchedSig = nullptr;
                for (const char *s : sigs) {
                    if (std::memcmp(data.data() + i, s, 4) == 0) {
                        known = true;
                        matchedSig = s;
                        break;
                    }
                }
                if (known) {
                    uint32_t len = 0;
                    if (validAcpiAt(source, i, len)) {
                        if (!addHit(i, tr("ACPI table %1").arg(QString::fromLatin1(matchedSig, 4)), QStringLiteral("acpi"),
                                    QStringLiteral("validated"),
                                    tr("Recognized signature, in-bounds length %1 and valid table checksum.").arg(len), len))
                            break;
                    }
                }
            }
        } else if (b == 0x1F && match(i, {0x1F, 0x8B, 0x08})) {
            if (!addHit(i, QStringLiteral("GZIP header candidate"), QStringLiteral("compressed-candidate"),
                        QStringLiteral("heuristic"), tr("Bytes 1F 8B 08 match a GZIP stream header; data was not decompressed."), 3))
                break;
        } else if (b == 0xFD && match(i, {0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00})) {
            if (!addHit(i, QStringLiteral("XZ header candidate"), QStringLiteral("compressed-candidate"),
                        QStringLiteral("heuristic"), tr("Bytes FD 37 7A 58 5A 00 match an XZ stream header; data was not decompressed."), 6))
                break;
        } else if (b == 0x28 && match(i, {0x28, 0xB5, 0x2F, 0xFD})) {
            if (!addHit(i, QStringLiteral("Zstandard frame candidate"), QStringLiteral("compressed-candidate"),
                        QStringLiteral("heuristic"), tr("Bytes 28 B5 2F FD match a Zstandard frame magic; data was not decompressed."), 4))
                break;
        } else if (b == 0x04 && match(i, {0x04, 0x22, 0x4D, 0x18})) {
            if (!addHit(i, QStringLiteral("LZ4 frame candidate"), QStringLiteral("compressed-candidate"),
                        QStringLiteral("heuristic"), tr("Bytes 04 22 4D 18 match an LZ4 frame magic; data was not decompressed."), 4))
                break;
        } else {
            for (const auto &gp : guidPatterns) {
                if (b == gp.bytes[0] && matchGuid(i, gp.bytes)) {
                    if (!addHit(i, QString::fromLatin1(gp.name), QStringLiteral("guid-pattern"), QStringLiteral("heuristic"),
                                tr("Exact 16-byte GUID pattern. This identifies only the byte pattern, not a validated structure."), 16))
                        return result;
                }
            }
        }
    }
    result.scannedBytes = n;
    reportProgress(progress, n, n);
    return result;
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

StatisticsResult computeStatistics(const ByteSource &source, const StatisticsOptions &options, const CancellationToken &token,
                                   const ProgressFn &progress)
{
    StatisticsResult result;
    const Bytes data = source.all();
    const uint64_t n = data.size();
    result.totalBytes = n;
    if (n == 0)
        return result;
    const uint64_t minRun = std::max<uint64_t>(1, options.minRunLength);

    uint64_t zeroRunStart = 0, erasedRunStart = 0;
    bool inZero = false, inErased = false;
    uint64_t printable = 0;
    uint64_t nextProgress = 0;
    for (uint64_t i = 0; i < n; ++i) {
        if (i >= nextProgress) {
            token.throwIfCancelled();
            reportProgress(progress, i, n * 2);
            nextProgress = i + 4 * 1024 * 1024;
        }
        const uint8_t b = data[static_cast<size_t>(i)];
        ++result.byteFrequency[b];
        if (b >= 0x20 && b <= 0x7E)
            ++printable;
        if (b != 0)
            result.nonZeroModulo8[static_cast<size_t>(i & 7u)]++;
        if (b == 0) {
            ++result.zeroBytes;
            if (!inZero) {
                inZero = true;
                zeroRunStart = i;
            }
        } else if (inZero) {
            inZero = false;
            const uint64_t len = i - zeroRunStart;
            if (len >= minRun) {
                ++result.zeroRunCount;
                if (result.zeroRuns.size() < options.maxRunResults)
                    result.zeroRuns.push_back({zeroRunStart, len});
            }
        }
        if (b == 0xFF) {
            ++result.erasedBytes;
            if (!inErased) {
                inErased = true;
                erasedRunStart = i;
            }
        } else if (inErased) {
            inErased = false;
            const uint64_t len = i - erasedRunStart;
            if (len >= minRun) {
                ++result.erasedRunCount;
                if (result.erasedRuns.size() < options.maxRunResults)
                    result.erasedRuns.push_back({erasedRunStart, len});
            }
        }
    }
    if (inZero) {
        const uint64_t len = n - zeroRunStart;
        if (len >= minRun) {
            ++result.zeroRunCount;
            if (result.zeroRuns.size() < options.maxRunResults)
                result.zeroRuns.push_back({zeroRunStart, len});
        }
    }
    if (inErased) {
        const uint64_t len = n - erasedRunStart;
        if (len >= minRun) {
            ++result.erasedRunCount;
            if (result.erasedRuns.size() < options.maxRunResults)
                result.erasedRuns.push_back({erasedRunStart, len});
        }
    }
    result.printableRatio = static_cast<double>(printable) / static_cast<double>(n);

    uint64_t blockSize = 4096;
    const uint64_t maxBlocks = std::clamp<uint64_t>(options.maxBlocks, 16, 65536);
    while (blockSize < (1ULL << 24) && (n / blockSize) > maxBlocks)
        blockSize <<= 1;
    result.duplicateBlockSize = blockSize;
    const uint64_t blocks = n / blockSize;
    if (blocks >= 2 && blocks <= 1'000'000) {
        result.analyzedBlocks = blocks;
        std::map<QByteArray, std::vector<uint64_t>> buckets;
        QCryptographicHash hash(QCryptographicHash::Sha256);
        for (uint64_t bi = 0; bi < blocks; ++bi) {
            if ((bi & 0xFFu) == 0) {
                token.throwIfCancelled();
                reportProgress(progress, n + (bi * blockSize), n * 2);
            }
            hash.reset();
            hash.addData(QByteArrayView(reinterpret_cast<const char *>(data.data() + bi * blockSize),
                                        static_cast<qsizetype>(blockSize)));
            buckets[hash.result()].push_back(bi * blockSize);
        }
        for (auto &entry : buckets) {
            token.throwIfCancelled();
            if (entry.second.size() < 2)
                continue;
            // Verify byte equality against the first occurrence to guard against theoretical hash collisions.
            const uint64_t first = entry.second.front();
            DuplicateBlockGroup group;
            group.blockSize = blockSize;
            group.sha256Hex = QString::fromLatin1(entry.first.toHex());
            group.offsets.push_back(first);
            for (size_t k = 1; k < entry.second.size(); ++k) {
                const uint64_t off = entry.second[k];
                if (std::memcmp(data.data() + first, data.data() + off, static_cast<size_t>(blockSize)) == 0) {
                    ++group.occurrences;
                    if (group.offsets.size() < 16)
                        group.offsets.push_back(off);
                }
            }
            group.occurrences += 1;
            if (group.occurrences >= 2) {
                ++result.duplicateGroups;
                if (result.duplicates.size() < options.maxDuplicateGroups)
                    result.duplicates.push_back(std::move(group));
                else
                    result.truncated = true;
            }
        }
    }
    reportProgress(progress, n * 2, n * 2);
    return result;
}

// ---------------------------------------------------------------------------
// Hex inspection
// ---------------------------------------------------------------------------

HexInspection inspectBytes(Bytes bytes, uint64_t baseOffset)
{
    HexInspection out;
    out.offset = baseOffset;
    out.requestedLength = bytes.size();
    out.availableLength = bytes.size();
    out.bytes = toQByteArray(bytes.first(std::min<size_t>(bytes.size(), 64)));
    out.sha256 = sha256Raw(bytes);
    if (bytes.empty())
        return out;

    auto add = [&](const QString &name, const QString &value) { out.fields.push_back({name, value}); };
    add(tr("Offset"), QStringLiteral("0x%1").arg(baseOffset, 8, 16, QLatin1Char('0')));
    add(tr("Length"), tr("%1 byte(s)").arg(bytes.size()));
    add(tr("Bytes (first %1)").arg(std::min<size_t>(bytes.size(), 64)), bytesToHex(bytes.first(std::min<size_t>(bytes.size(), 64)), false, true));

    QString ascii;
    for (uint8_t b : bytes.first(std::min<size_t>(bytes.size(), 64)))
        ascii.append((b >= 0x20 && b <= 0x7E) ? QChar(b) : QChar('.'));
    add(tr("ASCII"), ascii);

    auto has = [&](uint64_t n) { return bytes.size() >= n; };
    if (has(1)) {
        const uint8_t u8 = bytes[0];
        add(tr("Unsigned 8-bit"), QStringLiteral("%1 (0x%2)").arg(u8).arg(u8, 2, 16, QLatin1Char('0')));
        add(tr("Signed 8-bit"), QString::number(static_cast<int8_t>(u8)));
    }
    if (has(2)) {
        const uint16_t le = loadU16(bytes.data(), Endian::Little);
        const uint16_t be = loadU16(bytes.data(), Endian::Big);
        add(tr("Unsigned 16-bit LE / BE"), QStringLiteral("%1 / %2").arg(le).arg(be));
        add(tr("Signed 16-bit LE / BE"), QStringLiteral("%1 / %2").arg(static_cast<int16_t>(le)).arg(static_cast<int16_t>(be)));
    }
    if (has(4)) {
        const uint32_t le = loadU32(bytes.data(), Endian::Little);
        const uint32_t be = loadU32(bytes.data(), Endian::Big);
        add(tr("Unsigned 32-bit LE / BE"), QStringLiteral("%1 / %2").arg(le).arg(be));
        add(tr("Signed 32-bit LE / BE"), QStringLiteral("%1 / %2").arg(static_cast<int32_t>(le)).arg(static_cast<int32_t>(be)));
        float f = 0;
        std::memcpy(&f, &le, sizeof(f));
        add(tr("Float32 LE"), [&]() {
            QString s = QString::number(static_cast<double>(f), 'g', 9);
            if (!s.contains(QLatin1Char('e')) && !s.contains(QLatin1Char('E')) && s.contains(QLatin1Char('.'))) {
                while (s.endsWith(QLatin1Char('0')))
                    s.chop(1);
                if (s.endsWith(QLatin1Char('.')))
                    s.chop(1);
            }
            return s;
        }());
    }
    if (has(8)) {
        const uint64_t le = loadU64(bytes.data(), Endian::Little);
        const uint64_t be = loadU64(bytes.data(), Endian::Big);
        add(tr("Unsigned 64-bit LE / BE"), QStringLiteral("%1 / %2").arg(le).arg(be));
        add(tr("Signed 64-bit LE / BE"), QStringLiteral("%1 / %2").arg(static_cast<int64_t>(le)).arg(static_cast<int64_t>(be)));
        double d = 0;
        std::memcpy(&d, &le, sizeof(d));
        add(tr("Float64 LE"), [&]() {
            QString s = QString::number(d, 'g', 17);
            if (!s.contains(QLatin1Char('e')) && !s.contains(QLatin1Char('E')) && s.contains(QLatin1Char('.'))) {
                while (s.endsWith(QLatin1Char('0')))
                    s.chop(1);
                if (s.endsWith(QLatin1Char('.')))
                    s.chop(1);
            }
            return s;
        }());
    }
    if (has(16)) {
        add(tr("GUID (EFI mixed-endian)"), QString::fromStdString(Guid::fromRaw(bytes.data()).toString()));
    }

    // Bit view of the first up to 8 bytes, most-significant bit first within each byte.
    QString bits;
    const size_t bitBytes = std::min<size_t>(bytes.size(), 8);
    for (size_t i = 0; i < bitBytes; ++i) {
        if (i)
            bits.append(QLatin1Char(' '));
        for (int bit = 7; bit >= 0; --bit)
            bits.append(((bytes[i] >> bit) & 1u) ? QLatin1Char('1') : QLatin1Char('0'));
    }
    add(tr("Bits (first %1 byte(s), MSB first)").arg(bitBytes), bits);

    const QByteArray previewBytes = toQByteArray(bytes.first(std::min<size_t>(bytes.size(), 64)));
    if (bytes.size() >= 2 && bytes.size() % 2 == 0) {
        QStringDecoder dec(QStringDecoder::Utf16LE);
        const QString s = dec.decode(previewBytes);
        if (!dec.hasError() && !s.isEmpty())
            add(tr("UTF-16LE"), s);
    }
    {
        QStringDecoder dec(QStringDecoder::Utf8);
        const QString s = dec.decode(previewBytes);
        if (!dec.hasError() && !s.isEmpty())
            add(tr("UTF-8"), s);
    }
    add(tr("SHA-256 of selection"), QString::fromLatin1(out.sha256.toHex()));
    return out;
}

// ---------------------------------------------------------------------------
// Security / integrity review
// ---------------------------------------------------------------------------

std::vector<Finding> buildSecurityReview(const ReviewInputs &inputs)
{
    std::vector<Finding> findings;
    auto add = [&](const QString &category, const QString &severity, const QString &confidence, const QString &title,
                   const QString &description, const QString &evidence, const QString &specRef,
                   const QString &recommendation, const QString &source, uint64_t offset, uint64_t length) {
        if (findings.size() >= 2000)
            return;
        Finding f;
        f.id = QStringLiteral("F-%1").arg(findings.size() + 1, 4, 10, QLatin1Char('0'));
        f.category = category;
        f.severity = severity;
        f.confidence = confidence;
        f.title = title;
        f.description = description;
        f.evidence = evidence;
        f.specRef = specRef;
        f.recommendation = recommendation;
        f.source = source;
        f.offset = offset;
        f.length = length;
        findings.push_back(std::move(f));
    };

    if (inputs.image && inputs.image->root) {
        struct Pending {
            const FirmwareNode *node;
        };
        std::vector<const FirmwareNode *> stack;
        stack.push_back(inputs.image->root.get());
        std::map<std::string, std::vector<const FirmwareNode *>> guidFiles;
        while (!stack.empty()) {
            const FirmwareNode *node = stack.back();
            stack.pop_back();
            if (node->type == NodeType::File && node->guid && !node->guid->isNil() && !node->guid->isErased())
                guidFiles[node->guid->toString()].push_back(node);

            const QString display = fileDisplay(const_cast<FirmwareNode *>(node));
            const QString spec = specRefForNode(node);
            const QString evidence = node->warnings.join(QStringLiteral(" | "));
            if (node->integrity == QStringLiteral("invalid")) {
                const bool high = node->type == NodeType::FirmwareVolume || node->type == NodeType::Image || node->type == NodeType::File || node->type == NodeType::Capsule;
                add(QStringLiteral("structural-integrity"), high ? QStringLiteral("high") : QStringLiteral("medium"),
                    QStringLiteral("confirmed"),
                    qtr("Structural integrity issue in %1").arg(display),
                    qtr("The parser found a confirmed structural inconsistency in this node. This describes the file structure, not an exploit or a vulnerability."),
                    evidence.isEmpty() ? qtr("Node integrity marked invalid by the structural parser.") : evidence,
                    spec, qtr("Inspect the surrounding region in an isolated copy; do not flash or execute the image based on this analysis."),
                    node->provenance, node->physicalOffset, node->size);
            } else if (node->integrity == QStringLiteral("unsupported")) {
                add(QStringLiteral("parser-limitation"), QStringLiteral("info"), QStringLiteral("parser-limitation"),
                    qtr("Unsupported structure: %1").arg(display),
                    qtr("The structure was recognized, but this build cannot fully decode it. Its raw bytes remain available and no integrity conclusion is drawn."),
                    evidence.isEmpty() ? node->detail : evidence, spec,
                    qtr("Use the raw region or a future decoder; do not treat the unsupported payload as validated."),
                    node->provenance, node->physicalOffset, node->size);
            } else if (!node->warnings.isEmpty() && node->type != NodeType::Image) {
                add(QStringLiteral("structural-observation"), QStringLiteral("low"), QStringLiteral("confirmed"),
                    qtr("Parser warning in %1").arg(display),
                    qtr("The parser emitted a structural warning while this node was still usable."),
                    evidence, spec, qtr("Review the warning together with the node's raw bytes."),
                    node->provenance, node->physicalOffset, node->size);
            }
            if (node->type == NodeType::CompressedSection && !node->supported) {
                // Already represented by the parser-limitation finding above; keep the duplicate out.
            }
            for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
                stack.push_back(it->get());
        }
        for (const QString &warning : inputs.image->warnings) {
            add(QStringLiteral("parser-limitation"), QStringLiteral("info"), QStringLiteral("parser-limitation"),
                qtr("Image-level parser notice"), warning, warning, QString(),
                qtr("Review the affected region; this notice may indicate a parser limit or an unsupported layout."),
                qtr("Image scan"), 0, inputs.image->imageSize);
        }
        // Duplicate file GUIDs: a factual observation, not an assertion of tampering.
        int duplicateGroups = 0;
        for (const auto &[guid, nodes] : guidFiles) {
            if (nodes.size() < 2 || ++duplicateGroups > 32)
                continue;
            QStringList offsets;
            for (const FirmwareNode *n : nodes)
                offsets << formatOffset(n->physicalOffset);
            add(QStringLiteral("structural-observation"), QStringLiteral("info"), QStringLiteral("confirmed"),
                qtr("File GUID %1 appears on %2 FFS files").arg(QString::fromStdString(guid)).arg(nodes.size()),
                qtr("Duplicate file GUIDs are permitted in firmware images (for example replacement or alternative instances) and are reported only as a factual structural observation."),
                qtr("Physical offsets: %1").arg(offsets.join(QStringLiteral(", "))),
                qtr("UEFI Platform Initialization Specification, Volume 3: Firmware File System"),
                qtr("Resolve each occurrence by volume and offset when interpreting this GUID."),
                nodes.front()->provenance, nodes.front()->physicalOffset, 0);
        }
    }

    if (inputs.acpi) {
        for (const AcpiTable &table : inputs.acpi->tables) {
            const bool checksumProblem = !table.checksumValid;
            if (!checksumProblem && table.warnings.isEmpty() && !table.truncated)
                continue;
            const QString severity = (checksumProblem || table.truncated) ? QStringLiteral("medium") : QStringLiteral("low");
            const QString evidence = table.warnings.join(QStringLiteral(" | "));
            add(QStringLiteral("acpi-integrity"), severity, QStringLiteral("confirmed"),
                qtr("ACPI table %1: validation issue").arg(table.signature),
                checksumProblem ? qtr("The declared table bytes do not satisfy the ACPI checksum. This is a confirmed integrity mismatch in the supplied bytes.")
                                : qtr("The ACPI table structure has validation warnings; fields may be truncated or malformed."),
                evidence.isEmpty() ? qtr("Checksum mismatch") : evidence,
                qtr("ACPI Specification, table header checksum"),
                qtr("Validate the table against the platform's ACPI dump before drawing conclusions about firmware behavior."),
                qtr("ACPI scan"), table.offset, table.declaredLength);
        }
    }

    if (inputs.executables) {
        int exeFindings = 0;
        for (const ExecutableInfo &exe : *inputs.executables) {
            if (++exeFindings > 128)
                break;
            if (!exe.warnings.isEmpty()) {
                add(QStringLiteral("executable-structure"), exe.truncated ? QStringLiteral("medium") : QStringLiteral("low"),
                    QStringLiteral("confirmed"),
                    qtr("Executable metadata warning (%1)").arg(exe.format),
                    qtr("Static inspection of the executable header produced warnings. The image was not executed."),
                    exe.warnings.join(QStringLiteral(" | ")),
                    qtr("PE/COFF specification, or the UEFI Platform Initialization Specification for TE images"),
                    qtr("Inspect the affected section or directory in the hexadecimal viewer."),
                    qtr("Executable analyzer"), 0, exe.size);
            }
            if (exe.hasCertificateTable) {
                add(QStringLiteral("signature-status"), QStringLiteral("info"), QStringLiteral("confirmed"),
                    qtr("Executable certificate table present (not verified)"),
                    qtr("A certificate table is present, but FirmwareScope has not validated signatures, certificate chains, revocation or platform trust anchors."),
                    qtr("Certificate table: file offset 0x%1, %2 bytes.").arg(exe.certificateOffset, 0, 16).arg(exe.certificateSize),
                    qtr("Authenticode / PE attribute certificate table"),
                    qtr("Verify signatures with an independently trusted verification workflow if authenticity is required."),
                    qtr("Executable analyzer"), exe.certificateOffset, exe.certificateSize);
            }
            for (const auto &section : exe.sections) {
                if (section.executable && section.writable) {
                    add(QStringLiteral("security-observation"), QStringLiteral("info"), QStringLiteral("heuristic"),
                        qtr("Section '%1' is both writable and executable").arg(section.name),
                        qtr("Section characteristics permit both write and execute access. This is a structural observation, not proof of a vulnerability or malicious behavior."),
                        qtr("Section characteristics: %1, raw offset 0x%2, raw size %3.")
                            .arg(section.characteristicsText)
                            .arg(section.rawOffset, 0, 16)
                            .arg(section.rawSize),
                        qtr("PE/COFF specification, section flags"),
                        qtr("Review whether the runtime loader or memory protection policy makes this section writable at execution time."),
                        qtr("Executable analyzer"), section.rawOffset, section.rawSize);
                }
            }
        }
    }

    if (inputs.entropy && inputs.entropy->ok) {
        const auto &points = inputs.entropy->points;
        size_t i = 0;
        int groups = 0;
        while (i < points.size() && groups < 32) {
            if (points[i].length != inputs.entropy->windowSize || points[i].entropy < 7.5) {
                ++i;
                continue;
            }
            const uint64_t start = points[i].offset;
            double maxE = points[i].entropy;
            size_t j = i + 1;
            while (j < points.size() && points[j].offset == points[j - 1].offset + points[j - 1].length && points[j].length == inputs.entropy->windowSize && points[j].entropy >= 7.5) {
                maxE = std::max(maxE, points[j].entropy);
                ++j;
            }
            const uint64_t end = points[j - 1].offset + points[j - 1].length;
            ++groups;
            add(QStringLiteral("entropy-observation"), QStringLiteral("info"), QStringLiteral("heuristic"),
                qtr("High entropy region (possible compression, encryption or random data)"),
                qtr("Shannon entropy is at least 7.50 bits/byte across this region. High entropy may indicate compression, encryption, already-compressed media or random data; it is not proof of encryption or malicious content."),
                qtr("%1 consecutive %2-byte windows, entropy %3 to %4 bits/byte.")
                    .arg(j - i)
                    .arg(inputs.entropy->windowSize)
                    .arg(points[i].entropy, 0, 'f', 2)
                    .arg(maxE, 0, 'f', 2),
                QString(),
                qtr("Correlate this region with firmware structure boundaries and inspect it in the hexadecimal viewer."),
                qtr("Entropy analyzer"), start, end - start);
            i = j;
        }
    }

    if (findings.empty()) {
        add(QStringLiteral("scope-note"), QStringLiteral("info"), QStringLiteral("confirmed"),
            qtr("No structural integrity anomalies found within parser scope"),
            qtr("No anomalies were detected by the implemented structural checks. This is not a security certification, an authenticity claim or proof that the firmware is safe; signatures and unsupported formats are not verified."),
            qtr("Parser checks completed without findings."), QString(),
            qtr("Treat this result as one input to a broader review."),
            qtr("Integrity review"), 0, inputs.image ? inputs.image->imageSize : 0);
    }

    std::stable_sort(findings.begin(), findings.end(), [](const Finding &a, const Finding &b) {
        return severityRank(a.severity) < severityRank(b.severity);
    });
    for (size_t i = 0; i < findings.size(); ++i)
        findings[i].id = QStringLiteral("F-%1").arg(i + 1, 4, 10, QLatin1Char('0'));
    return findings;
}

} // namespace fs
