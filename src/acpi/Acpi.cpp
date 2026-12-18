#include "acpi/Acpi.h"

#include "firmware/FirmwareParser.h"

#include <QCoreApplication>
#include <QSet>

#include <algorithm>
#include <array>
#include <cstring>

namespace fs {
namespace {

constexpr int kMaxTables = 4096;
constexpr int kMaxFirmwareTables = 2048;
constexpr uint32_t kMaxTableLength = 64u * 1024u * 1024u;
constexpr uint64_t kMaxAmlScanBytes = 4ULL * 1024 * 1024;
constexpr int kMaxAmlCandidates = 64;

QString tr(const char *text)
{
    return QCoreApplication::translate("Acpi", text);
}

QString hex(uint64_t v, int width = 0)
{
    return QStringLiteral("0x%1").arg(v, width, 16, QLatin1Char('0'));
}

QString asciiField(Bytes data, uint64_t off, uint64_t len)
{
    if (!checkedRange(off, len, data.size()))
        return {};
    QString s;
    s.reserve(static_cast<qsizetype>(len));
    for (uint64_t i = 0; i < len; ++i) {
        const uint8_t c = data[static_cast<size_t>(off + i)];
        if (c == 0)
            break;
        if (c >= 0x20 && c < 0x7F)
            s.append(QChar(c));
        else
            s.append(QChar('?'));
    }
    return s.trimmed();
}

bool isKnownSignature(const char *sig)
{
    static constexpr std::array<const char *, 20> sigs = {
        "FACP",
        "APIC",
        "MCFG",
        "SRAT",
        "SLIT",
        "DSDT",
        "SSDT",
        "RSDT",
        "XSDT",
        "HPET",
        "DMAR",
        "BERT",
        "BGRT",
        "FPDT",
        "TPM2",
        "SPCR",
        "EINJ",
        "ERST",
        "HEST",
        "SRAT",
    };
    for (const char *s : sigs) {
        if (std::memcmp(sig, s, 4) == 0)
            return true;
    }
    return false;
}

void addField(AcpiTable &t, const QString &name, const QString &value)
{
    t.fields.push_back({name, value});
}

void addWarning(AcpiTable &t, const QString &text)
{
    if (t.warnings.size() < 32)
        t.warnings.append(text);
}

bool isAmlLeadChar(uint8_t c)
{
    return c == '_' || (c >= 'A' && c <= 'Z');
}

bool isAmlNameChar(uint8_t c)
{
    return isAmlLeadChar(c) || (c >= '0' && c <= '9');
}

bool parseAmlNameSeg(Bytes data, size_t &pos, QString &out)
{
    if (pos + 4 > data.size())
        return false;
    if (!isAmlLeadChar(data[pos]))
        return false;
    for (size_t i = 1; i < 4; ++i) {
        if (!isAmlNameChar(data[pos + i]))
            return false;
    }
    for (size_t i = 0; i < 4; ++i)
        out.append(QChar(data[pos + i]));
    pos += 4;
    return true;
}

bool parseAmlNameString(Bytes data, size_t &pos, QString &out)
{
    out.clear();
    if (pos >= data.size())
        return false;
    while (pos < data.size() && (data[pos] == 0x5C || data[pos] == 0x5E)) {
        out.append(data[pos] == 0x5C ? QLatin1Char('\\') : QLatin1Char('^'));
        ++pos;
    }
    if (pos >= data.size())
        return false;
    const uint8_t lead = data[pos];
    if (lead == 0x00) {
        ++pos;
        return !out.isEmpty();
    }
    if (lead == 0x2E) {
        ++pos;
        QString a, b;
        if (!parseAmlNameSeg(data, pos, a) || !parseAmlNameSeg(data, pos, b))
            return false;
        if (!out.isEmpty() && out != QStringLiteral("\\"))
            out.append(QLatin1Char('.'));
        out += a + QLatin1Char('.') + b;
        return true;
    }
    if (lead == 0x2F) {
        ++pos;
        if (pos >= data.size())
            return false;
        const uint8_t count = data[pos++];
        if (count == 0 || count > 32)
            return false;
        for (uint8_t i = 0; i < count; ++i) {
            QString seg;
            if (!parseAmlNameSeg(data, pos, seg))
                return false;
            if (!out.isEmpty() && out != QStringLiteral("\\"))
                out.append(QLatin1Char('.'));
            out += seg;
        }
        return true;
    }
    QString seg;
    if (!parseAmlNameSeg(data, pos, seg))
        return false;
    if (!out.isEmpty() && out != QStringLiteral("\\"))
        out.append(QLatin1Char('.'));
    out += seg;
    return true;
}

/// Decode AML PkgLength at pos. Returns true and advances pos past the encoding; `length` is the
/// declared package length including the PkgLength bytes themselves.
bool decodeAmlPkgLength(Bytes data, size_t &pos, uint64_t &length)
{
    if (pos >= data.size())
        return false;
    const uint64_t start = pos;
    const uint8_t lead = data[pos++];
    const int extra = lead >> 6;
    if (static_cast<size_t>(extra) > data.size() - pos)
        return false;
    uint64_t value = lead & 0x0Fu;
    for (int i = 0; i < extra; ++i)
        value |= uint64_t(data[pos++]) << (4 + 8 * i);
    if (value < pos - start || value > data.size() - start)
        return false;
    length = value;
    return true;
}

void inspectAmlMetadata(Bytes body, uint64_t availableLen, AcpiTable &t)
{
    if (availableLen <= 36)
        return;
    const uint64_t payloadBytes = availableLen - 36;
    const uint64_t scanBytes = std::min<uint64_t>(payloadBytes, kMaxAmlScanBytes);
    const Bytes aml = body.subspan(36, static_cast<size_t>(scanBytes));
    QSet<QString> seen;
    int nameCount = 0;
    int methodCount = 0;
    int deviceCount = 0;
    int scopeCount = 0;
    int regionCount = 0;

    auto record = [&](const QString &kind, const QString &name, size_t offset) {
        if (name.isEmpty() || t.amlCandidates.size() >= kMaxAmlCandidates)
            return;
        const QString key = kind + QLatin1Char('|') + name;
        if (seen.contains(key))
            return;
        seen.insert(key);
        t.amlCandidates.append(QStringLiteral("%1 %2 @0x%3").arg(kind, name).arg(offset, 0, 16));
    };

    for (size_t i = 0; i < aml.size() && t.amlCandidates.size() < kMaxAmlCandidates; ++i) {
        const uint8_t op = aml[i];
        if (op == 0x08) { // NameOp
            size_t p = i + 1;
            QString name;
            if (parseAmlNameString(aml, p, name)) {
                ++nameCount;
                record(QStringLiteral("Name"), name, i);
            }
        } else if (op == 0x10 || op == 0x14) { // ScopeOp / MethodOp
            size_t p = i + 1;
            uint64_t len = 0;
            if (!decodeAmlPkgLength(aml, p, len))
                continue;
            QString name;
            if (!parseAmlNameString(aml, p, name))
                continue;
            if (op == 0x10) {
                ++scopeCount;
                record(QStringLiteral("Scope"), name, i);
            } else {
                ++methodCount;
                record(QStringLiteral("Method"), name, i);
            }
        } else if (op == 0x5B && i + 2 < aml.size()) {
            const uint8_t ext = aml[i + 1];
            if (ext == 0x80) { // OperationRegionOp
                size_t p = i + 2;
                QString name;
                if (parseAmlNameString(aml, p, name)) {
                    ++regionCount;
                    record(QStringLiteral("OperationRegion"), name, i);
                }
            } else if (ext == 0x82 || ext == 0x83 || ext == 0x84 || ext == 0x85) {
                size_t p = i + 2;
                uint64_t len = 0;
                if (!decodeAmlPkgLength(aml, p, len))
                    continue;
                QString name;
                if (!parseAmlNameString(aml, p, name))
                    continue;
                ++deviceCount;
                static const char *labels[] = {"Device", "Processor", "PowerResource", "ThermalZone"};
                record(QString::fromLatin1(labels[ext - 0x82]), name, i);
            }
        }
    }
    if (payloadBytes > scanBytes || t.amlCandidates.size() >= kMaxAmlCandidates)
        t.amlTruncated = true;

    addField(t, tr("AML payload bytes"), QString::number(payloadBytes));
    addField(t, tr("AML structural scan"),
             tr("Static byte scan only; AML is never executed or fully decompiled. Candidate counts: %1 name, %2 method, %3 device/processor/power/thermal, %4 scope, %5 operation region%6.")
                 .arg(nameCount)
                 .arg(methodCount)
                 .arg(deviceCount)
                 .arg(scopeCount)
                 .arg(regionCount)
                 .arg(t.amlTruncated ? tr("; scan/candidate cap reached (truncated)") : QString()));
    if (!t.amlCandidates.isEmpty())
        addField(t, tr("AML namespace/container candidates (heuristic)"), t.amlCandidates.join(QStringLiteral(", ")));
    else
        addField(t, tr("AML namespace/container candidates (heuristic)"), tr("none found by bounded static scan"));
}

std::optional<AcpiTable> parseTableAt(const ByteSource &src, uint64_t off, bool embedded,
                                      const std::shared_ptr<const ByteSource> &owner = {})
{
    if (!checkedRange(off, 36, src.size()))
        return std::nullopt;
    const Bytes head = src.read(off, 36);
    char sig[5] = {};
    std::memcpy(sig, head.data(), 4);
    if (!isKnownSignature(sig))
        return std::nullopt;
    const uint32_t declaredLen = loadU32(head.data() + 4, Endian::Little);
    if (declaredLen < 36 || declaredLen > kMaxTableLength)
        return std::nullopt;
    const bool truncated = uint64_t(declaredLen) > src.size() - off;
    if (embedded && truncated)
        return std::nullopt;
    const uint32_t availableLen = truncated ? static_cast<uint32_t>(src.size() - off) : declaredLen;
    const uint8_t revision = head[8];
    if (embedded && (revision == 0 || revision > 6))
        return std::nullopt;
    const QString oemId = asciiField(head, 10, 6);
    const QString oemTableId = asciiField(head, 16, 8);
    if (embedded) {
        // Embedded scanning requires a valid checksum and plausible printable OEM identifiers
        // so arbitrary byte sequences that merely resemble a signature are not reported as tables.
        if (oemId.isEmpty() || oemTableId.isEmpty())
            return std::nullopt;
        for (uint64_t i = 0; i < 16; ++i) {
            const uint8_t c = head[static_cast<size_t>(i)];
            if (i >= 10 && i < 16 && c != 0 && (c < 0x20 || c > 0x7E))
                return std::nullopt;
        }
    }

    AcpiTable t;
    t.signature = QString::fromLatin1(sig, 4);
    t.offset = off;
    t.source = owner;
    t.sourceOffset = off;
    t.physicalOffset = off;
    t.logicalOffset = off;
    t.provenance = tr("Original image bytes");
    t.declaredLength = declaredLen;
    t.availableLength = availableLen;
    t.revision = revision;
    t.oemId = oemId;
    t.oemTableId = oemTableId;
    t.creatorId = asciiField(head, 28, 4);
    t.creatorRevision = loadU32(head.data() + 32, Endian::Little);
    t.truncated = truncated;

    const Bytes table = src.read(off, availableLen);
    uint32_t sum = 0;
    for (uint8_t b : table)
        sum += b;
    t.checksumValid = !truncated && ((sum & 0xFFu) == 0);
    if (embedded && !t.checksumValid)
        return std::nullopt;

    addField(t, tr("Signature"), t.signature);
    addField(t, tr("Length"), QStringLiteral("%1 bytes").arg(declaredLen));
    addField(t, tr("Revision"), QString::number(revision));
    addField(t, tr("Checksum"), t.checksumValid ? tr("valid") : (truncated ? tr("not verifiable (truncated)") : tr("mismatch")));
    addField(t, tr("OEM ID"), oemId);
    addField(t, tr("OEM Table ID"), oemTableId);
    addField(t, tr("OEM Revision"), hex(loadU32(head.data() + 24, Endian::Little), 8));
    addField(t, tr("Creator ID"), t.creatorId);
    addField(t, tr("Creator Revision"), hex(t.creatorRevision, 8));
    addField(t, tr("Source region"), tr("%1 bytes available in source").arg(availableLen));

    if (truncated) {
        addWarning(t, tr("Declared table length %1 exceeds the available %2 bytes.").arg(declaredLen).arg(availableLen));
    } else if (!t.checksumValid) {
        addWarning(t, tr("ACPI table checksum mismatch across the declared %1-byte table.").arg(declaredLen));
    }

    const QByteArray sigBytes(sig, 4);
    const Bytes body = table;

    if (sigBytes == "FACP") {
        if (declaredLen < 116 || availableLen < 116) {
            addWarning(t, tr("FADT is shorter than the ACPI 1.0 fixed fields (116 bytes)."));
            t.summary = tr("Fixed ACPI Description Table (truncated)");
        } else {
            t.summary = tr("Fixed ACPI Description Table");
            addField(t, tr("DSDT address (32-bit)"), hex(loadU32(body.data() + 40, Endian::Little), 8));
            addField(t, tr("Preferred PM profile"), QString::number(body[45]));
            addField(t, tr("SCI interrupt"), QString::number(loadU16(body.data() + 46, Endian::Little)));
            addField(t, tr("SMI command port"), hex(loadU32(body.data() + 48, Endian::Little), 8));
            addField(t, tr("ACPI enable / disable values"), QStringLiteral("%1 / %2").arg(body[52]).arg(body[53]));
            addField(t, tr("PM1a event block"), hex(loadU32(body.data() + 56, Endian::Little), 8));
            addField(t, tr("PM1a control block"), hex(loadU32(body.data() + 64, Endian::Little), 8));
            addField(t, tr("PM timer block"), hex(loadU32(body.data() + 76, Endian::Little), 8));
            addField(t, tr("GPE0 block"), hex(loadU32(body.data() + 80, Endian::Little), 8));
            addField(t, tr("FADT flags"), hex(loadU32(body.data() + 112, Endian::Little), 8));
            if (declaredLen >= 148 && availableLen >= 148) {
                addField(t, tr("X_FIRMWARE_CTRL"), hex(loadU64(body.data() + 132, Endian::Little), 16));
                addField(t, tr("X_DSDT"), hex(loadU64(body.data() + 140, Endian::Little), 16));
            }
        }
    } else if (sigBytes == "APIC") {
        t.summary = tr("Multiple APIC Description Table");
        if (declaredLen < 44 || availableLen < 44) {
            addWarning(t, tr("MADT is shorter than its 44-byte header."));
            t.summary = tr("Multiple APIC Description Table (truncated)");
        } else {
            addField(t, tr("Local APIC address"), hex(loadU32(body.data() + 36, Endian::Little), 8));
            addField(t, tr("PCAT compatibility flags"), hex(loadU32(body.data() + 40, Endian::Little), 8));
            uint64_t pos = 44;
            int entries = 0, processors = 0, enabled = 0, ioApics = 0, overrides = 0, x2Apics = 0, nmis = 0;
            bool malformed = false;
            while (pos + 2 <= availableLen && entries < 4096) {
                const uint8_t type = body[static_cast<size_t>(pos)];
                const uint8_t len = body[static_cast<size_t>(pos + 1)];
                if (len < 2 || pos + len > availableLen) {
                    addWarning(t, tr("MADT entry %1 at table offset %2 has invalid length %3.").arg(entries).arg(pos).arg(len));
                    malformed = true;
                    break;
                }
                switch (type) {
                case 0:
                    ++processors;
                    if (len >= 4 && (body[static_cast<size_t>(pos + 2)] & 0x01u) != 0)
                        ++enabled;
                    break;
                case 1: ++ioApics; break;
                case 2: ++overrides; break;
                case 4:
                case 5:
                case 10: ++nmis; break;
                case 9: ++x2Apics; break;
                default: break;
                }
                ++entries;
                pos += len;
            }
            addField(t, tr("MADT entries"), QString::number(entries));
            addField(t, tr("Processor Local APIC entries"), QString::number(processors));
            addField(t, tr("Processors enabled by entry flags"), QString::number(enabled));
            addField(t, tr("I/O APIC entries"), QString::number(ioApics));
            addField(t, tr("Interrupt source overrides"), QString::number(overrides));
            addField(t, tr("x2APIC entries"), QString::number(x2Apics));
            addField(t, tr("Local APIC NMI / address override entries"), QString::number(nmis));
            if (!malformed && pos < availableLen)
                addWarning(t, tr("%1 trailing byte(s) follow the last complete MADT entry.").arg(availableLen - pos));
        }
    } else if (sigBytes == "MCFG") {
        t.summary = tr("PCI Express Memory-Mapped Configuration Space");
        if (declaredLen < 44 || availableLen < 44) {
            addWarning(t, tr("MCFG table is shorter than its 44-byte header."));
        } else {
            const uint64_t reserved = loadU64(body.data() + 36, Endian::Little);
            const uint64_t dataLen = availableLen - 44;
            const uint64_t count = dataLen / 16;
            addField(t, tr("Reserved field"), hex(reserved, 16));
            addField(t, tr("Configuration space entries"), QString::number(count));
            if (dataLen % 16 != 0)
                addWarning(t, tr("MCFG payload has %1 trailing byte(s) that do not form a complete allocation entry.").arg(dataLen % 16));
            const uint64_t show = std::min<uint64_t>(count, 16);
            for (uint64_t i = 0; i < show; ++i) {
                const uint8_t *e = body.data() + 44 + i * 16;
                const uint64_t base = loadU64(e, Endian::Little);
                const uint16_t seg = loadU16(e + 8, Endian::Little);
                const uint8_t startBus = e[10];
                const uint8_t endBus = e[11];
                addField(t, tr("Entry %1").arg(i),
                         tr("base %1, segment %2, bus %3..%4").arg(hex(base, 16)).arg(seg).arg(startBus).arg(endBus));
            }
            if (count > show)
                addField(t, tr("Additional entries"), tr("%1 more entries not expanded").arg(count - show));
        }
    } else if (sigBytes == "SRAT") {
        t.summary = tr("System Resource Affinity Table");
        if (declaredLen < 48 || availableLen < 48) {
            addWarning(t, tr("SRAT table is shorter than its 48-byte header."));
        } else {
            uint64_t pos = 48;
            int entries = 0, memEntries = 0, apicEntries = 0, x2ApicEntries = 0;
            bool malformed = false;
            while (pos + 2 <= availableLen && entries < 4096) {
                const uint8_t type = body[static_cast<size_t>(pos)];
                const uint8_t len = body[static_cast<size_t>(pos + 1)];
                if (len < 2 || pos + len > availableLen) {
                    addWarning(t, tr("SRAT entry %1 at table offset %2 has invalid length %3.").arg(entries).arg(pos).arg(len));
                    malformed = true;
                    break;
                }
                if (type == 0)
                    ++apicEntries;
                else if (type == 1)
                    ++memEntries;
                else if (type == 2)
                    ++x2ApicEntries;
                ++entries;
                pos += len;
            }
            addField(t, tr("SRAT entries"), QString::number(entries));
            addField(t, tr("Processor Local APIC affinity entries"), QString::number(apicEntries));
            addField(t, tr("Processor x2APIC affinity entries"), QString::number(x2ApicEntries));
            addField(t, tr("Memory affinity entries"), QString::number(memEntries));
            if (!malformed && pos < availableLen)
                addWarning(t, tr("%1 trailing byte(s) follow the last complete SRAT entry.").arg(availableLen - pos));
        }
    } else if (sigBytes == "SLIT") {
        t.summary = tr("System Locality Distance Information Table");
        if (declaredLen < 44 || availableLen < 44) {
            addWarning(t, tr("SLIT table is shorter than its 44-byte header."));
        } else {
            const uint64_t localities = loadU64(body.data() + 36, Endian::Little);
            addField(t, tr("Locality count"), QString::number(localities));
            if (localities == 0 || localities > 256) {
                addWarning(t, tr("SLIT locality count %1 is outside the supported validation range (1..256).").arg(localities));
            } else {
                uint64_t need = 0;
                if (!checkedAdd(44, localities * localities, need) || need > availableLen) {
                    addWarning(t, tr("SLIT distance matrix (%1 x %1 bytes) exceeds the table length.").arg(localities));
                } else {
                    uint8_t minD = 255, maxD = 0;
                    for (uint64_t i = 0; i < localities * localities; ++i) {
                        const uint8_t d = body[static_cast<size_t>(44 + i)];
                        minD = std::min(minD, d);
                        maxD = std::max(maxD, d);
                    }
                    addField(t, tr("Relative distance range"), QStringLiteral("%1..%2").arg(minD).arg(maxD));
                    addField(t, tr("Distance matrix bytes"), QString::number(localities * localities));
                }
            }
        }
    } else if (sigBytes == "DSDT" || sigBytes == "SSDT") {
        t.summary = sigBytes == "DSDT" ? tr("Differentiated System Description Table") : tr("Secondary System Description Table");
        addField(t, tr("AML decoding"), tr("AML is never executed; bounded static structural metadata only (not a complete namespace or decompilation)."));
        inspectAmlMetadata(body, availableLen, t);
    } else if (sigBytes == "RSDT" || sigBytes == "XSDT") {
        t.summary = sigBytes == "RSDT" ? tr("Root System Description Table") : tr("Extended System Description Table");
        const uint64_t entrySize = sigBytes == "XSDT" ? 8 : 4;
        if (declaredLen >= 36) {
            addField(t, tr("Entry count"), QString::number((declaredLen - 36) / entrySize));
            addField(t, tr("Entry width"), tr("%1 bytes").arg(entrySize));
            addField(t, tr("Entry targets"), tr("Physical addresses are not dereferenced in offline file mode."));
        }
    } else if (sigBytes == "DMAR") {
        t.summary = tr("DMA Remapping Reporting Table");
        if (declaredLen >= 48 && availableLen >= 48) {
            addField(t, tr("Host address width"), QString::number(body[36]));
            addField(t, tr("Flags"), hex(body[37], 2));
            uint64_t pos = 48;
            int entries = 0;
            while (pos + 4 <= availableLen && entries < 4096) {
                const uint16_t type = loadU16(body.data() + pos, Endian::Little);
                (void)type;
                const uint16_t len = loadU16(body.data() + pos + 2, Endian::Little);
                if (len < 4 || pos + len > availableLen) {
                    addWarning(t, tr("DMAR remapping structure %1 at offset %2 has invalid length %3.").arg(entries).arg(pos).arg(len));
                    break;
                }
                ++entries;
                pos += len;
            }
            addField(t, tr("Remapping structures"), QString::number(entries));
        }
    } else if (sigBytes == "HPET") {
        t.summary = tr("High Precision Event Timer Table");
        if (declaredLen >= 56 && availableLen >= 56) {
            addField(t, tr("Event timer block ID"), hex(loadU32(body.data() + 36, Endian::Little), 8));
            addField(t, tr("Base address"), hex(loadU64(body.data() + 40, Endian::Little) & ~0x3ULL, 16));
            addField(t, tr("Sequence"), QString::number(body[52]));
            addField(t, tr("Minimum clock tick"), QString::number(loadU16(body.data() + 54, Endian::Little)));
        } else {
            addWarning(t, tr("HPET table is shorter than its 56-byte structure."));
        }
    } else {
        t.summary = tr("%1 table (generic header validation)").arg(t.signature);
        addField(t, tr("Payload size"), tr("%1 bytes").arg(declaredLen > 36 ? declaredLen - 36 : 0));
    }
    return t;
}

std::optional<AcpiTable> parseRsdpAt(const ByteSource &src, uint64_t off, bool embedded)
{
    if (off + 20 > src.size())
        return std::nullopt;
    const Bytes head = src.read(off, 20);
    if (std::memcmp(head.data(), "RSD PTR ", 8) != 0)
        return std::nullopt;
    const uint8_t rev = head[15];
    if (rev > 2)
        return std::nullopt;
    uint32_t len = 20;
    if (rev >= 2) {
        if (off + 36 > src.size())
            return std::nullopt;
        len = loadU32(src.read(off + 20, 4).data(), Endian::Little);
        if (len < 36 || len > 4096 || off + len > src.size())
            return std::nullopt;
    }
    const Bytes rsdp = src.read(off, len);
    uint32_t sum = 0;
    for (int i = 0; i < 20; ++i)
        sum += rsdp[static_cast<size_t>(i)];
    bool valid = (sum & 0xFFu) == 0;
    if (rev >= 2) {
        uint32_t sum2 = 0;
        for (uint8_t b : rsdp)
            sum2 += b;
        valid = valid && ((sum2 & 0xFFu) == 0);
    }
    if (embedded && !valid)
        return std::nullopt;

    AcpiTable t;
    t.signature = QStringLiteral("RSDP");
    t.offset = off;
    t.physicalOffset = off;
    t.logicalOffset = off;
    t.provenance = tr("Original image bytes");
    t.declaredLength = len;
    t.availableLength = len;
    t.revision = rev;
    t.checksumValid = valid;
    t.oemId = asciiField(head, 9, 6);
    t.summary = tr("ACPI Root System Description Pointer");
    t.fields.push_back({tr("Signature"), QStringLiteral("RSD PTR ")});
    t.fields.push_back({tr("Revision"), QString::number(rev)});
    t.fields.push_back({tr("Length"), QStringLiteral("%1 bytes").arg(len)});
    t.fields.push_back({tr("Checksum"), valid ? tr("valid") : tr("mismatch")});
    t.fields.push_back({tr("OEM ID"), t.oemId});
    t.fields.push_back({tr("RSDT address"), hex(loadU32(head.data() + 16, Endian::Little), 8)});
    if (rev >= 2) {
        const Bytes tail = src.read(off + 20, 16);
        t.fields.push_back({tr("XSDT address"), hex(loadU64(tail.data() + 4, Endian::Little), 16)});
    }
    t.fields.push_back({tr("Table targets"), tr("Physical addresses are not dereferenced in offline file mode.")});
    if (!valid)
        t.warnings.append(tr("RSDP checksum validation failed."));
    return t;
}

} // namespace

AcpiScanResult scanAcpiOwnedImpl(const ByteSource &source, const std::shared_ptr<const ByteSource> &owner,
                                 const CancellationToken &token, const ProgressFn &progress)
{
    AcpiScanResult result;
    const uint64_t total = source.size();
    if (total == 0)
        return result;

    // Always inspect offset zero first, even with failed checksums, because it was explicitly supplied.
    if (total >= 20 && source.read(0, 8).data()[0] == 'R') {
        const Bytes magic = source.read(0, 8);
        if (std::memcmp(magic.data(), "RSD PTR ", 8) == 0) {
            if (auto rsdp = parseRsdpAt(source, 0, false)) {
                result.rsdpPresent = true;
                result.rsdpChecksumValid = rsdp->checksumValid;
                result.tables.push_back(std::move(*rsdp));
            }
        }
    }
    if (total >= 36) {
        if (auto table = parseTableAt(source, 0, false, owner))
            result.tables.push_back(std::move(*table));
    }

    // Embedded scan. Signature checks are performed only at first-byte candidates, then validated.
    const uint64_t chunk = 4ULL * 1024 * 1024;
    uint64_t pos = 0;
    uint64_t nextReport = 0;
    const uint64_t startScan = (total >= 20 && std::memcmp(source.read(0, 4).data(), "RSD ", 4) == 0) ? 16 : 1;
    pos = startScan;
    while (pos + 36 <= total && int(result.tables.size()) < kMaxTables) {
        if (pos >= nextReport) {
            token.throwIfCancelled();
            if (progress)
                progress(pos, total);
            nextReport = pos + chunk;
        }
        const uint64_t windowEnd = std::min<uint64_t>(total, pos + 1024 * 1024);
        const Bytes window = source.read(pos, windowEnd - pos);
        bool advanced = false;
        for (uint64_t i = 0; i + 4 <= window.size();) {
            const char c = static_cast<char>(window[static_cast<size_t>(i)]);
            if (c == 'R' || c == 'F' || c == 'A' || c == 'M' || c == 'S' || c == 'X' || c == 'D' || c == 'H' || c == 'B' || c == 'T' || c == 'E' || c == 'P') {
                const uint64_t abs = pos + i;
                if (abs + 36 <= total) {
                    const Bytes sigBytes = source.read(abs, 4);
                    const char *sg = reinterpret_cast<const char *>(sigBytes.data());
                    if (std::memcmp(sg, "RSD ", 4) == 0 && abs + 20 <= total) {
                        if (auto t = parseRsdpAt(source, abs, true)) {
                            result.rsdpPresent = true;
                            result.rsdpChecksumValid = result.rsdpChecksumValid || t->checksumValid;
                            result.tables.push_back(std::move(*t));
                            if (int(result.tables.size()) >= kMaxTables)
                                break;
                            pos = abs + 20;
                            advanced = true;
                            break;
                        }
                    } else if (isKnownSignature(sg)) {
                        if (auto t = parseTableAt(source, abs, true, owner)) {
                            const uint64_t step = std::max<uint64_t>(36, t->declaredLength);
                            result.tables.push_back(std::move(*t));
                            if (int(result.tables.size()) >= kMaxTables)
                                break;
                            // Jump over the validated table so AML payloads and data are not misread as headers.
                            pos = abs + step;
                            advanced = true;
                            break;
                        }
                    }
                }
            }
            ++i;
        }
        if (!advanced)
            pos = windowEnd > 36 ? windowEnd - 35 : total;
    }
    if (token.cancelled()) {
        result.truncatedScan = true;
    }
    result.scannedBytes = std::min(pos, total);
    if (result.tables.size() >= static_cast<size_t>(kMaxTables))
        result.warnings.append(tr("ACPI table scan stopped at the table limit (%1).").arg(kMaxTables));
    if (progress)
        progress(total, total);
    return result;
}

AcpiScanResult scanAcpi(const ByteSource &source, const CancellationToken &token, const ProgressFn &progress)
{
    return scanAcpiOwnedImpl(source, {}, token, progress);
}

AcpiScanResult scanAcpiOwned(const std::shared_ptr<const ByteSource> &source, const CancellationToken &token,
                             const ProgressFn &progress)
{
    if (!source)
        return {};
    return scanAcpiOwnedImpl(*source, source, token, progress);
}

AcpiScanResult scanAcpiInFirmware(const FirmwareImage &image, const CancellationToken &token, const ProgressFn &progress)
{
    AcpiScanResult result;
    if (image.source) {
        result = scanAcpiOwned(image.source, token, progress);
    } else {
        result.scannedBytes = 0;
    }
    if (!image.root)
        return result;

    constexpr int kMaxDecodedStreams = 512;
    int decodedStreams = 0;
    bool streamLimit = false;
    bool tableLimit = false;
    std::vector<const FirmwareNode *> stack;
    stack.push_back(image.root.get());
    while (!stack.empty()) {
        token.throwIfCancelled();
        const FirmwareNode *node = stack.back();
        stack.pop_back();
        for (auto it = node->children.rbegin(); it != node->children.rend(); ++it)
            stack.push_back(it->get());
        if (!node->decodedSource || node->decodedSource->size() == 0)
            continue;
        if (node->type != NodeType::CompressedSection && node->type != NodeType::GuidDefinedSection)
            continue;
        if (decodedStreams >= kMaxDecodedStreams) {
            streamLimit = true;
            break;
        }
        ++decodedStreams;
        QString algorithm;
        if (node->detail.contains(QStringLiteral("algorithm=lzma")))
            algorithm = QStringLiteral("LZMA");
        else if (node->detail.contains(QStringLiteral("algorithm=amd-zlib")))
            algorithm = QStringLiteral("ZLIB");
        else if (node->detail.contains(QStringLiteral("algorithm=tiano")))
            algorithm = QStringLiteral("Tiano");
        else if (node->detail.contains(QStringLiteral("algorithm=uefi-standard")))
            algorithm = QStringLiteral("UEFI-standard");
        else
            algorithm = QStringLiteral("decoded");
        const QString provenance =
            tr("%1; %2-decoded stream from %3 at logical offset %4 (physical anchor %5)")
                .arg(node->provenance.isEmpty() ? tr("Derived stream") : node->provenance, algorithm,
                     node->name.isEmpty() ? tr("section") : node->name, hex(node->logicalOffset, 8), hex(node->physicalOffset, 8));
        const AcpiScanResult sub = scanAcpiOwned(node->decodedSource, token);
        result.scannedBytes += sub.scannedBytes;
        if (sub.rsdpPresent) {
            result.rsdpPresent = true;
            result.rsdpChecksumValid = result.rsdpChecksumValid || sub.rsdpChecksumValid;
        }
        for (const AcpiTable &found : sub.tables) {
            if (result.tables.size() >= static_cast<size_t>(kMaxFirmwareTables)) {
                tableLimit = true;
                break;
            }
            AcpiTable table = found;
            table.derived = true;
            table.sourceKind = QStringLiteral("derived");
            table.logicalOffset = found.offset;
            table.physicalOffset = node->physicalOffset;
            table.provenance = provenance;
            result.tables.push_back(std::move(table));
        }
        if (tableLimit)
            break;
    }
    if (streamLimit && result.warnings.size() < 64)
        result.warnings.append(tr("Derived ACPI scan stopped at the decoded-stream limit (%1).").arg(kMaxDecodedStreams));
    if (tableLimit) {
        result.truncatedScan = true;
        result.warnings.append(tr("Derived ACPI scan stopped at the total table limit (%1).").arg(kMaxFirmwareTables));
    }
    return result;
}

} // namespace fs
