#include "lab/LabEvidence.h"

#include "acpi/Acpi.h"
#include "acpi/Aml.h"
#include "binary/Binary.h"
#include "core/Hash.h"
#include "firmware/FirmwareParser.h"
#include "lab/LabCommon.h"
#include "research/ResearchDossier.h"
#include "research/CorpusIndex.h"
#include "lab/LabEdk2.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>
#include <QUuid>

#include <algorithm>
#include <limits>

namespace fs {
namespace {

QString utcNow()
{
    const QString epoch = qEnvironmentVariable("SOURCE_DATE_EPOCH").trimmed();
    if (!epoch.isEmpty()) {
        bool ok = false;
        const qint64 secs = epoch.toLongLong(&ok);
        if (ok && secs > 0)
            return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
}

QStringList jsonStringList(const QJsonValue &v)
{
    QStringList out;
    if (v.isArray()) {
        const QJsonArray arr = v.toArray();
        for (int i = 0; i < arr.size() && i < 2048; ++i)
            out.append(arr.at(i).toString().left(4000));
    }
    return out;
}

QJsonArray stringArray(const QStringList &list)
{
    QJsonArray arr;
    for (const QString &s : list)
        arr.append(s);
    return arr;
}

QString stripAnsi(const QString &line)
{
    static const QRegularExpression csi(QStringLiteral("\\x1B(?:\\[[0-?]*[ -/]*[@-~]|\\][^\\x07]*(?:\\x07|\\x1B\\\\)|[@-Z\\\\-_])"));
    QString out = line;
    out.remove(csi);
    out.remove(QChar(0x07));
    out.remove(QChar(0x08));
    while (out.endsWith(QLatin1Char('\r')) || out.endsWith(QLatin1Char('\n')))
        out.chop(1);
    return out;
}

QString sanitizedPrintable(const QString &value, int maxLength = 240)
{
    QString out;
    out.reserve(std::min<int>(value.size(), maxLength));
    for (const QChar c : value) {
        if (out.size() >= maxLength)
            break;
        const ushort u = c.unicode();
        out.append((u >= 0x20 && u < 0x7f) ? c : QLatin1Char('?'));
    }
    return out;
}

QString decodeHexString(const QString &hex, int maxChars = 64)
{
    const QByteArray bytes = QByteArray::fromHex(hex.toLatin1());
    QString out;
    for (const char c : bytes) {
        if (out.size() >= maxChars)
            break;
        const unsigned char u = static_cast<unsigned char>(c);
        out.append((u >= 0x20 && u < 0x7f) ? QLatin1Char(static_cast<char>(u)) : QLatin1Char('?'));
    }
    return out.trimmed();
}

bool parseUInt64Text(const QString &text, quint64 &out, int base = 0)
{
    bool ok = false;
    out = text.trimmed().toULongLong(&ok, base);
    return ok;
}

QString smbiosTypeName(quint8 type)
{
    switch (type) {
    case 0: return QStringLiteral("BIOS Information");
    case 1: return QStringLiteral("System Information");
    case 2: return QStringLiteral("Baseboard Information");
    case 3: return QStringLiteral("System Enclosure");
    case 4: return QStringLiteral("Processor Information");
    case 7: return QStringLiteral("Cache Information");
    case 8: return QStringLiteral("Port Connector Information");
    case 9: return QStringLiteral("System Slots");
    case 11: return QStringLiteral("OEM Strings");
    case 13: return QStringLiteral("BIOS Language Information");
    case 16: return QStringLiteral("Physical Memory Array");
    case 17: return QStringLiteral("Memory Device");
    case 19: return QStringLiteral("Memory Array Mapped Address");
    case 32: return QStringLiteral("System Boot Information");
    case 127: return QStringLiteral("End-of-Table");
    default: return QStringLiteral("SMBIOS type %1").arg(type);
    }
}

quint32 readLe32(const uchar *p)
{
    return static_cast<quint32>(p[0]) | (static_cast<quint32>(p[1]) << 8) | (static_cast<quint32>(p[2]) << 16) |
           (static_cast<quint32>(p[3]) << 24);
}

quint16 readLe16(const uchar *p)
{
    return static_cast<quint16>(p[0]) | static_cast<quint16>(p[1] << 8);
}

QString uuidFromBytesLe(const QByteArray &bytes)
{
    if (bytes.size() < 16)
        return {};
    const uchar *p = reinterpret_cast<const uchar *>(bytes.constData());
    return QStringLiteral("%1%2%3%4-%5%6-%7%8-%9%10-%11%12%13%14%15%16")
        .arg(p[3], 2, 16, QLatin1Char('0'))
        .arg(p[2], 2, 16, QLatin1Char('0'))
        .arg(p[1], 2, 16, QLatin1Char('0'))
        .arg(p[0], 2, 16, QLatin1Char('0'))
        .arg(p[5], 2, 16, QLatin1Char('0'))
        .arg(p[4], 2, 16, QLatin1Char('0'))
        .arg(p[7], 2, 16, QLatin1Char('0'))
        .arg(p[6], 2, 16, QLatin1Char('0'))
        .arg(p[8], 2, 16, QLatin1Char('0'))
        .arg(p[9], 2, 16, QLatin1Char('0'))
        .arg(p[10], 2, 16, QLatin1Char('0'))
        .arg(p[11], 2, 16, QLatin1Char('0'))
        .arg(p[12], 2, 16, QLatin1Char('0'))
        .arg(p[13], 2, 16, QLatin1Char('0'))
        .arg(p[14], 2, 16, QLatin1Char('0'))
        .arg(p[15], 2, 16, QLatin1Char('0'))
        .toUpper();
}

bool decodeUtf16Name(const uchar *p, int byteCount, QString &out)
{
    if (byteCount < 2 || byteCount > 1024 || (byteCount % 2) != 0)
        return false;
    QString name;
    for (int i = 0; i < byteCount; i += 2) {
        const ushort c = readLe16(p + i);
        if (c == 0)
            break;
        if (c < 0x20 || c > 0x7e)
            return false;
        name.append(QChar(c));
    }
    if (name.isEmpty())
        return false;
    out = name;
    return true;
}

bool parseSerialMarker(const QString &marker, LabSerialTrace &trace, LabSerialEvent &ev)
{
    const QStringList parts = marker.split(QLatin1Char(':'));
    if (parts.size() < 3 || parts.at(0) != QStringLiteral("FSLAB"))
        return false;
    const QString tag = parts.at(1);
    if (tag == QStringLiteral("PHASE")) {
        ev.kind = QStringLiteral("instrumentation");
        ev.data.insert(QStringLiteral("phase"), parts.value(2));
        trace.phases.append(parts.value(2));
        return true;
    }
    if (tag == QStringLiteral("APP")) {
        ev.kind = QStringLiteral("app");
        ev.data.insert(QStringLiteral("appField"), parts.value(2));
        ev.data.insert(QStringLiteral("appValue"), parts.mid(3).join(QLatin1Char(':')));
        return true;
    }
    if (tag == QStringLiteral("DONE") || tag == QStringLiteral("EVENT")) {
        ev.kind = tag == QStringLiteral("DONE") ? QStringLiteral("app") : QStringLiteral("event");
        ev.data.insert(QStringLiteral("value"), parts.mid(2).join(QLatin1Char(':')));
        return true;
    }
    if (tag == QStringLiteral("WARN") || tag == QStringLiteral("ERROR")) {
        ev.kind = tag == QStringLiteral("WARN") ? QStringLiteral("warning") : QStringLiteral("error");
        ev.severity = ev.kind;
        ev.data.insert(QStringLiteral("detail"), parts.mid(2).join(QLatin1Char(':')));
        return true;
    }
    if (tag == QStringLiteral("PROTOCOL")) {
        ev.kind = QStringLiteral("protocol");
        const QString value = parts.mid(2).join(QLatin1Char(':'));
        if (!value.isEmpty() && !trace.protocols.contains(value))
            trace.protocols.append(value);
        ev.data.insert(QStringLiteral("protocol"), value);
        return true;
    }
    if (tag == QStringLiteral("SYS")) {
        ev.kind = QStringLiteral("summary");
        const QString joined = parts.mid(2).join(QLatin1Char(':'));
        for (const QString &token : joined.split(QLatin1Char(';'))) {
            const qsizetype eq = token.indexOf(QLatin1Char('='));
            if (eq > 0)
                trace.systemInfo.insert(token.left(eq), token.mid(eq + 1));
        }
        return true;
    }
    if (tag == QStringLiteral("MEM")) {
        ev.kind = QStringLiteral("memory");
        if (parts.size() >= 7 && parts.at(2) == QStringLiteral("SUMMARY")) {
            trace.systemInfo.insert(QStringLiteral("memoryMapCount"), parts.value(3).toInt());
            trace.systemInfo.insert(QStringLiteral("memoryDescriptorSize"), parts.value(4).toInt());
            trace.systemInfo.insert(QStringLiteral("memoryDescriptorVersion"), parts.value(5).toInt());
            return true;
        }
        if (parts.size() >= 7) {
            LabMemoryDescriptor d;
            bool ok = true;
            d.index = parts.value(2).toInt(&ok);
            d.type = ok ? parts.value(3).toUInt(&ok, 10) : 0;
            d.typeName = parts.value(4).left(40);
            quint64 phys = 0, pages = 0, attr = 0;
            if (!ok || !parseUInt64Text(parts.value(5), phys, 16) || !parseUInt64Text(parts.value(6), pages, 10)) {
                d.malformed = true;
                d.malformedReason = trLab("Malformed memory-map descriptor fields");
            } else {
                d.physicalStart = phys;
                d.pages = pages;
                d.attributes = parts.size() > 7 ? parts.value(7).toULongLong(&ok, 16) : 0;
                if (pages == 0) {
                    d.malformed = true;
                    d.malformedReason = trLab("Memory descriptor has zero pages");
                }
                if (pages > (std::numeric_limits<quint64>::max() / 4096)) {
                    d.malformed = true;
                    d.malformedReason = trLab("Memory descriptor page count overflows byte length");
                } else {
                    d.bytes = pages * 4096;
                    if (d.bytes > 0 && d.physicalStart > (std::numeric_limits<quint64>::max() - d.bytes)) {
                        d.malformed = true;
                        d.malformedReason = trLab("Memory descriptor range overflows address space");
                    }
                }
            }
            trace.memoryMap.append(d);
            trace.memoryCoveredPages += d.malformed ? 0 : d.pages;
            if (d.malformed)
                trace.memoryMalformedCount++;
            ev.data = labMemoryDescriptorToJson(d);
        }
        return true;
    }
    if (tag == QStringLiteral("ACPI")) {
        ev.kind = QStringLiteral("acpi");
        const bool root = parts.value(2) == QStringLiteral("ROOT");
        const int base = root ? 3 : (parts.value(2) == QStringLiteral("TABLE") ? 4 : 3);
        if (parts.size() < base + 8)
            return true;
        LabAcpiObservation a;
        a.rootTable = root;
        a.signature = sanitizedPrintable(parts.value(base), 4);
        quint64 addr = 0;
        if (parseUInt64Text(parts.value(base + 1), addr, 16))
            a.physicalAddress = addr;
        a.length = parts.value(base + 2).toUInt();
        a.revision = static_cast<quint8>(parts.value(base + 3).toUInt());
        a.checksumKnown = true;
        a.checksumValid = parts.value(base + 4).toInt() == 1;
        a.oemId = decodeHexString(parts.value(base + 5));
        a.oemTableId = decodeHexString(parts.value(base + 6));
        a.oemRevision = parts.value(base + 7).toUInt();
        a.source = QStringLiteral("guest_acpi_table_protocol_observation");
        a.provenance = QStringLiteral("Guest laboratory application read this ACPI header via the UEFI configuration table; raw runtime table bytes were not exported.");
        if (!a.rootTable)
            trace.acpiTables.append(a);
        ev.data = labAcpiObservationToJson(a);
        return true;
    }
    if (tag == QStringLiteral("SMBIOS")) {
        ev.kind = QStringLiteral("smbios");
        if (parts.value(2) == QStringLiteral("ENTRY") && parts.size() >= 6) {
            trace.smbios.entryFound = true;
            const QString ver = parts.value(3);
            trace.smbios.major = ver.section(QLatin1Char('.'), 0, 0).toInt();
            trace.smbios.minor = ver.section(QLatin1Char('.'), 1, 1).toInt();
            quint64 addr = 0;
            if (parseUInt64Text(parts.value(4), addr, 16))
                trace.smbios.tableAddress = addr;
            trace.smbios.maxStructureSize = parts.value(5).toUInt();
            return true;
        }
        if (parts.value(2) == QStringLiteral("STRUCT") && parts.size() >= 8) {
            LabSmbiosStructure s;
            s.index = parts.value(3).toInt();
            s.type = static_cast<quint8>(parts.value(4).toUInt());
            s.handle = static_cast<quint16>(parts.value(5).toUInt());
            s.length = static_cast<quint16>(parts.value(6).toUInt());
            s.typeName = smbiosTypeName(s.type);
            const QString joined = parts.mid(7).join(QLatin1Char(':'));
            for (const QString &raw : joined.split(QLatin1Char('|'), Qt::KeepEmptyParts)) {
                if (raw.isEmpty() || raw == QStringLiteral("(none)"))
                    continue;
                s.strings.append(sanitizedPrintable(raw, 160));
                if (s.strings.size() >= 24)
                    break;
            }
            trace.smbios.structures.append(s);
            ev.data.insert(QStringLiteral("index"), s.index);
            ev.data.insert(QStringLiteral("type"), static_cast<int>(s.type));
            ev.data.insert(QStringLiteral("typeName"), s.typeName);
            ev.data.insert(QStringLiteral("strings"), stringArray(s.strings));
            return true;
        }
        return true;
    }
    ev.kind = QStringLiteral("marker");
    ev.data.insert(QStringLiteral("markerType"), tag);
    return true;
}

void validateMemoryMap(LabSerialTrace &trace)
{
    trace.memoryOverlapCount = 0;
    QVector<const LabMemoryDescriptor *> valid;
    for (const LabMemoryDescriptor &d : trace.memoryMap) {
        if (!d.malformed)
            valid.append(&d);
    }
    std::sort(valid.begin(), valid.end(), [](const LabMemoryDescriptor *a, const LabMemoryDescriptor *b) {
        if (a->physicalStart != b->physicalStart)
            return a->physicalStart < b->physicalStart;
        return a->pages < b->pages;
    });
    quint64 prevEnd = 0;
    bool havePrev = false;
    for (const LabMemoryDescriptor *d : valid) {
        if (havePrev && d->physicalStart < prevEnd)
            trace.memoryOverlapCount++;
        const quint64 end = d->physicalStart + d->bytes;
        if (!havePrev || end > prevEnd) {
            prevEnd = end;
            havePrev = true;
        }
    }
}

} // namespace

LabSerialTrace parseLabSerialTrace(const QByteArray &raw, int maxLines, int maxLineLength)
{
    LabSerialTrace trace;
    trace.rawBytes = raw.size();
    const QString all = QString::fromUtf8(raw);
    const QStringList rawLines = all.split(QLatin1Char('\n'));
    trace.lines.reserve(std::min<int>(maxLines, static_cast<int>(rawLines.size())));
    for (const QString &rawLine : rawLines) {
        if (trace.lines.size() >= maxLines) {
            trace.truncated = true;
            break;
        }
        const QString cleaned = stripAnsi(rawLine);
        if (cleaned.trimmed().isEmpty())
            continue;
        LabSerialLine line;
        line.index = trace.lines.size();
        line.text = cleaned.left(maxLineLength);
        if (cleaned.size() > maxLineLength)
            trace.truncated = true;
        line.severity = QStringLiteral("info");
        const qsizetype labPos = cleaned.indexOf(QStringLiteral("FSLAB:"));
        const qsizetype devPos = cleaned.indexOf(QStringLiteral("FSDEV:"));
        qsizetype markerPos = labPos;
        bool developmentMarker = false;
        if (devPos >= 0 && (labPos < 0 || devPos < labPos)) {
            markerPos = devPos;
            developmentMarker = true;
        }
        if (markerPos >= 0) {
            QString marker = cleaned.mid(markerPos).trimmed();
            marker = sanitizedPrintable(marker, 900);
            LabSerialEvent ev;
            ev.lineIndex = line.index;
            ev.text = cleaned.left(maxLineLength);
            bool markerAccepted = false;
            if (developmentMarker) {
                if (marker.startsWith(QStringLiteral("FSDEV:")) && marker.size() >= 8) {
                    ev.kind = QStringLiteral("development_marker");
                    ev.marker = marker;
                    ev.data.insert(QStringLiteral("templateMarker"), true);
                    markerAccepted = true;
                }
            } else {
                markerAccepted = parseSerialMarker(marker, trace, ev);
            }
            if (markerAccepted) {
                ev.marker = marker;
                if (ev.kind != QStringLiteral("memory") && ev.kind != QStringLiteral("acpi") && ev.kind != QStringLiteral("smbios") && !trace.markers.contains(marker))
                    trace.markers.append(marker);
                if (ev.severity == QStringLiteral("warning"))
                    line.severity = QStringLiteral("warning");
                else if (ev.severity == QStringLiteral("error"))
                    line.severity = QStringLiteral("error");
                trace.events.append(ev);
            }
        }
        if (line.severity == QStringLiteral("warning"))
            trace.warningCount++;
        else if (line.severity == QStringLiteral("error"))
            trace.errorCount++;
        trace.lines.append(line);
    }
    validateMemoryMap(trace);
    trace.ok = true;
    return trace;
}

bool labMarkerPresent(const LabSerialTrace &trace, const QString &expectedMarker)
{
    if (expectedMarker.isEmpty())
        return false;
    for (const QString &marker : trace.markers) {
        if (marker == expectedMarker || marker.startsWith(expectedMarker + QLatin1Char(':')))
            return true;
    }
    return false;
}

QJsonObject labMemoryDescriptorToJson(const LabMemoryDescriptor &d)
{
    return QJsonObject{
        {QStringLiteral("index"), d.index},
        {QStringLiteral("type"), static_cast<int>(d.type)},
        {QStringLiteral("typeName"), d.typeName},
        {QStringLiteral("physicalStart"), QString::number(d.physicalStart, 16)},
        {QStringLiteral("pages"), QString::number(d.pages)},
        {QStringLiteral("bytes"), static_cast<double>(d.bytes)},
        {QStringLiteral("attributes"), QStringLiteral("0x") + QString::number(d.attributes, 16)},
        {QStringLiteral("malformed"), d.malformed},
        {QStringLiteral("malformedReason"), d.malformedReason},
    };
}

QJsonObject labSerialEventToJson(const LabSerialEvent &e)
{
    return QJsonObject{
        {QStringLiteral("lineIndex"), e.lineIndex},
        {QStringLiteral("elapsedMs"), static_cast<double>(e.elapsedMs)},
        {QStringLiteral("timestampUtc"), e.timestampUtc},
        {QStringLiteral("kind"), e.kind},
        {QStringLiteral("marker"), e.marker},
        {QStringLiteral("severity"), e.severity},
        {QStringLiteral("text"), e.text.left(400)},
        {QStringLiteral("data"), e.data},
    };
}

QJsonObject labSerialTraceToJson(const LabSerialTrace &t)
{
    QJsonArray events;
    for (const LabSerialEvent &e : t.events)
        events.append(labSerialEventToJson(e));
    QJsonArray lines;
    for (const LabSerialLine &l : t.lines) {
        lines.append(QJsonObject{{QStringLiteral("index"), l.index},
                                 {QStringLiteral("elapsedMs"), static_cast<double>(l.elapsedMs)},
                                 {QStringLiteral("timestampUtc"), l.timestampUtc},
                                 {QStringLiteral("severity"), l.severity},
                                 {QStringLiteral("text"), l.text.left(1000)}});
    }
    QJsonArray mem;
    for (const LabMemoryDescriptor &d : t.memoryMap)
        mem.append(labMemoryDescriptorToJson(d));
    QJsonArray acpi;
    for (const LabAcpiObservation &a : t.acpiTables)
        acpi.append(labAcpiObservationToJson(a));
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.serial-trace.v1")},
        {QStringLiteral("ok"), t.ok},
        {QStringLiteral("error"), t.error},
        {QStringLiteral("rawBytes"), t.rawBytes},
        {QStringLiteral("truncated"), t.truncated},
        {QStringLiteral("warningCount"), t.warningCount},
        {QStringLiteral("errorCount"), t.errorCount},
        {QStringLiteral("markers"), stringArray(t.markers)},
        {QStringLiteral("phases"), stringArray(t.phases)},
        {QStringLiteral("warnings"), stringArray(t.warnings)},
        {QStringLiteral("protocols"), stringArray(t.protocols)},
        {QStringLiteral("systemInfo"), t.systemInfo},
        {QStringLiteral("events"), events},
        {QStringLiteral("lines"), lines},
        {QStringLiteral("memoryMap"), mem},
        {QStringLiteral("memoryOverlapCount"), t.memoryOverlapCount},
        {QStringLiteral("memoryMalformedCount"), t.memoryMalformedCount},
        {QStringLiteral("memoryCoveredPages"), static_cast<double>(t.memoryCoveredPages)},
        {QStringLiteral("acpiTables"), acpi},
        {QStringLiteral("smbios"), labSmbiosObservationToJson(t.smbios)},
    };
}

QJsonObject labAcpiObservationToJson(const LabAcpiObservation &a)
{
    return QJsonObject{
        {QStringLiteral("signature"), a.signature},
        {QStringLiteral("oemId"), a.oemId},
        {QStringLiteral("oemTableId"), a.oemTableId},
        {QStringLiteral("length"), static_cast<double>(a.length)},
        {QStringLiteral("revision"), static_cast<int>(a.revision)},
        {QStringLiteral("checksumValid"), a.checksumValid},
        {QStringLiteral("checksumKnown"), a.checksumKnown},
        {QStringLiteral("physicalAddress"), QStringLiteral("0x") + QString::number(a.physicalAddress, 16)},
        {QStringLiteral("oemRevision"), static_cast<double>(a.oemRevision)},
        {QStringLiteral("rootTable"), a.rootTable},
        {QStringLiteral("derived"), a.derived},
        {QStringLiteral("source"), a.source},
        {QStringLiteral("provenance"), a.provenance},
        {QStringLiteral("namespaceObjects"), a.namespaceObjects},
        {QStringLiteral("namespaceTruncated"), a.namespaceTruncated},
    };
}

QJsonObject labSmbiosObservationToJson(const LabSmbiosObservation &s)
{
    QJsonArray arr;
    for (const LabSmbiosStructure &st : s.structures) {
        arr.append(QJsonObject{{QStringLiteral("index"), st.index},
                               {QStringLiteral("type"), static_cast<int>(st.type)},
                               {QStringLiteral("typeName"), st.typeName},
                               {QStringLiteral("handle"), static_cast<int>(st.handle)},
                               {QStringLiteral("length"), static_cast<int>(st.length)},
                               {QStringLiteral("strings"), stringArray(st.strings)}});
    }
    return QJsonObject{
        {QStringLiteral("entryFound"), s.entryFound},
        {QStringLiteral("major"), s.major},
        {QStringLiteral("minor"), s.minor},
        {QStringLiteral("maxStructureSize"), static_cast<double>(s.maxStructureSize)},
        {QStringLiteral("tableAddress"), QStringLiteral("0x") + QString::number(s.tableAddress, 16)},
        {QStringLiteral("structures"), arr},
        {QStringLiteral("warnings"), stringArray(s.warnings)},
    };
}

LabNvramStore parseLabNvramFile(const QString &path, QString *error)
{
    QByteArray bytes;
    if (!labReadRegularFile(path, 16 * 1024 * 1024, bytes, error))
        return LabNvramStore{};
    LabNvramStore out = parseLabNvramStore(bytes, path);
    if (!out.ok && error)
        *error = out.error;
    else if (error)
        error->clear();
    return out;
}

LabNvramStore parseLabNvramStore(const QByteArray &bytes, const QString &sourceLabel)
{
    LabNvramStore store;
    store.path = sourceLabel;
    store.size = bytes.size();
    store.sha256 = labSha256Bytes(bytes);
    store.formatNote = QStringLiteral("EDK II variable records scanned read-only from an isolated variable-store image; no host EFI variables are accessed.");
    if (bytes.size() < 32 || bytes.size() > 16 * 1024 * 1024) {
        store.error = trLab("Variable-store image is empty or outside the 32-byte to 16 MiB bound.");
        return store;
    }
    const uchar *base = reinterpret_cast<const uchar *>(bytes.constData());
    const qsizetype n = bytes.size();
    const auto tryParse = [&](qsizetype pos, int headerSize, int nameSizeOff, int dataSizeOff, int guidOff, LabNvramVariable &var, qsizetype &endOut) {
        if (pos < 0 || pos + headerSize > n)
            return false;
        if (base[pos] != 0xaa || base[pos + 1] != 0x55)
            return false;
        const quint8 state = base[pos + 2];
        if (state != 0x3f && state != 0x3e && state != 0x7f && state != 0xfd && state != 0xfc && state != 0xfe)
            return false;
        const quint32 attrs = readLe32(base + pos + 4);
        const quint32 nameSize = readLe32(base + pos + nameSizeOff);
        const quint32 dataSize = readLe32(base + pos + dataSizeOff);
        if (nameSize < 2 || nameSize > 1024 || (nameSize % 2) != 0 || dataSize > 1024 * 1024)
            return false;
        const qsizetype total = static_cast<qsizetype>(headerSize) + static_cast<qsizetype>(nameSize) + static_cast<qsizetype>(dataSize);
        if (pos + total > n)
            return false;
        QString name;
        if (!decodeUtf16Name(base + pos + headerSize, static_cast<int>(nameSize), name))
            return false;
        const QByteArray guidBytes = bytes.mid(pos + guidOff, 16);
        if (guidBytes.size() != 16)
            return false;
        bool allZero = true;
        for (const char c : guidBytes) {
            if (c != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero)
            return false;
        var.name = name;
        var.guid = uuidFromBytesLe(guidBytes);
        var.attributes = attrs;
        var.data = bytes.mid(pos + headerSize + static_cast<qsizetype>(nameSize), static_cast<qsizetype>(dataSize));
        var.dataLength = var.data.size();
        var.dataSha256 = labSha256Bytes(var.data);
        var.recordOffset = pos;
        var.state = QStringLiteral("0x") + QString::number(state, 16);
        var.deleted = !(state == 0x3f || state == 0x3e);
        endOut = pos + total;
        return true;
    };
    qsizetype pos = 0;
    int parsed = 0;
    while (pos < n - 32 && parsed < 8192) {
        qsizetype hit = -1;
        for (qsizetype p = pos; p + 2 <= n; p = (p + 4 <= n ? p + 4 : p + 1)) {
            if (base[p] == 0xaa && base[p + 1] == 0x55) {
                hit = p;
                break;
            }
            if (p + 4 > n)
                break;
        }
        if (hit < 0)
            break;
        LabNvramVariable var;
        qsizetype end = hit;
        bool ok = tryParse(hit, 60, 36, 40, 44, var, end);
        if (!ok)
            ok = tryParse(hit, 32, 8, 12, 16, var, end);
        if (!ok) {
            store.invalidRecords++;
            pos = hit + 4;
            if (store.invalidRecords > 2048) {
                store.warnings.append(trLab("Variable-record scan stopped after too many unrecognized candidate headers."));
                break;
            }
            continue;
        }
        store.variables.append(var);
        if (var.deleted)
            store.deletedVariables++;
        parsed++;
        pos = ((end + 3) / 4) * 4;
    }
    store.ok = true;
    if (store.variables.isEmpty()) {
        store.warnings.append(trLab("No active or deleted variable records were parsed; the store may be empty, wiped or use an unsupported layout."));
        store.error = QString();
    }
    return store;
}

QJsonObject labNvramStoreToJson(const LabNvramStore &store, bool includeValues)
{
    QJsonArray vars;
    for (const LabNvramVariable &v : store.variables) {
        QJsonObject o{{QStringLiteral("name"), v.name},
                      {QStringLiteral("guid"), v.guid},
                      {QStringLiteral("attributes"), QStringLiteral("0x") + QString::number(v.attributes, 8)},
                      {QStringLiteral("dataLength"), v.dataLength},
                      {QStringLiteral("dataSha256"), v.dataSha256},
                      {QStringLiteral("recordOffset"), QString::number(v.recordOffset)},
                      {QStringLiteral("state"), v.state},
                      {QStringLiteral("deleted"), v.deleted}};
        if (includeValues)
            o.insert(QStringLiteral("dataBase64"), QString::fromLatin1(v.data.toBase64()));
        else
            o.insert(QStringLiteral("valuePolicy"), QStringLiteral("value bytes omitted; only length and SHA-256 are retained"));
        vars.append(o);
    }
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.nvram-store.v1")},
        {QStringLiteral("ok"), store.ok},
        {QStringLiteral("path"), store.path},
        {QStringLiteral("sha256"), store.sha256},
        {QStringLiteral("size"), static_cast<double>(store.size)},
        {QStringLiteral("variables"), vars},
        {QStringLiteral("variableCount"), store.variables.size()},
        {QStringLiteral("deletedVariables"), store.deletedVariables},
        {QStringLiteral("invalidRecords"), store.invalidRecords},
        {QStringLiteral("formatNote"), store.formatNote},
        {QStringLiteral("warnings"), stringArray(store.warnings)},
        {QStringLiteral("error"), store.error},
    };
}

LabNvramDiff compareLabNvramStores(const LabNvramStore &before, const LabNvramStore &after)
{
    LabNvramDiff diff;
    diff.beforeSha256 = before.sha256;
    diff.afterSha256 = after.sha256;
    diff.limitation = trLab("NVRAM comparison covers only parseable EDK II variable records in the isolated variable-store copy. Deleted/transitional records, vendor stores and guest runtime-only variables are not inferred, and variable values are compared by SHA-256/length rather than shown by default.");
    if (!before.ok || !after.ok) {
        diff.ok = false;
        return diff;
    }
    QHash<QString, LabNvramVariable> oldVars;
    QHash<QString, LabNvramVariable> newVars;
    const auto key = [](const LabNvramVariable &v) { return (v.guid + QLatin1Char('|') + v.name).toLower(); };
    for (const LabNvramVariable &v : before.variables) {
        if (!v.deleted)
            oldVars.insert(key(v), v);
    }
    for (const LabNvramVariable &v : after.variables) {
        if (!v.deleted)
            newVars.insert(key(v), v);
    }
    diff.beforeCount = oldVars.size();
    diff.afterCount = newVars.size();
    auto addVar = [&](const QString &k, const QString &change, const LabNvramVariable *a, const LabNvramVariable *b) {
        LabNvramVariableDiff vd;
        const LabNvramVariable *ref = b ? b : a;
        vd.name = ref ? ref->name : QString();
        vd.guid = ref ? ref->guid : QString();
        vd.change = change;
        vd.beforeSha256 = a ? a->dataSha256 : QString();
        vd.afterSha256 = b ? b->dataSha256 : QString();
        vd.beforeLength = a ? a->dataLength : 0;
        vd.afterLength = b ? b->dataLength : 0;
        vd.beforeAttributes = a ? a->attributes : 0;
        vd.afterAttributes = b ? b->attributes : 0;
        diff.variables.append(vd);
    };
    for (auto it = oldVars.constBegin(); it != oldVars.constEnd(); ++it) {
        if (!newVars.contains(it.key())) {
            diff.removed++;
            diff.removedNames.append(it.value().name);
            addVar(it.key(), QStringLiteral("removed"), &it.value(), nullptr);
        }
    }
    for (auto it = newVars.constBegin(); it != newVars.constEnd(); ++it) {
        const auto old = oldVars.constFind(it.key());
        if (old == oldVars.constEnd()) {
            diff.added++;
            diff.addedNames.append(it.value().name);
            addVar(it.key(), QStringLiteral("added"), nullptr, &it.value());
        } else if (old.value().dataSha256 != it.value().dataSha256 || old.value().dataLength != it.value().dataLength || old.value().attributes != it.value().attributes) {
            diff.modified++;
            diff.modifiedNames.append(it.value().name);
            addVar(it.key(), QStringLiteral("modified"), &old.value(), &it.value());
        } else {
            diff.unchanged++;
        }
    }
    std::sort(diff.addedNames.begin(), diff.addedNames.end());
    std::sort(diff.removedNames.begin(), diff.removedNames.end());
    std::sort(diff.modifiedNames.begin(), diff.modifiedNames.end());
    diff.ok = true;
    return diff;
}

QJsonObject labNvramDiffToJson(const LabNvramDiff &d)
{
    QJsonArray vars;
    for (const LabNvramVariableDiff &v : d.variables) {
        vars.append(QJsonObject{{QStringLiteral("name"), v.name},
                                {QStringLiteral("guid"), v.guid},
                                {QStringLiteral("change"), v.change},
                                {QStringLiteral("beforeSha256"), v.beforeSha256},
                                {QStringLiteral("afterSha256"), v.afterSha256},
                                {QStringLiteral("beforeLength"), v.beforeLength},
                                {QStringLiteral("afterLength"), v.afterLength},
                                {QStringLiteral("beforeAttributes"), QStringLiteral("0x") + QString::number(v.beforeAttributes, 8)},
                                {QStringLiteral("afterAttributes"), QStringLiteral("0x") + QString::number(v.afterAttributes, 8)}});
    }
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.nvram-diff.v1")},
        {QStringLiteral("ok"), d.ok},
        {QStringLiteral("beforeSha256"), d.beforeSha256},
        {QStringLiteral("afterSha256"), d.afterSha256},
        {QStringLiteral("beforeCount"), d.beforeCount},
        {QStringLiteral("afterCount"), d.afterCount},
        {QStringLiteral("added"), d.added},
        {QStringLiteral("removed"), d.removed},
        {QStringLiteral("modified"), d.modified},
        {QStringLiteral("unchanged"), d.unchanged},
        {QStringLiteral("addedNames"), stringArray(d.addedNames)},
        {QStringLiteral("removedNames"), stringArray(d.removedNames)},
        {QStringLiteral("modifiedNames"), stringArray(d.modifiedNames)},
        {QStringLiteral("variables"), vars},
        {QStringLiteral("limitation"), d.limitation},
    };
}

LabStaticObservations collectLabStaticObservations(const QString &firmwarePath, const LabStaticObserveOptions &options,
                                                   const CancellationToken &token)
{
    LabStaticObservations out;
    out.firmwarePath = QFileInfo(firmwarePath).absoluteFilePath();
    out.parserVersion = QString::fromLatin1(kParserVersion);
    std::shared_ptr<FileByteSource> source;
    try {
        source = FileByteSource::open(firmwarePath);
    } catch (const std::exception &e) {
        out.error = trLab("Cannot open firmware artifact read-only: %1").arg(QString::fromUtf8(e.what()).left(300));
        return out;
    }
    if (!source) {
        out.error = trLab("Cannot open firmware artifact read-only.");
        return out;
    }
    out.size = static_cast<qint64>(source->size());
    out.firmwareSha256 = sha256Hex(*source, token);
    ParseOptions popts;
    popts.maxNodes = static_cast<uint64_t>(std::clamp(options.maxNodes, 1000, 500000));
    std::unique_ptr<FirmwareImage> image;
    try {
        image = parseFirmware(source, popts, token);
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        out.error = trLab("Static firmware parse failed: %1").arg(QString::fromUtf8(e.what()).left(300));
        return out;
    }
    if (!image) {
        out.error = trLab("Static firmware parser returned no image.");
        return out;
    }
    out.ok = true;
    out.formatKey = image->detection.id;
    out.nodeCount = static_cast<int>(image->stats.nodeCount);
    out.firmwareVolumeCount = static_cast<int>(image->stats.firmwareVolumeCount);
    out.truncated = image->stats.nodeLimitReached;
    for (const QString &w : image->warnings.mid(0, 64))
        out.warnings.append(w.left(400));
    out.limitations.append(trLab("Static observations come from the bounded read-only parser. Presence in a firmware image does not prove runtime execution."));
    const AcpiScanResult scan = scanAcpiInFirmware(*image, token);
    int count = 0;
    for (const AcpiTable &t : scan.tables) {
        if (count >= std::clamp(options.maxAcpiTables, 1, 512)) {
            out.acpiTruncated = true;
            break;
        }
        LabAcpiObservation a;
        a.signature = t.signature;
        a.oemId = t.oemId;
        a.oemTableId = t.oemTableId;
        a.length = t.declaredLength;
        a.revision = t.revision;
        a.checksumValid = t.checksumValid;
        a.checksumKnown = true;
        a.oemRevision = t.creatorRevision;
        a.derived = t.derived;
        a.source = QStringLiteral("static_firmware");
        a.provenance = t.derived ? QStringLiteral("derived stream: %1").arg(t.provenance.left(300)) : QStringLiteral("original image offset 0x%1").arg(QString::number(t.physicalOffset, 16));
        out.acpiTables.append(a);
        count++;
    }
    if (scan.truncatedScan)
        out.acpiTruncated = true;
    for (const QString &w : scan.warnings.mid(0, 32))
        out.warnings.append(w.left(300));
    if (options.analyzeAcpi && !scan.tables.empty()) {
        AmlAnalysisOptions aopts;
        aopts.iaslPath = options.iaslPath;
        aopts.useExternal = options.useExternalIasl;
        aopts.maxTables = std::clamp(options.maxAcpiTables, 1, 128);
        AmlAnalysisResult aml;
        try {
            aml = analyzeAml(scan, aopts, token);
        } catch (const Cancelled &) {
            throw;
        } catch (const std::exception &) {
            out.warnings.append(trLab("ACPICA/AML namespace analysis failed; static ACPI headers remain available."));
        }
        out.acpiBackend = aml.backend;
        out.acpiNamespaceObjects = static_cast<int>(aml.objects.size());
        out.acpiTruncated = out.acpiTruncated || aml.truncated;
        for (const AcpiTableDisassembly &d : aml.disassemblies) {
            if (d.tableIndex >= 0 && d.tableIndex < out.acpiTables.size()) {
                out.acpiTables[d.tableIndex].namespaceObjects = d.objectCount;
            }
        }
        if (aml.truncated)
            out.warnings.append(trLab("ACPICA/AML static namespace model was truncated; counts are lower bounds."));
    }
    return out;
}

QJsonObject labStaticObservationsToJson(const LabStaticObservations &o)
{
    QJsonArray tables;
    for (const LabAcpiObservation &a : o.acpiTables)
        tables.append(labAcpiObservationToJson(a));
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.static-observations.v1")},
        {QStringLiteral("ok"), o.ok},
        {QStringLiteral("error"), o.error},
        {QStringLiteral("firmwarePath"), o.firmwarePath},
        {QStringLiteral("firmwareSha256"), o.firmwareSha256},
        {QStringLiteral("size"), static_cast<double>(o.size)},
        {QStringLiteral("formatKey"), o.formatKey},
        {QStringLiteral("parserVersion"), o.parserVersion},
        {QStringLiteral("nodeCount"), o.nodeCount},
        {QStringLiteral("firmwareVolumeCount"), o.firmwareVolumeCount},
        {QStringLiteral("truncated"), o.truncated},
        {QStringLiteral("acpiTables"), tables},
        {QStringLiteral("acpiBackend"), o.acpiBackend},
        {QStringLiteral("acpiNamespaceObjects"), o.acpiNamespaceObjects},
        {QStringLiteral("acpiTruncated"), o.acpiTruncated},
        {QStringLiteral("warnings"), stringArray(o.warnings)},
        {QStringLiteral("limitations"), stringArray(o.limitations)},
    };
}

LabRuntimeCorrelation correlateLabRuntimeEvidence(const LabStaticObservations &staticObs, const LabExperimentResult &experiment,
                                                  const CancellationToken &token)
{
    LabRuntimeCorrelation c;
    c.firmwarePath = staticObs.firmwarePath;
    c.firmwareSha256 = staticObs.firmwareSha256;
    c.experimentId = experiment.experimentId;
    c.buildArtifactSha256 = experiment.firmwareCodeSha256;
    c.acpiStaticCount = staticObs.acpiTables.size();
    c.acpiRuntimeCount = experiment.trace.acpiTables.size();
    c.limitations.append(trLab("Static ACPI/SMBIOS evidence describes bytes in the firmware artifact; runtime observations are guest-reported metadata from one isolated virtual machine. Missing or different tables do not prove absence, modification or vulnerability."));
    if (!staticObs.ok || !experiment.ok) {
        c.ok = false;
        c.error = !staticObs.ok ? staticObs.error : experiment.error;
        return c;
    }
    if (staticObs.firmwareSha256 != experiment.firmwareCodeSha256)
        c.limitations.append(trLab("Static artifact hash and executed firmware hash differ; correlation is at signature/metadata level and not exact firmware identity."));
    QHash<QString, QVector<const LabAcpiObservation *>> runtimeBySig;
    for (const LabAcpiObservation &r : experiment.trace.acpiTables)
        runtimeBySig[r.signature].append(&r);
    QSet<QString> usedRuntime;
    for (const LabAcpiObservation &s : staticObs.acpiTables) {
        LabAcpiCorrelation row;
        row.signature = s.signature;
        row.oemId = s.oemId;
        row.oemTableId = s.oemTableId;
        row.staticLength = static_cast<int>(s.length);
        row.staticRevision = s.revision;
        row.staticChecksumValid = s.checksumValid;
        const QVector<const LabAcpiObservation *> candidates = runtimeBySig.value(s.signature);
        const LabAcpiObservation *best = nullptr;
        for (const LabAcpiObservation *r : candidates) {
            if (usedRuntime.contains(QStringLiteral("%1|%2").arg(s.signature).arg(reinterpret_cast<quintptr>(r))))
                continue;
            if (!best || (r->oemTableId == s.oemTableId && r->length == s.length))
                best = r;
            if (r->oemTableId == s.oemTableId && r->length == s.length)
                break;
        }
        if (!best) {
            row.runtimeStatus = QStringLiteral("static_only");
            row.note = trLab("No guest-reported table with this signature was observed in the recorded experiment.");
        } else {
            usedRuntime.insert(QStringLiteral("%1|%2").arg(best->signature).arg(reinterpret_cast<quintptr>(best)));
            row.runtimeLength = static_cast<int>(best->length);
            row.runtimeRevision = best->revision;
            row.runtimeChecksumValid = best->checksumValid;
            const bool headerMatch = best->oemId == s.oemId && best->oemTableId == s.oemTableId && best->length == s.length && best->revision == s.revision;
            if (headerMatch) {
                row.runtimeStatus = QStringLiteral("matched_header_plausible");
                row.note = trLab("Signature, OEM identifiers, length and revision match guest-reported headers. This is a plausible metadata correlation, not proof of byte-identical or identically generated tables.");
                c.acpiMatched++;
            } else if (best->oemId == s.oemId || best->oemTableId == s.oemTableId) {
                row.runtimeStatus = QStringLiteral("metadata_mismatch");
                row.note = trLab("Same signature with differing length, revision or OEM metadata; virtual firmware may generate or modify ACPI tables dynamically.");
            } else {
                row.runtimeStatus = QStringLiteral("signature_only");
                row.note = trLab("Only the ACPI signature overlaps; OEM metadata differs, suggesting a dynamically generated or different table.");
            }
        }
        c.acpi.append(row);
    }
    for (auto it = runtimeBySig.constBegin(); it != runtimeBySig.constEnd(); ++it) {
        for (const LabAcpiObservation *r : it.value()) {
            const QString key = QStringLiteral("%1|%2").arg(r->signature).arg(reinterpret_cast<quintptr>(r));
            if (usedRuntime.contains(key))
                continue;
            LabAcpiCorrelation row;
            row.signature = r->signature;
            row.oemId = r->oemId;
            row.oemTableId = r->oemTableId;
            row.runtimeLength = static_cast<int>(r->length);
            row.runtimeRevision = r->revision;
            row.runtimeChecksumValid = r->checksumValid;
            row.runtimeStatus = QStringLiteral("runtime_only");
            row.note = trLab("Guest-reported table signature was not found in the bounded static ACPI scan; it may be generated at runtime or reside in an unparsed region.");
            c.acpi.append(row);
        }
    }
    QJsonArray smbios;
    for (const LabSmbiosStructure &s : experiment.trace.smbios.structures) {
        smbios.append(QJsonObject{{QStringLiteral("type"), static_cast<int>(s.type)},
                                  {QStringLiteral("typeName"), s.typeName},
                                  {QStringLiteral("strings"), stringArray(s.strings)},
                                  {QStringLiteral("evidenceClass"), QStringLiteral("observed_metadata")}});
    }
    c.smbiosObservations = smbios;
    QJsonArray mem;
    for (const LabMemoryDescriptor &d : experiment.trace.memoryMap) {
        if (d.type == 7 || d.type == 9 || d.type == 10 || d.type == 11) {
            mem.append(QJsonObject{{QStringLiteral("typeName"), d.typeName},
                                   {QStringLiteral("physicalStart"), QStringLiteral("0x") + QString::number(d.physicalStart, 16)},
                                   {QStringLiteral("pages"), QString::number(d.pages)},
                                   {QStringLiteral("attributes"), QStringLiteral("0x") + QString::number(d.attributes, 16)},
                                   {QStringLiteral("evidenceClass"), QStringLiteral("guest_memory_map_observation")}});
        }
    }
    c.memorySummary = mem;
    QJsonArray nv;
    for (const LabNvramVariableDiff &v : experiment.nvramDiff.variables) {
        nv.append(QJsonObject{{QStringLiteral("name"), v.name},
                              {QStringLiteral("guid"), v.guid},
                              {QStringLiteral("change"), v.change},
                              {QStringLiteral("beforeSha256"), v.beforeSha256},
                              {QStringLiteral("afterSha256"), v.afterSha256}});
    }
    c.nvramChanges = nv;
    const auto edge = [&](const QString &type, const QString &from, const QString &to, const QString &evidenceClass, const QString &provenance, const QJsonObject &metadata = {}) {
        c.evidenceEdges.append(QJsonObject{{QStringLiteral("type"), type},
                                           {QStringLiteral("from"), from},
                                           {QStringLiteral("to"), to},
                                           {QStringLiteral("evidenceClass"), evidenceClass},
                                           {QStringLiteral("provenance"), provenance},
                                           {QStringLiteral("metadata"), metadata}});
    };
    const QString fwNode = staticObs.firmwareSha256.isEmpty() ? QStringLiteral("firmware:unknown") : QStringLiteral("firmware:") + staticObs.firmwareSha256.left(16);
    const QString expNode = QStringLiteral("experiment:") + labSafeName(experiment.experimentId, 48);
    const QString appNode = QStringLiteral("lab_app:") + experiment.applicationSha256.left(16);
    edge(QStringLiteral("executed_in"), appNode, expNode, QStringLiteral("exact_artifact_identity"),
         QStringLiteral("Application SHA-256 equals the artifact uploaded into the isolated virtual FAT media for this experiment."),
         QJsonObject{{QStringLiteral("applicationSha256"), experiment.applicationSha256}});
    if (staticObs.firmwareSha256 == experiment.firmwareCodeSha256) {
        edge(QStringLiteral("executed_firmware_identity"), fwNode, expNode, QStringLiteral("exact_artifact_identity"),
             QStringLiteral("Static firmware artifact SHA-256 equals the read-only OVMF code image attached to this experiment."),
             QJsonObject{{QStringLiteral("firmwareSha256"), staticObs.firmwareSha256}});
    } else {
        edge(QStringLiteral("runtime_firmware_artifact"), fwNode, expNode, QStringLiteral("unresolved_association"),
             QStringLiteral("Static analysis firmware hash differs from the executed OVMF code image; no exact identity is claimed."),
             QJsonObject{{QStringLiteral("staticSha256"), staticObs.firmwareSha256}, {QStringLiteral("executedSha256"), experiment.firmwareCodeSha256}});
    }
    for (const LabSerialEvent &ev : experiment.trace.events) {
        if (ev.kind != QStringLiteral("instrumentation") && ev.kind != QStringLiteral("app") && ev.kind != QStringLiteral("event"))
            continue;
        edge(QStringLiteral("observed_runtime_marker"), expNode, QStringLiteral("marker:") + labSafeName(ev.marker, 64),
             ev.kind == QStringLiteral("instrumentation") ? QStringLiteral("explicit_instrumentation") : QStringLiteral("directly_observed"),
             QStringLiteral("Marker captured verbatim from the isolated guest serial console."),
             QJsonObject{{QStringLiteral("marker"), ev.marker}, {QStringLiteral("elapsedMs"), static_cast<double>(ev.elapsedMs)}});
        if (ev.kind == QStringLiteral("instrumentation")) {
            edge(QStringLiteral("instrumentation_event_of"), QStringLiteral("marker:") + labSafeName(ev.marker, 64), appNode,
                 QStringLiteral("explicit_instrumentation"),
                 QStringLiteral("Instrumented lab application build emitted an explicit phase marker; presence does not establish full module execution coverage."));
        }
        if (c.evidenceEdges.size() >= 512)
            break;
    }
    for (const LabAcpiObservation &r : experiment.trace.acpiTables) {
        edge(QStringLiteral("runtime_acpi_observation"), expNode, QStringLiteral("acpi:") + r.signature, QStringLiteral("directly_observed"),
             QStringLiteral("Guest application reported ACPI table header metadata through documented UEFI configuration tables."),
             QJsonObject{{QStringLiteral("length"), static_cast<double>(r.length)}, {QStringLiteral("oemTableId"), r.oemTableId}});
        if (c.evidenceEdges.size() >= 512)
            break;
    }
    for (const LabSmbiosStructure &s : experiment.trace.smbios.structures) {
        edge(QStringLiteral("runtime_smbios_observation"), expNode, QStringLiteral("smbios:type%1").arg(s.type), QStringLiteral("directly_observed"),
             QStringLiteral("Guest application reported SMBIOS structure strings from the virtual machine table."),
             QJsonObject{{QStringLiteral("typeName"), s.typeName}});
        if (c.evidenceEdges.size() >= 512)
            break;
    }
    for (const QString &name : experiment.nvramDiff.addedNames.mid(0, 32))
        edge(QStringLiteral("observed_nvram_change"), expNode, QStringLiteral("nvram:") + labSafeName(name, 48), QStringLiteral("directly_observed"),
             QStringLiteral("Isolated virtual variable-store copy changed; original template file was never modified."), QJsonObject{{QStringLiteral("change"), QStringLiteral("added")}});
    for (const QString &name : experiment.nvramDiff.modifiedNames.mid(0, 32))
        edge(QStringLiteral("observed_nvram_change"), expNode, QStringLiteral("nvram:") + labSafeName(name, 48), QStringLiteral("directly_observed"),
             QStringLiteral("Isolated virtual variable-store copy changed; original template file was never modified."), QJsonObject{{QStringLiteral("change"), QStringLiteral("modified")}});
    c.ok = true;
    return c;
}

bool indexLabExperimentInCorpus(CorpusIndex &idx, const LabExperimentResult &r, QString *error)
{
    const QString created = r.finishedAt.isEmpty() ? QDateTime::currentDateTimeUtc().toString(Qt::ISODate) : r.finishedAt;
    const QString shortId = labSafeName(r.experimentId, 48);
    auto add = [&](const QString &suffix, const QString &kind, const QString &title, const QString &fwSha, const QString &sha,
                   const QString &artifactKind, const QJsonObject &metadata) -> bool {
        CorpusLabRecord rec;
        rec.id = QStringLiteral("lab:") + suffix;
        rec.kind = kind;
        rec.title = title.left(500);
        rec.firmwareSha = fwSha;
        rec.sha256 = sha;
        rec.artifactKind = artifactKind;
        rec.labId = shortId;
        rec.experimentId = r.experimentId;
        rec.schema = metadata.value(QStringLiteral("schema")).toString();
        rec.createdAt = created;
        rec.metadata = metadata;
        QString lerr;
        if (!idx.addLabRecord(rec, &lerr)) {
            if (error)
                *error = lerr;
            return false;
        }
        return true;
    };
    if (!add(QStringLiteral("firmware:") + r.firmwareCodeSha256.left(24), QStringLiteral("lab_firmware"),
             trLab("Laboratory firmware %1").arg(r.firmwareCodeSha256.left(16)), r.firmwareCodeSha256, r.firmwareCodeSha256,
             QStringLiteral("ovmf_firmware"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.firmware-ref.v1")},
                         {QStringLiteral("trustClass"), r.effectiveConfig.value(QStringLiteral("firmwareCodeTrustClass"))},
                         {QStringLiteral("profileName"), r.profileName},
                         {QStringLiteral("qemuVersion"), r.qemuVersion}}))
        return false;
    if (!add(QStringLiteral("app:") + r.applicationSha256.left(24), QStringLiteral("lab_app"),
             trLab("Laboratory application %1").arg(r.applicationId.left(80)), r.firmwareCodeSha256, r.applicationSha256,
             QStringLiteral("uefi_lab_app"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.app-ref.v1")},
                         {QStringLiteral("applicationId"), r.applicationId},
                         {QStringLiteral("entryMode"), r.entryMode}}))
        return false;
    if (!add(QStringLiteral("experiment:") + shortId, QStringLiteral("experiment_result"),
             trLab("Laboratory experiment %1 (%2)").arg(r.experimentId.left(60), r.state), r.firmwareCodeSha256, r.applicationSha256,
             QStringLiteral("experiment_result"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.experiment-summary.v1")},
                         {QStringLiteral("experimentId"), r.experimentId},
                         {QStringLiteral("state"), r.state},
                         {QStringLiteral("ok"), r.ok},
                         {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
                         {QStringLiteral("preparationMs"), static_cast<double>(r.preparationMs)},
                         {QStringLiteral("qemuStartupMs"), static_cast<double>(r.qemuStartupMs)},
                         {QStringLiteral("markersFound"), QJsonArray::fromStringList(r.markersFound)},
                         {QStringLiteral("markersMissing"), QJsonArray::fromStringList(r.markersMissing)},
                         {QStringLiteral("effectiveConfig"), r.effectiveConfig},
                         {QStringLiteral("qemuVersion"), r.qemuVersion},
                         {QStringLiteral("warnings"), QJsonArray::fromStringList(r.warnings.mid(0, 16))},
                         {QStringLiteral("limitations"), QJsonArray::fromStringList(r.limitations.mid(0, 16))}}))
        return false;
    QJsonArray evs;
    for (const LabSerialEvent &e : r.trace.events.mid(0, 256)) {
        evs.append(QJsonObject{{QStringLiteral("lineIndex"), e.lineIndex}, {QStringLiteral("elapsedMs"), static_cast<double>(e.elapsedMs)}, {QStringLiteral("kind"), e.kind}, {QStringLiteral("marker"), e.marker}, {QStringLiteral("severity"), e.severity}});
    }
    if (!add(QStringLiteral("serial:") + shortId, QStringLiteral("serial_trace"), trLab("Serial trace %1").arg(r.experimentId.left(60)),
             r.firmwareCodeSha256, r.applicationSha256, QStringLiteral("serial_trace"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.serial-trace-index.v1")},
                         {QStringLiteral("experimentId"), r.experimentId},
                         {QStringLiteral("lines"), r.trace.lines.size()},
                         {QStringLiteral("events"), evs},
                         {QStringLiteral("markers"), QJsonArray::fromStringList(r.trace.markers)},
                         {QStringLiteral("phases"), QJsonArray::fromStringList(r.trace.phases)},
                         {QStringLiteral("warningCount"), r.trace.warningCount},
                         {QStringLiteral("errorCount"), r.trace.errorCount},
                         {QStringLiteral("truncated"), r.trace.truncated},
                         {QStringLiteral("rawBytes"), static_cast<double>(r.serialBytes)}}))
        return false;
    QJsonArray qmp;
    for (const LabQmpEvent &e : r.qmpEvents.mid(0, 256))
        qmp.append(QJsonObject{{QStringLiteral("timestampUtc"), e.timestampUtc}, {QStringLiteral("elapsedMs"), static_cast<double>(e.elapsedMs)}, {QStringLiteral("event"), e.event}, {QStringLiteral("data"), e.data}});
    if (!add(QStringLiteral("qmp:") + shortId, QStringLiteral("qmp_events"), trLab("QMP events %1").arg(r.experimentId.left(60)),
             r.firmwareCodeSha256, r.applicationSha256, QStringLiteral("qmp_events"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.qmp-index.v1")},
                         {QStringLiteral("experimentId"), r.experimentId},
                         {QStringLiteral("events"), qmp}}))
        return false;
    if (!r.trace.phases.isEmpty()) {
        if (!add(QStringLiteral("instrumentation:") + shortId, QStringLiteral("instrumentation"),
                 trLab("Instrumentation events %1").arg(r.experimentId.left(60)), r.firmwareCodeSha256, r.applicationSha256,
                 QStringLiteral("instrumentation_events"),
                 QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.instrumentation-index.v1")},
                             {QStringLiteral("experimentId"), r.experimentId},
                             {QStringLiteral("phases"), QJsonArray::fromStringList(r.trace.phases)},
                             {QStringLiteral("applicationId"), r.applicationId}}))
            return false;
    }
    QJsonArray acpi;
    for (const LabAcpiObservation &a : r.trace.acpiTables.mid(0, 128))
        acpi.append(labAcpiObservationToJson(a));
    if (!add(QStringLiteral("acpi:") + shortId, QStringLiteral("acpi_observation"), trLab("Runtime ACPI observations %1").arg(r.experimentId.left(60)),
             r.firmwareCodeSha256, r.applicationSha256, QStringLiteral("acpi_observations"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.acpi-observation-index.v1")},
                         {QStringLiteral("experimentId"), r.experimentId},
                         {QStringLiteral("tables"), acpi},
                         {QStringLiteral("backend"), QStringLiteral("guest_configuration_table_headers")}}))
        return false;
    if (!add(QStringLiteral("smbios:") + shortId, QStringLiteral("smbios_observation"), trLab("Runtime SMBIOS observations %1").arg(r.experimentId.left(60)),
             r.firmwareCodeSha256, r.applicationSha256, QStringLiteral("smbios_observations"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.smbios-observation-index.v1")},
                         {QStringLiteral("experimentId"), r.experimentId},
                         {QStringLiteral("smbios"), labSmbiosObservationToJson(r.trace.smbios)}}))
        return false;
    if (!add(QStringLiteral("nvram:") + shortId, QStringLiteral("nvram_diff"), trLab("Virtual NVRAM difference %1").arg(r.experimentId.left(60)),
             r.firmwareCodeSha256, r.applicationSha256, QStringLiteral("nvram_diff"),
             QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.nvram-diff-index.v1")},
                         {QStringLiteral("experimentId"), r.experimentId},
                         {QStringLiteral("diff"), labNvramDiffToJson(r.nvramDiff)}}))
        return false;
    if (!add(QStringLiteral("hardwarescope:") + shortId, QStringLiteral("hardware_scope"),
             trLab("HardwareScope observation export %1").arg(r.experimentId.left(60)), r.firmwareCodeSha256, r.applicationSha256,
             QStringLiteral("hardware_scope_observation"), r.hardwareScope))
        return false;
    if (error)
        error->clear();
    return true;
}

bool indexLabBuildInCorpus(CorpusIndex &idx, const LabBuildResult &b, QString *error)
{
    CorpusLabRecord rec;
    rec.id = QStringLiteral("lab:build:") + labSafeName(b.buildId, 64);
    rec.kind = QStringLiteral("build_manifest");
    rec.title = trLab("Laboratory build %1 (%2/%3)").arg(b.buildId.left(60), b.kind, b.variant);
    rec.sha256 = b.outputSha256.isEmpty() && !b.artifacts.isEmpty() ? b.artifacts.first().sha256 : b.outputSha256;
    rec.artifactKind = b.kind;
    rec.labId = labSafeName(b.buildId, 64);
    rec.schema = b.schema;
    rec.createdAt = b.finishedAt;
    rec.metadata = QJsonObject{{QStringLiteral("buildId"), b.buildId}, {QStringLiteral("kind"), b.kind}, {QStringLiteral("variant"), b.variant}, {QStringLiteral("state"), b.state}, {QStringLiteral("sourceDigest"), b.sourceDigest}, {QStringLiteral("sourceCommit"), b.sourceCommit}, {QStringLiteral("toolchain"), b.toolchainDescription}, {QStringLiteral("artifacts"), [&]() {
                                                                                                                                                                                                                                                                                                                                                     QJsonArray a;
                                                                                                                                                                                                                                                                                                                                                     for (const LabBuildArtifact &art : b.artifacts)
                                                                                                                                                                                                                                                                                                                                                         a.append(QJsonObject{{QStringLiteral("id"), art.id}, {QStringLiteral("kind"), art.kind}, {QStringLiteral("sha256"), art.sha256}, {QStringLiteral("size"), static_cast<double>(art.size)}});
                                                                                                                                                                                                                                                                                                                                                     return a;
                                                                                                                                                                                                                                                                                                                                                 }()}};
    if (!idx.addLabRecord(rec, error))
        return false;
    for (const LabBuildArtifact &art : b.artifacts) {
        CorpusLabRecord ar;
        ar.id = QStringLiteral("lab:artifact:") + labSafeName(art.id, 64) + QLatin1Char(':') + art.sha256.left(16);
        ar.kind = QStringLiteral("build_manifest");
        ar.title = trLab("Built artifact %1").arg(art.id.left(80));
        ar.firmwareSha = art.kind == QStringLiteral("ovmf_code") ? art.sha256 : QString();
        ar.sha256 = art.sha256;
        ar.artifactKind = art.kind;
        ar.labId = labSafeName(b.buildId, 64);
        ar.schema = QStringLiteral("firmwarescope.lab.build-artifact-ref.v1");
        ar.createdAt = b.finishedAt;
        ar.metadata = QJsonObject{{QStringLiteral("id"), art.id}, {QStringLiteral("kind"), art.kind}, {QStringLiteral("variant"), art.variant}, {QStringLiteral("size"), static_cast<double>(art.size)}, {QStringLiteral("sha256"), art.sha256}, {QStringLiteral("provenance"), art.provenance}};
        if (!idx.addLabRecord(ar, error))
            return false;
    }
    return true;
}

QJsonObject LabRuntimeCorrelation::toJson() const
{
    QJsonArray acpiArr;
    for (const LabAcpiCorrelation &a : acpi) {
        acpiArr.append(QJsonObject{{QStringLiteral("signature"), a.signature},
                                   {QStringLiteral("oemId"), a.oemId},
                                   {QStringLiteral("oemTableId"), a.oemTableId},
                                   {QStringLiteral("staticLength"), a.staticLength},
                                   {QStringLiteral("runtimeLength"), a.runtimeLength},
                                   {QStringLiteral("staticRevision"), static_cast<int>(a.staticRevision)},
                                   {QStringLiteral("runtimeRevision"), static_cast<int>(a.runtimeRevision)},
                                   {QStringLiteral("staticChecksumValid"), a.staticChecksumValid},
                                   {QStringLiteral("runtimeChecksumValid"), a.runtimeChecksumValid},
                                   {QStringLiteral("runtimeStatus"), a.runtimeStatus},
                                   {QStringLiteral("note"), a.note}});
    }
    QJsonArray edges;
    for (const QJsonObject &e : evidenceEdges)
        edges.append(e);
    return QJsonObject{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("ok"), ok},
        {QStringLiteral("error"), error},
        {QStringLiteral("firmwarePath"), firmwarePath},
        {QStringLiteral("firmwareSha256"), firmwareSha256},
        {QStringLiteral("experimentId"), experimentId},
        {QStringLiteral("buildArtifactSha256"), buildArtifactSha256},
        {QStringLiteral("sourceCommit"), sourceCommit},
        {QStringLiteral("acpiStaticCount"), acpiStaticCount},
        {QStringLiteral("acpiRuntimeCount"), acpiRuntimeCount},
        {QStringLiteral("acpiMatched"), acpiMatched},
        {QStringLiteral("acpi"), acpiArr},
        {QStringLiteral("smbiosObservations"), smbiosObservations},
        {QStringLiteral("memorySummary"), memorySummary},
        {QStringLiteral("nvramChanges"), nvramChanges},
        {QStringLiteral("evidenceEdges"), edges},
        {QStringLiteral("limitations"), stringArray(limitations)},
    };
}

LabExperimentComparison compareLabExperiments(const LabExperimentResult &left, const LabExperimentResult &right)
{
    LabExperimentComparison c;
    c.leftExperimentId = left.experimentId;
    c.rightExperimentId = right.experimentId;
    c.leftDurationMs = static_cast<int>(left.durationMs);
    c.rightDurationMs = static_cast<int>(right.durationMs);
    c.leftFirmwareSha = left.firmwareCodeSha256;
    c.rightFirmwareSha = right.firmwareCodeSha256;
    c.leftApplicationSha = left.applicationSha256;
    c.rightApplicationSha = right.applicationSha256;
    c.leftQemuVersion = left.qemuVersion;
    c.rightQemuVersion = right.qemuVersion;
    c.limitation = trLab("Comparison reports differences in bounded recorded observations only. Equal observed output does not prove complete behavioral equivalence, security equivalence or absence of unobserved code paths.");
    if (!left.ok || !right.ok) {
        c.ok = false;
        c.error = trLab("Both experiment results must be valid and complete before comparison.");
        return c;
    }
    if (left.firmwareCodeSha256 != right.firmwareCodeSha256)
        c.firmwareChanged.append(QStringLiteral("firmware_code_sha256"));
    if (left.applicationSha256 != right.applicationSha256)
        c.firmwareChanged.append(QStringLiteral("application_sha256"));
    const auto compareField = [&](const char *name, const QJsonValue &a, const QJsonValue &b, bool environmental) {
        if (a != b) {
            if (environmental)
                c.environmentalDifferences.append(QString::fromLatin1(name));
            else
                c.configurationChanged.append(QString::fromLatin1(name));
        }
    };
    compareField("machine", left.effectiveConfig.value(QStringLiteral("machine")), right.effectiveConfig.value(QStringLiteral("machine")), true);
    compareField("acceleration", left.effectiveConfig.value(QStringLiteral("acceleration")), right.effectiveConfig.value(QStringLiteral("acceleration")), true);
    compareField("cpuModel", left.effectiveConfig.value(QStringLiteral("cpuModel")), right.effectiveConfig.value(QStringLiteral("cpuModel")), true);
    compareField("cpuCount", left.effectiveConfig.value(QStringLiteral("cpuCount")), right.effectiveConfig.value(QStringLiteral("cpuCount")), true);
    compareField("memoryMiB", left.effectiveConfig.value(QStringLiteral("memoryMiB")), right.effectiveConfig.value(QStringLiteral("memoryMiB")), true);
    compareField("entryMode", left.effectiveConfig.value(QStringLiteral("entryMode")), right.effectiveConfig.value(QStringLiteral("entryMode")), false);
    compareField("timeoutMs", left.effectiveConfig.value(QStringLiteral("timeoutMs")), right.effectiveConfig.value(QStringLiteral("timeoutMs")), true);
    if (left.qemuVersion != right.qemuVersion)
        c.environmentalDifferences.append(QStringLiteral("qemu_version"));
    if (left.firmwareVarsSha256 != right.firmwareVarsSha256)
        c.environmentalDifferences.append(QStringLiteral("variable_template_sha256"));
    compareField("display", left.effectiveConfig.value(QStringLiteral("display")), right.effectiveConfig.value(QStringLiteral("display")), true);
    compareField("sandbox", left.effectiveConfig.value(QStringLiteral("sandbox")), right.effectiveConfig.value(QStringLiteral("sandbox")), true);

    const QSet<QString> lm(left.trace.markers.begin(), left.trace.markers.end());
    const QSet<QString> rm(right.trace.markers.begin(), right.trace.markers.end());
    for (const QString &m : lm) {
        if (rm.contains(m))
            c.markersCommon.append(m);
        else
            c.markersRemoved.append(m);
    }
    for (const QString &m : rm) {
        if (!lm.contains(m))
            c.markersAdded.append(m);
    }
    std::sort(c.markersCommon.begin(), c.markersCommon.end());
    std::sort(c.markersAdded.begin(), c.markersAdded.end());
    std::sort(c.markersRemoved.begin(), c.markersRemoved.end());
    const QSet<QString> lp(left.trace.phases.begin(), left.trace.phases.end());
    const QSet<QString> rp(right.trace.phases.begin(), right.trace.phases.end());
    for (const QString &p : lp) {
        if (!rp.contains(p))
            c.phasesRemoved.append(p);
    }
    for (const QString &p : rp) {
        if (!lp.contains(p))
            c.phasesAdded.append(p);
    }
    c.serialLinesLeft = left.trace.lines.size();
    c.serialLinesRight = right.trace.lines.size();
    QStringList lText, rText;
    for (const LabSerialLine &l : left.trace.lines)
        lText.append(l.text);
    for (const LabSerialLine &l : right.trace.lines)
        rText.append(l.text);
    const int maxLines = std::max(lText.size(), rText.size());
    for (int i = 0; i < maxLines; ++i) {
        if (lText.value(i) != rText.value(i))
            c.serialLinesDifferent++;
    }
    c.qmpEventsLeft = left.qmpEvents.size();
    c.qmpEventsRight = right.qmpEvents.size();

    QHash<QString, LabAcpiObservation> lAcpi, rAcpi;
    for (const LabAcpiObservation &a : left.trace.acpiTables)
        lAcpi.insert(a.signature + QLatin1Char('|') + a.oemTableId, a);
    for (const LabAcpiObservation &a : right.trace.acpiTables)
        rAcpi.insert(a.signature + QLatin1Char('|') + a.oemTableId, a);
    for (auto it = lAcpi.constBegin(); it != lAcpi.constEnd(); ++it) {
        const auto rit = rAcpi.constFind(it.key());
        if (rit == rAcpi.constEnd()) {
            c.acpiRemoved++;
        } else if (rit.value().length != it.value().length || rit.value().revision != it.value().revision || rit.value().checksumValid != it.value().checksumValid || rit.value().oemRevision != it.value().oemRevision) {
            c.acpiChanged++;
        } else {
            c.acpiUnchanged++;
        }
    }
    for (auto it = rAcpi.constBegin(); it != rAcpi.constEnd(); ++it) {
        if (!lAcpi.contains(it.key()))
            c.acpiAdded++;
    }
    c.smbiosStructureDelta = right.trace.smbios.structures.size() - left.trace.smbios.structures.size();
    QHash<int, QStringList> lSm, rSm;
    for (const LabSmbiosStructure &s : left.trace.smbios.structures)
        lSm.insert(s.type, s.strings);
    for (const LabSmbiosStructure &s : right.trace.smbios.structures)
        rSm.insert(s.type, s.strings);
    for (auto it = lSm.constBegin(); it != lSm.constEnd(); ++it) {
        if (!rSm.contains(it.key()))
            c.smbiosDifferences.append(trLab("SMBIOS type %1 missing on the right").arg(it.key()));
        else if (rSm.value(it.key()) != it.value())
            c.smbiosDifferences.append(trLab("SMBIOS type %1 strings differ").arg(it.key()));
    }
    for (auto it = rSm.constBegin(); it != rSm.constEnd(); ++it) {
        if (!lSm.contains(it.key()))
            c.smbiosDifferences.append(trLab("SMBIOS type %1 added on the right").arg(it.key()));
    }
    c.nvramDiff = compareLabNvramStores(left.nvramAfter, right.nvramAfter);
    if (!c.firmwareChanged.isEmpty())
        c.behavioralDifferences.append(trLab("Firmware/application artifact identity differs: %1.").arg(c.firmwareChanged.join(QStringLiteral(", "))));
    if (!c.markersAdded.isEmpty() || !c.markersRemoved.isEmpty())
        c.behavioralDifferences.append(trLab("Serial markers differ: +%1 / -%2.").arg(c.markersAdded.size()).arg(c.markersRemoved.size()));
    if (c.acpiAdded || c.acpiRemoved || c.acpiChanged)
        c.behavioralDifferences.append(trLab("Runtime ACPI observations differ: +%1 / -%2 / changed %3.").arg(c.acpiAdded).arg(c.acpiRemoved).arg(c.acpiChanged));
    if (!c.smbiosDifferences.isEmpty())
        c.behavioralDifferences.append(trLab("SMBIOS observation differences: %1.").arg(c.smbiosDifferences.size()));
    if (c.nvramDiff.ok && (c.nvramDiff.added || c.nvramDiff.removed || c.nvramDiff.modified))
        c.behavioralDifferences.append(trLab("Post-run virtual NVRAM differs: +%1 / -%2 / modified %3.").arg(c.nvramDiff.added).arg(c.nvramDiff.removed).arg(c.nvramDiff.modified));
    if (!c.environmentalDifferences.isEmpty())
        c.conclusions.append(trLab("Environmental/configuration differences present: %1. Interpret behavioral differences in that context.").arg(c.environmentalDifferences.join(QStringLiteral(", "))));
    if (c.behavioralDifferences.isEmpty())
        c.conclusions.append(trLab("No differences were observed within the recorded markers, bounded logs, ACPI/SMBIOS observations and post-run variable-store metadata. This does not prove complete behavioral equivalence."));
    else
        c.conclusions.append(trLab("Observed differences are listed above; inspect static-to-runtime evidence before attributing them to firmware behavior."));
    c.ok = true;
    return c;
}

QJsonObject LabExperimentComparison::toJson() const
{
    return QJsonObject{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("ok"), ok},
        {QStringLiteral("error"), error},
        {QStringLiteral("leftExperimentId"), leftExperimentId},
        {QStringLiteral("rightExperimentId"), rightExperimentId},
        {QStringLiteral("leftDurationMs"), leftDurationMs},
        {QStringLiteral("rightDurationMs"), rightDurationMs},
        {QStringLiteral("leftFirmwareSha"), leftFirmwareSha},
        {QStringLiteral("rightFirmwareSha"), rightFirmwareSha},
        {QStringLiteral("leftApplicationSha"), leftApplicationSha},
        {QStringLiteral("rightApplicationSha"), rightApplicationSha},
        {QStringLiteral("leftQemuVersion"), leftQemuVersion},
        {QStringLiteral("rightQemuVersion"), rightQemuVersion},
        {QStringLiteral("firmwareChanged"), stringArray(firmwareChanged)},
        {QStringLiteral("configurationChanged"), stringArray(configurationChanged)},
        {QStringLiteral("environmentalDifferences"), stringArray(environmentalDifferences)},
        {QStringLiteral("markersAdded"), stringArray(markersAdded)},
        {QStringLiteral("markersRemoved"), stringArray(markersRemoved)},
        {QStringLiteral("markersCommon"), stringArray(markersCommon)},
        {QStringLiteral("phasesAdded"), stringArray(phasesAdded)},
        {QStringLiteral("phasesRemoved"), stringArray(phasesRemoved)},
        {QStringLiteral("serialLinesLeft"), serialLinesLeft},
        {QStringLiteral("serialLinesRight"), serialLinesRight},
        {QStringLiteral("serialLinesDifferent"), serialLinesDifferent},
        {QStringLiteral("qmpEventsLeft"), qmpEventsLeft},
        {QStringLiteral("qmpEventsRight"), qmpEventsRight},
        {QStringLiteral("acpiAdded"), acpiAdded},
        {QStringLiteral("acpiRemoved"), acpiRemoved},
        {QStringLiteral("acpiChanged"), acpiChanged},
        {QStringLiteral("acpiUnchanged"), acpiUnchanged},
        {QStringLiteral("smbiosStructureDelta"), smbiosStructureDelta},
        {QStringLiteral("smbiosDifferences"), stringArray(smbiosDifferences)},
        {QStringLiteral("nvramDiff"), labNvramDiffToJson(nvramDiff)},
        {QStringLiteral("behavioralDifferences"), stringArray(behavioralDifferences)},
        {QStringLiteral("conclusions"), stringArray(conclusions)},
        {QStringLiteral("limitation"), limitation},
    };
}

QJsonObject buildHardwareScopeObservationExport(const LabExperimentResult &result, const LabStaticObservations *staticObs,
                                                const LabExperimentComparison *comparison, const LabRuntimeCorrelation *correlation)
{
    QJsonObject hostMeasurements{
        {QStringLiteral("source"), QStringLiteral("host_side_process_measurement")},
        {QStringLiteral("experimentDurationMs"), static_cast<double>(result.durationMs)},
        {QStringLiteral("preparationMs"), static_cast<double>(result.preparationMs)},
        {QStringLiteral("qemuStartupMs"), static_cast<double>(result.qemuStartupMs)},
        {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(result.timeToFirstMarkerMs)},
        {QStringLiteral("qemuExitCode"), result.qemuExitCode},
        {QStringLiteral("serialBytes"), static_cast<double>(result.serialBytes)},
        {QStringLiteral("serialTruncated"), result.serialTruncated},
        {QStringLiteral("markersFound"), stringArray(result.markersFound)},
        {QStringLiteral("markersMissing"), stringArray(result.markersMissing)},
    };
    QJsonObject guestConfigured{{QStringLiteral("source"), QStringLiteral("configured_experiment_profile")},
                                {QStringLiteral("machine"), result.effectiveConfig.value(QStringLiteral("machine"))},
                                {QStringLiteral("acceleration"), result.effectiveConfig.value(QStringLiteral("acceleration"))},
                                {QStringLiteral("cpuModel"), result.effectiveConfig.value(QStringLiteral("cpuModel"))},
                                {QStringLiteral("cpuCount"), result.effectiveConfig.value(QStringLiteral("cpuCount"))},
                                {QStringLiteral("memoryMiB"), result.effectiveConfig.value(QStringLiteral("memoryMiB"))},
                                {QStringLiteral("display"), result.effectiveConfig.value(QStringLiteral("display"))}};
    QJsonObject guestObserved{{QStringLiteral("source"), QStringLiteral("guest_reported_virtual_observation")},
                              {QStringLiteral("memoryMap"), labSerialTraceToJson(result.trace).value(QStringLiteral("memoryMap"))},
                              {QStringLiteral("memoryOverlapCount"), result.trace.memoryOverlapCount},
                              {QStringLiteral("memoryMalformedCount"), result.trace.memoryMalformedCount},
                              {QStringLiteral("memoryCoveredPages"), static_cast<double>(result.trace.memoryCoveredPages)},
                              {QStringLiteral("acpiTables"), labSerialTraceToJson(result.trace).value(QStringLiteral("acpiTables"))},
                              {QStringLiteral("smbios"), labSmbiosObservationToJson(result.trace.smbios)},
                              {QStringLiteral("protocols"), stringArray(result.trace.protocols)},
                              {QStringLiteral("phases"), stringArray(result.trace.phases)}};
    QJsonObject out{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.hardware-scope-observation.v1")},
        {QStringLiteral("generatedBy"), QJsonObject{{QStringLiteral("name"), QStringLiteral("FirmwareScope")}, {QStringLiteral("version"), QString::fromLatin1(kAppVersion)}}},
        {QStringLiteral("exportedAt"), result.finishedAt},
        {QStringLiteral("provenance"), QJsonObject{{QStringLiteral("experimentId"), result.experimentId},
                                                   {QStringLiteral("firmwareCodeSha256"), result.firmwareCodeSha256},
                                                   {QStringLiteral("applicationSha256"), result.applicationSha256},
                                                   {QStringLiteral("qemuVersion"), result.qemuVersion},
                                                   {QStringLiteral("isolatedVirtualMachine"), true},
                                                   {QStringLiteral("note"), QStringLiteral("Host measurements and guest-reported virtual observations are explicitly separated. No physical host hardware data is represented.")}}},
        {QStringLiteral("hostMeasurements"), hostMeasurements},
        {QStringLiteral("virtualHardwareConfiguration"), guestConfigured},
        {QStringLiteral("guestObserved"), guestObserved},
        {QStringLiteral("nvramDiff"), labNvramDiffToJson(result.nvramDiff)},
        {QStringLiteral("qmpEvents"), QJsonArray::fromVariantList(QVariantList())},
        {QStringLiteral("warnings"), stringArray(result.warnings)},
        {QStringLiteral("limitations"), stringArray(result.limitations)},
    };
    QJsonArray qmp;
    for (const LabQmpEvent &e : result.qmpEvents) {
        qmp.append(QJsonObject{{QStringLiteral("timestampUtc"), e.timestampUtc},
                               {QStringLiteral("elapsedMs"), static_cast<double>(e.elapsedMs)},
                               {QStringLiteral("event"), e.event},
                               {QStringLiteral("data"), e.data},
                               {QStringLiteral("malformed"), e.malformed}});
    }
    out.insert(QStringLiteral("qmpEvents"), qmp);
    if (staticObs)
        out.insert(QStringLiteral("staticObservations"), labStaticObservationsToJson(*staticObs));
    if (comparison)
        out.insert(QStringLiteral("comparison"), comparison->toJson());
    if (correlation)
        out.insert(QStringLiteral("staticRuntimeCorrelation"), correlation->toJson());
    return out;
}

namespace {

QString labExperimentEvidenceId(const QString &prefix, const QString &id)
{
    return prefix + labSafeName(id.isEmpty() ? QStringLiteral("experiment") : id, 64);
}

QJsonObject labObservationPayloadForDossier(const LabExperimentResult &r)
{
    return QJsonObject{
        {QStringLiteral("experimentId"), r.experimentId},
        {QStringLiteral("state"), r.state},
        {QStringLiteral("firmwareCodeSha256"), r.firmwareCodeSha256},
        {QStringLiteral("firmwareVarsSha256"), r.firmwareVarsSha256},
        {QStringLiteral("applicationSha256"), r.applicationSha256},
        {QStringLiteral("applicationId"), r.applicationId},
        {QStringLiteral("qemuVersion"), r.qemuVersion},
        {QStringLiteral("effectiveConfig"), r.effectiveConfig},
        {QStringLiteral("durationMs"), static_cast<double>(r.durationMs)},
        {QStringLiteral("preparationMs"), static_cast<double>(r.preparationMs)},
        {QStringLiteral("qemuStartupMs"), static_cast<double>(r.qemuStartupMs)},
        {QStringLiteral("timeToFirstMarkerMs"), static_cast<double>(r.timeToFirstMarkerMs)},
        {QStringLiteral("qemuExitCode"), r.qemuExitCode},
        {QStringLiteral("markersExpected"), stringArray(r.expectedMarkers)},
        {QStringLiteral("markersFound"), stringArray(r.markersFound)},
        {QStringLiteral("markersMissing"), stringArray(r.markersMissing)},
        {QStringLiteral("serialBytes"), static_cast<double>(r.serialBytes)},
        {QStringLiteral("serialTruncated"), r.serialTruncated},
        {QStringLiteral("serialEvents"), [&]() {
             QJsonArray a;
             for (const LabSerialEvent &e : r.trace.events.mid(0, 256))
                 a.append(labSerialEventToJson(e));
             return a;
         }()},
        {QStringLiteral("qmpEventNames"), [&]() {
             QJsonArray a;
             for (const LabQmpEvent &e : r.qmpEvents.mid(0, 128))
                 a.append(e.event);
             return a;
         }()},
        {QStringLiteral("instrumentationPhases"), stringArray(r.trace.phases)},
        {QStringLiteral("acpiTables"), labSerialTraceToJson(r.trace).value(QStringLiteral("acpiTables"))},
        {QStringLiteral("smbios"), labSmbiosObservationToJson(r.trace.smbios)},
        {QStringLiteral("memorySummary"), QJsonObject{{QStringLiteral("descriptorCount"), r.trace.memoryMap.size()}, {QStringLiteral("overlapCount"), r.trace.memoryOverlapCount}, {QStringLiteral("malformedCount"), r.trace.memoryMalformedCount}}},
        {QStringLiteral("nvramDiff"), labNvramDiffToJson(r.nvramDiff)},
        {QStringLiteral("warnings"), stringArray(r.warnings)},
        {QStringLiteral("limitations"), stringArray(r.limitations)},
    };
}

void collectForbiddenKeys(const QJsonValue &value, const QString &path, QStringList &found, int depth = 0)
{
    if (depth > 8)
        return;
    if (value.isObject()) {
        const QJsonObject o = value.toObject();
        for (auto it = o.constBegin(); it != o.constEnd(); ++it) {
            const QString key = it.key().toLower();
            static const QStringList forbidden = {QStringLiteral("privatekey"), QStringLiteral("private_key"), QStringLiteral("password"),
                                                  QStringLiteral("secret"), QStringLiteral("token"), QStringLiteral("authorization"),
                                                  QStringLiteral("firmwarebytes"), QStringLiteral("rawfirmwarebytes")};
            if (forbidden.contains(key))
                found.append(path + QLatin1Char('.') + it.key());
            collectForbiddenKeys(it.value(), path + QLatin1Char('.') + it.key(), found, depth + 1);
        }
    } else if (value.isArray()) {
        const QJsonArray arr = value.toArray();
        for (int i = 0; i < arr.size() && i < 2048; ++i)
            collectForbiddenKeys(arr.at(i), path + QStringLiteral("[%1]").arg(i), found, depth + 1);
    } else if (value.isString()) {
        const QString s = value.toString();
        if (s.contains(QStringLiteral("-----BEGIN")) && s.contains(QStringLiteral("PRIVATE KEY")))
            found.append(path + QStringLiteral("(private-key-material)"));
        if (s.contains(QStringLiteral("-----BEGIN CERTIFICATE-----")) && depth > 0)
            found.append(path + QStringLiteral("(certificate-material)"));
    }
}

} // namespace

QByteArray exportLabResearchDossier(const LabDossierInput &input, QString *error)
{
    if (input.experiments.isEmpty()) {
        if (error)
            *error = trLab("A laboratory dossier requires at least one experiment result.");
        return {};
    }
    ResearchDossier d;
    d.schema = QStringLiteral("firmwarescope.research-dossier.v1");
    const QString created = input.createdAt.trimmed().isEmpty() ? utcNow() : input.createdAt.trimmed().left(64);
    d.createdAt = created;
    d.title = input.title.trimmed().isEmpty() ? trLab("FirmwareScope laboratory dossier") : input.title.trimmed().left(240);
    d.scope = input.scope.trimmed().isEmpty()
                  ? trLab("Isolated virtual UEFI laboratory experiments using trusted OVMF and owner-authored laboratory applications.")
                  : input.scope.trimmed().left(600);
    d.methodology = trLab("Static firmware parsing and ACPI scanning were combined with controlled isolated QEMU/OVMF sessions, bounded serial/QMP capture, isolated variable-store inspection and guest-reported memory-map/ACPI/SMBIOS observations. Host and guest measurements are distinguished; no vendor firmware was executed.");
    QJsonArray fpExperiments;
    for (const LabExperimentResult &e : input.experiments)
        fpExperiments.append(e.experimentId + QLatin1Char('|') + e.firmwareCodeSha256 + QLatin1Char('|') + e.applicationSha256);
    d.corpusFingerprint = labSha256Bytes(QJsonDocument(QJsonObject{{QStringLiteral("experiments"), fpExperiments}}).toJson(QJsonDocument::Compact));
    QSet<QString> seenFw;
    int evidenceSeq = 0;
    for (const LabExperimentResult &r : input.experiments) {
        if (!seenFw.contains(r.firmwareCodeSha256)) {
            seenFw.insert(r.firmwareCodeSha256);
            DossierFirmwareRef f;
            f.sha256 = r.firmwareCodeSha256;
            f.label = trLab("Trusted OVMF / laboratory firmware %1").arg(r.firmwareCodeSha256.left(12));
            f.versionLabel = r.qemuVersion.isEmpty() ? QStringLiteral("laboratory") : QStringLiteral("QEMU %1").arg(r.qemuVersion);
            f.formatKey = QStringLiteral("ovmf_firmware_volume");
            f.limitations.append(trLab("Firmware artifact bytes are not embedded in the dossier; only hashes and bounded observation metadata are recorded."));
            d.firmwares.append(f);
        }
        DossierEvidenceRef ev;
        ev.id = labExperimentEvidenceId(QStringLiteral("experiment:"), r.experimentId) + QStringLiteral("-%1").arg(++evidenceSeq);
        ev.kind = QStringLiteral("lab_experiment");
        ev.description = trLab("Experiment '%1' state %2, QEMU %3, markers %4/%5 found, %6 serial byte(s).")
                             .arg(r.experimentId.left(64), r.state, r.qemuVersion)
                             .arg(r.markersFound.size())
                             .arg(r.expectedMarkers.size())
                             .arg(r.serialBytes);
        ev.firmwareSha = r.firmwareCodeSha256;
        ev.artifactSha = r.applicationSha256;
        ev.artifactPath = r.applicationId;
        ev.classification = r.markersMissing.isEmpty() ? QStringLiteral("observed_metadata") : QStringLiteral("unresolved");
        ev.source = QStringLiteral("FirmwareScope laboratory isolated virtual machine");
        ev.limitation = r.markersMissing.isEmpty() ? trLab("Runtime observation is limited to one isolated virtual machine and captured evidence; it does not establish behavior on physical hardware.") : trLab("Expected completion markers were missing; execution is incomplete verification.");
        d.evidence.append(ev);
        DossierComparison c;
        c.id = QStringLiteral("lab-observation-%1").arg(evidenceSeq);
        c.kind = QStringLiteral("laboratory_experiment");
        c.title = trLab("Laboratory observation: %1").arg(r.experimentId.left(64));
        c.payload = labObservationPayloadForDossier(r);
        c.limitation = trLab("Metadata-only observation summary; raw serial/QMP logs and variable-store value bytes are not embedded.");
        d.comparisons.append(c);
        if (!r.markersMissing.isEmpty()) {
            DossierFinding f;
            f.id = QStringLiteral("lab-incomplete-%1").arg(evidenceSeq);
            f.title = trLab("Incomplete laboratory marker verification");
            f.statement = trLab("Expected marker(s) were not observed in experiment '%1': %2").arg(r.experimentId.left(48), r.markersMissing.join(QStringLiteral(", ")).left(240));
            f.classification = QStringLiteral("unresolved");
            f.evidenceRefs.append(ev.id);
            f.limitations.append(trLab("Missing serial markers may result from timeout, boot failure, console capture limits or application failure; they are not interpreted as proof of missing firmware code."));
            d.findings.append(f);
        } else {
            DossierFinding f;
            f.id = QStringLiteral("lab-complete-%1").arg(evidenceSeq);
            f.title = trLab("Expected laboratory markers observed");
            f.statement = trLab("Experiment '%1' completed observed marker checks with %2 expected marker(s).").arg(r.experimentId.left(48)).arg(r.expectedMarkers.size());
            f.classification = QStringLiteral("confirmed");
            f.evidenceRefs.append(ev.id);
            f.limitations.append(trLab("Marker completion confirms only the controlled application path; it is not full code coverage or physical hardware behavior."));
            d.findings.append(f);
        }
    }
    if (input.correlation) {
        DossierComparison c;
        c.id = QStringLiteral("static-runtime-correlation");
        c.kind = QStringLiteral("static_runtime_correlation");
        c.title = trLab("Static-to-runtime evidence correlation");
        c.payload = input.correlation->toJson();
        c.limitation = input.correlation->limitations.value(0);
        d.comparisons.append(c);
    }
    if (input.comparison) {
        DossierComparison c;
        c.id = QStringLiteral("experiment-comparison");
        c.kind = QStringLiteral("experiment_comparison");
        c.title = trLab("Laboratory experiment comparison");
        c.payload = input.comparison->toJson();
        c.limitation = input.comparison->limitation;
        d.comparisons.append(c);
    }
    for (const QString &n : input.notes.mid(0, 64)) {
        DossierNote note;
        note.id = QStringLiteral("note-%1").arg(d.notes.size() + 1);
        note.text = n.left(8000);
        note.createdAt = created;
        d.notes.append(note);
    }
    d.unresolvedQuestions = input.unresolvedQuestions.mid(0, 64);
    d.knownLimitations = {
        trLab("Isolated virtual-machine observations do not predict physical hardware behavior, vendor firmware behavior or runtime security state."),
        trLab("Serial output is bounded and may truncate; absence of an event does not prove code did not execute."),
        trLab("Runtime ACPI/SMBIOS/memory-map observations are guest-reported metadata from a trusted laboratory application; raw runtime tables are not embedded."),
        trLab("Virtual NVRAM comparison covers only parseable isolated variable-store records and never accesses host EFI variables."),
        trLab("AI or manual interpretations are not included in this dossier; all fields are bounded evidence metadata and must be treated as untrusted on import."),
    };
    for (const LabExperimentResult &r : input.experiments) {
        for (const QString &l : r.limitations.mid(0, 8))
            d.knownLimitations.append(l.left(500));
        for (const QString &w : r.warnings.mid(0, 8))
            d.warnings.append(w.left(400));
    }
    d.knownLimitations.removeDuplicates();
    d.warnings.removeDuplicates();
    const QByteArray base = serializeResearchDossier(d);
    QJsonParseError pe;
    QJsonDocument doc = QJsonDocument::fromJson(base, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (error)
            *error = trLab("Internal laboratory dossier serialization failed.");
        return {};
    }
    QJsonObject envelope = doc.object();
    QJsonArray labExperiments;
    for (const LabExperimentResult &r : input.experiments)
        labExperiments.append(labObservationPayloadForDossier(r));
    QJsonArray staticArr;
    for (const LabStaticObservations &s : input.staticObservations)
        staticArr.append(labStaticObservationsToJson(s));
    QJsonObject lab{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.laboratory-observation.v1")},
        {QStringLiteral("experimentCount"), input.experiments.size()},
        {QStringLiteral("experiments"), labExperiments},
        {QStringLiteral("staticObservations"), staticArr},
        {QStringLiteral("correlation"), input.correlation ? input.correlation->toJson() : QJsonObject{}},
        {QStringLiteral("comparison"), input.comparison ? input.comparison->toJson() : QJsonObject{}},
        {QStringLiteral("privacy"), QJsonObject{{QStringLiteral("containsFirmwareBytes"), false},
                                                {QStringLiteral("containsExtractedExecutables"), false},
                                                {QStringLiteral("containsPrivateKeys"), false},
                                                {QStringLiteral("containsRawSerialLogs"), false},
                                                {QStringLiteral("containsHostCredentials"), false},
                                                {QStringLiteral("containsAbsoluteFirmwarePaths"), false}}},
        {QStringLiteral("limitations"), stringArray(d.knownLimitations)},
    };
    envelope.insert(QStringLiteral("laboratoryObservation"), lab);
    const QByteArray bytes = QJsonDocument(envelope).toJson(QJsonDocument::Indented);
    if (bytes.size() > 32 * 1024 * 1024) {
        if (error)
            *error = trLab("Laboratory dossier exceeds the 32 MiB bound.");
        return {};
    }
    if (error)
        error->clear();
    return bytes;
}

QJsonObject LabDossierInspection::toJson() const
{
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.dossier-inspection.v1")},
        {QStringLiteral("ok"), ok},
        {QStringLiteral("error"), error},
        {QStringLiteral("bundleSchema"), bundleSchema},
        {QStringLiteral("dossierSchema"), dossierSchema},
        {QStringLiteral("laboratorySchema"), laboratorySchema},
        {QStringLiteral("title"), title},
        {QStringLiteral("experimentCount"), experimentCount},
        {QStringLiteral("evidenceCount"), evidenceCount},
        {QStringLiteral("comparisonCount"), comparisonCount},
        {QStringLiteral("observationCount"), observationCount},
        {QStringLiteral("containsFirmwareBytes"), false},
        {QStringLiteral("containsPrivateKeys"), false},
        {QStringLiteral("containsRawSerialLogs"), false},
        {QStringLiteral("warnings"), stringArray(warnings)},
        {QStringLiteral("limitations"), stringArray(limitations)},
        {QStringLiteral("sectionSummary"), sectionSummary},
    };
}

LabDossierInspection inspectLabResearchDossier(const QByteArray &bytes, QString *error)
{
    LabDossierInspection out;
    auto fail = [&](const QString &message) {
        out.ok = false;
        out.error = message;
        if (error)
            *error = message;
        return out;
    };
    if (bytes.isEmpty() || bytes.size() > 32 * 1024 * 1024)
        return fail(trLab("Laboratory dossier is empty or exceeds the 32 MiB bound."));
    QString researchErr;
    const DossierInspection rd = inspectResearchDossier(bytes, &researchErr);
    if (!rd.ok)
        return fail(trLab("Laboratory dossier research envelope is invalid: %1").arg(researchErr.left(300)));
    QJsonObject root;
    if (!labParseJsonObject(bytes, 32 * 1024 * 1024, root, &researchErr))
        return fail(researchErr);
    QJsonObject lab;
    if (!labParseJsonObject(QJsonDocument(root.value(QStringLiteral("laboratoryObservation")).toObject()).toJson(), 8 * 1024 * 1024, lab, &researchErr) || lab.isEmpty())
        return fail(trLab("Laboratory dossier is missing the laboratoryObservation extension object."));
    const QString schema = lab.value(QStringLiteral("schema")).toString();
    if (schema != QStringLiteral("firmwarescope.lab.laboratory-observation.v1"))
        return fail(trLab("Unsupported laboratory observation schema '%1'.").arg(schema.left(120)));
    const QJsonValue expVal = lab.value(QStringLiteral("experiments"));
    if (!expVal.isArray())
        return fail(trLab("Laboratory dossier experiments field is not an array."));
    const QJsonArray exps = expVal.toArray();
    if (exps.isEmpty() || exps.size() > 64)
        return fail(trLab("Laboratory dossier must contain 1 to 64 bounded experiment records."));
    QStringList forbidden;
    collectForbiddenKeys(lab, QStringLiteral("laboratoryObservation"), forbidden);
    collectForbiddenKeys(root.value(QStringLiteral("researchDossier")), QStringLiteral("researchDossier"), forbidden);
    if (!forbidden.isEmpty())
        return fail(trLab("Laboratory dossier contains forbidden secret/private-key/firmware-byte field(s): %1").arg(forbidden.mid(0, 6).join(QStringLiteral(", ")).left(240)));
    const QJsonObject privacy = lab.value(QStringLiteral("privacy")).toObject();
    if (privacy.value(QStringLiteral("containsFirmwareBytes")).toBool(true) || privacy.value(QStringLiteral("containsPrivateKeys")).toBool(true) || privacy.value(QStringLiteral("containsRawSerialLogs")).toBool(true) || privacy.value(QStringLiteral("containsHostCredentials")).toBool(true))
        return fail(trLab("Laboratory dossier privacy flags claim forbidden payload inclusion."));
    int observations = 0;
    for (int i = 0; i < exps.size(); ++i) {
        if (!exps.at(i).isObject())
            return fail(trLab("Laboratory dossier experiment entry %1 is not an object.").arg(i));
        const QJsonObject e = exps.at(i).toObject();
        const QString id = e.value(QStringLiteral("experimentId")).toString();
        if (!labPlainToken(id, 160))
            return fail(trLab("Laboratory dossier experiment id is missing or unsafe at index %1.").arg(i));
        if (e.value(QStringLiteral("firmwareCodeSha256")).toString().size() != 64)
            return fail(trLab("Laboratory dossier experiment firmware hash is invalid."));
        if (e.value(QStringLiteral("state")).toString().isEmpty())
            return fail(trLab("Laboratory dossier experiment state is missing."));
        observations += e.value(QStringLiteral("acpiTables")).toArray().size();
        observations += e.value(QStringLiteral("smbios")).toObject().value(QStringLiteral("structures")).toArray().size();
        observations += e.value(QStringLiteral("memorySummary")).toObject().size();
    }
    out.ok = true;
    out.error.clear();
    out.bundleSchema = root.value(QStringLiteral("schema")).toString();
    out.dossierSchema = rd.dossierSchema;
    out.laboratorySchema = schema;
    out.title = rd.title;
    out.experimentCount = exps.size();
    out.evidenceCount = rd.evidenceCount;
    out.comparisonCount = rd.comparisonCount;
    out.observationCount = observations;
    out.limitations = jsonStringList(lab.value(QStringLiteral("limitations")));
    if (out.limitations.isEmpty())
        out.limitations.append(trLab("Laboratory observations are bounded metadata from isolated virtual machines; they are not physical hardware measurements."));
    out.warnings.append(trLab("Imported laboratory dossiers are treated as untrusted metadata and are never executed automatically."));
    out.sectionSummary = QJsonObject{{QStringLiteral("experimentCount"), out.experimentCount},
                                     {QStringLiteral("evidenceCount"), out.evidenceCount},
                                     {QStringLiteral("comparisonCount"), out.comparisonCount},
                                     {QStringLiteral("observationCount"), out.observationCount},
                                     {QStringLiteral("hasResearchDossier"), true},
                                     {QStringLiteral("hasLaboratoryObservation"), true},
                                     {QStringLiteral("containsFirmwareBytes"), false},
                                     {QStringLiteral("containsPrivateKeys"), false}};
    if (error)
        error->clear();
    return out;
}

bool writeLabDossierFile(const QString &path, const QByteArray &bytes, bool overwrite, QString *error)
{
    return labWriteFileAtomic(path, bytes, overwrite, false, error);
}

} // namespace fs
