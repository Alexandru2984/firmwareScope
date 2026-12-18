// Repeatable synthetic firmware workload benchmark for FirmwareScope.
// Generates deterministic firmware volumes in a caller-provided work directory, performs bounded
// read-only parse/search/raw+structural compare operations, and measures timing, RSS, SQLite
// growth and open descriptor counts. Never modifies or accesses firmware devices.

#include "binary/Binary.h"
#include "comparison/Compare.h"
#include "core/Guid.h"
#include "firmware/FirmwareParser.h"
#include "projects/ProjectStore.h"
#include "search/Search.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>
#include <QTemporaryDir>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

using namespace fs;

namespace {

void putU16(QByteArray &out, qsizetype off, quint16 v)
{
    out[off] = static_cast<char>(v & 0xFF);
    out[off + 1] = static_cast<char>((v >> 8) & 0xFF);
}

void putU32(QByteArray &out, qsizetype off, quint32 v)
{
    for (int i = 0; i < 4; ++i)
        out[off + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

void putU64(QByteArray &out, qsizetype off, quint64 v)
{
    for (int i = 0; i < 8; ++i)
        out[off + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
}

quint64 countOpenDescriptors()
{
    const QStringList entries = QDir(QStringLiteral("/proc/self/fd")).entryList(QDir::AllEntries | QDir::System | QDir::NoDotAndDotDot);
    return static_cast<quint64>(entries.size());
}

quint64 statusKiB(const char *field)
{
    QFile f(QStringLiteral("/proc/self/status"));
    if (!f.open(QIODevice::ReadOnly))
        return 0;
    const QByteArray content = f.readAll();
    for (const QByteArray &rawLine : content.split('\n')) {
        const QByteArray line = rawLine.trimmed();
        if (line.startsWith(field)) {
            const QList<QByteArray> parts = line.simplified().split(' ');
            if (parts.size() >= 2)
                return parts.at(1).toULongLong();
        }
    }
    return 0;
}

bool dropFileCache(const QString &path)
{
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    const int rc = ::posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    ::close(fd);
    return rc == 0;
}

quint64 peakRssKiB()
{
    return statusKiB("VmHWM:");
}
quint64 currentRssKiB()
{
    return statusKiB("VmRSS:");
}

QByteArray makeFvHeader(quint64 totalSize, quint32 blockSize)
{
    QByteArray hdr(0x48, '\0');
    const auto fsGuid = Guid::parse("8C8CE578-8A3D-4F1C-9935-896185C32DD3");
    if (!fsGuid)
        return {};
    std::memcpy(hdr.data() + 0x10, fsGuid->bytes().data(), 16);
    putU64(hdr, 0x20, totalSize);
    std::memcpy(hdr.data() + 0x28, "_FVH", 4);
    putU32(hdr, 0x2C, 0x0004FEFFu);
    putU16(hdr, 0x30, 0x48);
    putU16(hdr, 0x32, 0);
    putU16(hdr, 0x34, 0);
    hdr[0x36] = 0;
    hdr[0x37] = 2;
    putU32(hdr, 0x38, static_cast<quint32>(totalSize / blockSize));
    putU32(hdr, 0x3C, blockSize);
    putU32(hdr, 0x40, 0);
    putU32(hdr, 0x44, 0);
    quint32 sum = 0;
    for (qsizetype i = 0; i + 1 < hdr.size(); i += 2)
        sum += static_cast<quint8>(hdr[i]) | (quint32(static_cast<quint8>(hdr[i + 1])) << 8);
    putU16(hdr, 0x32, static_cast<quint16>((0x10000u - (sum & 0xFFFFu)) & 0xFFFFu));
    return hdr;
}

QByteArray makeFfsHeader(quint64 index, quint32 size, quint8 dataChecksum)
{
    QByteArray hdr(24, '\0');
    // Deterministic GUID-like identity (no dependency on GUID format strings).
    for (int i = 0; i < 16; ++i)
        hdr[i] = static_cast<char>((index * 37u + static_cast<unsigned>(i) * 11u + 0x21u) & 0xFF);
    hdr[18] = 0x01; // RAW file type
    hdr[19] = 0x00; // attributes
    hdr[20] = static_cast<char>(size & 0xFF);
    hdr[21] = static_cast<char>((size >> 8) & 0xFF);
    hdr[22] = static_cast<char>((size >> 16) & 0xFF);
    hdr[23] = 0x07; // valid state
    quint32 hsum = 0;
    for (int i = 0; i < 24; ++i) {
        if (i == 16 || i == 17 || i == 23)
            continue;
        hsum += static_cast<quint8>(hdr[i]);
    }
    hdr[16] = static_cast<char>((256 - (hsum & 0xFF)) & 0xFF);
    hdr[17] = static_cast<char>(dataChecksum);
    return hdr;
}

struct GeneratedInfo {
    bool ok = false;
    quint64 totalBytes = 0;
    quint32 fileCount = 0;
    quint32 stride = 0;
    quint64 markerOffset = 0;
    quint64 changedOffset = 0;
};

GeneratedInfo generateWorkload(const QString &path, quint32 sizeMiB, quint32 fileCount)
{
    GeneratedInfo info;
    if (sizeMiB < 1 || sizeMiB > 512 || fileCount == 0)
        return info;
    const quint64 total = quint64(sizeMiB) * 1024ULL * 1024ULL;
    const quint32 blockSize = 0x1000;
    if (total % blockSize != 0 || total < 0x48 + quint64(fileCount) * 40)
        return info;
    const quint32 stride = static_cast<quint32>(((total - 0x48) / fileCount) & ~uint64_t(7));
    if (stride < 32)
        return info;
    const QByteArray fvHeader = makeFvHeader(total, blockSize);
    if (fvHeader.size() != 0x48)
        return info;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return info;
    if (file.write(fvHeader) != fvHeader.size())
        return info;

    const QByteArray marker("FSCOPE-SEARCH-MARK");
    const quint64 markerFile = fileCount / 2;
    const quint32 payloadLen = stride - 24;
    const quint32 markerInPayload = payloadLen / 3;
    const quint32 changedInPayload = (payloadLen * 2) / 3;
    const QByteArray zeros(static_cast<qsizetype>(stride), '\0');
    quint64 cursor = 0x48;
    for (quint32 i = 0; i < fileCount; ++i) {
        QByteArray payload(static_cast<qsizetype>(payloadLen), '\0');
        for (quint32 j = 0; j < payloadLen; ++j) {
            // Cheap deterministic non-constant data; avoid marker-like ASCII runs.
            const quint64 pos = cursor + 24 + j;
            payload[static_cast<qsizetype>(j)] = static_cast<char>((pos * 131u + (pos >> 9) * 17u + 0x5Du) & 0xFF);
        }
        if (i == markerFile) {
            const qsizetype at = static_cast<qsizetype>(markerInPayload);
            if (at + marker.size() <= payload.size())
                std::memcpy(payload.data() + at, marker.constData(), static_cast<size_t>(marker.size()));
            info.markerOffset = cursor + 24 + markerInPayload;
            info.changedOffset = cursor + 24 + changedInPayload;
        }
        quint32 dsum = 0;
        for (const char c : payload)
            dsum += static_cast<quint8>(c);
        const QByteArray hdr = makeFfsHeader(i, stride, static_cast<quint8>((256 - (dsum & 0xFF)) & 0xFF));
        if (file.write(hdr) != hdr.size() || file.write(payload) != payload.size()) {
            file.close();
            return info;
        }
        cursor += stride;
    }
    if (cursor < total) {
        const qint64 remain = static_cast<qint64>(total - cursor);
        qint64 written = 0;
        while (written < remain) {
            const qsizetype chunk = static_cast<qsizetype>(std::min<qint64>(remain - written, zeros.size()));
            if (file.write(zeros.constData(), chunk) != chunk) {
                file.close();
                return info;
            }
            written += chunk;
        }
    }
    if (file.size() != static_cast<qint64>(total)) {
        file.close();
        return info;
    }
    file.close();
    info.ok = true;
    info.totalBytes = total;
    info.fileCount = fileCount;
    info.stride = stride;
    return info;
}

QVariantMap benchmarkDatabase(const QString &workDir, const QString &imagePath, quint64 imageSize)
{
    QVariantMap out;
    QTemporaryDir temp(QDir(workDir).absoluteFilePath(QStringLiteral("project-XXXXXX")));
    if (!temp.isValid()) {
        out.insert(QStringLiteral("ok"), false);
        out.insert(QStringLiteral("error"), QStringLiteral("cannot create temporary database directory"));
        return out;
    }
    const QString projectPath = temp.filePath(QStringLiteral("workload.fsproj"));
    ProjectStore store;
    QString err;
    if (!store.createNew(projectPath, &err)) {
        out.insert(QStringLiteral("ok"), false);
        out.insert(QStringLiteral("error"), err);
        return out;
    }
    const qint64 before = QFileInfo(projectPath).size();
    const QString sha = QString(64, QLatin1Char('a'));
    qint64 imageId = -1;
    bool ok = store.addImage(imagePath, sha, static_cast<qint64>(imageSize), 1, QStringLiteral("Workload image"), &err, &imageId);
    constexpr int kRecords = 200;
    for (int i = 0; ok && i < kRecords; ++i) {
        ok = store.addBookmark(imageId, QStringLiteral("node:%1").arg(i), QStringLiteral("Bookmark %1").arg(i), &err) && store.addNote(imageId, QStringLiteral("node:%1").arg(i), QStringLiteral("Workload note %1: deterministic metadata growth measurement").arg(i), &err) && store.addGuidLabel(QStringLiteral("00000000-0000-0000-0000-%1").arg(i, 12, 16, QLatin1Char('0')), QStringLiteral("Workload GUID label %1").arg(i), QStringLiteral("workload"), &err) && store.addSavedSearch(QStringLiteral("Workload search %1").arg(i), QStringLiteral("48 89 5C %1").arg(i & 0xFF, 2, 16, QLatin1Char('0')), QStringLiteral("hex"), &err) && store.addExportRecord(sha, QStringLiteral("json"), QStringLiteral("/tmp/opencode/workload-export-%1.json").arg(i), &err);
    }
    const qint64 after = QFileInfo(projectPath).size();
    out.insert(QStringLiteral("ok"), ok);
    if (!ok)
        out.insert(QStringLiteral("error"), err);
    out.insert(QStringLiteral("recordsPerType"), kRecords);
    out.insert(QStringLiteral("beforeBytes"), static_cast<double>(before));
    out.insert(QStringLiteral("afterBytes"), static_cast<double>(after));
    out.insert(QStringLiteral("growthBytes"), static_cast<double>(after - before));
    out.insert(QStringLiteral("exportHistoryCount"), store.exportHistory(&err).size());
    out.insert(QStringLiteral("noteCount"), store.notes(imageId, &err).size());
    store.close();
    return out;
}

} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("FirmwareScopeTests"));
    QCoreApplication::setApplicationName(QStringLiteral("FirmwareScopeWorkload"));
    if (argc != 3) {
        fprintf(stderr, "usage: firmware_workload <sizeMiB> <workDir>\n");
        return 2;
    }
    bool okSize = false;
    const quint32 sizeMiB = QString::fromLocal8Bit(argv[1]).toUInt(&okSize);
    const QString workDir = QString::fromLocal8Bit(argv[2]);
    if (!okSize || sizeMiB < 1 || sizeMiB > 512 || workDir.trimmed().isEmpty()) {
        fprintf(stderr, "invalid size or work directory\n");
        return 2;
    }
    if (!QDir().mkpath(workDir)) {
        fprintf(stderr, "cannot create work directory\n");
        return 2;
    }

    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.workload.v1"));
    root.insert(QStringLiteral("sizeMiB"), static_cast<int>(sizeMiB));
    const quint64 fdBefore = countOpenDescriptors();
    root.insert(QStringLiteral("fdBefore"), static_cast<double>(fdBefore));

    const QString basePath = QDir(workDir).absoluteFilePath(QStringLiteral("workload-%1.bin").arg(sizeMiB));
    const QString changedPath = QDir(workDir).absoluteFilePath(QStringLiteral("workload-%1-changed.bin").arg(sizeMiB));
    QFile::remove(basePath);
    QFile::remove(changedPath);
    const quint32 fileCount = 8192;
    QElapsedTimer timer;
    timer.start();
    const GeneratedInfo gen = generateWorkload(basePath, sizeMiB, fileCount);
    root.insert(QStringLiteral("generationMs"), static_cast<double>(timer.elapsed()));
    root.insert(QStringLiteral("generationPeakRssKiB"), static_cast<double>(peakRssKiB()));
    root.insert(QStringLiteral("fileCount"), static_cast<int>(gen.fileCount));
    root.insert(QStringLiteral("strideBytes"), static_cast<int>(gen.stride));
    if (!gen.ok) {
        root.insert(QStringLiteral("ok"), false);
        root.insert(QStringLiteral("error"), QStringLiteral("failed to generate synthetic workload"));
        printf("%s\n", QJsonDocument(root).toJson(QJsonDocument::Compact).constData());
        return 1;
    }
    if (!QFile::copy(basePath, changedPath)) {
        root.insert(QStringLiteral("ok"), false);
        root.insert(QStringLiteral("error"), QStringLiteral("failed to copy synthetic workload"));
        printf("%s\n", QJsonDocument(root).toJson(QJsonDocument::Compact).constData());
        QFile::remove(basePath);
        return 1;
    }
    {
        QFile patcher(changedPath);
        if (!patcher.open(QIODevice::ReadWrite) || !patcher.seek(static_cast<qint64>(gen.changedOffset))) {
            root.insert(QStringLiteral("ok"), false);
            root.insert(QStringLiteral("error"), QStringLiteral("failed to patch synthetic workload"));
            printf("%s\n", QJsonDocument(root).toJson(QJsonDocument::Compact).constData());
            QFile::remove(basePath);
            QFile::remove(changedPath);
            return 1;
        }
        char byte = 0;
        if (patcher.read(&byte, 1) != 1) {
            root.insert(QStringLiteral("ok"), false);
            root.insert(QStringLiteral("error"), QStringLiteral("failed to read synthetic workload patch byte"));
            printf("%s\n", QJsonDocument(root).toJson(QJsonDocument::Compact).constData());
            QFile::remove(basePath);
            QFile::remove(changedPath);
            return 1;
        }
        byte = static_cast<char>(static_cast<unsigned char>(byte) ^ 0x5A);
        if (!patcher.seek(static_cast<qint64>(gen.changedOffset)) || patcher.write(&byte, 1) != 1) {
            root.insert(QStringLiteral("ok"), false);
            root.insert(QStringLiteral("error"), QStringLiteral("failed to write synthetic workload patch byte"));
            printf("%s\n", QJsonDocument(root).toJson(QJsonDocument::Compact).constData());
            QFile::remove(basePath);
            QFile::remove(changedPath);
            return 1;
        }
        patcher.close();
    }

    QString error;
    const bool dropCache = qEnvironmentVariableIsSet("FS_WORKLOAD_DROP_CACHE");
    root.insert(QStringLiteral("cacheDropRequested"), dropCache);
    if (dropCache)
        root.insert(QStringLiteral("cacheDropped"), dropFileCache(basePath) && dropFileCache(changedPath));
    root.insert(QStringLiteral("beforeParsePeakRssKiB"), static_cast<double>(peakRssKiB()));
    {
        auto sourceA = FileByteSource::open(basePath);
        if (!sourceA) {
            error = QStringLiteral("cannot open generated workload A");
        } else {
            timer.restart();
            auto imageA = parseFirmware(sourceA);
            const qint64 parseMs = timer.elapsed();
            if (!imageA || !imageA->root) {
                error = QStringLiteral("parse failed for workload A");
            } else {
                root.insert(QStringLiteral("parseMs"), static_cast<double>(parseMs));
                root.insert(QStringLiteral("parsePeakRssKiB"), static_cast<double>(peakRssKiB()));
                root.insert(QStringLiteral("parseCurrentRssKiB"), static_cast<double>(currentRssKiB()));
                root.insert(QStringLiteral("nodes"), static_cast<double>(imageA->stats.nodeCount));
                root.insert(QStringLiteral("parsedFiles"), static_cast<double>(imageA->stats.fileCount));
                root.insert(QStringLiteral("parserWarnings"), static_cast<int>(imageA->warnings.size()));
                root.insert(QStringLiteral("firmwareVolumes"), static_cast<double>(imageA->stats.firmwareVolumeCount));

                timer.restart();
                const BytePattern pattern = parseBytePattern(QStringLiteral("46 53 43 4F 50 45 2D 53 45 41 52 43 48 2D 4D 41 52 4B"));
                const SearchResult search = searchBytes(*sourceA, pattern, 0, 16);
                root.insert(QStringLiteral("searchMs"), static_cast<double>(timer.elapsed()));
                root.insert(QStringLiteral("searchPeakRssKiB"), static_cast<double>(peakRssKiB()));
                root.insert(QStringLiteral("searchHits"), static_cast<int>(search.hits.size()));
                root.insert(QStringLiteral("searchOk"), search.ok);

                auto sourceB = FileByteSource::open(changedPath);
                if (!sourceB) {
                    error = QStringLiteral("cannot open generated workload B");
                } else {
                    timer.restart();
                    const RawCompareResult raw = compareRaw(*sourceA, *sourceB);
                    root.insert(QStringLiteral("rawCompareMs"), static_cast<double>(timer.elapsed()));
                    root.insert(QStringLiteral("rawComparePeakRssKiB"), static_cast<double>(peakRssKiB()));
                    root.insert(QStringLiteral("rawOk"), raw.ok);
                    root.insert(QStringLiteral("rawEqualBytes"), static_cast<double>(raw.equalBytes));
                    root.insert(QStringLiteral("rawChangedBytesA"), static_cast<double>(raw.changedBytesA));
                    root.insert(QStringLiteral("rawSegments"), static_cast<double>(raw.segmentCount));

                    timer.restart();
                    auto imageB = parseFirmware(sourceB);
                    root.insert(QStringLiteral("parseChangedMs"), static_cast<double>(timer.elapsed()));
                    root.insert(QStringLiteral("parseChangedPeakRssKiB"), static_cast<double>(peakRssKiB()));
                    timer.restart();
                    if (imageB && imageB->root) {
                        const StructuralCompareResult structural = compareStructures(*imageA, *imageB);
                        root.insert(QStringLiteral("structuralCompareMs"), static_cast<double>(timer.elapsed()));
                        root.insert(QStringLiteral("structuralComparePeakRssKiB"), static_cast<double>(peakRssKiB()));
                        root.insert(QStringLiteral("structuralOk"), structural.ok);
                        root.insert(QStringLiteral("structuralFilesCompared"), static_cast<double>(structural.filesCompared));
                        root.insert(QStringLiteral("structuralContentChanged"), static_cast<double>(structural.contentChanged));
                        root.insert(QStringLiteral("structuralEntries"), static_cast<double>(structural.entriesTotal));
                    } else {
                        root.insert(QStringLiteral("structuralOk"), false);
                        error = QStringLiteral("parse failed for workload B");
                    }
                    sourceB.reset();
                }
            }
            sourceA.reset();
        }
    }
    // Explicitly release mapped file sources before descriptor/project measurements.
    const QVariantMap db = benchmarkDatabase(workDir, basePath, gen.totalBytes);
    root.insert(QStringLiteral("database"), QJsonObject::fromVariantMap(db));
    root.insert(QStringLiteral("fdAfter"), static_cast<double>(countOpenDescriptors()));
    root.insert(QStringLiteral("peakRssKiB"), static_cast<double>(peakRssKiB()));
    root.insert(QStringLiteral("currentRssKiB"), static_cast<double>(currentRssKiB()));
    root.insert(QStringLiteral("ok"), error.isEmpty());
    if (!error.isEmpty())
        root.insert(QStringLiteral("error"), error);
    QFile::remove(basePath);
    QFile::remove(changedPath);
    printf("%s\n", QJsonDocument(root).toJson(QJsonDocument::Compact).constData());
    return error.isEmpty() ? 0 : 1;
}
