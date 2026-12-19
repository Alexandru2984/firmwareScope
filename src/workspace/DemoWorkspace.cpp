#include "workspace/DemoWorkspace.h"

#include "core/Guid.h"
#include "core/Hash.h"
#include "core/Version.h"
#include "forensics/CaseTemplates.h"
#include "forensics/InteropExchange.h"
#include "projects/ProjectStore.h"
#include "research/CorpusIndex.h"
#include "workspace/WorkspaceTools.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>

#include <cerrno>
#include <cstring>
#include <string_view>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs {
namespace {

QString trDemo(const char *text)
{
    return QCoreApplication::translate("DemoWorkspace", text);
}

void putU16(QByteArray &out, qsizetype offset, quint16 value)
{
    out[offset] = static_cast<char>(value & 0xFF);
    out[offset + 1] = static_cast<char>((value >> 8) & 0xFF);
}

void putU32(QByteArray &out, qsizetype offset, quint32 value)
{
    for (int i = 0; i < 4; ++i)
        out[offset + i] = static_cast<char>((value >> (8 * i)) & 0xFF);
}

void putU64(QByteArray &out, qsizetype offset, quint64 value)
{
    for (int i = 0; i < 8; ++i)
        out[offset + i] = static_cast<char>((value >> (8 * i)) & 0xFF);
}

QByteArray guidBytes(const char *canonical)
{
    const auto g = Guid::parse(std::string_view(canonical));
    if (!g)
        return QByteArray(16, '\0');
    return QByteArray(reinterpret_cast<const char *>(g->bytes().data()), 16);
}

QByteArray makeSection(quint8 type, const QByteArray &payload)
{
    const int total = 4 + payload.size();
    QByteArray sec;
    sec.resize(4);
    sec[0] = static_cast<char>(total & 0xFF);
    sec[1] = static_cast<char>((total >> 8) & 0xFF);
    sec[2] = static_cast<char>((total >> 16) & 0xFF);
    sec[3] = static_cast<char>(type);
    sec.append(payload);
    while (sec.size() % 4 != 0)
        sec.append('\0');
    return sec;
}

QByteArray makeUiSection(const QString &name)
{
    QByteArray payload(4, '\0');
    for (int i = 0; i < name.size(); ++i) {
        const ushort unit = name.utf16()[i];
        payload.append(static_cast<char>(unit & 0xFF));
        payload.append(static_cast<char>((unit >> 8) & 0xFF));
    }
    payload.append('\0');
    payload.append('\0');
    return makeSection(0x15, payload);
}

QByteArray makeFfsFile(const char *guidText, const QByteArray &payload)
{
    const qsizetype headerSize = 24;
    const qsizetype total = headerSize + payload.size();
    QByteArray file(headerSize, '\0');
    const QByteArray g = guidBytes(guidText);
    for (int i = 0; i < 16; ++i)
        file[i] = g[i];
    file[17] = 0; // file checksum
    file[18] = 0x02; // FREEFORM
    file[19] = 0x00; // attributes incl. checksum bits handled below
    file[20] = static_cast<char>(total & 0xFF);
    file[21] = static_cast<char>((total >> 8) & 0xFF);
    file[22] = static_cast<char>((total >> 16) & 0xFF);
    file[23] = 0x07; // header checksum valid, data checksum valid? parser accepts 0x07 convention
    file.append(payload);
    // Compute header checksum over bytes 0..23 excluding checksum byte 17.
    quint32 sum = 0;
    for (int i = 0; i < 24; ++i) {
        if (i == 17)
            continue;
        sum += static_cast<quint8>(file[i]);
    }
    file[17] = static_cast<char>((256 - (sum & 0xFF)) & 0xFF);
    return file;
}

QByteArray makeSyntheticFirmwareVolume()
{
    const QByteArray payload = makeUiSection(QStringLiteral("Synthetic Demo Module")) +
                               makeSection(0x19, QByteArrayLiteral("Synthetic demo payload metadata only; never executed."));
    const QByteArray file = makeFfsFile("11111111-2222-3333-4444-555555555555", payload);
    const qsizetype blockSize = 0x1000;
    const qsizetype headerLen = 0x38 + 8 + 8;
    qsizetype cursor = ((headerLen + 7) / 8) * 8;
    QByteArray content(cursor, '\0');
    QByteArray copy = file;
    while (copy.size() % 8 != 0)
        copy.append('\0');
    content.append(copy);
    cursor += copy.size();
    qsizetype total = ((cursor + blockSize - 1) / blockSize) * blockSize;
    if (total <= cursor)
        total = cursor + blockSize;
    QByteArray image(total, static_cast<char>(0xFF));
    for (qsizetype i = 0; i < content.size() && i < image.size(); ++i)
        image[i] = content[i];
    image.replace(0, headerLen, QByteArray(headerLen, '\0'));
    const QByteArray fg = guidBytes("7A9354D9-0468-444A-81CE-0BF617D890DF");
    for (int i = 0; i < 16; ++i)
        image[0x10 + i] = fg[i];
    putU64(image, 0x20, static_cast<quint64>(total));
    std::memcpy(image.data() + 0x28, "_FVH", 4);
    putU32(image, 0x2C, 0x0004FEFFu);
    putU16(image, 0x30, static_cast<quint16>(headerLen));
    putU16(image, 0x32, 0);
    putU16(image, 0x34, 0);
    image[0x36] = 0;
    image[0x37] = 2;
    putU32(image, 0x38, static_cast<quint32>(total / blockSize));
    putU32(image, 0x3C, blockSize);
    putU32(image, 0x40, 0);
    putU32(image, 0x44, 0);
    quint32 sum = 0;
    for (qsizetype i = 0; i + 1 < headerLen; i += 2)
        sum += static_cast<quint8>(image[i]) | (quint32(static_cast<quint8>(image[i + 1])) << 8);
    const quint16 checksum = static_cast<quint16>((0x10000u - (sum & 0xFFFFu)) & 0xFFFFu);
    putU16(image, 0x32, checksum);
    return image;
}

bool writeNew(const QString &path, const QByteArray &bytes, QString *error)
{
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        if (error)
            *error = trDemo("Cannot create '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    size_t done = 0;
    while (done < static_cast<size_t>(bytes.size())) {
        const ssize_t n = ::write(fd, bytes.constData() + done, static_cast<size_t>(bytes.size()) - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            const int saved = errno;
            ::close(fd);
            ::unlink(encoded.constData());
            if (error)
                *error = trDemo("Cannot write '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(saved)));
            return false;
        }
        done += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0 || ::close(fd) != 0) {
        const int saved = errno;
        ::unlink(encoded.constData());
        if (error)
            *error = trDemo("Cannot flush '%1': %2").arg(path, QString::fromLocal8Bit(std::strerror(saved)));
        return false;
    }
    return true;
}

} // namespace

QJsonObject createSyntheticDemoWorkspace(const QString &workspaceDir, QString *error)
{
    auto fail = [&](const QString &message) {
        if (error)
            *error = message;
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), message}};
    };
    if (workspaceDir.trimmed().isEmpty())
        return fail(trDemo("Synthetic demo workspace path is empty."));
    const QFileInfo target(workspaceDir);
    if (target.exists() || target.isSymLink())
        return fail(trDemo("Refusing to overwrite existing path: %1").arg(workspaceDir));
    const QFileInfo parent(target.absolutePath());
    if (!parent.exists() || !parent.isDir() || parent.isSymLink())
        return fail(trDemo("Parent directory does not exist or is a symbolic link."));
    const QByteArray enc = QFile::encodeName(target.absoluteFilePath());
    if (::mkdir(enc.constData(), 0700) != 0)
        return fail(trDemo("Cannot create synthetic demo workspace directory: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
    auto cleanup = [&]() { QDir(target.absoluteFilePath()).removeRecursively(); };

    const QString firmwarePath = QDir(target.absoluteFilePath()).filePath(QStringLiteral("synthetic-demo-firmware.fv"));
    const QByteArray firmwareBytes = makeSyntheticFirmwareVolume();
    QString err;
    if (!writeNew(firmwarePath, firmwareBytes, &err)) {
        cleanup();
        return fail(err);
    }
    const QString firmwareSha = QString::fromLatin1(QCryptographicHash::hash(firmwareBytes, QCryptographicHash::Sha256).toHex());

    // Metadata-only synthetic exchange observation.
    ExchangeProvenance prov;
    prov.sourceId = QStringLiteral("synthetic-demo-observation");
    prov.sourceKind = QStringLiteral("synthetic_fixture");
    prov.collectionMethod = QStringLiteral("deterministic_demo_generator");
    prov.createdAt = QStringLiteral("2026-12-19T00:00:00.000Z");
    prov.synthetic = true;
    const QJsonObject payload{
        {QStringLiteral("observedAt"), QStringLiteral("2026-12-19T00:00:01.000Z")},
        {QStringLiteral("identity"), QJsonObject{{QStringLiteral("manufacturer"), QStringLiteral("SyntheticDemoCo")},
                                                 {QStringLiteral("productName"), QStringLiteral("DemoBoard X1")},
                                                 {QStringLiteral("boardProduct"), QStringLiteral("DEMO-X1")},
                                                 {QStringLiteral("firmwareVendor"), QStringLiteral("SyntheticDemoFirmware")},
                                                 {QStringLiteral("firmwareVersion"), QStringLiteral("1.0-demo")},
                                                 {QStringLiteral("firmwareRevision"), QStringLiteral("R1")}}},
        {QStringLiteral("firmwareSha256"), firmwareSha},
        {QStringLiteral("cpu"), QJsonObject{{QStringLiteral("architecture"), QStringLiteral("x86_64")}, {QStringLiteral("model"), QStringLiteral("Synthetic Demo CPU")}, {QStringLiteral("logicalCount"), 2}}},
        {QStringLiteral("memory"), QJsonObject{{QStringLiteral("totalMiB"), 512}}},
        {QStringLiteral("missingFields"), QJsonArray{QStringLiteral("storageDevices")}},
    };
    const QJsonObject envelope = makeExchangeEnvelope(QStringLiteral("platform_inventory"), QStringLiteral("synthetic_fixture"),
                                                      QStringLiteral("synthetic-demo-observation"), prov, payload);
    const QByteArray obsBytes = QJsonDocument(envelope).toJson(QJsonDocument::Indented);
    const QString obsPath = QDir(target.absoluteFilePath()).filePath(QStringLiteral("synthetic-demo-observation.json"));
    if (!writeNew(obsPath, obsBytes, &err)) {
        cleanup();
        return fail(err);
    }
    const ExchangeDocument parsed = parseExchangeDocument(obsBytes);
    if (!parsed.ok) {
        cleanup();
        return fail(trDemo("Generated synthetic observation failed validation: %1").arg(parsed.error));
    }

    // Synthetic project with an explicit read-only image reference, bookmark and note.
    const QString projectPath = QDir(target.absoluteFilePath()).filePath(QStringLiteral("synthetic-demo.fsproj"));
    ProjectStore project;
    if (!project.createNew(projectPath, &err)) {
        cleanup();
        return fail(trDemo("Cannot create synthetic demo project: %1").arg(err));
    }
    const QFileInfo fwInfo(firmwarePath);
    qint64 imageId = 0;
    if (!project.addImage(firmwarePath, firmwareSha, fwInfo.size(), fwInfo.lastModified().toMSecsSinceEpoch(),
                          QStringLiteral("Synthetic demo firmware (not real hardware)"), &err, &imageId)) {
        project.close();
        cleanup();
        return fail(trDemo("Cannot populate synthetic demo project: %1").arg(err));
    }
    (void)project.addBookmark(imageId, QStringLiteral("demo:synthetic-volume"), QStringLiteral("Synthetic demo bookmark"), &err);
    (void)project.addNote(imageId, QStringLiteral("demo:synthetic-note"),
                          QStringLiteral("Synthetic demonstration analyst note (untrusted text; not evidence)."), &err);
    project.close();

    // Synthetic research corpus with imported observation and a template-seeded case only.
    const QString corpusDir = QDir(target.absoluteFilePath()).filePath(QStringLiteral("synthetic-demo-corpus"));
    CorpusIndex corpus;
    if (!corpus.createNew(corpusDir, &err)) {
        cleanup();
        return fail(trDemo("Cannot create synthetic demo corpus: %1").arg(err));
    }
    bool inserted = false;
    if (!corpus.importObservationBytes(obsBytes, &inserted, &err)) {
        corpus.close();
        cleanup();
        return fail(trDemo("Cannot import synthetic demo observation: %1").arg(err));
    }
    InvestigationCaseRecord c;
    c.id = QStringLiteral("synthetic-demo-case");
    c.title = QStringLiteral("Synthetic demo investigation (template guidance only)");
    c.status = QStringLiteral("open");
    const auto tpl = investigationTemplateById(QStringLiteral("firmware-revision-review"));
    if (tpl && !applyInvestigationTemplateToCase(*tpl, c, &err)) {
        corpus.close();
        cleanup();
        return fail(trDemo("Cannot apply synthetic demo template: %1").arg(err));
    }
    c.metadata.insert(QStringLiteral("syntheticDemo"), true);
    c.metadata.insert(QStringLiteral("firmwareSha256List"), QJsonArray{firmwareSha});
    c.metadata.insert(QStringLiteral("observationSha256List"), QJsonArray{parsed.canonicalSha256});
    c.metadata.insert(QStringLiteral("notes"), QJsonArray{QStringLiteral("Synthetic demo data only; no real hardware or vendor firmware is included.")});
    if (!corpus.addInvestigationCase(c, &err)) {
        corpus.close();
        cleanup();
        return fail(trDemo("Cannot create synthetic demo case: %1").arg(err));
    }
    CaseEvidenceRecord ev;
    ev.id = QStringLiteral("ev-synthetic-demo-observation");
    ev.caseId = c.id;
    ev.kind = QStringLiteral("observation_summary");
    ev.domain = QStringLiteral("synthetic_fixture");
    ev.title = QStringLiteral("Synthetic metadata-only observation");
    ev.description = QStringLiteral("Deterministically generated synthetic platform metadata; never a physical hardware observation.");
    ev.sha256 = parsed.canonicalSha256;
    ev.sourceRef = QStringLiteral("observation:") + parsed.canonicalSha256;
    ev.availability = QStringLiteral("available");
    ev.createdAt = c.createdAt;
    if (!corpus.addCaseEvidence(ev, &err)) {
        corpus.close();
        cleanup();
        return fail(trDemo("Cannot add synthetic demo evidence reference: %1").arg(err));
    }
    corpus.close();

    const QJsonObject result{
        {QStringLiteral("ok"), true},
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.synthetic-demo-workspace.v1")},
        {QStringLiteral("synthetic"), true},
        {QStringLiteral("workspaceDir"), target.absoluteFilePath()},
        {QStringLiteral("projectPath"), projectPath},
        {QStringLiteral("firmwarePath"), firmwarePath},
        {QStringLiteral("firmwareSha256"), firmwareSha},
        {QStringLiteral("observationPath"), obsPath},
        {QStringLiteral("observationSha256"), parsed.canonicalSha256},
        {QStringLiteral("corpusDir"), corpusDir},
        {QStringLiteral("caseId"), c.id},
        {QStringLiteral("templateId"), tpl ? tpl->id : QString()},
        {QStringLiteral("containsFirmwareBytesFromExternalSources"), false},
        {QStringLiteral("limitations"), QJsonArray{QStringLiteral("All generated artifacts are synthetic demonstration data, clearly labelled; they are not real firmware, hardware observations or evidence."),
                                                   QStringLiteral("No findings or hypotheses are fabricated; the demo case contains template checklist guidance and one observation reference only.")}},
    };
    if (error)
        error->clear();
    return result;
}

} // namespace fs
