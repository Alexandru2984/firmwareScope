#include "formats/EmbeddedFirmware.h"

#include "core/Hash.h"
#include "executables/Executable.h"
#include "security/SecurityInventory.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QHash>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <cstring>
#include <vector>

namespace fs {
namespace {

QString trEmb(const char *text)
{
    return QCoreApplication::translate("EmbeddedAnalysis", text);
}

bool startsWithBytes(const QByteArray &data, const char *bytes, size_t n)
{
    return static_cast<size_t>(data.size()) >= n && std::memcmp(data.constData(), bytes, n) == 0;
}

bool looksBinary(const QByteArray &data)
{
    const qsizetype n = std::min<qsizetype>(data.size(), 4096);
    int nul = 0;
    for (qsizetype i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (c == 0)
            ++nul;
        else if (c < 0x09 || (c > 0x0D && c < 0x20))
            return true;
    }
    return n > 0 && nul * 20 > n;
}

QString lowerPath(const QString &path)
{
    return path.toLower();
}

bool isUnder(const QString &path, const QString &prefix)
{
    return path == prefix || path.startsWith(prefix + QLatin1Char('/'));
}

QString parentFsPath(const EmbeddedImageResult &image, const EmbeddedNode &node)
{
    int p = node.parent;
    int guard = 0;
    while (p >= 0 && p < image.nodes.size() && guard++ < 256) {
        if (image.nodes[static_cast<size_t>(p)].kind == EmbeddedNodeKind::Filesystem)
            return image.nodes[static_cast<size_t>(node.parent)].path;
        p = image.nodes[static_cast<size_t>(p)].parent;
    }
    return {};
}

bool nodeInsideFilesystem(const EmbeddedImageResult &image, const EmbeddedNode &node)
{
    int p = node.parent;
    int guard = 0;
    while (p >= 0 && p < image.nodes.size() && guard++ < 256) {
        if (image.nodes[static_cast<size_t>(p)].kind == EmbeddedNodeKind::Filesystem)
            return true;
        p = image.nodes[static_cast<size_t>(p)].parent;
    }
    return false;
}

QString classifyPathKind(const QString &rawPath)
{
    const QString path = rawPath.startsWith(QLatin1Char('/')) ? rawPath : QLatin1Char('/') + rawPath;
    const QString lp = path.toLower();
    const QString base = lp.section(QLatin1Char('/'), -1);
    if (base == QStringLiteral("busybox") || base.startsWith(QStringLiteral("busybox.")))
        return QStringLiteral("busybox");
    if (isUnder(lp, QStringLiteral("/lib/modules")) || base.endsWith(QStringLiteral(".ko")) ||
        base.endsWith(QStringLiteral(".ko.gz")) || base.endsWith(QStringLiteral(".ko.xz")) ||
        lp.contains(QStringLiteral("/lib/modules/")))
        return QStringLiteral("kernel-module");
    if (isUnder(lp, QStringLiteral("/www")) || isUnder(lp, QStringLiteral("/web")) || isUnder(lp, QStringLiteral("/htdocs")) ||
        lp.contains(QStringLiteral("/www/")) || lp.contains(QStringLiteral("/webroot/")) ||
        base.endsWith(QStringLiteral(".html")) || base.endsWith(QStringLiteral(".htm")) ||
        base.endsWith(QStringLiteral(".js")) || base.endsWith(QStringLiteral(".css")) ||
        base.endsWith(QStringLiteral(".cgi")) || base.endsWith(QStringLiteral(".php")) ||
        base.endsWith(QStringLiteral(".asp")) || base.endsWith(QStringLiteral(".lua")))
        return QStringLiteral("web");
    if (isUnder(lp, QStringLiteral("/etc/init.d")) || isUnder(lp, QStringLiteral("/etc/rc.d")) ||
        lp.contains(QStringLiteral("/etc/rc")) || base == QStringLiteral("inittab") ||
        lp.endsWith(QStringLiteral("/rc.local")) || lp.endsWith(QStringLiteral("/rcS")) ||
        lp.contains(QStringLiteral("/systemd/system/")))
        return QStringLiteral("init");
    if (lp == QStringLiteral("/var/lib/opkg/status") || lp == QStringLiteral("/usr/lib/opkg/status") ||
        lp == QStringLiteral("/var/lib/dpkg/status") || lp == QStringLiteral("/lib/apk/db/installed"))
        return QStringLiteral("config");
    if (isUnder(lp, QStringLiteral("/etc")) || base.endsWith(QStringLiteral(".conf")) ||
        base.endsWith(QStringLiteral(".cfg")) || base.endsWith(QStringLiteral(".ini")) ||
        base.endsWith(QStringLiteral(".yaml")) || base.endsWith(QStringLiteral(".yml")) ||
        base.endsWith(QStringLiteral(".json")) || base == QStringLiteral("os-release") ||
        base == QStringLiteral("openwrt_release") || base == QStringLiteral("inittab") ||
        base == QStringLiteral("fstab") || base == QStringLiteral("passwd") ||
        base == QStringLiteral("shadow") || base == QStringLiteral("group") ||
        base == QStringLiteral("network") || base == QStringLiteral("hosts") ||
        base == QStringLiteral("resolv.conf"))
        return QStringLiteral("config");
    if (base.endsWith(QStringLiteral(".sh")) || base.endsWith(QStringLiteral(".init")) ||
        base.endsWith(QStringLiteral(".rc")) || base.endsWith(QStringLiteral(".startup")))
        return QStringLiteral("script");
    if (base == QStringLiteral("vmlinuz") || base.startsWith(QStringLiteral("vmlinuz")) ||
        base == QStringLiteral("zimage") || base == QStringLiteral("image") ||
        base == QStringLiteral("uimage") || base.contains(QStringLiteral("kernel")))
        return QStringLiteral("kernel");
    if (base.endsWith(QStringLiteral(".dtb")) || base.endsWith(QStringLiteral(".dtbo")))
        return QStringLiteral("device-tree");
    return QStringLiteral("other");
}

QString certificateExtensionKind(const QString &path)
{
    const QString lp = path.toLower();
    if (lp.endsWith(QStringLiteral(".pem")) || lp.endsWith(QStringLiteral(".crt")) ||
        lp.endsWith(QStringLiteral(".cer")) || lp.endsWith(QStringLiteral(".der")) ||
        lp.endsWith(QStringLiteral(".cert")) || lp.endsWith(QStringLiteral(".p12")) ||
        lp.endsWith(QStringLiteral(".pfx")))
        return lp.endsWith(QStringLiteral(".p12")) || lp.endsWith(QStringLiteral(".pfx")) ? QStringLiteral("pkcs12")
                                                                                          : QStringLiteral("certificate");
    return {};
}

QString extractPemDer(const QByteArray &data, QVector<QByteArray> &ders)
{
    const QByteArray marker = "-----BEGIN CERTIFICATE-----";
    int pos = data.indexOf(marker);
    if (pos < 0)
        return {};
    int guard = 0;
    while (pos >= 0 && guard++ < 8) {
        const int start = pos + marker.size();
        const int end = data.indexOf("-----END CERTIFICATE-----", start);
        if (end < 0)
            break;
        const QByteArray body = data.mid(start, end - start);
        QByteArray clean;
        clean.reserve(body.size());
        for (char c : body) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=')
                clean.append(c);
        }
        const QByteArray decoded = QByteArray::fromBase64(clean);
        if (!decoded.isEmpty() && decoded.size() <= 1024 * 1024)
            ders.append(decoded);
        pos = data.indexOf(marker, end + 24);
    }
    return QStringLiteral("pem");
}

void parseReleaseFile(const QByteArray &data, EmbeddedAnalysisResult &result, const QString &sourcePath, int nodeIndex)
{
    const QString text = QString::fromUtf8(data.left(64 * 1024));
    QHash<QString, QString> kv;
    const QStringList lines = text.split(QLatin1Char('\n'));
    for (const QString &line : lines) {
        const int eq = line.indexOf(QLatin1Char('='));
        if (eq <= 0)
            continue;
        QString key = line.left(eq).trimmed();
        QString val = line.mid(eq + 1).trimmed();
        if (val.size() >= 2 && ((val.startsWith(QLatin1Char('"')) && val.endsWith(QLatin1Char('"'))) ||
                                (val.startsWith(QLatin1Char('\'')) && val.endsWith(QLatin1Char('\'')))))
            val = val.mid(1, val.size() - 2);
        kv.insert(key, val.left(256));
    }
    const QString pretty = kv.value(QStringLiteral("PRETTY_NAME"), kv.value(QStringLiteral("DISTRIB_DESCRIPTION")));
    const QString version = kv.value(QStringLiteral("VERSION_ID"), kv.value(QStringLiteral("DISTRIB_RELEASE")));
    if (!pretty.isEmpty() && result.osReleasePrettyName.isEmpty())
        result.osReleasePrettyName = pretty;
    if (!version.isEmpty() && result.osReleaseVersion.isEmpty())
        result.osReleaseVersion = version;
    if (!pretty.isEmpty() || !version.isEmpty()) {
        EmbeddedPackageRecord rec;
        rec.nodeIndex = nodeIndex;
        rec.sourcePath = sourcePath;
        rec.manager = QStringLiteral("os-release");
        rec.name = pretty.isEmpty() ? QStringLiteral("os-release") : pretty.left(200);
        rec.version = version.left(80);
        rec.status = QStringLiteral("distribution metadata");
        rec.evidence << (pretty.isEmpty() ? QStringLiteral("VERSION_ID=%1").arg(version) : QStringLiteral("PRETTY_NAME=%1").arg(pretty));
        result.packages.append(rec);
    }
}

void parseOpkgStatus(const QByteArray &data, const QString &sourcePath, EmbeddedAnalysisResult &result, int nodeIndex, int maxRecords)
{
    const QString text = QString::fromUtf8(data.left(4 * 1024 * 1024));
    const QStringList blocks = text.split(QRegularExpression(QStringLiteral("\\n\\s*\\n")));
    int added = 0;
    for (const QString &block : blocks) {
        if (added >= maxRecords)
            break;
        EmbeddedPackageRecord rec;
        rec.nodeIndex = nodeIndex;
        rec.sourcePath = sourcePath;
        rec.manager = QStringLiteral("opkg");
        const QStringList lines = block.split(QLatin1Char('\n'));
        for (const QString &line : lines) {
            const int colon = line.indexOf(QLatin1Char(':'));
            if (colon <= 0)
                continue;
            const QString key = line.left(colon).trimmed();
            const QString val = line.mid(colon + 1).trimmed();
            if (key == QStringLiteral("Package"))
                rec.name = val.left(160);
            else if (key == QStringLiteral("Version"))
                rec.version = val.left(80);
            else if (key == QStringLiteral("Architecture"))
                rec.architecture = val.left(64);
            else if (key == QStringLiteral("Status"))
                rec.status = val.left(120);
            else if (key == QStringLiteral("Depends"))
                rec.depends = val.left(500);
            if (rec.evidence.size() < 6 && (key == QStringLiteral("Package") || key == QStringLiteral("Version") ||
                                            key == QStringLiteral("Architecture") || key == QStringLiteral("Status") ||
                                            key == QStringLiteral("Depends")))
                rec.evidence << line.left(240);
        }
        if (!rec.name.isEmpty()) {
            result.packages.append(rec);
            ++added;
        }
    }
}

void parseDpkgStatus(const QByteArray &data, const QString &sourcePath, EmbeddedAnalysisResult &result, int nodeIndex, int maxRecords)
{
    const QString text = QString::fromUtf8(data.left(4 * 1024 * 1024));
    const QStringList blocks = text.split(QRegularExpression(QStringLiteral("\\n\\s*\\n")));
    int added = 0;
    for (const QString &block : blocks) {
        if (added >= maxRecords)
            break;
        EmbeddedPackageRecord rec;
        rec.nodeIndex = nodeIndex;
        rec.sourcePath = sourcePath;
        rec.manager = QStringLiteral("dpkg");
        const QStringList lines = block.split(QLatin1Char('\n'));
        for (const QString &line : lines) {
            if (line.isEmpty() || line[0].isSpace())
                continue;
            const int colon = line.indexOf(QLatin1Char(':'));
            if (colon <= 0)
                continue;
            const QString key = line.left(colon).trimmed();
            const QString val = line.mid(colon + 1).trimmed();
            if (key == QStringLiteral("Package"))
                rec.name = val.left(160);
            else if (key == QStringLiteral("Version"))
                rec.version = val.left(80);
            else if (key == QStringLiteral("Architecture"))
                rec.architecture = val.left(64);
            else if (key == QStringLiteral("Status"))
                rec.status = val.left(120);
            else if (key == QStringLiteral("Depends"))
                rec.depends = val.left(500);
            if (rec.evidence.size() < 6 && (key == QStringLiteral("Package") || key == QStringLiteral("Version") ||
                                            key == QStringLiteral("Architecture") || key == QStringLiteral("Status") ||
                                            key == QStringLiteral("Depends")))
                rec.evidence << line.left(240);
        }
        if (!rec.name.isEmpty()) {
            result.packages.append(rec);
            ++added;
        }
    }
}

void parseApkInstalled(const QByteArray &data, const QString &sourcePath, EmbeddedAnalysisResult &result, int nodeIndex, int maxRecords)
{
    const QString text = QString::fromUtf8(data.left(4 * 1024 * 1024));
    const QStringList blocks = text.split(QRegularExpression(QStringLiteral("\\n\\s*\\n")));
    int added = 0;
    for (const QString &block : blocks) {
        if (added >= maxRecords)
            break;
        EmbeddedPackageRecord rec;
        rec.nodeIndex = nodeIndex;
        rec.sourcePath = sourcePath;
        rec.manager = QStringLiteral("apk");
        const QStringList lines = block.split(QLatin1Char('\n'));
        for (const QString &line : lines) {
            if (line.size() < 3 || line[1] != QLatin1Char(':'))
                continue;
            const QChar key = line[0];
            const QString val = line.mid(2).trimmed();
            if (key == QLatin1Char('P'))
                rec.name = val.left(160);
            else if (key == QLatin1Char('V'))
                rec.version = val.left(80);
            else if (key == QLatin1Char('A'))
                rec.architecture = val.left(64);
            else if (key == QLatin1Char('D'))
                rec.depends = val.left(500);
            if (rec.evidence.size() < 6 && (key == QLatin1Char('P') || key == QLatin1Char('V') ||
                                            key == QLatin1Char('A') || key == QLatin1Char('D')))
                rec.evidence << line.left(240);
        }
        if (!rec.name.isEmpty()) {
            result.packages.append(rec);
            ++added;
        }
    }
}

void addReference(EmbeddedAnalysisResult &result, const EmbeddedNode &node, const QString &reference, const QString &kind,
                  const QString &evidence, const QString &confidence, bool targetPresent)
{
    if (reference.trimmed().isEmpty() || result.references.size() >= 1024)
        return;
    EmbeddedServiceReference ref;
    ref.sourceNodeIndex = node.index;
    ref.sourcePath = node.path;
    ref.reference = reference.trimmed().left(240);
    ref.kind = kind;
    ref.evidence = evidence.trimmed().left(240);
    ref.confidence = confidence;
    ref.interpretationLimit = trEmb("Static reference text only; presence, installation, activation, reachability and vulnerability of a service/component are not established.");
    ref.targetPresentInImage = targetPresent;
    result.references.append(ref);
}

void parseTextEvidence(const EmbeddedNode &node, const QByteArray &data, const QString &classification,
                       EmbeddedAnalysisResult &result, const QSet<QString> &fsPaths)
{
    const QString text = QString::fromUtf8(data.left(256 * 1024));
    const QStringList lines = text.split(QLatin1Char('\n'));
    EmbeddedTextFinding finding;
    finding.nodeIndex = node.index;
    finding.path = node.path;
    finding.classification = classification;
    finding.size = node.size;
    static const QRegularExpression pathRe(QStringLiteral("/(?:bin|sbin|usr/bin|usr/sbin|etc|lib|lib64|usr/lib|var|opt|www|web|root|tmp|dev|proc|sys)/[A-Za-z0-9_.+@%:/-]{1,160}"));
    static const QRegularExpression netRe(QStringLiteral("\\b(?:listen|port|interface|ifname|ipaddr|netmask|gateway|ssid|wifi-iface|dhcp|dnsmasq|hostapd|uhttpd|dropbear|sshd|telnetd|procd|start-stop-daemon)[^\\n]{0,120}"), QRegularExpression::CaseInsensitiveOption);
    QSet<QString> seenRefs;
    int lineNo = 0;
    for (const QString &rawLine : lines) {
        ++lineNo;
        if (lineNo > 4000)
            break;
        const QString line = rawLine.trimmed();
        if (line.isEmpty())
            continue;
        if (finding.evidenceLines.size() < 12)
            finding.evidenceLines << line.left(240);
        auto it = pathRe.globalMatch(line);
        while (it.hasNext()) {
            const QString ref = it.next().captured(0);
            if (seenRefs.contains(ref))
                continue;
            seenRefs.insert(ref);
            const QString clean = ref.endsWith(QLatin1Char('/')) ? ref.left(ref.size() - 1) : ref;
            const QString lower = clean.toLower();
            QString kind = QStringLiteral("path");
            if (lower.startsWith(QStringLiteral("/etc/init.d/")) || lower.startsWith(QStringLiteral("/etc/rc")))
                kind = QStringLiteral("service_script");
            else if (lower.contains(QStringLiteral("/lib/modules")) || lower.endsWith(QStringLiteral(".ko")))
                kind = QStringLiteral("kernel_module");
            else if (lower.startsWith(QStringLiteral("/lib/")) || lower.startsWith(QStringLiteral("/usr/lib/")) ||
                     lower.startsWith(QStringLiteral("/lib64/")))
                kind = QStringLiteral("shared_library");
            else if (lower.startsWith(QStringLiteral("/bin/")) || lower.startsWith(QStringLiteral("/sbin/")) ||
                     lower.startsWith(QStringLiteral("/usr/bin/")) || lower.startsWith(QStringLiteral("/usr/sbin/")) ||
                     lower.startsWith(QStringLiteral("/usr/sbin/")) || lower.startsWith(QStringLiteral("/usr/bin/")))
                kind = QStringLiteral("executable_path");
            else if (lower.startsWith(QStringLiteral("/etc/")) || lower.startsWith(QStringLiteral("/var/")))
                kind = QStringLiteral("configuration_path");
            else if (lower.startsWith(QStringLiteral("/www/")) || lower.startsWith(QStringLiteral("/web/")))
                kind = QStringLiteral("web_path");
            const QString rel = clean.startsWith(QLatin1Char('/')) ? clean.mid(1) : clean;
            const bool present = fsPaths.contains(rel);
            addReference(result, node, clean, kind, QStringLiteral("line %1: %2").arg(lineNo).arg(line.left(220)),
                         classification == QStringLiteral("config") ? QStringLiteral("declared_in_config")
                                                                    : QStringLiteral("observed_reference_only"),
                         present);
            if (finding.references.size() < 12)
                finding.references << clean.left(160);
        }
        auto nm = netRe.match(line);
        if (nm.hasMatch() && classification != QStringLiteral("script") && classification != QStringLiteral("init")) {
            const QString token = line.left(160);
            if (!seenRefs.contains(token)) {
                seenRefs.insert(token);
                addReference(result, node, token, QStringLiteral("network_configuration_reference"),
                             QStringLiteral("line %1: %2").arg(lineNo).arg(line.left(220)), QStringLiteral("declared_in_config"), false);
                if (finding.references.size() < 12)
                    finding.references << token.left(120);
            }
        } else if (nm.hasMatch() && (classification == QStringLiteral("script") || classification == QStringLiteral("init"))) {
            const QString lineLower = line.toLower();
            for (const QString &tool : {QStringLiteral("procd"), QStringLiteral("start-stop-daemon"), QStringLiteral("insmod"),
                                        QStringLiteral("modprobe"), QStringLiteral("dnsmasq"), QStringLiteral("hostapd"),
                                        QStringLiteral("dropbear"), QStringLiteral("uhttpd"), QStringLiteral("netifd")}) {
                if (lineLower.contains(tool)) {
                    const QString key = tool + QStringLiteral("@") + QString::number(lineNo);
                    if (!seenRefs.contains(key)) {
                        seenRefs.insert(key);
                        addReference(result, node, tool, QStringLiteral("tool_or_service_reference"),
                                     QStringLiteral("line %1: %2").arg(lineNo).arg(line.left(200)),
                                     QStringLiteral("observed_reference_only"), false);
                        if (finding.references.size() < 12)
                            finding.references << tool;
                    }
                }
            }
        }
    }
    finding.summary = trEmb("%1 line(s) inspected; %2 reference(s); %3 finding evidence line(s) retained.")
                          .arg(lineNo)
                          .arg(finding.references.size())
                          .arg(finding.evidenceLines.size());
    if (finding.references.isEmpty())
        finding.references.append(trEmb("(no explicit path/network tool reference extracted)"));
    if (classification == QStringLiteral("web"))
        result.webAssets.append(finding);
    else if (classification == QStringLiteral("init"))
        result.startupScripts.append(finding);
    else
        result.configs.append(finding);
}

QString extractKernelVersion(const QByteArray &data)
{
    static const QRegularExpression re(QStringLiteral("Linux version ([0-9]+\\.[0-9]+(?:\\.[0-9]+)?[^\\x00\\n\\r ]{0,40})"));
    const int start = data.indexOf("Linux version ");
    const int searchStart = std::max(0, start >= 0 ? start : 0);
    const QByteArray slice = data.mid(searchStart, 4096);
    const QRegularExpressionMatch m = re.match(QString::fromLatin1(slice));
    return m.hasMatch() ? m.captured(1).left(80) : QString();
}

QString extractBusyboxVersion(const QByteArray &data)
{
    static const QRegularExpression re(QStringLiteral("BusyBox v([0-9]+\\.[0-9]+(?:\\.[0-9]+)?[^\\x00\\x20\\n]{0,32})"),
                                       QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch m = re.match(QString::fromLatin1(data.left(16 * 1024 * 1024)));
    return m.hasMatch() ? m.captured(1).left(64) : QString();
}

} // namespace

EmbeddedAnalysisResult analyzeEmbeddedLinux(const EmbeddedImageResult &image, const EmbeddedLimits &limits,
                                            const CancellationToken &token, const ProgressFn &progress)
{
    EmbeddedAnalysisResult result;
    if (!image.ok) {
        result.error = trEmb("Embedded image analysis is not available.");
        return result;
    }
    QSet<QString> fsPaths;
    for (const EmbeddedNode &n : image.nodes) {
        if (!n.path.isEmpty() && n.kind != EmbeddedNodeKind::Filesystem && nodeInsideFilesystem(image, n))
            fsPaths.insert(n.path);
        if (!n.path.isEmpty() && n.kind != EmbeddedNodeKind::Filesystem && nodeInsideFilesystem(image, n) &&
            (n.kind == EmbeddedNodeKind::File || n.kind == EmbeddedNodeKind::Symlink || n.kind == EmbeddedNodeKind::Hardlink))
            ++result.declaredFileCount;
        if (n.kind == EmbeddedNodeKind::Symlink)
            result.symlinkNodeIndices.append(n.index);
        if (n.kind == EmbeddedNodeKind::Hardlink)
            result.hardlinkNodeIndices.append(n.index);
    }
    uint64_t readBudget = 128ULL * 1024 * 1024;
    uint64_t textBudget = 12ULL * 1024 * 1024;
    int filesInspected = 0;
    const int totalNodes = image.nodes.size();
    auto readNodePrefix = [&](const EmbeddedNode &node, uint64_t maxLen, QString &error) -> QByteArray {
        if (!node.content) {
            error = trEmb("No content reader.");
            return {};
        }
        const uint64_t want = std::min<uint64_t>({node.content->size, node.size, maxLen, readBudget});
        if (want == 0)
            return {};
        const QByteArray data = readEmbeddedNode(node, 0, want, &error, token, limits.maxReadBytes);
        if (error.isEmpty())
            readBudget -= want;
        return data;
    };
    struct ElfCacheEntry {
        EmbeddedExecutable exe;
        bool relocatable = false;
        bool sharedObject = false;
        QString busyboxVersion;
    };
    QHash<QString, ElfCacheEntry> elfCache;
    try {
        for (const EmbeddedNode &node : image.nodes) {
            if ((++filesInspected & 0x3F) == 0)
                token.throwIfCancelled();
            if (progress && totalNodes > 0 && (filesInspected % 128) == 0)
                progress(static_cast<uint64_t>(filesInspected), static_cast<uint64_t>(totalNodes));
            if (node.kind == EmbeddedNodeKind::Container || node.kind == EmbeddedNodeKind::Filesystem ||
                node.kind == EmbeddedNodeKind::Directory || node.kind == EmbeddedNodeKind::Other)
                continue;
            if (node.kind == EmbeddedNodeKind::Symlink) {
                const QString lowerTarget = node.linkTarget.toLower();
                if (lowerTarget.contains(QStringLiteral("busybox")))
                    result.initSystemHints.append(QStringLiteral("busybox-symlink (%1 -> %2)").arg(node.path.left(120), node.linkTarget.left(120)));
                continue;
            }
            if (node.kind == EmbeddedNodeKind::CharDevice || node.kind == EmbeddedNodeKind::BlockDevice || node.kind == EmbeddedNodeKind::Fifo ||
                node.kind == EmbeddedNodeKind::Socket)
                continue;
            const bool inFs = nodeInsideFilesystem(image, node);
            const QString path = node.path;
            const QString lp = lowerPath(inFs ? path : QString());
            const QString candidateKind = inFs ? classifyPathKind(path) : QString();
            const bool isKernelNode = node.kind == EmbeddedNodeKind::Kernel || node.formatId == QStringLiteral("uimage.decoded-payload") ||
                                      node.formatId == QStringLiteral("container.android-boot-kernel") ||
                                      candidateKind == QStringLiteral("kernel");
            QString err;
            const QByteArray magic = readNodePrefix(node, 16, err);
            if (!err.isEmpty()) {
                result.warnings.append(trEmb("Could not read '%1' within bounds: %2").arg(path.isEmpty() ? node.name : path, err));
                continue;
            }
            // Kernel artifacts (decoded kernel payloads or filesystem vmlinuz/uImage).
            if (isKernelNode) {
                EmbeddedTextFinding finding;
                finding.nodeIndex = node.index;
                finding.path = path.isEmpty() ? node.name : path;
                finding.classification = QStringLiteral("kernel");
                finding.size = node.size;
                if (readBudget > 0 && node.content && node.size <= limits.maxSingleDecompressedBytes) {
                    const QByteArray kernelData = readEmbeddedNodeAll(node, &err, token, std::min<uint64_t>(readBudget, limits.maxReadBytes));
                    if (err.isEmpty()) {
                        readBudget -= std::min<uint64_t>(readBudget, static_cast<uint64_t>(kernelData.size()));
                        const QString kv = extractKernelVersion(kernelData);
                        if (!kv.isEmpty() && result.kernelVersion.isEmpty())
                            result.kernelVersion = kv;
                        finding.summary = trEmb("Kernel artifact (%1 bytes); Linux version string: %2").arg(kernelData.size()).arg(kv.isEmpty() ? trEmb("not observed") : kv);
                        finding.evidenceLines << (kv.isEmpty() ? trEmb("Linux version string not observed in scanned payload prefix.") : QStringLiteral("Linux version %1").arg(kv));
                    } else {
                        finding.summary = trEmb("Kernel artifact (%1 bytes); content scan not completed: %2").arg(node.size).arg(err);
                    }
                } else {
                    finding.summary = trEmb("Kernel artifact (%1 bytes); content scan deferred by bounded read budget.").arg(node.size);
                }
                result.kernelArtifacts.append(finding);
                result.fileTypes.insert(node.index, QStringLiteral("kernel"));
                result.fileTypeCounts[QStringLiteral("kernel")] += 1;
                if (!result.initSystemHints.contains(QStringLiteral("Linux kernel artifact present")))
                    result.initSystemHints.append(QStringLiteral("Linux kernel artifact present"));
                continue;
            }
            // ELF/PE/TE executable inspection.
            QString fileType;
            if (startsWithBytes(magic, "\x7F"
                                       "ELF",
                                4)) {
                if (node.size > limits.maxReadBytes) {
                    result.warnings.append(trEmb("ELF '%1' exceeds the bounded read size; only metadata classification was attempted.").arg(path.isEmpty() ? node.name : path));
                    result.fileTypes.insert(node.index, QStringLiteral("elf"));
                    result.fileTypeCounts[QStringLiteral("elf")] += 1;
                    continue;
                }
                const QString contentKey = node.sha256.size() == 64 ? node.sha256 : QString();
                bool cacheHit = false;
                if (!contentKey.isEmpty()) {
                    const auto cit = elfCache.constFind(contentKey);
                    if (cit != elfCache.constEnd()) {
                        const ElfCacheEntry &entry = cit.value();
                        EmbeddedExecutable exe = entry.exe;
                        exe.nodeIndex = node.index;
                        exe.path = path.isEmpty() ? node.name : path;
                        exe.size = node.size;
                        exe.sha256 = node.sha256;
                        const bool module = entry.relocatable || candidateKind == QStringLiteral("kernel-module") ||
                                            lp.contains(QStringLiteral("/lib/modules/")) || lp.endsWith(QStringLiteral(".ko"));
                        if (module) {
                            fileType = QStringLiteral("kernel-module");
                            result.kernelModules.append(exe);
                        } else if (entry.sharedObject || candidateKind == QStringLiteral("shared-library")) {
                            fileType = QStringLiteral("shared-library");
                            result.sharedLibraries.append(exe);
                        } else {
                            fileType = QStringLiteral("elf-executable");
                            result.executables.append(exe);
                        }
                        if (lp.section(QLatin1Char('/'), -1).contains(QStringLiteral("busybox")) && result.busyboxVersion.isEmpty() && !entry.busyboxVersion.isEmpty())
                            result.busyboxVersion = entry.busyboxVersion;
                        cacheHit = true;
                    }
                }
                if (cacheHit)
                    goto elf_analysis_done; // Common file-type accounting below.
                {
                    const QByteArray elfBytes = readEmbeddedNodeAll(node, &err, token, std::min<uint64_t>(limits.maxReadBytes, limits.maxFileExtractBytes));
                    if (err.isEmpty()) {
                        const ElfMetadata meta = parseElfMetadata(Bytes(reinterpret_cast<const uint8_t *>(elfBytes.constData()), static_cast<size_t>(elfBytes.size())), token);
                        readBudget -= std::min<uint64_t>(readBudget, static_cast<uint64_t>(elfBytes.size()));
                        if (meta.ok) {
                            EmbeddedExecutable exe;
                            exe.nodeIndex = node.index;
                            exe.path = path.isEmpty() ? node.name : path;
                            exe.format = meta.elf64 ? QStringLiteral("ELF64") : QStringLiteral("ELF32");
                            exe.arch = meta.arch;
                            exe.endianness = meta.endianness;
                            exe.bits = meta.bits;
                            exe.isSharedLibrary = meta.sharedObject;
                            exe.isPie = meta.pie;
                            exe.isDynamic = meta.hasInterpreter || !meta.needed.isEmpty() || meta.dynamicSymbolCount > 0;
                            exe.isStrippedForSymbols = meta.strippedForSymbols;
                            exe.soname = meta.soname;
                            exe.interpreter = meta.interpreter;
                            exe.needed = meta.needed;
                            exe.rpath = meta.rpath + meta.runpath;
                            exe.buildId = meta.buildId;
                            exe.compilerComment = meta.compilerComment;
                            exe.importedSymbols = meta.importedSymbols.mid(0, 2048);
                            exe.exportedSymbols = meta.exportedSymbols.mid(0, 2048);
                            exe.size = node.size;
                            exe.sha256 = node.sha256;
                            exe.warnings = meta.warnings;
                            const bool module = meta.relocatable || candidateKind == QStringLiteral("kernel-module") ||
                                                lp.contains(QStringLiteral("/lib/modules/")) || lp.endsWith(QStringLiteral(".ko"));
                            if (module) {
                                fileType = QStringLiteral("kernel-module");
                                result.kernelModules.append(exe);
                            } else if (meta.sharedObject || candidateKind == QStringLiteral("shared-library")) {
                                fileType = QStringLiteral("shared-library");
                                result.sharedLibraries.append(exe);
                            } else {
                                fileType = QStringLiteral("elf-executable");
                                result.executables.append(exe);
                            }
                            QString busyboxVersion;
                            if (lp.section(QLatin1Char('/'), -1).contains(QStringLiteral("busybox"))) {
                                busyboxVersion = extractBusyboxVersion(elfBytes);
                                if (!busyboxVersion.isEmpty() && result.busyboxVersion.isEmpty())
                                    result.busyboxVersion = busyboxVersion;
                            }
                            if (!contentKey.isEmpty())
                                elfCache.insert(contentKey, ElfCacheEntry{exe, meta.relocatable, meta.sharedObject, busyboxVersion});
                        } else {
                            fileType = QStringLiteral("elf-unparsed");
                            result.fileTypes.insert(node.index, fileType);
                            result.fileTypeCounts[fileType] += 1;
                            result.warnings.append(trEmb("ELF '%1' could not be parsed: %2").arg(path.isEmpty() ? node.name : path, meta.warnings.join(QStringLiteral("; "))));
                            continue;
                        }
                    } else {
                        result.warnings.append(trEmb("ELF '%1' could not be read: %2").arg(path, err));
                        continue;
                    }
                }
            elf_analysis_done:;
            } else if (startsWithBytes(magic, "MZ", 2) || startsWithBytes(magic, "VZ", 2)) {
                if (node.size <= limits.maxReadBytes) {
                    const QByteArray exeBytes = readEmbeddedNodeAll(node, &err, token, limits.maxReadBytes);
                    if (err.isEmpty()) {
                        const ExecutableInfo info = inspectExecutable(Bytes(reinterpret_cast<const uint8_t *>(exeBytes.constData()), static_cast<size_t>(exeBytes.size())), token);
                        readBudget -= std::min<uint64_t>(readBudget, static_cast<uint64_t>(exeBytes.size()));
                        if (info.valid) {
                            EmbeddedExecutable exe;
                            exe.nodeIndex = node.index;
                            exe.path = path.isEmpty() ? node.name : path;
                            exe.format = info.format;
                            exe.arch = info.arch;
                            exe.endianness = info.endianness;
                            exe.bits = info.bits;
                            exe.isSharedLibrary = false;
                            exe.isPie = false;
                            exe.isDynamic = !info.imports.empty();
                            exe.size = node.size;
                            exe.sha256 = node.sha256;
                            exe.warnings = info.warnings;
                            fileType = info.formatKey == QStringLiteral("te") ? QStringLiteral("te") : QStringLiteral("pe");
                            result.executables.append(exe);
                        } else {
                            fileType = QStringLiteral("pe-unparsed");
                        }
                    }
                } else {
                    fileType = QStringLiteral("pe-large");
                }
            } else if (candidateKind == QStringLiteral("busybox") || (inFs && lp.section(QLatin1Char('/'), -1) == QStringLiteral("busybox"))) {
                fileType = QStringLiteral("busybox");
                if (readBudget > 0 && node.content && node.size <= 16ULL * 1024 * 1024) {
                    const QByteArray bbData = readEmbeddedNodeAll(node, &err, token, std::min<uint64_t>(readBudget, limits.maxReadBytes));
                    if (err.isEmpty()) {
                        readBudget -= std::min<uint64_t>(readBudget, static_cast<uint64_t>(bbData.size()));
                        const QString bb = extractBusyboxVersion(bbData);
                        if (!bb.isEmpty() && result.busyboxVersion.isEmpty())
                            result.busyboxVersion = bb;
                    }
                }
                if (!result.initSystemHints.contains(QStringLiteral("BusyBox executable present")))
                    result.initSystemHints.append(QStringLiteral("BusyBox executable present"));
            } else if (certificateExtensionKind(path) == QStringLiteral("pkcs12")) {
                fileType = QStringLiteral("certificate-container");
                result.warnings.append(trEmb("PKCS#12 container '%1' is not parsed by the minimal certificate parser; metadata only.").arg(path));
            } else if (!certificateExtensionKind(path).isEmpty() ||
                       (startsWithBytes(magic, "\x30", 1) && inFs && (lp.endsWith(QStringLiteral(".der")) || lp.endsWith(QStringLiteral(".cer"))))) {
                if (node.size <= 1024 * 1024 && node.content) {
                    const QByteArray certData = readEmbeddedNodeAll(node, &err, token, 1024 * 1024);
                    if (err.isEmpty()) {
                        QVector<QByteArray> ders;
                        QString fmt = QStringLiteral("der");
                        if (certData.contains("-----BEGIN CERTIFICATE-----"))
                            fmt = extractPemDer(certData, ders);
                        else
                            ders.append(certData);
                        int ci = 0;
                        for (const QByteArray &der : ders) {
                            EmbeddedCertificateRef ref;
                            ref.nodeIndex = node.index;
                            ref.path = path.isEmpty() ? node.name : path;
                            ref.format = fmt;
                            ref.provenance = node.provenance;
                            const X509CertificateInfo info = parseX509Certificate(der, 0, 0, node.provenance);
                            ref.parsed = info.parsed;
                            ref.subject = info.subject;
                            ref.issuer = info.issuer;
                            ref.serialHex = info.serialHex;
                            ref.notBefore = info.notBefore;
                            ref.notAfter = info.notAfter;
                            ref.error = info.error;
                            ref.sha256 = info.sha256.isEmpty() ? sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(der.constData()), static_cast<size_t>(der.size()))) : info.sha256;
                            auto slash = [&](const QString &p) { return QStringLiteral("%1#%2").arg(p).arg(ci); };
                            ref.path = slash(path.isEmpty() ? node.name : path);
                            result.certificates.append(ref);
                            ++ci;
                        }
                        result.fileTypes.insert(node.index, QStringLiteral("certificate"));
                        result.fileTypeCounts[QStringLiteral("certificate")] += 1;
                    }
                }
                continue;
            } else if (candidateKind == QStringLiteral("device-tree") || startsWithBytes(magic, "\xd0\x0d\xfe\xed", 4)) {
                fileType = QStringLiteral("device-tree");
                EmbeddedTextFinding finding;
                finding.nodeIndex = node.index;
                finding.path = path;
                finding.classification = QStringLiteral("device-tree");
                finding.size = node.size;
                finding.summary = trEmb("Device tree blob/file present (%1 bytes); static binary properties are parsed when the blob is a container node.").arg(node.size);
                result.kernelArtifacts.append(finding);
            } else if (candidateKind == QStringLiteral("web")) {
                fileType = QStringLiteral("web-asset");
                if (node.size > 0 && node.size <= 2 * 1024 * 1024 && textBudget > 0) {
                    const QByteArray webData = readNodePrefix(node, std::min<uint64_t>(node.size, 256 * 1024), err);
                    if (err.isEmpty() && !looksBinary(webData)) {
                        textBudget -= std::min<uint64_t>(textBudget, static_cast<uint64_t>(webData.size()));
                        parseTextEvidence(node, webData, QStringLiteral("web"), result, fsPaths);
                    } else if (err.isEmpty()) {
                        EmbeddedTextFinding f;
                        f.nodeIndex = node.index;
                        f.path = path;
                        f.classification = QStringLiteral("web");
                        f.size = node.size;
                        f.summary = trEmb("Binary web asset (%1 bytes); not decoded as text.").arg(node.size);
                        result.webAssets.append(f);
                    }
                } else {
                    EmbeddedTextFinding f;
                    f.nodeIndex = node.index;
                    f.path = path;
                    f.classification = QStringLiteral("web");
                    f.size = node.size;
                    f.summary = trEmb("Web asset (%1 bytes); text inspection skipped by bound.").arg(node.size);
                    result.webAssets.append(f);
                }
            } else if (candidateKind == QStringLiteral("init") || candidateKind == QStringLiteral("config") ||
                       candidateKind == QStringLiteral("script")) {
                const bool initLike = candidateKind == QStringLiteral("init");
                const bool scriptLike = candidateKind == QStringLiteral("script") || startsWithBytes(magic, "#!", 2);
                const QString cls = initLike ? QStringLiteral("init") : scriptLike ? QStringLiteral("script")
                                                                                   : QStringLiteral("config");
                fileType = initLike ? QStringLiteral("startup-script") : scriptLike ? QStringLiteral("script")
                                                                                    : QStringLiteral("configuration");
                if (node.size > 0 && node.size <= 2 * 1024 * 1024 && textBudget > 0) {
                    const QByteArray cfgData = readNodePrefix(node, std::min<uint64_t>(node.size, 256 * 1024), err);
                    if (err.isEmpty() && !looksBinary(cfgData)) {
                        textBudget -= std::min<uint64_t>(textBudget, static_cast<uint64_t>(cfgData.size()));
                        const QString base = lp.section(QLatin1Char('/'), -1);
                        if (base == QStringLiteral("os-release") || base == QStringLiteral("openwrt_release") ||
                            lp == QStringLiteral("etc/os-release") || lp == QStringLiteral("usr/lib/os-release"))
                            parseReleaseFile(cfgData, result, path, node.index);
                        if (lp.endsWith(QStringLiteral("/opkg/status")) || lp == QStringLiteral("var/lib/opkg/status") ||
                            lp == QStringLiteral("usr/lib/opkg/status"))
                            parseOpkgStatus(cfgData, path, result, node.index, 512);
                        else if (lp.endsWith(QStringLiteral("/dpkg/status")) || lp == QStringLiteral("var/lib/dpkg/status"))
                            parseDpkgStatus(cfgData, path, result, node.index, 512);
                        else if (lp.endsWith(QStringLiteral("/apk/db/installed")) || lp == QStringLiteral("lib/apk/db/installed"))
                            parseApkInstalled(cfgData, path, result, node.index, 512);
                        parseTextEvidence(node, cfgData, cls, result, fsPaths);
                        if (initLike && (lp.contains(QStringLiteral("inittab")) || lp.endsWith(QStringLiteral("/rcs")) ||
                                         lp.endsWith(QStringLiteral("/rc.local")) || lp.contains(QStringLiteral("/systemd/system/")))) {
                            const QString hint = trEmb("startup configuration present: %1").arg(path.left(120));
                            if (!result.initSystemHints.contains(hint))
                                result.initSystemHints.append(hint);
                        }
                    } else if (err.isEmpty()) {
                        EmbeddedTextFinding f;
                        f.nodeIndex = node.index;
                        f.path = path;
                        f.classification = cls;
                        f.size = node.size;
                        f.summary = trEmb("Classified as %1 but content is binary; no text references were extracted.").arg(cls);
                        if (initLike)
                            result.startupScripts.append(f);
                        else
                            result.configs.append(f);
                    } else {
                        result.warnings.append(trEmb("Could not inspect '%1': %2").arg(path, err));
                    }
                } else {
                    EmbeddedTextFinding f;
                    f.nodeIndex = node.index;
                    f.path = path;
                    f.classification = cls;
                    f.size = node.size;
                    f.summary = trEmb("%1 file present (%2 bytes); text scan deferred by bound or budget.").arg(cls, QString::number(node.size));
                    if (initLike)
                        result.startupScripts.append(f);
                    else
                        result.configs.append(f);
                }
            } else if (candidateKind == QStringLiteral("busybox")) {
                fileType = QStringLiteral("busybox");
            }
            if (fileType.isEmpty())
                fileType = candidateKind == QStringLiteral("other") ? QStringLiteral("other") : candidateKind;
            if (!fileType.isEmpty()) {
                result.fileTypes.insert(node.index, fileType);
                result.fileTypeCounts[fileType] += 1;
            }
        }
        // Derive init-system hints from observed file layout only.
        const bool hasInitDir = std::any_of(fsPaths.cbegin(), fsPaths.cend(), [](const QString &p) {
            return p == QStringLiteral("etc/init.d") || p.startsWith(QStringLiteral("etc/init.d/"));
        });
        if (hasInitDir && !result.initSystemHints.contains(QStringLiteral("init script directory present: /etc/init.d")))
            result.initSystemHints.append(QStringLiteral("init script directory present: /etc/init.d"));
        const bool hasSystemd = std::any_of(fsPaths.cbegin(), fsPaths.cend(), [](const QString &p) {
            return p.contains(QStringLiteral("systemd/system"));
        });
        if (hasSystemd && !result.initSystemHints.contains(QStringLiteral("systemd unit directory present")))
            result.initSystemHints.append(QStringLiteral("systemd unit directory present"));
        const bool hasProcd = fsPaths.contains(QStringLiteral("sbin/procd")) || fsPaths.contains(QStringLiteral("usr/sbin/procd"));
        if (hasProcd && !result.initSystemHints.contains(QStringLiteral("procd executable present: /sbin/procd")))
            result.initSystemHints.append(QStringLiteral("procd executable present: /sbin/procd"));
        const bool hasInit = fsPaths.contains(QStringLiteral("sbin/init")) || fsPaths.contains(QStringLiteral("init")) ||
                             fsPaths.contains(QStringLiteral("usr/sbin/init"));
        if (hasInit && !result.initSystemHints.contains(QStringLiteral("/sbin/init or /init present")))
            result.initSystemHints.append(QStringLiteral("/sbin/init or /init present"));
        result.initSystemHints.sort();
        result.initSystemHints.removeDuplicates();
        for (const EmbeddedServiceReference &ref : result.references) {
            if (!ref.targetPresentInImage)
                ++result.referenceOnlyCount;
        }
        result.truncated = image.truncated || result.references.size() >= 1024 || result.packages.size() >= 512;
        result.ok = true;
        result.summary = trEmb("Embedded Linux analysis: %1 file(s) present in filesystem(s), %2 executable(s), %3 shared library(ies), %4 kernel module(s), %5 package record(s), %6 certificate(s), %7 configuration/text finding(s), %8 reference(s) of which %9 are reference-only (not proven present). Kernel version: %10; BusyBox: %11; OS: %12%13%14.")
                             .arg(result.declaredFileCount)
                             .arg(result.executables.size())
                             .arg(result.sharedLibraries.size())
                             .arg(result.kernelModules.size())
                             .arg(result.packages.size())
                             .arg(result.certificates.size())
                             .arg(result.configs.size() + result.startupScripts.size() + result.webAssets.size())
                             .arg(result.references.size())
                             .arg(result.referenceOnlyCount)
                             .arg(result.kernelVersion.isEmpty() ? trEmb("not observed") : result.kernelVersion)
                             .arg(result.busyboxVersion.isEmpty() ? trEmb("not observed") : result.busyboxVersion)
                             .arg(result.osReleasePrettyName.isEmpty() ? trEmb("not observed") : result.osReleasePrettyName)
                             .arg(result.truncated ? trEmb("; bounded/truncated") : QString())
                             .arg(result.warnings.isEmpty() ? QString() : trEmb("; %1 warning(s)").arg(result.warnings.size()));
        if (progress)
            progress(1, 1);
        return result;
    } catch (const Cancelled &) {
        throw;
    } catch (const std::exception &e) {
        result.ok = false;
        result.error = trEmb("Embedded Linux analysis failed: %1").arg(QString::fromUtf8(e.what()));
        return result;
    }
}

QJsonObject embeddedAnalysisToJson(const EmbeddedAnalysisResult &result)
{
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.embedded-analysis.v1"));
    root.insert(QStringLiteral("ok"), result.ok);
    root.insert(QStringLiteral("error"), result.error);
    root.insert(QStringLiteral("summary"), result.summary);
    root.insert(QStringLiteral("truncated"), result.truncated);
    root.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(result.warnings));
    root.insert(QStringLiteral("declaredFileCount"), result.declaredFileCount);
    root.insert(QStringLiteral("referenceOnlyCount"), result.referenceOnlyCount);
    root.insert(QStringLiteral("osReleasePrettyName"), result.osReleasePrettyName);
    root.insert(QStringLiteral("osReleaseVersion"), result.osReleaseVersion);
    root.insert(QStringLiteral("kernelVersion"), result.kernelVersion);
    root.insert(QStringLiteral("busyboxVersion"), result.busyboxVersion);
    root.insert(QStringLiteral("initSystemHints"), QJsonArray::fromStringList(result.initSystemHints));
    auto exeToJson = [](const EmbeddedExecutable &e) {
        QJsonObject o;
        o.insert(QStringLiteral("nodeIndex"), e.nodeIndex);
        o.insert(QStringLiteral("path"), e.path);
        o.insert(QStringLiteral("format"), e.format);
        o.insert(QStringLiteral("arch"), e.arch);
        o.insert(QStringLiteral("endianness"), e.endianness);
        o.insert(QStringLiteral("bits"), e.bits);
        o.insert(QStringLiteral("sharedLibrary"), e.isSharedLibrary);
        o.insert(QStringLiteral("pie"), e.isPie);
        o.insert(QStringLiteral("dynamic"), e.isDynamic);
        o.insert(QStringLiteral("strippedForSymbols"), e.isStrippedForSymbols);
        o.insert(QStringLiteral("soname"), e.soname);
        o.insert(QStringLiteral("interpreter"), e.interpreter);
        o.insert(QStringLiteral("needed"), QJsonArray::fromStringList(e.needed));
        o.insert(QStringLiteral("rpath"), QJsonArray::fromStringList(e.rpath));
        o.insert(QStringLiteral("buildId"), e.buildId);
        o.insert(QStringLiteral("compilerComment"), e.compilerComment);
        o.insert(QStringLiteral("importedSymbols"), QJsonArray::fromStringList(e.importedSymbols));
        o.insert(QStringLiteral("exportedSymbols"), QJsonArray::fromStringList(e.exportedSymbols));
        o.insert(QStringLiteral("size"), static_cast<double>(e.size));
        o.insert(QStringLiteral("sha256"), e.sha256);
        o.insert(QStringLiteral("warnings"), QJsonArray::fromStringList(e.warnings));
        return o;
    };
    QJsonArray exes, libs, mods, certs, pkgs, configs, initScripts, web, kernels, refs;
    for (const EmbeddedExecutable &e : result.executables)
        exes.append(exeToJson(e));
    for (const EmbeddedExecutable &e : result.sharedLibraries)
        libs.append(exeToJson(e));
    for (const EmbeddedExecutable &e : result.kernelModules)
        mods.append(exeToJson(e));
    for (const EmbeddedCertificateRef &c : result.certificates) {
        QJsonObject o;
        o.insert(QStringLiteral("nodeIndex"), c.nodeIndex);
        o.insert(QStringLiteral("path"), c.path);
        o.insert(QStringLiteral("format"), c.format);
        o.insert(QStringLiteral("parsed"), c.parsed);
        o.insert(QStringLiteral("subject"), c.subject);
        o.insert(QStringLiteral("issuer"), c.issuer);
        o.insert(QStringLiteral("serialHex"), c.serialHex);
        o.insert(QStringLiteral("notBefore"), c.notBefore);
        o.insert(QStringLiteral("notAfter"), c.notAfter);
        o.insert(QStringLiteral("sha256"), c.sha256);
        o.insert(QStringLiteral("signatureVerified"), false);
        o.insert(QStringLiteral("provenance"), c.provenance);
        o.insert(QStringLiteral("error"), c.error);
        certs.append(o);
    }
    for (const EmbeddedPackageRecord &p : result.packages) {
        QJsonObject o;
        o.insert(QStringLiteral("nodeIndex"), p.nodeIndex);
        o.insert(QStringLiteral("sourcePath"), p.sourcePath);
        o.insert(QStringLiteral("manager"), p.manager);
        o.insert(QStringLiteral("name"), p.name);
        o.insert(QStringLiteral("version"), p.version);
        o.insert(QStringLiteral("architecture"), p.architecture);
        o.insert(QStringLiteral("status"), p.status);
        o.insert(QStringLiteral("depends"), p.depends);
        o.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(p.evidence));
        pkgs.append(o);
    }
    auto textToJson = [](const EmbeddedTextFinding &f) {
        QJsonObject o;
        o.insert(QStringLiteral("nodeIndex"), f.nodeIndex);
        o.insert(QStringLiteral("path"), f.path);
        o.insert(QStringLiteral("classification"), f.classification);
        o.insert(QStringLiteral("size"), static_cast<double>(f.size));
        o.insert(QStringLiteral("summary"), f.summary);
        o.insert(QStringLiteral("references"), QJsonArray::fromStringList(f.references));
        o.insert(QStringLiteral("evidenceLines"), QJsonArray::fromStringList(f.evidenceLines));
        return o;
    };
    for (const EmbeddedTextFinding &f : result.configs)
        configs.append(textToJson(f));
    for (const EmbeddedTextFinding &f : result.startupScripts)
        initScripts.append(textToJson(f));
    for (const EmbeddedTextFinding &f : result.webAssets)
        web.append(textToJson(f));
    for (const EmbeddedTextFinding &f : result.kernelArtifacts)
        kernels.append(textToJson(f));
    for (const EmbeddedServiceReference &r : result.references) {
        QJsonObject o;
        o.insert(QStringLiteral("sourceNodeIndex"), r.sourceNodeIndex);
        o.insert(QStringLiteral("sourcePath"), r.sourcePath);
        o.insert(QStringLiteral("reference"), r.reference);
        o.insert(QStringLiteral("kind"), r.kind);
        o.insert(QStringLiteral("evidence"), r.evidence);
        o.insert(QStringLiteral("confidence"), r.confidence);
        o.insert(QStringLiteral("interpretationLimit"), r.interpretationLimit);
        o.insert(QStringLiteral("targetPresentInImage"), r.targetPresentInImage);
        refs.append(o);
    }
    root.insert(QStringLiteral("executables"), exes);
    root.insert(QStringLiteral("sharedLibraries"), libs);
    root.insert(QStringLiteral("kernelModules"), mods);
    root.insert(QStringLiteral("certificates"), certs);
    root.insert(QStringLiteral("packages"), pkgs);
    root.insert(QStringLiteral("configurations"), configs);
    root.insert(QStringLiteral("startupScripts"), initScripts);
    root.insert(QStringLiteral("webAssets"), web);
    root.insert(QStringLiteral("kernelArtifacts"), kernels);
    root.insert(QStringLiteral("references"), refs);
    QJsonObject ft;
    for (auto it = result.fileTypeCounts.constBegin(); it != result.fileTypeCounts.constEnd(); ++it)
        ft.insert(it.key(), it.value());
    root.insert(QStringLiteral("fileTypeCounts"), ft);
    root.insert(QStringLiteral("limits"), trEmb("Observations are static structural/file metadata only. Actual filesystem presence is separated from text references. Linux binaries/scripts/init files are never executed, extracted filesystems are never mounted, and references do not prove an installed, active or reachable service."));
    return root;
}

} // namespace fs
