#include "intelligence/IntelligenceReport.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QTimeZone>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>

#include <algorithm>

namespace fs {
namespace {

QString trIntelRep(const char *text)
{
    return QCoreApplication::translate("FirmwareIntelligence", text);
}

QString reportTimestamp(const IntelligenceReportOptions &options)
{
    if (!options.timestamp.trimmed().isEmpty())
        return options.timestamp.trimmed().left(80);
    const QString epochEnv = qEnvironmentVariable("SOURCE_DATE_EPOCH");
    if (!epochEnv.isEmpty()) {
        bool ok = false;
        const qint64 epoch = epochEnv.toLongLong(&ok);
        if (ok && epoch > 0)
            return QDateTime::fromSecsSinceEpoch(epoch, QTimeZone::utc()).toString(Qt::ISODate);
    }
    return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
}

QString htmlText(const QString &text)
{
    return intelligenceHtmlEscape(text).replace(QLatin1Char('\n'), QStringLiteral("<br>"));
}

QString htmlList(const QStringList &items)
{
    if (items.isEmpty())
        return QString();
    QString out = QStringLiteral("<ul>");
    for (const QString &item : items)
        out += QStringLiteral("<li>") + htmlText(item) + QStringLiteral("</li>");
    out += QStringLiteral("</ul>");
    return out;
}

QString htmlDocument(const QString &title, const QString &body)
{
    const QString css = QStringLiteral(
        "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0f1318;color:#d8e0ea;margin:0;padding:24px;line-height:1.45}"
        "main{max-width:1180px;margin:0 auto}h1,h2,h3{color:#f2f6fb}h1{border-bottom:2px solid #3b82f6;padding-bottom:8px}"
        "h2{margin-top:28px;border-bottom:1px solid #2a3441;padding-bottom:4px}section{margin:18px 0}"
        "table{border-collapse:collapse;width:100%;margin:10px 0;font-size:12px}th,td{border:1px solid #2a3441;padding:5px 7px;text-align:left;vertical-align:top}"
        "th{background:#18202a;color:#9fb3c8}code,.mono{font-family:ui-monospace,monospace;font-size:11px;word-break:break-word}"
        ".banner{background:#2a1f12;border:1px solid #9a6a2f;padding:10px;margin:12px 0}.meta{color:#9fb3c8;font-size:12px}"
        ".sev-high{color:#ff8a8a;font-weight:600}.sev-medium{color:#ffc46b;font-weight:600}.sev-low{color:#9fd0ff}.sev-info{color:#9fb3c8}"
        "footer{margin-top:28px;border-top:1px solid #2a3441;padding-top:10px;color:#9fb3c8;font-size:12px}");
    return QStringLiteral("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>") + htmlText(title) + QStringLiteral("</title><style>") + css + QStringLiteral("</style></head><body><main>") + body + QStringLiteral("</main></body></html>");
}

QString analysisSummaryHtml(const FirmwareAnalysisResult &a, const IntelligenceReportOptions &options)
{
    const FirmwareAnalysisSnapshot &s = a.snapshot;
    QString h;
    h += QStringLiteral("<h1>FirmwareScope Firmware Intelligence Report</h1>");
    h += QStringLiteral("<div class=\"banner\"><strong>Static evidence only.</strong> No firmware, script or binary was executed, flashed or booted. The absence of findings does not establish that this firmware image is secure or compliant.</div>");
    h += QStringLiteral("<section><h2>Firmware identity</h2><table>");
    h += QStringLiteral("<tr><th>Name</th><td>") + htmlText(s.imageName) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Size</th><td>") + QString::number(s.imageSize) + QStringLiteral(" bytes</td></tr>");
    h += QStringLiteral("<tr><th>SHA-256</th><td class=\"mono\">") + htmlText(s.sha256) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Detected format</th><td>") + htmlText(s.formatLabel.isEmpty() ? s.formatKey : s.formatLabel) + QStringLiteral(" (") + htmlText(s.formatKey) + QStringLiteral(")</td></tr>");
    h += QStringLiteral("<tr><th>Detection confidence / evidence</th><td>") + htmlText(s.formatConfidence) + QStringLiteral(" — ") + htmlText(s.formatEvidence.left(400)) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Support status</th><td>") + htmlText(s.supportStatus) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Primary architecture</th><td>") + htmlText(s.primaryArchitecture.isEmpty() ? trIntelRep("not determined") : s.primaryArchitecture) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Structures</th><td>%1 nodes, %2 files, %3 filesystem(s), %4 executable(s), %5 nested image(s), %6 decompressed bytes</td></tr>").arg(s.nodeCount).arg(s.fileCount).arg(s.filesystemCount).arg(s.executableCount).arg(s.nestedImageCount).arg(s.decompressedBytes);
    if (s.entropyComputed)
        h += QStringLiteral("<tr><th>Entropy (window %1 B)</th><td>mean %2 / min %3 / max %4 bits/byte; %5 high-entropy windows%6</td></tr>")
                 .arg(s.entropyWindowSize)
                 .arg(s.entropyMean, 0, 'f', 4)
                 .arg(s.entropyMin, 0, 'f', 4)
                 .arg(s.entropyMax, 0, 'f', 4)
                 .arg(s.highEntropyWindows)
                 .arg(s.entropyTruncated ? QStringLiteral(" (truncated)") : QString());
    h += QStringLiteral("<tr><th>Analytical digest</th><td class=\"mono\">") + htmlText(s.analyticalDigest()) + QStringLiteral("</td></tr>");
    h += QStringLiteral("</table></section>");

    h += QStringLiteral("<section><h2>Execution metadata (volatile)</h2><table>");
    h += QStringLiteral("<tr><th>Original path</th><td>") + htmlText(a.sourcePath) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Analysis timestamp</th><td>") + htmlText(a.analysisTimestamp) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Report timestamp</th><td>") + htmlText(reportTimestamp(options)) + QStringLiteral("</td></tr>");
    h += QStringLiteral("<tr><th>Tool version</th><td>") + htmlText(options.toolVersion) + QStringLiteral(" (engine ") + htmlText(s.engineVersion) + QStringLiteral(")</td></tr>");
    h += QStringLiteral("<tr><th>Cache</th><td>") + (a.cacheHit ? QStringLiteral("content-addressed cache hit") : QStringLiteral("fresh analysis")) + QStringLiteral(" — key <span class=\"mono\">") + htmlText(a.cacheKey) + QStringLiteral("</span></td></tr>");
    h += QStringLiteral("</table></section>");

    const QJsonObject cfg = s.scanConfig.toJson();
    h += QStringLiteral("<section><h2>Scan configuration</h2><table>");
    h += QStringLiteral("<tr><th>Rule set</th><td>") + htmlText(s.rulesetVersion) + QStringLiteral(" — digest <span class=\"mono\">") + htmlText(s.rulesetDigest) + QStringLiteral("</span></td></tr>");
    h += QStringLiteral("<tr><th>Limits</th><td>max nodes %1; max depth %2; max files %3; max decompressed single/total %4/%5; ratio %6; timeout %7 ms</td></tr>")
             .arg(s.scanConfig.maxNodes)
             .arg(s.scanConfig.maxDepth)
             .arg(s.scanConfig.maxFiles)
             .arg(s.scanConfig.maxSingleDecompressedBytes)
             .arg(s.scanConfig.maxTotalDecompressedBytes)
             .arg(s.scanConfig.maxDecompressionRatio)
             .arg(s.scanConfig.timeoutMs);
    h += QStringLiteral("<tr><th>Datasets</th><td>component reference: %1; advisory dataset: %2; custom rule pack: %3</td></tr>")
             .arg(htmlText(s.componentReferenceDbVersion.isEmpty() ? QStringLiteral("builtin") : s.componentReferenceDbVersion),
                  htmlText(s.scanConfig.advisoryDbPath.trimmed().isEmpty() ? trIntelRep("not configured") : s.scanConfig.advisoryDbPath),
                  htmlText(s.scanConfig.rulePackPath.isEmpty() ? trIntelRep("none") : s.scanConfig.rulePackPath + (s.scanConfig.rulePackSha256.isEmpty() ? QString() : QStringLiteral(" (sha256 ") + s.scanConfig.rulePackSha256.left(16) + QStringLiteral("...)"))));
    h += QStringLiteral("</table><pre class=\"mono\">") + htmlText(QString::fromUtf8(QJsonDocument(cfg).toJson(QJsonDocument::Compact))) + QStringLiteral("</pre></section>");

    const QJsonObject fs = s.findingSummary;
    const QJsonObject bySev = fs.value(QStringLiteral("bySeverity")).toObject();
    const QJsonObject byConf = fs.value(QStringLiteral("byConfidence")).toObject();
    h += QStringLiteral("<section><h2>Findings summary</h2><table>");
    h += QStringLiteral("<tr><th>Total</th><td>%1</td></tr>").arg(s.findings.size());
    h += QStringLiteral("<tr><th>Severity</th><td>high %1 / medium %2 / low %3 / info %4</td></tr>")
             .arg(bySev.value(QStringLiteral("high")).toInt())
             .arg(bySev.value(QStringLiteral("medium")).toInt())
             .arg(bySev.value(QStringLiteral("low")).toInt())
             .arg(bySev.value(QStringLiteral("info")).toInt());
    h += QStringLiteral("<tr><th>Confidence</th><td>confirmed %1 / probable %2 / heuristic %3</td></tr>")
             .arg(byConf.value(QStringLiteral("confirmed")).toInt())
             .arg(byConf.value(QStringLiteral("probable")).toInt())
             .arg(byConf.value(QStringLiteral("heuristic")).toInt());
    h += QStringLiteral("<tr><th>No-findings notice</th><td>Absence of findings is not proof of security; findings are limited to configured static rules and available evidence.</td></tr>");
    h += QStringLiteral("</table>");

    h += QStringLiteral("<h3>Findings</h3>");
    if (s.findings.isEmpty()) {
        h += QStringLiteral("<p>No findings were produced by the configured static rules. This does not establish that the firmware image is secure, vulnerability-free or compliant.</p>");
    } else {
        h += QStringLiteral("<table><tr><th>ID</th><th>Rule</th><th>Severity</th><th>Confidence</th><th>Category</th><th>Title / affected path</th><th>Explanation / remediation / limitations</th><th>Evidence</th></tr>");
        const int limit = static_cast<int>(std::min<qsizetype>(s.findings.size(), std::max(1, options.maxHtmlRows)));
        for (int i = 0; i < limit; ++i) {
            const FirmwareFinding &f = s.findings.at(i);
            h += QStringLiteral("<tr><td class=\"mono\">") + htmlText(f.id) + QStringLiteral("</td><td>") + htmlText(f.ruleId) +
                 QStringLiteral("</td><td class=\"sev-") + htmlText(f.severity) + QStringLiteral("\">") + htmlText(f.severity) +
                 QStringLiteral("</td><td>") + htmlText(f.confidence) + QStringLiteral("</td><td>") + htmlText(f.category) +
                 QStringLiteral("</td><td><strong>") + htmlText(f.title) + QStringLiteral("</strong><br><span class=\"mono\">") + htmlText(f.affectedPath) +
                 QStringLiteral("</span></td><td>") + htmlText(f.explanation) + QStringLiteral("<br><em>Remediation:</em> ") + htmlText(f.remediation) +
                 QStringLiteral("<br><em>Limitations:</em> ") + htmlText(f.limitations.join(QStringLiteral("; "))) +
                 QStringLiteral("</td><td>");
            for (const FirmwareEvidenceRef &e : f.evidence) {
                h += QStringLiteral("<div class=\"mono\">") + htmlText(e.kind + QStringLiteral(": ") + e.path + QStringLiteral(" @0x") + QString::number(e.offset, 16) + QStringLiteral(" [") + htmlText(e.confidence) + QStringLiteral("] ") + e.detail.left(240)) + QStringLiteral("<br></div>");
            }
            h += QStringLiteral("</td></tr>");
        }
        h += QStringLiteral("</table>");
        if (s.findings.size() > limit)
            h += QStringLiteral("<p>%1 further finding(s) omitted from HTML view; use JSON output for complete evidence.</p>").arg(s.findings.size() - limit);
    }
    h += QStringLiteral("</section>");

    h += QStringLiteral("<section><h2>Components (not a vulnerability determination)</h2>");
    if (s.components.isEmpty()) {
        h += QStringLiteral("<p>No component identification evidence matched the configured reference metadata. Unknown components are not invented.</p>");
    } else {
        h += QStringLiteral("<p>%1</p><table><tr><th>Component</th><th>Version</th><th>Identification</th><th>Confidence</th><th>Type</th><th>Source/evidence</th></tr>").arg(htmlText(s.componentSummary));
        const int limit = static_cast<int>(std::min<qsizetype>(s.components.size(), std::max(1, options.maxHtmlRows)));
        for (int i = 0; i < limit; ++i) {
            const FirmwareComponentRecord &c = s.components.at(i);
            h += QStringLiteral("<tr><td>%1 <span class=\"mono\">%2</span></td><td>%3</td><td>%4</td><td>%5</td><td>%6</td><td>%7</td></tr>")
                     .arg(htmlText(c.name), htmlText(c.id), htmlText(c.version.isEmpty() ? trIntelRep("unknown") : c.version),
                          htmlText(c.identificationState), htmlText(c.confidence), htmlText(c.componentType),
                          htmlText(c.evidence.join(QStringLiteral(" | ")).left(360)));
        }
        h += QStringLiteral("</table>");
    }
    if (!s.advisories.isEmpty()) {
        h += QStringLiteral("<h3>Offline advisory dataset matches (potential, applicability unverified)</h3><table><tr><th>Advisory</th><th>Component</th><th>Version</th><th>State</th><th>Source / limitation</th></tr>");
        for (const FirmwareAdvisoryRecord &a : s.advisories) {
            h += QStringLiteral("<tr><td>%1</td><td>%2</td><td>%3</td><td>%4</td><td>%5 — %6</td></tr>")
                     .arg(htmlText(a.advisoryId), htmlText(a.componentId), htmlText(a.matchedVersion), htmlText(a.matchState),
                          htmlText(a.source), htmlText(a.applicabilityNote));
        }
        h += QStringLiteral("</table>");
    }
    h += QStringLiteral("</section>");

    h += QStringLiteral("<section><h2>Binary intelligence</h2>");
    if (s.binaries.isEmpty()) {
        h += QStringLiteral("<p>No executable images were inspected in this image.</p>");
    } else {
        h += QStringLiteral("<table><tr><th>Path</th><th>Format / arch</th><th>Entry / ID</th><th>Dependencies / symbols</th><th>Hardening indicators</th></tr>");
        const int limit = static_cast<int>(std::min<qsizetype>(s.binaries.size(), std::max(1, options.maxHtmlRows)));
        for (int i = 0; i < limit; ++i) {
            const FirmwareBinaryRecord &b = s.binaries.at(i);
            h += QStringLiteral("<tr><td class=\"mono\">%1</td><td>%2 / %3 (%4-bit %5; magic %6)</td><td>0x%7; build-id %8; compiler %9</td><td>%10; strings: %11</td><td>")
                     .arg(htmlText(b.path), htmlText(b.format), htmlText(b.architecture))
                     .arg(b.bits)
                     .arg(htmlText(b.endianness))
                     .arg(b.entryPoint, 0, 16)
                     .arg(htmlText(b.buildId.left(64)), htmlText(b.compilerComment.left(120)))
                     .arg(htmlText(b.neededLibraries.join(QStringLiteral(", ")).left(240)));
            if (b.fileEntropyComputed)
                h += QStringLiteral("<div>Sampled entropy: %1 bits/byte (%2 sampled bytes; statistical observation only)</div>").arg(b.fileEntropy, 0, 'f', 4).arg(b.fileEntropySampledBytes);
            for (const FirmwareHardeningIndicator &hd : b.hardening) {
                h += QStringLiteral("<div><span class=\"mono\">%1</span>: %2 (%3) — %4</div>")
                         .arg(htmlText(hd.id), htmlText(hd.status), htmlText(hd.confidence), htmlText(hd.detail.left(180)));
            }
            h += QStringLiteral("</td></tr>");
        }
        h += QStringLiteral("</table>");
    }
    h += QStringLiteral("</section>");

    h += QStringLiteral("<section><h2>Filesystem / artifact inventory</h2><table><tr><th>Path</th><th>Class / category</th><th>Mode</th><th>Size</th><th>SHA-256</th></tr>");
    const int invLimit = static_cast<int>(std::min<qsizetype>(s.inventory.size(), std::max(1, options.maxHtmlRows)));
    for (int i = 0; i < invLimit; ++i) {
        const FirmwareInventoryEntry &e = s.inventory.at(i);
        h += QStringLiteral("<tr><td class=\"mono\">%1</td><td>%2 / %3</td><td>%4</td><td>%5</td><td class=\"mono\">%6</td></tr>")
                 .arg(htmlText(e.path), htmlText(e.className), htmlText(e.category), htmlText(modeOctal(e.mode)))
                 .arg(e.size)
                 .arg(htmlText(e.sha256));
    }
    h += QStringLiteral("</table>");
    if (s.inventory.size() > invLimit)
        h += QStringLiteral("<p>%1 additional inventory entries omitted from HTML view.</p>").arg(s.inventory.size() - invLimit);
    h += QStringLiteral("</section>");

    if (!s.certificates.isEmpty()) {
        h += QStringLiteral("<section><h2>Embedded certificate metadata (not trust-verified)</h2><table><tr><th>Path</th><th>Subject</th><th>Issuer</th><th>Signature algorithm</th><th>Validity</th><th>SHA-256</th></tr>");
        for (const FirmwareCertificateRecord &c : s.certificates) {
            h += QStringLiteral("<tr><td class=\"mono\">%1</td><td>%2</td><td>%3</td><td>%4</td><td>%5 .. %6</td><td class=\"mono\">%7</td></tr>")
                     .arg(htmlText(c.path), htmlText(c.subject), htmlText(c.issuer), htmlText(c.signatureAlgorithm),
                          htmlText(c.notBefore), htmlText(c.notAfter), htmlText(c.sha256));
        }
        h += QStringLiteral("</table></section>");
    }

    if (!s.warnings.isEmpty() || !s.errors.isEmpty()) {
        h += QStringLiteral("<section><h2>Warnings and execution errors</h2>");
        if (!s.errors.isEmpty())
            h += QStringLiteral("<h3>Errors</h3>") + htmlList(s.errors);
        if (!s.warnings.isEmpty())
            h += QStringLiteral("<h3>Warnings</h3>") + htmlList(s.warnings);
        h += QStringLiteral("</section>");
    }

    h += QStringLiteral("<section><h2>Limitations</h2>") + htmlList(s.limitations);
    h += QStringLiteral("<p class=\"meta\">Repeated analyses of identical bytes with the same tool version, configuration, rules and datasets produce an equivalent deterministic analytical block (digest <span class=\"mono\">") + htmlText(s.analyticalDigest()) + QStringLiteral("</span>); timestamps and original paths are volatile execution metadata recorded separately.</p></section>");
    h += QStringLiteral("<footer>Generated offline by FirmwareScope ") + htmlText(options.toolVersion) + QStringLiteral(". Static analysis evidence only; verify findings independently before operational decisions.</footer>");
    return h;
}

} // namespace

QByteArray renderFirmwareAnalysisReportJson(const FirmwareAnalysisResult &analysis, const IntelligenceReportOptions &options,
                                            QString *error)
{
    if (error)
        error->clear();
    QJsonObject analytical = analysis.snapshot.toAnalyticalJson();
    analytical.insert(QStringLiteral("reportType"), QStringLiteral("firmware_analysis"));
    const QString digest = intelligenceJsonDigest(analytical);
    QJsonObject execution;
    execution.insert(QStringLiteral("reportTimestamp"), reportTimestamp(options));
    execution.insert(QStringLiteral("analysisTimestamp"), analysis.analysisTimestamp);
    execution.insert(QStringLiteral("toolVersion"), options.toolVersion);
    execution.insert(QStringLiteral("sourcePath"), analysis.sourcePath);
    execution.insert(QStringLiteral("cacheHit"), analysis.cacheHit);
    execution.insert(QStringLiteral("cacheKey"), analysis.cacheKey);
    execution.insert(QStringLiteral("volatileNotice"),
                     trIntelRep("This execution block is volatile metadata; deterministic analytical content is under 'analytical' and protected by analyticalDigest."));
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QString::fromLatin1(kIntelligenceReportSchema));
    root.insert(QStringLiteral("reportVersion"), QString::fromLatin1(kIntelligenceReportVersion));
    root.insert(QStringLiteral("analytical"), analytical);
    root.insert(QStringLiteral("analyticalDigest"), digest);
    root.insert(QStringLiteral("execution"), execution);
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

QByteArray renderFirmwareAnalysisReportHtml(const FirmwareAnalysisResult &analysis, const IntelligenceReportOptions &options,
                                            QString *error)
{
    if (error)
        error->clear();
    const QString title = QStringLiteral("FirmwareScope Intelligence — %1").arg(analysis.snapshot.imageName.left(120));
    return htmlDocument(title, analysisSummaryHtml(analysis, options)).toUtf8();
}

QByteArray renderFirmwareComparisonReportJson(const FirmwareAnalysisResult &baseline, const FirmwareAnalysisResult &target,
                                              const FirmwareComparisonResult &comparison, const IntelligenceReportOptions &options,
                                              QString *error)
{
    if (error)
        error->clear();
    QJsonObject analytical;
    analytical.insert(QStringLiteral("reportType"), QStringLiteral("firmware_comparison"));
    analytical.insert(QStringLiteral("comparison"), comparison.toAnalyticalJson());
    analytical.insert(QStringLiteral("baselineAnalyticalDigest"), baseline.snapshot.analyticalDigest());
    analytical.insert(QStringLiteral("targetAnalyticalDigest"), target.snapshot.analyticalDigest());
    const QString digest = intelligenceJsonDigest(analytical);
    QJsonObject execution;
    execution.insert(QStringLiteral("reportTimestamp"), reportTimestamp(options));
    execution.insert(QStringLiteral("toolVersion"), options.toolVersion);
    execution.insert(QStringLiteral("baselinePath"), baseline.sourcePath);
    execution.insert(QStringLiteral("targetPath"), target.sourcePath);
    execution.insert(QStringLiteral("baselineAnalysisTimestamp"), baseline.analysisTimestamp);
    execution.insert(QStringLiteral("targetAnalysisTimestamp"), target.analysisTimestamp);
    execution.insert(QStringLiteral("baselineCacheHit"), baseline.cacheHit);
    execution.insert(QStringLiteral("targetCacheHit"), target.cacheHit);
    execution.insert(QStringLiteral("volatileNotice"),
                     trIntelRep("Execution metadata is volatile; deterministic comparison content is under 'analytical' and protected by analyticalDigest."));
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QString::fromLatin1(kIntelligenceReportSchema));
    root.insert(QStringLiteral("reportVersion"), QString::fromLatin1(kIntelligenceReportVersion));
    root.insert(QStringLiteral("analytical"), analytical);
    root.insert(QStringLiteral("analyticalDigest"), digest);
    root.insert(QStringLiteral("execution"), execution);
    return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

QByteArray renderFirmwareComparisonReportHtml(const FirmwareAnalysisResult &baseline, const FirmwareAnalysisResult &target,
                                              const FirmwareComparisonResult &comparison, const IntelligenceReportOptions &options,
                                              QString *error)
{
    if (error)
        error->clear();
    const FirmwareComparisonSummary &sum = comparison.summary;
    QString h;
    h += QStringLiteral("<h1>FirmwareScope Differential Firmware Intelligence Report</h1>");
    h += QStringLiteral("<div class=\"banner\"><strong>Comparison is static evidence.</strong> Newly introduced findings are newly observed static findings, not proof of exploitability or security regression; modified binaries/files are not automatically security regressions.</div>");
    h += QStringLiteral("<section><h2>Firmware identities</h2><table>");
    h += QStringLiteral("<tr><th>Baseline</th><td>%1 — %2 bytes — <span class=\"mono\">%3</span></td></tr>")
             .arg(htmlText(comparison.baselineName), QString::number(comparison.baselineSize), htmlText(comparison.baselineSha256));
    h += QStringLiteral("<tr><th>Target</th><td>%1 — %2 bytes — <span class=\"mono\">%3</span></td></tr>")
             .arg(htmlText(comparison.targetName), QString::number(comparison.targetSize), htmlText(comparison.targetSha256));
    h += QStringLiteral("<tr><th>Analytical digest</th><td class=\"mono\">%1</td></tr>").arg(htmlText(comparison.analyticalDigest()));
    h += QStringLiteral("<tr><th>Report timestamp (volatile)</th><td>%1</td></tr>").arg(htmlText(reportTimestamp(options)));
    h += QStringLiteral("<tr><th>Tool version</th><td>%1</td></tr>").arg(htmlText(options.toolVersion));
    h += QStringLiteral("</table></section>");

    h += QStringLiteral("<section><h2>Summary of changes</h2><table>");
    h += QStringLiteral("<tr><th>Files</th><td>added %1; removed %2; modified %3; metadata-only %4; unchanged %5; mode changes %6; executable-bit changes %7</td></tr>")
             .arg(sum.filesAdded)
             .arg(sum.filesRemoved)
             .arg(sum.filesModified)
             .arg(sum.filesMetadataOnly)
             .arg(sum.filesUnchanged)
             .arg(sum.modeChanges)
             .arg(sum.executableBitChanges);
    h += QStringLiteral("<tr><th>Binaries</th><td>added %1; removed %2; modified %3</td></tr>").arg(sum.binaryAdded).arg(sum.binaryRemoved).arg(sum.binaryModified);
    h += QStringLiteral("<tr><th>Components</th><td>added %1; removed %2; version changed %3; identification/state changed %4</td></tr>")
             .arg(sum.componentAdded)
             .arg(sum.componentRemoved)
             .arg(sum.componentVersionChanged)
             .arg(sum.componentStateChanged);
    h += QStringLiteral("<tr><th>Configuration metadata</th><td>added %1; removed %2; modified %3</td></tr>").arg(sum.configAdded).arg(sum.configRemoved).arg(sum.configModified);
    h += QStringLiteral("<tr><th>Certificates / startup</th><td>certificates +%1 -%2 ~%3; startup +%4 -%5 ~%6</td></tr>")
             .arg(sum.certificateAdded)
             .arg(sum.certificateRemoved)
             .arg(sum.certificateChanged)
             .arg(sum.startupAdded)
             .arg(sum.startupRemoved)
             .arg(sum.startupModified);
    h += QStringLiteral("<tr><th>Security findings</th><td>introduced %1; carried over %2; resolved %3</td></tr>")
             .arg(sum.findingsIntroduced)
             .arg(sum.findingsCarriedOver)
             .arg(sum.findingsResolved);
    h += QStringLiteral("</table></section>");

    h += QStringLiteral("<section><h2>Security findings (introduced / carried over / resolved)</h2>");
    if (comparison.findings.isEmpty())
        h += QStringLiteral("<p>No finding differences were observed between the two analysis snapshots. This does not establish that either firmware image is secure.</p>");
    else {
        h += QStringLiteral("<table><tr><th>Change</th><th>Severity</th><th>Confidence</th><th>Finding ID</th><th>Rule / category</th><th>Title / path</th><th>Explanation / evidence</th></tr>");
        const int limit = static_cast<int>(std::min<qsizetype>(comparison.findings.size(), std::max(1, options.maxHtmlRows)));
        for (int i = 0; i < limit; ++i) {
            const FirmwareFindingDiffEntry &f = comparison.findings.at(i);
            h += QStringLiteral("<tr><td>%1</td><td class=\"sev-%2\">%2</td><td>%3</td><td class=\"mono\">%4</td><td>%5 / %6</td><td><strong>%7</strong><br><span class=\"mono\">%8</span></td><td>%9<br><span class=\"mono\">%10</span></td></tr>")
                     .arg(htmlText(f.change), htmlText(f.severity), htmlText(f.confidence), htmlText(f.findingId),
                          htmlText(f.ruleId), htmlText(f.category), htmlText(f.title), htmlText(f.path),
                          htmlText(f.explanation), htmlText(f.evidence.join(" | ")).left(600));
        }
        h += QStringLiteral("</table>");
        if (comparison.findings.size() > limit)
            h += QStringLiteral("<p>%1 additional finding differences omitted from HTML view.</p>").arg(comparison.findings.size() - limit);
    }
    h += QStringLiteral("</section>");

    h += QStringLiteral("<section><h2>Filesystem changes</h2><table><tr><th>Change</th><th>Path</th><th>Category</th><th>Old SHA-256 / mode</th><th>New SHA-256 / mode</th><th>Summary</th></tr>");
    const int fileLimit = static_cast<int>(std::min<qsizetype>(comparison.files.size(), std::max(1, options.maxHtmlRows)));
    for (int i = 0; i < fileLimit; ++i) {
        const FirmwareFileDiffEntry &f = comparison.files.at(i);
        h += QStringLiteral("<tr><td>%1</td><td class=\"mono\">%2</td><td>%3</td><td class=\"mono\">%4 %5</td><td class=\"mono\">%6 %7</td><td>%8%9</td></tr>")
                 .arg(htmlText(f.change), htmlText(f.path), htmlText(f.category), htmlText(f.oldSha256), htmlText(f.oldMode),
                      htmlText(f.newSha256), htmlText(f.newMode), htmlText(f.summary),
                      htmlText(f.limitation.isEmpty() ? QString() : QStringLiteral(" — ") + f.limitation));
    }
    h += QStringLiteral("</table>");
    if (comparison.files.size() > fileLimit)
        h += QStringLiteral("<p>%1 additional file changes omitted from HTML view.</p>").arg(comparison.files.size() - fileLimit);
    h += QStringLiteral("</section>");

    h += QStringLiteral("<section><h2>Binary metadata / hardening changes</h2>");
    if (comparison.binaries.isEmpty())
        h += QStringLiteral("<p>No inspected executable differences were observed (hash-unchanged binaries without record changes are omitted).</p>");
    else {
        h += QStringLiteral("<table><tr><th>Change</th><th>Path</th><th>Format / arch</th><th>Metadata changes</th><th>Hardening changes</th></tr>");
        for (const FirmwareBinaryDiffEntry &b : comparison.binaries) {
            h += QStringLiteral("<tr><td>%1</td><td class=\"mono\">%2</td><td>%3 %4 -> %5 %6</td><td>%7</td><td>%8</td></tr>")
                     .arg(htmlText(b.change), htmlText(b.path), htmlText(b.oldFormat), htmlText(b.oldArchitecture),
                          htmlText(b.newFormat), htmlText(b.newArchitecture), htmlText(b.metadataChanges.join(QStringLiteral("; "))),
                          htmlText(b.hardeningChanges.join(QStringLiteral("; "))));
        }
        h += QStringLiteral("</table>");
    }
    h += QStringLiteral("</section>");

    h += QStringLiteral("<section><h2>Component, configuration, certificate and startup changes</h2>");
    if (!comparison.components.isEmpty()) {
        h += QStringLiteral("<table><tr><th>Component change</th><th>ID / name</th><th>Old -> new version</th><th>Details</th></tr>");
        for (const FirmwareComponentDiffEntry &c : comparison.components) {
            h += QStringLiteral("<tr><td>%1</td><td>%2 / %3</td><td>%4 -> %5</td><td>%6</td></tr>")
                     .arg(htmlText(c.change), htmlText(c.componentId), htmlText(c.name), htmlText(c.oldVersion), htmlText(c.newVersion),
                          htmlText(c.details.join(QStringLiteral("; "))));
        }
        h += QStringLiteral("</table>");
    }
    if (!comparison.configs.isEmpty()) {
        h += QStringLiteral("<table><tr><th>Config change</th><th>Path</th><th>Old -> new SHA-256</th><th>Summary</th></tr>");
        for (const FirmwareConfigDiffEntry &c : comparison.configs) {
            h += QStringLiteral("<tr><td>%1</td><td class=\"mono\">%2</td><td class=\"mono\">%3 -> %4</td><td>%5</td></tr>")
                     .arg(htmlText(c.change), htmlText(c.path), htmlText(c.oldSha256), htmlText(c.newSha256), htmlText(c.summary));
        }
        h += QStringLiteral("</table>");
    }
    if (!comparison.certificates.isEmpty()) {
        h += QStringLiteral("<table><tr><th>Certificate change</th><th>Path</th><th>Old subject/expiry</th><th>New subject/expiry</th><th>Details</th></tr>");
        for (const FirmwareCertificateDiffEntry &c : comparison.certificates) {
            h += QStringLiteral("<tr><td>%1</td><td class=\"mono\">%2</td><td>%3 (%4)</td><td>%5 (%6)</td><td>%7</td></tr>")
                     .arg(htmlText(c.change), htmlText(c.path), htmlText(c.oldSubject), htmlText(c.oldNotAfter),
                          htmlText(c.newSubject), htmlText(c.newNotAfter), htmlText(c.details.join(QStringLiteral("; "))));
        }
        h += QStringLiteral("</table>");
    }
    if (!comparison.startupServices.isEmpty()) {
        h += QStringLiteral("<table><tr><th>Startup change</th><th>Path</th><th>Old -> new SHA-256</th><th>Details</th></tr>");
        for (const FirmwareStartupDiffEntry &s : comparison.startupServices) {
            h += QStringLiteral("<tr><td>%1</td><td class=\"mono\">%2</td><td class=\"mono\">%3 -> %4</td><td>%5</td></tr>")
                     .arg(htmlText(s.change), htmlText(s.path), htmlText(s.oldSha256), htmlText(s.newSha256), htmlText(s.details.join(QStringLiteral("; "))));
        }
        h += QStringLiteral("</table>");
    }
    if (comparison.components.isEmpty() && comparison.configs.isEmpty() && comparison.certificates.isEmpty() && comparison.startupServices.isEmpty())
        h += QStringLiteral("<p>No component, configuration, certificate or startup-service metadata changes were observed.</p>");
    h += QStringLiteral("</section>");

    if (!comparison.warnings.isEmpty() || !comparison.limitations.isEmpty())
        h += QStringLiteral("<section><h2>Warnings and limitations</h2>") + htmlList(comparison.warnings) + htmlList(comparison.limitations) + QStringLiteral("</section>");
    h += QStringLiteral("<footer>Generated offline by FirmwareScope ") + htmlText(options.toolVersion) + QStringLiteral(". Compare evidence independently before operational decisions.</footer>");
    return htmlDocument(QStringLiteral("FirmwareScope Comparison — %1 → %2").arg(comparison.baselineName.left(80), comparison.targetName.left(80)), h).toUtf8();
}

ComponentInventoryResult componentInventoryFromSnapshot(const FirmwareAnalysisSnapshot &snapshot)
{
    ComponentInventoryResult inv;
    inv.ok = true;
    inv.summary = snapshot.componentSummary;
    inv.referenceDbVersion = snapshot.componentReferenceDbVersion;
    inv.userReferenceDbPath = snapshot.scanConfig.componentReferenceDbPath;
    inv.advisoryDbPath = snapshot.scanConfig.advisoryDbPath;
    for (const FirmwareComponentRecord &r : snapshot.components) {
        ComponentFinding c;
        c.id = r.id;
        c.name = r.name;
        c.vendor = r.vendor;
        c.componentType = r.componentType;
        c.version = r.version;
        c.versionConfidence = r.versionConfidence;
        c.identificationState = r.identificationState;
        c.confidence = r.confidence;
        c.source = r.source;
        c.provenanceSummary = r.provenanceSummary;
        c.evidence = r.evidence;
        c.sourcePaths = r.sourcePaths;
        c.evidenceIds = r.evidenceIds;
        c.advisoryIds = r.advisoryIds;
        c.conflicts = r.conflicts;
        c.observedLicenseNotices = r.observedLicenseNotices;
        c.conflictDetected = r.conflictDetected;
        if (r.identificationState == QStringLiteral("confirmed_present"))
            ++inv.confirmedCount;
        else if (r.identificationState == QStringLiteral("probable_identification"))
            ++inv.probableCount;
        else if (r.identificationState == QStringLiteral("referenced_only"))
            ++inv.referencedCount;
        else
            ++inv.unknownCount;
        if (r.version.isEmpty())
            ++inv.unknownVersionCount;
        inv.components.append(std::move(c));
    }
    for (const FirmwareAdvisoryRecord &r : snapshot.advisories) {
        AdvisoryMatch a;
        a.advisoryId = r.advisoryId;
        a.componentId = r.componentId;
        a.componentName = r.componentName;
        a.matchedVersion = r.matchedVersion;
        a.matchState = r.matchState;
        a.summary = r.summary;
        a.source = r.source;
        a.applicabilityNote = r.applicabilityNote;
        if (r.matchState == QStringLiteral("confirmed_version_match"))
            ++inv.advisoryConfirmedVersionCount;
        else
            ++inv.advisoryPotentialCount;
        inv.advisories.append(std::move(a));
    }
    inv.loadedAdvisoryEntries = static_cast<int>(std::min<qsizetype>(snapshot.advisories.size(), 100000));
    return inv;
}

QByteArray buildFirmwareSbom(const FirmwareAnalysisSnapshot &snapshot, const QString &format, const SbomOptions &options,
                             QString *error)
{
    auto fail = [&](const QString &message) {
        if (error)
            *error = message;
        return QByteArray();
    };
    const QString fmt = format.trimmed().toLower();
    if (fmt != QStringLiteral("spdx") && fmt != QStringLiteral("cyclonedx"))
        return fail(trIntelRep("Unsupported SBOM format '%1'. Supported values: spdx, cyclonedx.").arg(format.left(40)));
    ComponentInventoryResult inv = componentInventoryFromSnapshot(snapshot);
    const QByteArray bytes = fmt == QStringLiteral("spdx")
                                 ? exportSpdxSbom(inv, snapshot.imageName, snapshot.sha256, options)
                                 : exportCycloneDxSbom(inv, snapshot.imageName, snapshot.sha256, options);
    QString verr;
    const bool valid = fmt == QStringLiteral("spdx") ? validateSpdxSbom(bytes, &verr) : validateCycloneDxSbom(bytes, &verr);
    if (!valid)
        return fail(trIntelRep("Generated SBOM failed structural validation: %1").arg(verr.left(200)));
    if (error)
        error->clear();
    return bytes;
}

} // namespace fs
