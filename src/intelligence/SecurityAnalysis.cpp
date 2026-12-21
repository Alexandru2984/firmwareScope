#include "intelligence/SecurityAnalysis.h"

#include "core/Hash.h"
#include "research/AdvisoryResearch.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <cmath>

namespace fs {
namespace {

QString trIntel(const char *text)
{
    return QCoreApplication::translate("FirmwareIntelligence", text);
}

struct DocText {
    int nodeIndex = -1;
    QString path;
    QString sha256;
    QString provenance;
    QByteArray bytes;
    bool config = false;
    bool startup = false;
    bool script = false;
    bool web = false;
};

QString severityExplanation(const QString &severity)
{
    if (severity == QStringLiteral("high"))
        return trIntel("High: a directly observable risky condition or sensitive material is present in static evidence; this is not proof of exploitability or compromise.");
    if (severity == QStringLiteral("medium"))
        return trIntel("Medium: a notable weakness or insecure default is indicated by static evidence; runtime exposure and impact require separate verification.");
    if (severity == QStringLiteral("low"))
        return trIntel("Low: a defensive gap or legacy practice is indicated; impact depends on deployment and other controls.");
    return trIntel("Info: observational context without an assessed security impact.");
}

QString confidenceExplanation(const QString &confidence)
{
    if (confidence == QStringLiteral("confirmed"))
        return trIntel("Confirmed: the observation is directly present in parsed structural metadata or exact static text; this does not establish runtime behavior or vulnerability.");
    if (confidence == QStringLiteral("probable"))
        return trIntel("Probable: static evidence supports the observation, but context, usage or completeness is not fully established.");
    return trIntel("Heuristic: pattern or metadata suggests a risk; manual verification is required and false positives are possible.");
}

QStringList ruleLimitations(const QStringList &extra)
{
    QStringList out = extra;
    out.append(trIntel("Static analysis of stored image bytes only; no extracted code, scripts or binaries were executed or booted."));
    return out;
}

QString redactUrlQueries(const QString &line)
{
    static const QRegularExpression re(QStringLiteral("\\?[^\\s\"'<>]{1,240}"));
    QString out = line;
    out.replace(re, QStringLiteral("?[redacted]"));
    return out;
}

QStringList jsonStringList(const QJsonValue &v)
{
    QStringList out;
    for (const QJsonValue &item : v.toArray()) {
        if (out.size() >= 128)
            break;
        if (item.isString() && !item.toString().trimmed().isEmpty())
            out.append(item.toString().trimmed().left(1024));
    }
    return out;
}

QString maskValueHash(const QString &value)
{
    return QString::fromLatin1(QCryptographicHash::hash(value.toUtf8(), QCryptographicHash::Sha256).toHex().left(16));
}

bool lineIsComment(const QString &line)
{
    const QString t = line.trimmed();
    return t.startsWith(QLatin1Char('#')) || t.startsWith(QLatin1Char(';')) || t.startsWith(QStringLiteral("//"));
}

QString lowerPath(const QString &path)
{
    return path.toLower();
}

bool isSshConfigPath(const QString &path)
{
    const QString p = lowerPath(path);
    return p.endsWith(QStringLiteral("/sshd_config")) || p == QStringLiteral("/sshd_config") || p.endsWith(QStringLiteral("/ssh/sshd_config"));
}

bool isInetdPath(const QString &path)
{
    const QString p = lowerPath(path);
    return p.endsWith(QStringLiteral("/inetd.conf")) || p.endsWith(QStringLiteral("/xinetd.conf")) || p.contains(QStringLiteral("/xinetd.d/"));
}

bool isTelnetConfigPath(const QString &path)
{
    const QString p = lowerPath(path);
    return p.contains(QStringLiteral("telnet")) || p.contains(QStringLiteral("inetd")) || p.contains(QStringLiteral("xinetd"));
}

bool isFtpConfigPath(const QString &path)
{
    const QString p = lowerPath(path);
    return p.contains(QStringLiteral("vsftpd")) || p.contains(QStringLiteral("proftpd")) || p.contains(QStringLiteral("pure-ftpd")) ||
           p.contains(QStringLiteral("ftp"));
}

bool isTextCandidatePath(const QString &path)
{
    const QString p = lowerPath(path);
    static const QStringList suffixes = {
        QStringLiteral(".conf"), QStringLiteral(".cfg"), QStringLiteral(".ini"), QStringLiteral(".txt"),
        QStringLiteral(".json"), QStringLiteral(".xml"), QStringLiteral(".yaml"), QStringLiteral(".yml"),
        QStringLiteral(".env"), QStringLiteral(".properties"), QStringLiteral(".pem"), QStringLiteral(".key"),
        QStringLiteral(".crt"), QStringLiteral(".cer"), QStringLiteral(".rc"), QStringLiteral(".sh"),
        QStringLiteral(".service"), QStringLiteral(".socket"), QStringLiteral(".profile")};
    for (const QString &suffix : suffixes) {
        if (p.endsWith(suffix))
            return true;
    }
    return p.startsWith(QStringLiteral("/etc/")) || p.startsWith(QStringLiteral("/usr/local/etc/")) ||
           p.endsWith(QStringLiteral("/config")) || p.endsWith(QStringLiteral("/shadow")) ||
           p.endsWith(QStringLiteral("/passwd")) || p.endsWith(QStringLiteral("/inittab"));
}

bool isShadowPath(const QString &path)
{
    const QString p = lowerPath(path);
    return p.endsWith(QStringLiteral("/shadow")) || p == QStringLiteral("/shadow");
}

bool isStartupPath(const QString &path)
{
    const QString p = lowerPath(path);
    return p.startsWith(QStringLiteral("/etc/init.d/")) || p.startsWith(QStringLiteral("/etc/rc")) ||
           p.startsWith(QStringLiteral("/etc/systemd/")) || p.contains(QStringLiteral("/systemd/system/")) ||
           p.endsWith(QStringLiteral("/rc.local")) || p.endsWith(QStringLiteral("/rcS")) ||
           p.endsWith(QStringLiteral("/inittab")) || p.endsWith(QStringLiteral("/profile")) ||
           p.contains(QStringLiteral("/etc/profile.d/"));
}

QVector<FirmwareRuleInfo> builtInRules()
{
    auto mk = [](const QString &id, const QString &title, const QString &category, const QString &severity,
                 const QString &confidence, const QString &description, const QString &remediation,
                 const QStringList &limitations) {
        FirmwareRuleInfo r;
        r.ruleId = id;
        r.title = title;
        r.category = category;
        r.defaultSeverity = severity;
        r.defaultConfidence = confidence;
        r.description = description;
        r.remediation = remediation;
        r.limitations = limitations;
        r.source = QStringLiteral("builtin");
        r.version = QStringLiteral("1.6.0-builtin-3");
        return r;
    };
    QVector<FirmwareRuleInfo> out;
    out.append(mk(QStringLiteral("FSI-CRED-001"), trIntel("Hardcoded credential assignment candidate"), QStringLiteral("credentials"),
                  QStringLiteral("medium"), QStringLiteral("heuristic"),
                  trIntel("A configuration or script line assigns a non-empty literal value to a password, secret, token or API key field. The value is redacted in evidence."),
                  trIntel("Move secrets out of firmware images, provision unique per-device credentials and rotate any exposed value."),
                  {trIntel("String/assignment presence is not proof of validity, active use or privilege; placeholders and test values can match.")}));
    out.append(mk(QStringLiteral("FSI-CRED-002"), trIntel("Empty password field in shadow file"), QStringLiteral("credentials"),
                  QStringLiteral("high"), QStringLiteral("confirmed"),
                  trIntel("An embedded shadow file contains an account whose password hash field is empty."),
                  trIntel("Set a non-empty password hash or lock the account, and verify authentication configuration before deployment."),
                  {trIntel("Only the embedded file content is observed; PAM/authentication runtime behavior and account usability are not verified.")}));
    out.append(mk(QStringLiteral("FSI-CRED-003"), trIntel("Legacy password hash scheme"), QStringLiteral("credentials"),
                  QStringLiteral("medium"), QStringLiteral("probable"),
                  trIntel("An embedded shadow file uses a legacy password hash prefix/format (for example DES crypt or MD5-crypt)."),
                  trIntel("Migrate accounts to a memory-hard password hashing scheme supported by the target platform."),
                  {trIntel("Hash format is inferred from the stored field prefix/length; actual authentication strength is not measured.")}));
    out.append(mk(QStringLiteral("FSI-KEY-001"), trIntel("Private key material present"), QStringLiteral("private_keys"),
                  QStringLiteral("high"), QStringLiteral("confirmed"),
                  trIntel("A PEM/PGP private-key header was found in a text/config file of the firmware image. Only the header is retained as evidence."),
                  trIntel("Remove private keys from firmware images, rotate exposed keys and provision per-device credentials through a protected process."),
                  {trIntel("Presence of a key block does not prove that the key is valid, trusted, unprotected or used by the firmware.")}));
    out.append(mk(QStringLiteral("FSI-CFG-001"), trIntel("Insecure SSH configuration"), QStringLiteral("insecure_configuration"),
                  QStringLiteral("medium"), QStringLiteral("confirmed"),
                  trIntel("An embedded SSH server configuration enables an insecure option (root login, empty passwords or password authentication)."),
                  trIntel("Disable root login and empty passwords, prefer key-based authentication and review SSH exposure."),
                  {trIntel("The configuration file is parsed as text only; the SSH implementation, included files, runtime overrides and reachability are not verified.")}));
    out.append(mk(QStringLiteral("FSI-CFG-002"), trIntel("Telnet service enabled in configuration"), QStringLiteral("network_configuration"),
                  QStringLiteral("high"), QStringLiteral("confirmed"),
                  trIntel("An embedded configuration or startup script enables telnet service handling."),
                  trIntel("Disable telnet and replace it with an authenticated encrypted management channel."),
                  {trIntel("Plaintext management service configuration is observed statically; whether the service runs, listens on a network interface or is reachable is not verified.")}));
    out.append(mk(QStringLiteral("FSI-CFG-003"), trIntel("Anonymous FTP enabled in configuration"), QStringLiteral("network_configuration"),
                  QStringLiteral("medium"), QStringLiteral("confirmed"),
                  trIntel("An embedded FTP server configuration enables anonymous access."),
                  trIntel("Disable anonymous FTP or require authenticated, encrypted transfer."),
                  {trIntel("Configuration text is observed statically; runtime activation, network exposure and filesystem permissions are not verified.")}));
    out.append(mk(QStringLiteral("FSI-CFG-004"), trIntel("Suspicious startup script pattern"), QStringLiteral("startup_scripts"),
                  QStringLiteral("medium"), QStringLiteral("heuristic"),
                  trIntel("A startup script contains a pattern commonly associated with unsafe provisioning or permissions (download piped to a shell, netcat execution or recursive world-writable chmod)."),
                  trIntel("Use authenticated, integrity-checked update mechanisms, explicit file modes and least-privilege service scripts."),
                  {trIntel("Static text pattern only; script execution path, reachability, arguments and remote content are not verified.")}));
    out.append(mk(QStringLiteral("FSI-PERM-001"), trIntel("Setuid or setgid file permission"), QStringLiteral("dangerous_permissions"),
                  QStringLiteral("medium"), QStringLiteral("confirmed"),
                  trIntel("Embedded filesystem metadata marks a file with setuid and/or setgid permission bits."),
                  trIntel("Remove setuid/setgid bits unless strictly required; drop privileges in applications instead."),
                  {trIntel("Permission bits come from parsed filesystem metadata; host mount options, runtime LSM policy and actual privilege changes are not verified.")}));
    out.append(mk(QStringLiteral("FSI-PERM-002"), trIntel("World-writable file"), QStringLiteral("dangerous_permissions"),
                  QStringLiteral("medium"), QStringLiteral("confirmed"),
                  trIntel("Embedded filesystem metadata marks a file as writable by all users."),
                  trIntel("Restrict file permissions to the minimum required owner/group and review writable configuration or executable paths."),
                  {trIntel("Permission bits are embedded metadata only; runtime mount flags and ownership enforcement are not verified.")}));
    out.append(mk(QStringLiteral("FSI-CRYPTO-001"), trIntel("Legacy cryptographic algorithm or protocol reference"), QStringLiteral("legacy_cryptography"),
                  QStringLiteral("medium"), QStringLiteral("probable"),
                  trIntel("A certificate signature, binary import symbol or configuration line references a legacy cryptographic algorithm or protocol (for example MD5, SHA-1, DES, RC4, SSLv3 or TLS 1.0/1.1)."),
                  trIntel("Replace legacy algorithms/protocols with current vetted cryptographic suites and review compatibility requirements."),
                  {trIntel("Reference presence does not prove that the algorithm protects sensitive data, is reachable at runtime or is exploitable in this deployment.")}));
    out.append(mk(QStringLiteral("FSI-ADV-001"), trIntel("Potential offline advisory version match"), QStringLiteral("outdated_components"),
                  QStringLiteral("medium"), QStringLiteral("probable"),
                  trIntel("A component with an observed version matched a record in the explicitly configured offline advisory dataset."),
                  trIntel("Verify the component identity/version, advisory affected-version semantics and deployed build configuration against authoritative sources before remediation."),
                  {trIntel("Only version-string matching against an owner-supplied offline dataset is performed; CVE applicability, CVSS severity, exploitability, patch status and affected-product configuration are not verified.")}));
    out.append(mk(QStringLiteral("FSI-HARDEN-001"), trIntel("Missing binary hardening indicator"), QStringLiteral("missing_hardening"),
                  QStringLiteral("low"), QStringLiteral("probable"),
                  trIntel("Static executable header or symbol metadata indicates that a defensive hardening feature is absent."),
                  trIntel("Enable applicable compiler/linker hardening options (NX, PIE/ASLR, RELRO, stack protector, FORTIFY, CFG) and rebuild."),
                  {trIntel("Header flags indicate requested/linked properties only; runtime enforcement, loader configuration, kernel policy and exploitability are not verified. Symbol absence may be incomplete for stripped binaries.")}));
    out.append(mk(QStringLiteral("FSI-HARDEN-002"), trIntel("Writable and executable memory region"), QStringLiteral("missing_hardening"),
                  QStringLiteral("medium"), QStringLiteral("heuristic"),
                  trIntel("Static executable segment or section permissions include both writable and executable access."),
                  trIntel("Split writable and executable memory permissions; use W^X and enable hardening features where the executable format supports them."),
                  {trIntel("Program-header/section flags describe declared memory permissions only; actual runtime page permissions, loader behavior and exploitability are not verified.")}));
    out.append(mk(QStringLiteral("FSI-UEFI-001"), trIntel("UEFI executable module lacks observed certificate-table signature metadata"),
                  QStringLiteral("unverifiable_artifacts"), QStringLiteral("low"), QStringLiteral("heuristic"),
                  trIntel("A parsed executable UEFI FFS module has no observed PE/TE certificate-table metadata in the static binary record."),
                  trIntel("Verify the platform's UEFI Secure Boot/signature authentication policy and module signing metadata with dedicated trusted verification tools; do not treat this observation as proof of being unsigned or malicious."),
                  {trIntel("Absence of observed certificate-table metadata does not prove the module is unsigned, untrusted or malicious; signatures may live in other structures or be enforced by platform policy, and trust chains are not verified.")}));
    out.append(mk(QStringLiteral("FSI-BOOT-001"), trIntel("Android boot image command line declares permissive SELinux mode"),
                  QStringLiteral("boot_configuration"), QStringLiteral("medium"), QStringLiteral("confirmed"),
                  trIntel("A parsed Android boot image header command line contains the explicit directive androidboot.selinux=permissive."),
                  trIntel("Review whether permissive SELinux is intentional for the product; use enforcing mode in production firmware where required and verify bootloader policy."),
                  {trIntel("This is a parsed static header directive only; bootloader overrides, kernel command-line handling, runtime SELinux state and device security impact are not verified. The Android boot image itself is not executed.")}));
    out.append(mk(QStringLiteral("FSI-BOOT-002"), trIntel("Android boot image command line indicates disabled verification"),
                  QStringLiteral("boot_configuration"), QStringLiteral("medium"), QStringLiteral("confirmed"),
                  trIntel("A parsed Android boot image header command line contains an explicit directive disabling dm-verity/vbmeta verification metadata (for example androidboot.veritymode=disabled or androidboot.vbmeta.disabled=1)."),
                  trIntel("Verify Android Verified Boot/dm-verity configuration and bootloader enforcement; do not rely on cmdline bytes alone to determine runtime verification state."),
                  {trIntel("A declared boot header command-line directive does not prove whether dm-verity or Android Verified Boot is active, enforced or bypassed at runtime; bootloader policy and other partitions/certificates are not verified.")}));
    out.append(mk(QStringLiteral("FSI-BOOT-003"), trIntel("Android boot image command line enables debug/root authorization indicators"),
                  QStringLiteral("boot_configuration"), QStringLiteral("medium"), QStringLiteral("confirmed"),
                  trIntel("A parsed Android boot image header command line contains ro.debuggable=1, ro.secure=0 or ro.adb.secure=0."),
                  trIntel("Confirm that debug/root/ADB authorization properties are appropriate for the firmware build and disable them in production images."),
                  {trIntel("These are declared boot header command-line properties only; property override order, runtime property values, ADB availability and access control are not verified.")}));
    // Semantic differential review prompts (evaluated by FirmwareSemanticDiff during comparisons,
    // never fabricated from a single-image scan).
    out.append(mk(QStringLiteral("FSI-SEM-001"), trIntel("Declared boot-stage UEFI module changed"), QStringLiteral("boot_chain_changes"),
                  QStringLiteral("low"), QStringLiteral("heuristic"),
                  trIntel("A UEFI module mapped to a declared boot stage (SEC/PEI/DXE/SMM/MM) was added, removed or modified between baseline and target snapshots."),
                  trIntel("Review boot-chain module changes against expected signed firmware release contents and verify boot policy independently."),
                  {trIntel("Boot-stage projection is derived from declared FFS file-type/role metadata; runtime loading, execution order, policy enforcement and trust are not verified. A change is not proof of compromise or maliciousness.")}));
    out.append(mk(QStringLiteral("FSI-SEM-002"), trIntel("New UEFI executable module observed in target"), QStringLiteral("unexpected_module_additions"),
                  QStringLiteral("low"), QStringLiteral("heuristic"),
                  trIntel("Target snapshot contains a parsed UEFI executable/Ffs module not present by stable identity in baseline."),
                  trIntel("Verify the added module's origin, signing metadata and expected firmware build contents with trusted sources."),
                  {trIntel("Unexpectedness is heuristic: baseline and target may be different legitimate firmware releases or configurations. Module addition does not prove compromise or maliciousness.")}));
    out.append(mk(QStringLiteral("FSI-SEM-003"), trIntel("UEFI module certificate-table signature metadata no longer observed"), QStringLiteral("unverifiable_artifacts"),
                  QStringLiteral("medium"), QStringLiteral("heuristic"),
                  trIntel("A baseline UEFI executable module exposed PE/TE certificate-table metadata, but the matching target module does not."),
                  trIntel("Verify module signing and authentication state with dedicated trusted verification tooling and platform policy."),
                  {trIntel("Certificate-table metadata disappearance does not prove the module is unsigned, untrusted or malicious; signatures may be stored or enforced outside the module and trust chains were not verified.")}));
    out.append(mk(QStringLiteral("FSI-SEM-004"), trIntel("Observed component version decreased"), QStringLiteral("component_version_regression"),
                  QStringLiteral("medium"), QStringLiteral("probable"),
                  trIntel("A matched component's observed dotted-numeric version string is lower in target than baseline."),
                  trIntel("Confirm component version provenance, vendor security advisories and backport status before drawing conclusions."),
                  {trIntel("Version ordering is metadata-only for clearly comparable dotted-numeric versions; vendor backports, build identifiers and advisory applicability are unverified and a lower string is not proof of a vulnerability or security regression.")}));
    out.append(mk(QStringLiteral("FSI-SEM-005"), trIntel("Boot/security-related configuration artifact changed"), QStringLiteral("configuration_weakness_review"),
                  QStringLiteral("low"), QStringLiteral("heuristic"),
                  trIntel("A configuration artifact whose path suggests boot/security relevance was added, removed or modified between snapshots."),
                  trIntel("Review the configuration diff and verify the change intentionally preserves required boot-chain and security policy."),
                  {trIntel("Boot/security relevance is inferred from path keywords only; configuration content semantics, activation and security impact were not evaluated. This is not proof of a weakness or compromise.")}));
    out.append(mk(QStringLiteral("FSI-SEM-006"), trIntel("Embedded certificate metadata removed or changed"), QStringLiteral("unverifiable_artifacts"),
                  QStringLiteral("low"), QStringLiteral("heuristic"),
                  trIntel("Parsed embedded X.509 certificate metadata (hash, subject, issuer or validity) was removed or changed between snapshots."),
                  trIntel("Verify firmware signing, certificate chains and trust policy with dedicated trusted tooling."),
                  {trIntel("Certificate metadata presence/validity does not establish signature validity, trust or authenticity; removal/change does not prove compromise.")}));
    out.append(mk(QStringLiteral("FSI-SEM-007"), trIntel("Previously observed executable hardening indicator absent"), QStringLiteral("missing_hardening"),
                  QStringLiteral("low"), QStringLiteral("heuristic"),
                  trIntel("A static executable hardening indicator reported present in baseline is reported absent in target for a matching executable path."),
                  trIntel("Review compiler/linker flags and executable metadata with trusted tooling."),
                  {trIntel("Hardening indicator status is a parser observation of declared metadata; runtime enforcement and exploitability are not verified and the change is not proof of a vulnerability.")}));
    return out;
}

bool ruleEnabled(const QString &id, const SecurityAuditOptions &options)
{
    if (options.enabledRules.isEmpty())
        return !options.disabledRules.contains(id);
    return options.enabledRules.contains(id) && !options.disabledRules.contains(id);
}

QString textHash16(const QString &line)
{
    return QString::fromLatin1(QCryptographicHash::hash(line.trimmed().toUtf8(), QCryptographicHash::Sha256).toHex().left(16));
}

struct FindingSink {
    int maxFindings = kMaxIntelligenceFindings;
    QHash<QString, int> perRule;
    QSet<QString> seen;
    QVector<FirmwareFinding> findings;
    QStringList warnings;

    bool add(FirmwareFinding f, int maxMatchesPerRule)
    {
        if (f.id.isEmpty())
            return false;
        if (seen.contains(f.id))
            return false;
        const int cap = std::clamp(maxMatchesPerRule, 1, 512);
        if (perRule.value(f.ruleId) >= cap) {
            if (!warnings.contains(QStringLiteral("rule_cap:%1").arg(f.ruleId))) {
                warnings.append(QStringLiteral("rule_cap:%1").arg(f.ruleId));
            }
            return false;
        }
        if (findings.size() >= maxFindings) {
            if (!warnings.contains(QStringLiteral("finding_cap")))
                warnings.append(QStringLiteral("finding_cap"));
            return false;
        }
        seen.insert(f.id);
        perRule[f.ruleId] += 1;
        findings.append(std::move(f));
        return true;
    }
};

FirmwareFinding makeFinding(const QString &ruleId, const QString &title, const QString &category, const QString &severity,
                            const QString &confidence, const QString &path, const QString &subjectKey,
                            const QString &explanation, const QString &remediation, const QStringList &limitations,
                            const QVector<FirmwareEvidenceRef> &evidence, const QStringList &tags = {})
{
    FirmwareFinding f;
    f.ruleId = ruleId;
    f.subjectKey = subjectKey.left(512);
    f.id = stableIntelFindingId(ruleId, f.subjectKey);
    f.title = title;
    f.category = category;
    f.severity = severity;
    f.severityExplanation = severityExplanation(severity);
    f.confidence = confidence;
    f.confidenceExplanation = confidenceExplanation(confidence);
    f.affectedPath = path;
    f.explanation = explanation;
    f.remediation = remediation;
    f.limitations = ruleLimitations(limitations);
    f.tags = tags;
    f.evidence = evidence;
    return f;
}

QStringList androidBootCmdlineTokens(const QString &cmdline)
{
    QStringList out;
    const QStringList raw = cmdline.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    for (const QString &part : raw) {
        if (out.size() >= 256)
            break;
        const QString token = part.trimmed().left(160);
        if (!token.isEmpty())
            out.append(token);
    }
    return out;
}

bool isTextLike(const QByteArray &bytes)
{
    const qsizetype check = std::min<qsizetype>(bytes.size(), 1024);
    for (qsizetype i = 0; i < check; ++i) {
        if (bytes.at(i) == '\0')
            return false;
    }
    return true;
}

QString safeLine(const QString &line, int maxChars = 220)
{
    return boundedEvidenceText(line, maxChars);
}

bool seemsPlaceholder(const QString &value)
{
    const QString v = value.trimmed().toLower();
    if (v.size() < 4)
        return true;
    if (v.startsWith(QLatin1Char('$')) || v.startsWith(QLatin1Char('{')) || v.startsWith(QLatin1Char('%')) || v.startsWith(QLatin1Char('<')))
        return true;
    return v == QStringLiteral("none") || v == QStringLiteral("null") || v == QStringLiteral("true") || v == QStringLiteral("false") ||
           v == QStringLiteral("changeme") || v == QStringLiteral("example") || v == QStringLiteral("placeholder") ||
           v == QStringLiteral("disabled");
}

} // namespace

QVector<FirmwareRuleInfo> builtinIntelligenceSecurityRules()
{
    return builtInRules();
}

SecurityRulePack parseSecurityRulePackJson(const QByteArray &json, const QString &sha256)
{
    SecurityRulePack pack;
    pack.sha256 = sha256;
    if (json.size() > 1024 * 1024) {
        pack.error = trIntel("Custom rule pack exceeds the 1 MiB size limit.");
        return pack;
    }
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        pack.error = trIntel("Custom rule pack is not valid JSON object: %1").arg(pe.errorString().left(160));
        return pack;
    }
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("schema")).toString() != QStringLiteral("firmwarescope.intel.rule-pack.v1")) {
        pack.error = trIntel("Custom rule pack schema must be firmwarescope.intel.rule-pack.v1.");
        return pack;
    }
    pack.id = root.value(QStringLiteral("id")).toString().trimmed().left(64);
    pack.version = root.value(QStringLiteral("version")).toString().trimmed().left(64);
    if (pack.id.isEmpty() || pack.version.isEmpty()) {
        pack.error = trIntel("Custom rule pack requires non-empty id and version.");
        return pack;
    }
    if (!root.value(QStringLiteral("rules")).isArray()) {
        pack.error = trIntel("Custom rule pack requires a rules array.");
        return pack;
    }
    const QJsonArray rules = root.value(QStringLiteral("rules")).toArray();
    if (rules.size() > 64) {
        pack.error = trIntel("Custom rule pack exceeds the 64-rule limit.");
        return pack;
    }
    static const QRegularExpression idRe(QStringLiteral("^[A-Z][A-Z0-9_-]{2,63}$"));
    static const QRegularExpression unsafeNestedRe(QStringLiteral("\\([^)]*[+*][^)]*\\)[+*{]"));
    QSet<QString> ids;
    for (const QJsonValue &v : rules) {
        if (!v.isObject()) {
            pack.error = trIntel("Custom rule entries must be JSON objects.");
            return pack;
        }
        const QJsonObject o = v.toObject();
        SecurityCustomRule r;
        r.id = o.value(QStringLiteral("id")).toString().trimmed();
        r.title = o.value(QStringLiteral("title")).toString().trimmed().left(160);
        r.category = o.value(QStringLiteral("category")).toString().trimmed().left(64);
        r.severity = o.value(QStringLiteral("severity")).toString().trimmed().toLower();
        r.confidence = o.value(QStringLiteral("confidence")).toString().trimmed().toLower();
        r.pattern = o.value(QStringLiteral("pattern")).toString();
        r.explanation = o.value(QStringLiteral("explanation")).toString().trimmed().left(1024);
        r.remediation = o.value(QStringLiteral("remediation")).toString().trimmed().left(1024);
        r.limitations = jsonStringList(o.value(QStringLiteral("limitations")));
        r.appliesTo = jsonStringList(o.value(QStringLiteral("appliesTo")));
        if (!idRe.match(r.id).hasMatch() || ids.contains(r.id)) {
            pack.error = trIntel("Custom rule id '%1' is invalid, built-in-reserved or duplicated.").arg(r.id.left(80));
            return pack;
        }
        if (r.title.isEmpty() || r.category.isEmpty() || r.pattern.isEmpty() || r.pattern.toUtf8().size() > 512) {
            pack.error = trIntel("Custom rule '%1' requires title, category and a pattern of at most 512 bytes.").arg(r.id);
            return pack;
        }
        if (!(r.severity == QStringLiteral("high") || r.severity == QStringLiteral("medium") ||
              r.severity == QStringLiteral("low") || r.severity == QStringLiteral("info"))) {
            pack.error = trIntel("Custom rule '%1' has unsupported severity '%2'.").arg(r.id, r.severity);
            return pack;
        }
        if (!(r.confidence == QStringLiteral("confirmed") || r.confidence == QStringLiteral("probable") ||
              r.confidence == QStringLiteral("heuristic"))) {
            pack.error = trIntel("Custom rule '%1' has unsupported confidence '%2'.").arg(r.id, r.confidence);
            return pack;
        }
        if (r.pattern.contains(QStringLiteral("\\1")) || unsafeNestedRe.match(r.pattern).hasMatch()) {
            pack.error = trIntel("Custom rule '%1' pattern uses constructs rejected by the bounded rule engine.").arg(r.id);
            return pack;
        }
        const QRegularExpression compiled(r.pattern);
        if (!compiled.isValid()) {
            pack.error = trIntel("Custom rule '%1' pattern is invalid: %2").arg(r.id, compiled.errorString().left(160));
            return pack;
        }
        if (r.explanation.isEmpty())
            r.explanation = r.title;
        if (r.remediation.isEmpty())
            r.remediation = trIntel("Review the matched content and apply the appropriate configuration or firmware correction.");
        if (r.limitations.isEmpty())
            r.limitations = QStringList{trIntel("Owner-supplied custom rule pack; match presence does not establish security impact.")};
        for (const QString &target : r.appliesTo) {
            if (target != QStringLiteral("config") && target != QStringLiteral("startup_script") &&
                target != QStringLiteral("web_asset") && target != QStringLiteral("text_file")) {
                pack.error = trIntel("Custom rule '%1' has unsupported appliesTo target '%2'.").arg(r.id, target.left(40));
                return pack;
            }
        }
        if (r.appliesTo.isEmpty())
            r.appliesTo = QStringList{QStringLiteral("config"), QStringLiteral("startup_script"), QStringLiteral("text_file")};
        ids.insert(r.id);
        pack.rules.append(std::move(r));
    }
    pack.ok = true;
    return pack;
}

SecurityRulePack loadSecurityRulePackFile(const QString &path, const CancellationToken &token, QString *error)
{
    SecurityRulePack pack;
    auto fail = [&](const QString &message) {
        pack.ok = false;
        pack.error = message;
        if (error)
            *error = message;
        return pack;
    };
    if (path.trimmed().isEmpty())
        return fail(trIntel("No custom rule pack path was provided."));
    const QFileInfo fi(path);
    if (!fi.exists())
        return fail(trIntel("Custom rule pack file does not exist."));
    if (fi.isSymLink() || !fi.isFile())
        return fail(trIntel("Custom rule pack must be a regular file (symbolic links are refused)."));
    if (fi.size() <= 0 || fi.size() > 1024 * 1024)
        return fail(trIntel("Custom rule pack size must be between 1 byte and 1 MiB."));
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return fail(trIntel("Cannot open custom rule pack file."));
    QByteArray bytes;
    while (!f.atEnd()) {
        token.throwIfCancelled();
        const QByteArray chunk = f.read(64 * 1024);
        if (bytes.size() + chunk.size() > 1024 * 1024)
            return fail(trIntel("Custom rule pack exceeds the 1 MiB size limit."));
        bytes += chunk;
    }
    const QString sha = QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
    pack = parseSecurityRulePackJson(bytes, sha);
    if (!pack.ok && error)
        *error = pack.error;
    return pack;
}

bool applyOfflineAdvisoriesToInventory(ComponentInventoryResult &inventory, const QString &advisoryDbPath,
                                       int maxAdvisories, const CancellationToken &token, QString *error)
{
    if (advisoryDbPath.trimmed().isEmpty())
        return true;
    AdvisoryDatasetOptions dopts;
    dopts.maxEntries = 1024;
    dopts.maxFileBytes = 8ULL * 1024 * 1024;
    const AdvisoryDataset dataset = loadOfflineAdvisoryDataset(advisoryDbPath, dopts, token);
    if (!dataset.ok) {
        const QString msg = dataset.error.isEmpty() ? trIntel("Offline advisory dataset could not be loaded.") : dataset.error;
        if (error)
            *error = msg;
        return false;
    }
    inventory.advisoryDbPath = advisoryDbPath;
    inventory.loadedAdvisoryEntries = static_cast<int>(std::min<qsizetype>(dataset.advisories.size(), 100000));
    const int maxAdv = std::clamp(maxAdvisories <= 0 ? 256 : maxAdvisories, 1, 1024);
    int matched = 0;
    for (const AdvisoryRecord &adv : dataset.advisories) {
        token.throwIfCancelled();
        if (adv.id.isEmpty() || adv.component.isEmpty())
            continue;
        for (ComponentFinding &finding : inventory.components) {
            if (finding.id != adv.component || finding.version.isEmpty())
                continue;
            bool matches = adv.affectedVersions.contains(finding.version);
            if (!matches) {
                for (const QString &prefix : adv.versionPrefixes) {
                    if (!prefix.isEmpty() && finding.version.startsWith(prefix)) {
                        matches = true;
                        break;
                    }
                }
            }
            if (!matches)
                continue;
            if (matched >= maxAdv) {
                if (!inventory.warnings.contains(trIntel("Offline advisory match cap reached; remaining matches were not added.")))
                    inventory.warnings.append(trIntel("Offline advisory match cap reached; remaining matches were not added."));
                return true;
            }
            AdvisoryMatch m;
            m.advisoryId = adv.id.left(128);
            m.componentId = finding.id;
            m.componentName = finding.name;
            m.matchedVersion = finding.version;
            m.summary = adv.summary.left(512);
            m.source = adv.source.left(160);
            const bool confirmedMatch = finding.identificationState == QStringLiteral("confirmed_present") &&
                                        finding.versionConfidence == QStringLiteral("confirmed");
            m.matchState = confirmedMatch ? QStringLiteral("confirmed_version_match") : QStringLiteral("potential");
            m.applicabilityNote = trIntel("Version string matches owner-supplied offline advisory metadata; vulnerability applicability, exploitability and affected build configuration were not verified.");
            if (!finding.advisoryIds.contains(adv.id))
                finding.advisoryIds.append(adv.id);
            inventory.advisories.append(std::move(m));
            if (confirmedMatch)
                ++inventory.advisoryConfirmedVersionCount;
            else
                ++inventory.advisoryPotentialCount;
            ++matched;
        }
    }
    if (dataset.datasetId.isEmpty()) {
        inventory.warnings.append(trIntel("Advisory dataset loaded from %1 without dataset id metadata; provenance is limited to file hash %2.")
                                      .arg(advisoryDbPath.left(200), dataset.sha256.left(64)));
    }
    return true;
}

SecurityAuditResult runFirmwareSecurityAudit(const SecurityAuditInput &input, const SecurityAuditOptions &options,
                                             const SecurityRulePack &customPack, const CancellationToken &token,
                                             const ProgressFn &progress)
{
    SecurityAuditResult result;
    const QVector<FirmwareRuleInfo> builtin = builtInRules();
    for (const FirmwareRuleInfo &r : builtin) {
        if (ruleEnabled(r.ruleId, options))
            result.rules.append(r);
    }
    const QString baseRuleDigest = intelligenceJsonDigest(QJsonObject{{QStringLiteral("builtinRules"), [&]() {
                                                                           QJsonArray arr;
                                                                           for (const FirmwareRuleInfo &r : builtin)
                                                                               arr.append(r.toJson());
                                                                           return arr;
                                                                       }()}});
    QString customDigest;
    if (customPack.ok) {
        QJsonArray arr;
        for (const SecurityCustomRule &r : customPack.rules) {
            if (!ruleEnabled(r.id, options))
                continue;
            arr.append(QJsonObject{{QStringLiteral("id"), r.id}, {QStringLiteral("pattern"), r.pattern}, {QStringLiteral("severity"), r.severity}, {QStringLiteral("category"), r.category}});
            FirmwareRuleInfo info;
            info.ruleId = r.id;
            info.title = r.title;
            info.category = r.category;
            info.defaultSeverity = r.severity;
            info.defaultConfidence = r.confidence;
            info.description = r.explanation;
            info.remediation = r.remediation;
            info.limitations = r.limitations;
            info.source = QStringLiteral("custom_rule_pack");
            info.version = customPack.version;
            result.rules.append(info);
        }
        customDigest = intelligenceJsonDigest(QJsonObject{{QStringLiteral("packId"), customPack.id}, {QStringLiteral("packVersion"), customPack.version}, {QStringLiteral("packSha256"), customPack.sha256}, {QStringLiteral("rules"), arr}});
    } else if (!customPack.error.isEmpty()) {
        result.error = customPack.error;
        result.ok = false;
        return result;
    }
    result.rulesetDigest = intelligenceJsonDigest(QJsonObject{{QStringLiteral("builtin"), baseRuleDigest},
                                                              {QStringLiteral("custom"), customDigest},
                                                              {QStringLiteral("enabled"),
                                                               QJsonArray::fromStringList([&]() {
                                                                   QStringList ids;
                                                                   for (const FirmwareRuleInfo &r : result.rules)
                                                                       ids << r.ruleId;
                                                                   ids.sort();
                                                                   return ids;
                                                               }())}});
    result.rulesetVersion = QStringLiteral("builtin-1.6.0-v3") + (customPack.ok ? QStringLiteral("+custom:") + customPack.id.left(32) + QLatin1Char('@') + customPack.version.left(24) : QString());
    for (const FirmwareRuleInfo &r : result.rules)
        result.enabledRuleIds.append(r.ruleId);

    // Collect bounded text-like files from embedded analysis and inventory.
    QHash<int, DocText> docsByNode;
    QHash<QString, DocText> docsByPath;
    auto findDoc = [&](int nodeIndex, const QString &path) -> DocText * {
        if (nodeIndex >= 0 && docsByNode.contains(nodeIndex))
            return &docsByNode[nodeIndex];
        if (docsByPath.contains(path))
            return &docsByPath[path];
        return nullptr;
    };
    auto addDocRef = [&](int nodeIndex, const QString &rawPath, const QString &category) {
        if (nodeIndex < 0 || !input.embedded || nodeIndex >= input.embedded->nodes.size())
            return;
        const EmbeddedNode &node = input.embedded->nodes.at(nodeIndex);
        const QString path = normalizeFirmwarePath(rawPath.isEmpty() ? node.path : rawPath);
        if (path == QStringLiteral("/"))
            return;
        DocText *doc = findDoc(nodeIndex, path);
        if (!doc) {
            DocText d;
            d.nodeIndex = nodeIndex;
            d.path = path;
            d.sha256 = node.sha256;
            d.provenance = node.provenance;
            docsByNode.insert(nodeIndex, d);
            doc = &docsByNode[nodeIndex];
        }
        if (category == QStringLiteral("config"))
            doc->config = true;
        else if (category == QStringLiteral("startup_script") || category == QStringLiteral("script"))
            doc->startup = true;
        else if (category == QStringLiteral("web_asset"))
            doc->web = true;
        else if (category == QStringLiteral("text_file"))
            doc->script = true;
    };
    if (input.embeddedAnalysis) {
        for (const EmbeddedTextFinding &f : input.embeddedAnalysis->configs)
            addDocRef(f.nodeIndex, f.path, QStringLiteral("config"));
        for (const EmbeddedTextFinding &f : input.embeddedAnalysis->startupScripts)
            addDocRef(f.nodeIndex, f.path, QStringLiteral("startup_script"));
        for (const EmbeddedTextFinding &f : input.embeddedAnalysis->webAssets)
            addDocRef(f.nodeIndex, f.path, QStringLiteral("web_asset"));
    }
    if (input.inventory) {
        for (const FirmwareInventoryEntry &e : *input.inventory) {
            if (e.className == QStringLiteral("directory") || e.className == QStringLiteral("symlink") ||
                e.className == QStringLiteral("hardlink") || e.className == QStringLiteral("device"))
                continue;
            if (isStartupPath(e.path) || e.category == QStringLiteral("startup_service") || e.category == QStringLiteral("script"))
                addDocRef(e.nodeIndex, e.path, QStringLiteral("startup_script"));
            if (e.category == QStringLiteral("config") || e.className == QStringLiteral("file"))
                if (e.category == QStringLiteral("config") || isTextCandidatePath(e.path) || e.category == QStringLiteral("certificate"))
                    addDocRef(e.nodeIndex, e.path, QStringLiteral("config"));
        }
    }
    // Deterministic order for reading/scans.
    QVector<DocText *> docs;
    docs.reserve(docsByNode.size());
    for (auto it = docsByNode.begin(); it != docsByNode.end(); ++it)
        docs.append(&it.value());
    std::sort(docs.begin(), docs.end(), [](const DocText *a, const DocText *b) {
        if (a->path != b->path)
            return a->path < b->path;
        return a->nodeIndex < b->nodeIndex;
    });

    int64_t scanBudget = std::max(4096, options.maxTextScanBytes);
    const int maxFileBytes = std::clamp(options.maxTextFileBytes, 1024, 4 * 1024 * 1024);
    int readCount = 0;
    for (DocText *doc : docs) {
        token.throwIfCancelled();
        if (doc->nodeIndex < 0 || !input.embedded || doc->nodeIndex >= input.embedded->nodes.size())
            continue;
        const EmbeddedNode &node = input.embedded->nodes.at(doc->nodeIndex);
        if (!node.content || node.kind == EmbeddedNodeKind::Symlink || node.kind == EmbeddedNodeKind::Hardlink ||
            node.kind == EmbeddedNodeKind::CharDevice || node.kind == EmbeddedNodeKind::BlockDevice)
            continue;
        if (node.size > static_cast<uint64_t>(maxFileBytes)) {
            if (result.warnings.size() < 64)
                result.warnings.append(trIntel("Text audit skipped '%1': file size %2 exceeds the configured text scan limit %3 bytes.")
                                           .arg(doc->path.left(200))
                                           .arg(node.size)
                                           .arg(maxFileBytes));
            continue;
        }
        if (scanBudget <= 0) {
            if (!result.warnings.contains(trIntel("Text scan byte budget reached; remaining text files were not audited.")))
                result.warnings.append(trIntel("Text scan byte budget reached; remaining text files were not audited."));
            break;
        }
        const uint64_t want = std::min<uint64_t>(node.size, static_cast<uint64_t>(maxFileBytes));
        QString err;
        const QByteArray bytes = readEmbeddedNode(node, 0, want, &err, token, static_cast<uint64_t>(maxFileBytes));
        if (!err.isEmpty()) {
            if (result.warnings.size() < 64)
                result.warnings.append(trIntel("Could not read text candidate '%1' within bounds: %2").arg(doc->path.left(200), err.left(160)));
            continue;
        }
        if (!isTextLike(bytes)) {
            continue;
        }
        scanBudget -= static_cast<int64_t>(bytes.size());
        doc->bytes = bytes;
        if (node.sha256.isEmpty() && bytes.size() <= 4 * 1024 * 1024)
            doc->sha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size()))).left(64);
        if (++readCount % 8 == 0 && progress && !docs.isEmpty())
            progress(static_cast<uint64_t>(readCount), static_cast<uint64_t>(docs.size() * 4 + 4));
    }

    FindingSink sink;
    sink.maxFindings = std::clamp(options.maxFindings, 1, 10000);
    const int capPerRule = std::clamp(options.maxMatchesPerRule, 1, 512);

    auto lineEvidence = [](const DocText &doc, uint64_t offset, uint64_t length, const QString &detail) {
        FirmwareEvidenceRef ev;
        ev.kind = QStringLiteral("config_line");
        ev.label = trIntel("Static text evidence");
        ev.path = doc.path;
        ev.nodeIndex = doc.nodeIndex;
        ev.offset = offset;
        ev.length = length;
        ev.sha256 = doc.sha256;
        ev.provenance = doc.provenance;
        ev.detail = detail.left(512);
        ev.confidence = QStringLiteral("confirmed");
        return ev;
    };

    static const QRegularExpression credRe(QStringLiteral("\\b(password|passwd|pwd|pass|secret|api[_-]?key|token|access[_-]?key|client[_-]?secret)\\b\\s*[:=]\\s*[\"']?([^\\s\"'#;,\\\\]+)"),
                                           QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression keyHeaderRe(QStringLiteral("-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?-----"));
    static const QRegularExpression sshRootRe(QStringLiteral("^\\s*PermitRootLogin\\s+yes\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression sshEmptyRe(QStringLiteral("^\\s*PermitEmptyPasswords\\s+yes\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression sshPasswordRe(QStringLiteral("^\\s*PasswordAuthentication\\s+yes\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression telnetInetdRe(QStringLiteral("^\\s*telnet\\s+stream\\s+tcp\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression telnetEnableRe(QStringLiteral("^\\s*(?:ENABLED|enable|disable)\\s*[:=]\\s*(yes|1|true|no|0|false)\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression telnetStartRe(QStringLiteral("^\\s*(?:[^\\s#;]+/)?telnetd\\b"));
    static const QRegularExpression ftpAnonymousRe(QStringLiteral("^\\s*anonymous_enable\\s*[:=]\\s*(yes|true|1)\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression ftpAnonymousProRe(QStringLiteral("^\\s*Anonymous\\s+(yes|on|true|1)\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression startupPipeRe(QStringLiteral("\\b(?:wget|curl|tftp|ftpget)\\b[^\\n|;]{0,240}\\|\\s*(?:/bin/)?(?:sh|ash|bash)\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression startupChmodRe(QStringLiteral("\\bchmod\\s+(?:-[Rf]+\\s+)*(?:0?777|a\\+rwx)\\b"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression startupNetcatRe(QStringLiteral("\\b(?:nc|ncat|netcat)\\b[^\\n]{0,100}\\s-[a-zA-Z]*[ec][a-zA-Z]*\\b"));
    static const QRegularExpression cryptoConfigKeyRe(QStringLiteral("\\b(?:ssl_protocols|sslprotocol|cipher(?:string|suite)?|ciphers)\\b[^\\n]{0,180}"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression legacyTokenRe(QStringLiteral("(?:^|[\\s:=,;\\-\"'])(sslv2|sslv3|tlsv1(?:\\.0|\\.1)?|rc4|3des|des-cbc|md5)(?:$|[\\s:=,;\\-\"'])"), QRegularExpression::CaseInsensitiveOption);

    for (const DocText *docPtr : docs) {
        token.throwIfCancelled();
        const DocText &doc = *docPtr;
        if (doc.bytes.isEmpty())
            continue;
        const bool scanConfig = doc.config || doc.web || doc.script;
        const bool scanStartup = doc.startup;
        if (!scanConfig && !scanStartup)
            continue;
        const QByteArray &bytes = doc.bytes;
        qsizetype start = 0;
        qsizetype lineNo = 0;
        while (start <= bytes.size()) {
            token.throwIfCancelled();
            qsizetype nl = bytes.indexOf('\n', start);
            if (nl < 0)
                nl = bytes.size();
            QByteArray raw = bytes.mid(start, nl - start);
            if (raw.endsWith('\r'))
                raw.chop(1);
            const QString line = QString::fromUtf8(raw.left(4096));
            const uint64_t lineOffset = static_cast<uint64_t>(start);
            ++lineNo;
            if (lineNo > 20000)
                break;
            const bool comment = lineIsComment(line);
            if (!comment) {
                // Hardcoded credential assignments (redacted evidence) in any text/config/script file.
                auto it = credRe.globalMatch(line);
                while (it.hasNext()) {
                    const QRegularExpressionMatch m = it.next();
                    const QString value = m.captured(2);
                    if (seemsPlaceholder(value))
                        continue;
                    const QString key = m.captured(1).toLower();
                    const QString detail = trIntel("line %1: %2 = [redacted] (value length %3; value sha256 prefix %4)")
                                               .arg(lineNo)
                                               .arg(key)
                                               .arg(value.size())
                                               .arg(maskValueHash(value));
                    const QString subject = QStringLiteral("%1|line:%2|%3|%4").arg(doc.path).arg(lineNo).arg(key, textHash16(line));
                    FirmwareFinding f = makeFinding(QStringLiteral("FSI-CRED-001"), trIntel("Hardcoded credential assignment candidate"),
                                                    QStringLiteral("credentials"), QStringLiteral("medium"), QStringLiteral("heuristic"),
                                                    doc.path, subject,
                                                    trIntel("Configuration/script line %1 in '%2' assigns a literal value to a credential-like field '%3'. The matched value was redacted from evidence.")
                                                        .arg(lineNo)
                                                        .arg(doc.path.left(200), key),
                                                    trIntel("Remove hardcoded secrets, use per-device provisioning and rotate any value that may have shipped in firmware."),
                                                    {trIntel("Presence of an assignment is not proof of a valid credential, active authentication path or security impact; literals may be placeholders or test values.")},
                                                    {lineEvidence(doc, lineOffset + static_cast<uint64_t>(m.capturedStart()), static_cast<uint64_t>(m.capturedLength()), detail)},
                                                    {QStringLiteral("credentials")});
                    sink.add(std::move(f), capPerRule);
                }
            }
            if (!comment) {
                auto kh = keyHeaderRe.match(line);
                if (kh.hasMatch()) {
                    const QString subject = QStringLiteral("%1|line:%2|private_key_header|%3").arg(doc.path).arg(lineNo).arg(textHash16(line));
                    FirmwareFinding f = makeFinding(QStringLiteral("FSI-KEY-001"), trIntel("Private key material present"),
                                                    QStringLiteral("private_keys"), QStringLiteral("high"), QStringLiteral("confirmed"),
                                                    doc.path, subject,
                                                    trIntel("A private-key block header was observed at line %1 of '%2'. Key body bytes were not copied into evidence.").arg(lineNo).arg(doc.path.left(200)),
                                                    trIntel("Remove private keys from firmware, rotate exposed keys and use protected per-device provisioning."),
                                                    {trIntel("Presence of a key header does not prove the key is valid, trusted, unprotected or used by the firmware.")},
                                                    {lineEvidence(doc, lineOffset + static_cast<uint64_t>(kh.capturedStart()), static_cast<uint64_t>(kh.capturedLength()), trIntel("line %1: private-key block header present").arg(lineNo))},
                                                    {QStringLiteral("private_key")});
                    sink.add(std::move(f), capPerRule);
                }
            }
            if (scanConfig) {
                if (isSshConfigPath(doc.path)) {
                    struct Match {
                        const QRegularExpression *re;
                        const QString label;
                        const QString severity;
                    };
                    const Match matches[] = {{&sshRootRe, trIntel("PermitRootLogin yes"), QStringLiteral("medium")},
                                             {&sshEmptyRe, trIntel("PermitEmptyPasswords yes"), QStringLiteral("high")},
                                             {&sshPasswordRe, trIntel("PasswordAuthentication yes"), QStringLiteral("low")}};
                    for (const Match &mc : matches) {
                        auto m = mc.re->match(line);
                        if (!m.hasMatch())
                            continue;
                        const QString subject = QStringLiteral("%1|line:%2|ssh|%3").arg(doc.path).arg(lineNo).arg(textHash16(line));
                        FirmwareFinding f = makeFinding(QStringLiteral("FSI-CFG-001"), trIntel("Insecure SSH configuration"),
                                                        QStringLiteral("insecure_configuration"), mc.severity, QStringLiteral("confirmed"),
                                                        doc.path, subject,
                                                        trIntel("SSH server configuration line %1 explicitly sets '%2'.").arg(lineNo).arg(mc.label),
                                                        trIntel("Disable root login and empty passwords, prefer key-based authentication and review SSH exposure."),
                                                        {trIntel("Static configuration line only; included files, runtime overrides, SSH implementation behavior and network reachability are not verified.")},
                                                        {lineEvidence(doc, lineOffset + static_cast<uint64_t>(m.capturedStart()), static_cast<uint64_t>(m.capturedLength()), QStringLiteral("line %1: %2").arg(lineNo).arg(safeLine(line)))},
                                                        {QStringLiteral("configuration"), QStringLiteral("ssh")});
                        sink.add(std::move(f), capPerRule);
                    }
                }
                if (isTelnetConfigPath(doc.path)) {
                    bool telnetOn = false;
                    QString reason;
                    auto im = telnetInetdRe.match(line);
                    if (im.hasMatch()) {
                        telnetOn = true;
                        reason = trIntel("inetd/xinetd telnet stream service entry");
                    } else if (isInetdPath(doc.path) == false) {
                        auto em = telnetEnableRe.match(line);
                        if (em.hasMatch()) {
                            const QString val = em.captured(1).toLower();
                            const bool enableKeyword = line.trimmed().startsWith(QStringLiteral("ENABLED"), Qt::CaseInsensitive) ||
                                                       line.trimmed().startsWith(QStringLiteral("enable"), Qt::CaseInsensitive);
                            if (enableKeyword && (val == QStringLiteral("yes") || val == QStringLiteral("1") || val == QStringLiteral("true"))) {
                                telnetOn = true;
                                reason = trIntel("telnet enablement flag set to %1").arg(val);
                            }
                        }
                    }
                    if (telnetOn) {
                        const QString subject = QStringLiteral("%1|line:%2|telnet|%3").arg(doc.path).arg(lineNo).arg(textHash16(line));
                        FirmwareFinding f = makeFinding(QStringLiteral("FSI-CFG-002"), trIntel("Telnet service enabled in configuration"),
                                                        QStringLiteral("network_configuration"), QStringLiteral("high"), QStringLiteral("confirmed"),
                                                        doc.path, subject,
                                                        trIntel("Line %1 declares telnet service handling (%2).").arg(lineNo).arg(reason),
                                                        trIntel("Disable telnet and replace it with an authenticated encrypted management protocol."),
                                                        {trIntel("Configuration declaration only; whether the service is installed, started, reachable or protected by another layer is not verified.")},
                                                        {lineEvidence(doc, lineOffset + static_cast<uint64_t>(im.hasMatch() ? im.capturedStart() : 0),
                                                                      static_cast<uint64_t>(im.hasMatch() ? im.capturedLength() : line.size()), QStringLiteral("line %1: %2").arg(lineNo).arg(safeLine(line)))},
                                                        {QStringLiteral("network"), QStringLiteral("telnet")});
                        sink.add(std::move(f), capPerRule);
                    }
                }
                if (isFtpConfigPath(doc.path)) {
                    auto fm = ftpAnonymousRe.match(line);
                    if (!fm.hasMatch())
                        fm = ftpAnonymousProRe.match(line);
                    if (fm.hasMatch()) {
                        const QString subject = QStringLiteral("%1|line:%2|anonymous_ftp|%3").arg(doc.path).arg(lineNo).arg(textHash16(line));
                        FirmwareFinding f = makeFinding(QStringLiteral("FSI-CFG-003"), trIntel("Anonymous FTP enabled in configuration"),
                                                        QStringLiteral("network_configuration"), QStringLiteral("medium"), QStringLiteral("confirmed"),
                                                        doc.path, subject,
                                                        trIntel("FTP server configuration line %1 enables anonymous access.").arg(lineNo),
                                                        trIntel("Disable anonymous FTP or require authenticated encrypted file transfer."),
                                                        {trIntel("Configuration text only; daemon activation, network reachability and shared-directory permissions are not verified.")},
                                                        {lineEvidence(doc, lineOffset + static_cast<uint64_t>(fm.capturedStart()), static_cast<uint64_t>(fm.capturedLength()), QStringLiteral("line %1: %2").arg(lineNo).arg(safeLine(line)))},
                                                        {QStringLiteral("network"), QStringLiteral("ftp")});
                        sink.add(std::move(f), capPerRule);
                    }
                }
                if (isShadowPath(doc.path) && !line.startsWith(QLatin1Char('+'))) {
                    const QStringList fields = line.split(QLatin1Char(':'));
                    if (fields.size() >= 2 && !fields[0].isEmpty()) {
                        const QString user = fields[0].left(64);
                        const QString hash = fields[1];
                        if (hash.isEmpty()) {
                            const QString subject = QStringLiteral("%1|user:%2|empty_password").arg(doc.path, user);
                            FirmwareFinding f = makeFinding(QStringLiteral("FSI-CRED-002"), trIntel("Empty password field in shadow file"),
                                                            QStringLiteral("credentials"), QStringLiteral("high"), QStringLiteral("confirmed"),
                                                            doc.path, subject,
                                                            trIntel("Account '%1' has an empty password hash field at line %2 of the embedded shadow file.").arg(user).arg(lineNo),
                                                            trIntel("Set a non-empty password hash or lock the account and verify authentication configuration before deployment."),
                                                            {trIntel("Static file content only; PAM rules, account lock state and runtime authentication behavior are not verified.")},
                                                            {lineEvidence(doc, lineOffset, static_cast<uint64_t>(raw.size()), trIntel("line %1: account '%2' has empty password hash field").arg(lineNo).arg(user))},
                                                            {QStringLiteral("credentials")});
                            sink.add(std::move(f), capPerRule);
                        } else if (!hash.startsWith(QLatin1Char('!')) && !hash.startsWith(QLatin1Char('*'))) {
                            const bool md5crypt = hash.startsWith(QStringLiteral("$1$"));
                            const bool descrypt = hash.size() == 13 && !hash.startsWith(QLatin1Char('$'));
                            if (md5crypt || descrypt) {
                                const QString scheme = md5crypt ? QStringLiteral("MD5-crypt ($1$)") : QStringLiteral("DES crypt (13-character field)");
                                const QString subject = QStringLiteral("%1|user:%2|legacy_hash|%3").arg(doc.path, user, scheme);
                                FirmwareFinding f = makeFinding(QStringLiteral("FSI-CRED-003"), trIntel("Legacy password hash scheme"),
                                                                QStringLiteral("credentials"), QStringLiteral("medium"), QStringLiteral("probable"),
                                                                doc.path, subject,
                                                                trIntel("Account '%1' at line %2 of the shadow file uses a legacy hash format: %3. The hash value was not retained in evidence.").arg(user).arg(lineNo).arg(scheme),
                                                                trIntel("Migrate accounts to a memory-hard password hash supported by the platform."),
                                                                {trIntel("Hash scheme is inferred from field prefix/length; actual password strength and authentication enforcement are not measured.")},
                                                                {lineEvidence(doc, lineOffset, static_cast<uint64_t>(raw.size()), trIntel("line %1: account '%2' uses legacy password hash scheme %3").arg(lineNo).arg(user, scheme))},
                                                                {QStringLiteral("credentials")});
                                sink.add(std::move(f), capPerRule);
                            }
                        }
                    }
                }
                if (doc.config || doc.web) {
                    auto cm = cryptoConfigKeyRe.match(line);
                    if (cm.hasMatch()) {
                        auto lm = legacyTokenRe.match(cm.captured(0));
                        if (lm.hasMatch()) {
                            const QString token = lm.captured(1).toLower();
                            const QString subject = QStringLiteral("%1|line:%2|crypto|%3|%4").arg(doc.path).arg(lineNo).arg(token, textHash16(line));
                            FirmwareFinding f = makeFinding(QStringLiteral("FSI-CRYPTO-001"), trIntel("Legacy cryptographic algorithm or protocol reference"),
                                                            QStringLiteral("legacy_cryptography"), QStringLiteral("medium"), QStringLiteral("probable"),
                                                            doc.path, subject,
                                                            trIntel("Configuration line %1 in '%2' references legacy cryptographic token '%3'.").arg(lineNo).arg(doc.path.left(200), token),
                                                            trIntel("Remove legacy protocol/cipher allowances and require current vetted cryptographic suites."),
                                                            {trIntel("Configuration reference only; the software stack's actual negotiated protocol/cipher, usage and exposure are not verified.")},
                                                            {lineEvidence(doc, lineOffset + static_cast<uint64_t>(cm.capturedStart()), static_cast<uint64_t>(cm.capturedLength()), QStringLiteral("line %1: %2").arg(lineNo).arg(safeLine(line)))},
                                                            {QStringLiteral("cryptography")});
                            sink.add(std::move(f), capPerRule);
                        }
                    }
                }
            }
            if (scanStartup) {
                auto checkStartup = [&](const QRegularExpression &re, const QString &label, const QString &severity, const QString &tag) {
                    auto m = re.match(line);
                    if (!m.hasMatch())
                        return;
                    const QString subject = QStringLiteral("%1|line:%2|%3|%4").arg(doc.path).arg(lineNo).arg(tag, textHash16(line));
                    FirmwareFinding f = makeFinding(QStringLiteral("FSI-CFG-004"), trIntel("Suspicious startup script pattern"),
                                                    QStringLiteral("startup_scripts"), severity, QStringLiteral("heuristic"),
                                                    doc.path, subject,
                                                    trIntel("Startup script line %1 matched pattern: %2.").arg(lineNo).arg(label),
                                                    trIntel("Replace unsafe provisioning/permission patterns with authenticated integrity-checked updates and least-privilege modes."),
                                                    {trIntel("Static script text only; the command may be unreachable, conditional, disabled or intentional, and remote content was not accessed.")},
                                                    {lineEvidence(doc, lineOffset + static_cast<uint64_t>(m.capturedStart()), static_cast<uint64_t>(m.capturedLength()),
                                                                  QStringLiteral("line %1: %2").arg(lineNo).arg(safeLine(redactUrlQueries(line))))},
                                                    {QStringLiteral("startup"), tag});
                    sink.add(std::move(f), capPerRule);
                };
                checkStartup(startupPipeRe, trIntel("remote download piped to a shell"), QStringLiteral("high"), QStringLiteral("download_pipe"));
                checkStartup(startupNetcatRe, trIntel("netcat command execution option"), QStringLiteral("high"), QStringLiteral("netcat_exec"));
                checkStartup(startupChmodRe, trIntel("recursive/world-writable chmod in startup script"), QStringLiteral("medium"), QStringLiteral("chmod_777"));
                if (isTelnetConfigPath(doc.path)) {
                    auto tm = telnetStartRe.match(line);
                    if (tm.hasMatch()) {
                        const QString subject = QStringLiteral("%1|line:%2|telnet_start|%3").arg(doc.path).arg(lineNo).arg(textHash16(line));
                        FirmwareFinding f = makeFinding(QStringLiteral("FSI-CFG-002"), trIntel("Telnet service enabled in configuration"),
                                                        QStringLiteral("network_configuration"), QStringLiteral("high"), QStringLiteral("confirmed"),
                                                        doc.path, subject,
                                                        trIntel("Startup script line %1 invokes telnetd.").arg(lineNo),
                                                        trIntel("Disable telnet and replace it with authenticated encrypted management."),
                                                        {trIntel("Script invocation only; service start success, reachability and authentication state are not verified.")},
                                                        {lineEvidence(doc, lineOffset + static_cast<uint64_t>(tm.capturedStart()), static_cast<uint64_t>(tm.capturedLength()), QStringLiteral("line %1: %2").arg(lineNo).arg(safeLine(line)))},
                                                        {QStringLiteral("network"), QStringLiteral("telnet")});
                        sink.add(std::move(f), capPerRule);
                    }
                }
            }
            if (nl >= bytes.size())
                break;
            start = nl + 1;
        }
    }

    // Custom rule pack scanning (explicit owner configuration; bounded matches/evidence).
    if (customPack.ok) {
        struct CompiledCustom {
            const SecurityCustomRule *rule;
            QRegularExpression re;
        };
        QVector<CompiledCustom> compiled;
        for (const SecurityCustomRule &r : customPack.rules) {
            if (!ruleEnabled(r.id, options))
                continue;
            CompiledCustom c{&r, QRegularExpression(r.pattern)};
            if (c.re.isValid())
                compiled.append(std::move(c));
        }
        for (const DocText *docPtr : docs) {
            token.throwIfCancelled();
            const DocText &doc = *docPtr;
            if (doc.bytes.isEmpty())
                continue;
            for (const CompiledCustom &cc : compiled) {
                const SecurityCustomRule &r = *cc.rule;
                const bool applies = (doc.config && r.appliesTo.contains(QStringLiteral("config"))) ||
                                     (doc.startup && r.appliesTo.contains(QStringLiteral("startup_script"))) ||
                                     (doc.web && r.appliesTo.contains(QStringLiteral("web_asset"))) ||
                                     (r.appliesTo.contains(QStringLiteral("text_file")) && (doc.config || doc.startup || doc.web || doc.script));
                if (!applies)
                    continue;
                const QByteArray &bytes = doc.bytes;
                qsizetype start = 0;
                qsizetype lineNo = 0;
                while (start <= bytes.size()) {
                    token.throwIfCancelled();
                    qsizetype nl = bytes.indexOf('\n', start);
                    if (nl < 0)
                        nl = bytes.size();
                    const QString line = QString::fromUtf8(bytes.mid(start, nl - start).left(4096));
                    ++lineNo;
                    if (lineNo > 20000)
                        break;
                    auto it = cc.re.globalMatch(line);
                    int matchesOnLine = 0;
                    while (it.hasNext() && matchesOnLine < 4) {
                        const QRegularExpressionMatch m = it.next();
                        if (!m.hasMatch())
                            break;
                        ++matchesOnLine;
                        QString redactedLine = line;
                        if (m.capturedLength() > 0) {
                            const qsizetype s = m.capturedStart();
                            const qsizetype l = m.capturedLength();
                            if (s >= 0 && l > 0 && s + l <= redactedLine.size())
                                redactedLine.replace(s, l, QStringLiteral("[redacted]"));
                        }
                        const QString subject = QStringLiteral("%1|line:%2|%3|%4").arg(doc.path).arg(lineNo).arg(r.id, textHash16(line));
                        FirmwareFinding f = makeFinding(r.id, r.title, r.category, r.severity, r.confidence, doc.path, subject,
                                                        r.explanation,
                                                        r.remediation,
                                                        r.limitations,
                                                        {lineEvidence(doc, static_cast<uint64_t>(start) + static_cast<uint64_t>(m.capturedStart()),
                                                                      static_cast<uint64_t>(m.capturedLength()),
                                                                      QStringLiteral("line %1: %2").arg(lineNo).arg(safeLine(redactedLine)))},
                                                        {QStringLiteral("custom"), QStringLiteral("rule_pack") + QStringLiteral(":") + customPack.id.left(32)});
                        f.tags.append(QStringLiteral("rule_pack_sha256:") + customPack.sha256.left(16));
                        sink.add(std::move(f), capPerRule);
                    }
                    if (nl >= bytes.size())
                        break;
                    start = nl + 1;
                }
            }
        }
    }

    // Filesystem permission findings from parsed embedded metadata.
    if (input.inventory) {
        for (const FirmwareInventoryEntry &e : *input.inventory) {
            token.throwIfCancelled();
            if (e.mode == 0 || e.className == QStringLiteral("symlink") || e.className == QStringLiteral("hardlink"))
                continue;
            if (e.className != QStringLiteral("file") && e.className != QStringLiteral("directory"))
                continue;
            FirmwareEvidenceRef ev;
            ev.kind = QStringLiteral("file_path");
            ev.label = trIntel("Embedded filesystem metadata");
            ev.path = e.path;
            ev.nodeIndex = e.nodeIndex;
            ev.offset = 0;
            ev.sha256 = e.sha256;
            ev.provenance = e.provenance;
            ev.detail = trIntel("mode %1; uid %2; gid %3; class %4; category %5").arg(modeOctal(e.mode)).arg(e.uid).arg(e.gid).arg(e.className, e.category);
            ev.confidence = QStringLiteral("confirmed");
            if (e.className == QStringLiteral("file") && (e.setuid || e.setgid)) {
                const QString bits = QStringList{e.setuid ? QStringLiteral("setuid") : QString(), e.setgid ? QStringLiteral("setgid") : QString()}.join(QLatin1Char('+'));
                const bool rootSetuid = e.setuid && e.uid == 0;
                const QString severity = rootSetuid ? QStringLiteral("high") : QStringLiteral("medium");
                const QString subject = QStringLiteral("%1|%2|%3").arg(e.path, modeOctal(e.mode), bits);
                FirmwareFinding f = makeFinding(QStringLiteral("FSI-PERM-001"), trIntel("Setuid or setgid file permission"),
                                                QStringLiteral("dangerous_permissions"), severity, QStringLiteral("confirmed"),
                                                e.path, subject,
                                                trIntel("Embedded file '%1' has mode %2 with %3 bit(s) set (uid %4, gid %5).").arg(e.path.left(200), modeOctal(e.mode), bits).arg(e.uid).arg(e.gid),
                                                trIntel("Remove setuid/setgid bits unless strictly required and drop privileges in the application."),
                                                {trIntel("Permission bits are parsed embedded metadata; runtime mount options, LSM policy and actual privilege transitions are not verified.")},
                                                {ev}, {QStringLiteral("permissions")});
                sink.add(std::move(f), capPerRule);
            }
            if (e.className == QStringLiteral("file") && e.worldWritable) {
                const bool sensitive = e.executable || e.category == QStringLiteral("config") || e.category == QStringLiteral("startup_service") ||
                                       e.category == QStringLiteral("script");
                const QString severity = sensitive ? QStringLiteral("medium") : QStringLiteral("low");
                const QString subject = QStringLiteral("%1|world_writable|%2").arg(e.path, modeOctal(e.mode));
                FirmwareFinding f = makeFinding(QStringLiteral("FSI-PERM-002"), trIntel("World-writable file"),
                                                QStringLiteral("dangerous_permissions"), severity, QStringLiteral("confirmed"),
                                                e.path, subject,
                                                trIntel("Embedded file '%1' has mode %2, which grants write permission to other users (category %3).").arg(e.path.left(200), modeOctal(e.mode), e.category),
                                                trIntel("Restrict file permissions to the minimum required owner/group and review writable configuration or executable paths."),
                                                {trIntel("Permission bits are parsed embedded metadata; runtime mount flags and ownership enforcement are not verified.")},
                                                {ev}, {QStringLiteral("permissions")});
                sink.add(std::move(f), capPerRule);
            }
        }
    }

    // Certificate signature algorithm observations (static X.509 metadata only).
    if (input.certificates) {
        for (const FirmwareCertificateRecord &c : *input.certificates) {
            token.throwIfCancelled();
            if (!c.parsed)
                continue;
            const QString alg = lowerPath(c.signatureAlgorithm);
            if (!alg.contains(QStringLiteral("md5")) && !alg.contains(QStringLiteral("sha1")))
                continue;
            const bool md5 = alg.contains(QStringLiteral("md5"));
            const QString severity = md5 ? QStringLiteral("medium") : QStringLiteral("low");
            const QString subject = QStringLiteral("%1|cert_sig|%2").arg(c.path, c.sha256.isEmpty() ? alg : c.sha256.left(32));
            FirmwareEvidenceRef ev;
            ev.kind = QStringLiteral("certificate");
            ev.label = trIntel("X.509 signature algorithm metadata");
            ev.path = c.path;
            ev.offset = 0;
            ev.sha256 = c.sha256;
            ev.provenance = c.provenance;
            ev.detail = trIntel("signatureAlgorithm=%1; publicKeyAlgorithm=%2; subject=%3").arg(c.signatureAlgorithm.left(100), c.publicKeyAlgorithm.left(80), c.subject.left(160));
            ev.confidence = QStringLiteral("confirmed");
            FirmwareFinding f = makeFinding(QStringLiteral("FSI-CRYPTO-001"), trIntel("Legacy cryptographic algorithm or protocol reference"),
                                            QStringLiteral("legacy_cryptography"), severity, QStringLiteral("confirmed"),
                                            c.path, subject,
                                            trIntel("Embedded certificate '%1' is signed with legacy algorithm '%2'.").arg(c.path.left(200), c.signatureAlgorithm.left(100)),
                                            trIntel("Replace certificates using legacy signature algorithms with certificates using current vetted algorithms."),
                                            {trIntel("X.509 metadata is parsed structurally; signature validity, trust chain and actual protocol usage were not verified.")},
                                            {ev}, {QStringLiteral("cryptography"), QStringLiteral("certificate")});
            sink.add(std::move(f), capPerRule);
        }
    }

    // Legacy crypto imports and hardening gaps in static executable metadata.
    if (input.binaries) {
        static const QStringList legacySymbols = {QStringLiteral("MD5_Init"), QStringLiteral("MD5_Update"), QStringLiteral("MD5_Final"),
                                                  QStringLiteral("SHA1_Init"), QStringLiteral("SHA1_Update"), QStringLiteral("SHA1_Final"),
                                                  QStringLiteral("DES_set_key"), QStringLiteral("DES_set_key_unchecked"), QStringLiteral("DES_ecb_encrypt"),
                                                  QStringLiteral("RC4_set_key"), QStringLiteral("RC4")};
        for (const FirmwareBinaryRecord &b : *input.binaries) {
            token.throwIfCancelled();
            int symbolFindings = 0;
            for (const QString &sym : b.importedSymbols) {
                if (!legacySymbols.contains(sym) || symbolFindings >= 8)
                    continue;
                ++symbolFindings;
                const QString subject = QStringLiteral("%1|import|%2").arg(b.path, sym);
                FirmwareEvidenceRef ev;
                ev.kind = QStringLiteral("binary");
                ev.label = trIntel("Executable imported symbol");
                ev.path = b.path;
                ev.nodeIndex = b.nodeIndex;
                ev.offset = 0;
                ev.sha256 = b.sha256;
                ev.provenance = b.provenance;
                ev.detail = trIntel("imported symbol %1 (%2, %3)").arg(sym, b.format, b.architecture);
                ev.confidence = QStringLiteral("confirmed");
                FirmwareFinding f = makeFinding(QStringLiteral("FSI-CRYPTO-001"), trIntel("Legacy cryptographic algorithm or protocol reference"),
                                                QStringLiteral("legacy_cryptography"), QStringLiteral("medium"), QStringLiteral("heuristic"),
                                                b.path, subject,
                                                trIntel("Executable '%1' imports legacy cryptographic symbol '%2'.").arg(b.path.left(200), sym),
                                                trIntel("Review cryptographic usage and migrate to current algorithms if this code path protects sensitive data."),
                                                {trIntel("Imported symbol presence alone does not establish that the function is called, reachable or used for security-sensitive data.")},
                                                {ev}, {QStringLiteral("cryptography"), QStringLiteral("executable")});
                sink.add(std::move(f), capPerRule);
            }
            if (options.includeHeuristics) {
                for (const FirmwareHardeningIndicator &h : b.hardening) {
                    if ((h.id == QStringLiteral("wx_segment") || h.id == QStringLiteral("wx_section")) && h.status == QStringLiteral("present")) {
                        const QString subject = QStringLiteral("%1|%2").arg(b.path, h.id);
                        FirmwareEvidenceRef ev;
                        ev.kind = QStringLiteral("binary");
                        ev.label = trIntel("Executable memory-permission metadata");
                        ev.path = b.path;
                        ev.nodeIndex = b.nodeIndex;
                        ev.offset = h.offset;
                        ev.sha256 = b.sha256;
                        ev.provenance = b.provenance;
                        ev.detail = h.detail.left(320);
                        ev.confidence = QStringLiteral("confirmed");
                        FirmwareFinding f = makeFinding(QStringLiteral("FSI-HARDEN-002"), trIntel("Writable and executable memory region"),
                                                        QStringLiteral("missing_hardening"), QStringLiteral("medium"), QStringLiteral("heuristic"),
                                                        b.path, subject,
                                                        trIntel("Executable '%1' (%2, %3): %4").arg(b.path.left(200), b.format, b.architecture, h.detail.left(240)),
                                                        trIntel("Split writable and executable permissions and review whether this memory region is required at runtime."),
                                                        {trIntel("Declared header/section flags only; runtime page permissions and exploitability are not verified.")},
                                                        {ev}, {QStringLiteral("hardening"), QStringLiteral("executable")});
                        sink.add(std::move(f), capPerRule);
                        continue;
                    }
                    if (h.status != QStringLiteral("absent"))
                        continue;
                    if (h.id == QStringLiteral("canary") && b.strippedForSymbols)
                        continue;
                    const bool medium = h.id == QStringLiteral("nx") || h.id == QStringLiteral("aslr") ||
                                        h.id == QStringLiteral("pie") || h.id == QStringLiteral("relro");
                    const QString severity = medium ? QStringLiteral("medium") : QStringLiteral("low");
                    const QString subject = QStringLiteral("%1|%2").arg(b.path, h.id);
                    FirmwareEvidenceRef ev;
                    ev.kind = QStringLiteral("binary");
                    ev.label = trIntel("Executable hardening metadata");
                    ev.path = b.path;
                    ev.nodeIndex = b.nodeIndex;
                    ev.offset = h.offset;
                    ev.sha256 = b.sha256;
                    ev.provenance = b.provenance;
                    ev.detail = h.detail.left(320);
                    ev.confidence = h.confidence;
                    FirmwareFinding f = makeFinding(QStringLiteral("FSI-HARDEN-001"), trIntel("Missing binary hardening indicator"),
                                                    QStringLiteral("missing_hardening"), severity, h.confidence,
                                                    b.path, subject,
                                                    trIntel("Executable '%1' (%2, %3): hardening feature '%4' is reported absent. %5")
                                                        .arg(b.path.left(200), b.format, b.architecture, h.label, h.detail.left(240)),
                                                    trIntel("Enable the applicable compiler/linker hardening option and rebuild; verify runtime loader/kernel enforcement separately."),
                                                    {trIntel("Derived from static header/section/import metadata; runtime enforcement and exploitability are not established.")},
                                                    {ev}, {QStringLiteral("hardening"), QStringLiteral("executable")});
                    sink.add(std::move(f), capPerRule);
                }
            }
        }
    }

    // Android boot image header command-line directives (parsed static metadata; not runtime verification).
    if (input.embedded) {
        for (const EmbeddedNode &node : input.embedded->nodes) {
            token.throwIfCancelled();
            if (node.formatId != QStringLiteral("container.android-boot"))
                continue;
            const QString cmdline = node.attributes.value(QStringLiteral("cmdline")).toString();
            if (cmdline.trimmed().isEmpty())
                continue;
            const QStringList tokens = androidBootCmdlineTokens(cmdline);
            const QString path = node.path.isEmpty() ? QStringLiteral("/android-boot") : node.path;
            const int headerVersion = node.attributes.value(QStringLiteral("headerVersion")).toInt();
            auto emitBootFinding = [&](const QString &ruleId, const QString &title, const QString &tokenText,
                                       const QString &explanation, const QString &remediation, const QString &limitation,
                                       const QStringList &tags) {
                const QString subject = QStringLiteral("%1|android_boot|%2").arg(path, tokenText);
                FirmwareEvidenceRef ev;
                ev.kind = QStringLiteral("android_boot_cmdline");
                ev.label = trIntel("Android boot header command line");
                ev.path = path;
                ev.nodeIndex = node.index;
                ev.offset = node.originalOffset == kInvalidOffset ? 0 : node.originalOffset;
                ev.length = static_cast<uint64_t>(cmdline.toUtf8().size());
                ev.sha256 = node.sha256;
                ev.provenance = node.provenance;
                ev.detail = trIntel("headerVersion=%1; exact parsed token: %2; cmdline is bounded declared header metadata").arg(headerVersion).arg(tokenText.left(120));
                ev.confidence = QStringLiteral("confirmed");
                FirmwareFinding f = makeFinding(ruleId, title, QStringLiteral("boot_configuration"), QStringLiteral("medium"), QStringLiteral("confirmed"),
                                                path, subject, explanation, remediation, {limitation}, {ev}, tags);
                sink.add(std::move(f), capPerRule);
            };
            if (ruleEnabled(QStringLiteral("FSI-BOOT-001"), options)) {
                for (const QString &tok : tokens) {
                    const QString lower = tok.toLower();
                    if (lower == QStringLiteral("androidboot.selinux=permissive")) {
                        emitBootFinding(QStringLiteral("FSI-BOOT-001"), trIntel("Android boot image command line declares permissive SELinux mode"),
                                        tok, trIntel("Android boot image '%1' header command line declares '%2' (header v%3).").arg(path.left(200), tok.left(120)).arg(headerVersion),
                                        trIntel("Review whether permissive SELinux is intentional for the product; use enforcing mode in production firmware where required and verify bootloader policy."),
                                        trIntel("Parsed static header directive only; bootloader overrides, kernel command-line handling, runtime SELinux state and device security impact are not verified."),
                                        {QStringLiteral("android"), QStringLiteral("boot_configuration"), QStringLiteral("selinux")});
                        break;
                    }
                }
            }
            if (ruleEnabled(QStringLiteral("FSI-BOOT-002"), options)) {
                for (const QString &tok : tokens) {
                    const QString lower = tok.toLower();
                    if (lower == QStringLiteral("androidboot.veritymode=disabled") || lower == QStringLiteral("androidboot.vbmeta.disabled=1")) {
                        emitBootFinding(QStringLiteral("FSI-BOOT-002"), trIntel("Android boot image command line indicates disabled verification"),
                                        tok, trIntel("Android boot image '%1' header command line declares '%2' (header v%3).").arg(path.left(200), tok.left(120)).arg(headerVersion),
                                        trIntel("Verify Android Verified Boot/dm-verity configuration and bootloader enforcement; do not rely on cmdline bytes alone to determine runtime verification state."),
                                        trIntel("Declared boot header command-line directive only; whether dm-verity/AVB is active, enforced or bypassed at runtime and other partitions/certificates are not verified."),
                                        {QStringLiteral("android"), QStringLiteral("boot_configuration"), QStringLiteral("verified_boot")});
                        break;
                    }
                }
            }
            if (ruleEnabled(QStringLiteral("FSI-BOOT-003"), options)) {
                for (const QString &tok : tokens) {
                    const QString lower = tok.toLower();
                    if (lower == QStringLiteral("ro.debuggable=1") || lower == QStringLiteral("ro.secure=0") ||
                        lower == QStringLiteral("ro.adb.secure=0")) {
                        emitBootFinding(QStringLiteral("FSI-BOOT-003"), trIntel("Android boot image command line enables debug/root authorization indicators"),
                                        tok, trIntel("Android boot image '%1' header command line declares '%2' (header v%3).").arg(path.left(200), tok.left(120)).arg(headerVersion),
                                        trIntel("Confirm that debug/root/ADB authorization properties are appropriate for the firmware build and disable them in production images."),
                                        trIntel("Declared boot header command-line property only; property override order, runtime property values, ADB availability and access control are not verified."),
                                        {QStringLiteral("android"), QStringLiteral("boot_configuration"), QStringLiteral("debug")});
                        break;
                    }
                }
            }
        }
    }

    // UEFI executable modules without observed certificate-table metadata: conservative, non-claiming observation.
    if (input.uefi && input.uefi->isUefi && options.includeHeuristics) {
        for (const UefiModuleRecord &m : input.uefi->modules) {
            token.throwIfCancelled();
            const bool executableModule = !m.executableFormats.isEmpty() || m.sectionTypes.contains(QStringLiteral("pe32")) ||
                                          m.sectionTypes.contains(QStringLiteral("te"));
            if (!executableModule || !m.supported || m.hasCertificateTableMetadata)
                continue;
            const QString subject = QStringLiteral("%1|uefi_module|no_certificate_table_metadata").arg(m.artifactPath);
            FirmwareEvidenceRef ev;
            ev.kind = QStringLiteral("uefi_module");
            ev.label = trIntel("UEFI FFS executable module metadata");
            ev.path = m.artifactPath;
            ev.nodeIndex = -1;
            ev.offset = m.physicalOffset;
            ev.length = m.size;
            ev.sha256 = m.sha256;
            ev.provenance = m.provenance;
            ev.detail = trIntel("module=%1; guid=%2; role=%3; fileType=%4; formats=%5; architectures=%6; securityState=%7")
                            .arg(m.name.left(160), m.guid.left(80), m.role, m.fileType, m.executableFormats.join(QStringLiteral(",")).left(80),
                                 m.architectures.join(QStringLiteral(",")).left(80), m.securityState)
                            .left(480);
            ev.confidence = QStringLiteral("confirmed");
            FirmwareFinding f = makeFinding(QStringLiteral("FSI-UEFI-001"),
                                            trIntel("UEFI executable module lacks observed certificate-table signature metadata"),
                                            QStringLiteral("unverifiable_artifacts"), QStringLiteral("low"), QStringLiteral("heuristic"),
                                            m.artifactPath, subject,
                                            trIntel("UEFI executable module '%1' (GUID %2, role %3) has no observed PE/TE certificate-table metadata in static analysis. This is a conservative verification reminder, not a claim that the module is unsigned, untrusted or malicious.")
                                                .arg(m.name.left(160), m.guid.isEmpty() ? trIntel("unknown") : m.guid.left(80), m.role),
                                            trIntel("Verify module signing and Secure Boot/authentication policy with dedicated trusted verification procedures; do not infer trust from certificate presence either."),
                                            {trIntel("Absence of observed certificate-table metadata does not prove the module is unsigned or malicious; signatures may be stored/verified outside the module, and signature validity/trust chains/Secure Boot state were not verified.")},
                                            {ev}, {QStringLiteral("uefi"), QStringLiteral("signature_metadata")});
            f.affectedComponent = m.id;
            sink.add(std::move(f), capPerRule);
        }
    }

    // Offline advisory matches (never fabricated; only present when dataset matched an observed version).
    if (input.components && options.includeHeuristics) {
        int advCount = 0;
        QHash<QString, const FirmwareInventoryEntry *> inventoryByPath;
        if (input.inventory) {
            for (const FirmwareInventoryEntry &e : *input.inventory)
                inventoryByPath.insert(e.path, &e);
        }
        for (const AdvisoryMatch &m : input.components->advisories) {
            token.throwIfCancelled();
            if (advCount >= std::max(1, options.maxAdvisoryFindings))
                break;
            if (m.advisoryId.trimmed().isEmpty() || m.componentId.trimmed().isEmpty())
                continue;
            ++advCount;
            QString compPath;
            for (const ComponentFinding &c : input.components->components) {
                if (c.id == m.componentId && !c.sourcePaths.isEmpty()) {
                    compPath = normalizeFirmwarePath(c.sourcePaths.front());
                    break;
                }
            }
            const bool confirmedMatch = m.matchState == QStringLiteral("confirmed_version_match");
            const QString confidence = confirmedMatch ? QStringLiteral("confirmed") : QStringLiteral("probable");
            const QString subject = QStringLiteral("%1|%2|%3|%4").arg(m.componentId, m.advisoryId, m.matchedVersion, m.matchState);
            FirmwareEvidenceRef ev;
            ev.kind = QStringLiteral("component");
            ev.label = trIntel("Offline advisory dataset match");
            ev.path = compPath;
            ev.sha256 = inventoryByPath.contains(compPath) ? inventoryByPath.value(compPath)->sha256 : QString();
            ev.detail = trIntel("component=%1; matchedVersion=%2; advisory=%3; matchState=%4; dataset=%5")
                            .arg(m.componentId.left(80), m.matchedVersion.left(64), m.advisoryId.left(128), m.matchState, m.source.left(160));
            ev.confidence = confidence;
            const QString summary = m.summary.trimmed().isEmpty() ? trIntel("No summary text supplied by dataset.") : m.summary.left(400);
            FirmwareFinding f = makeFinding(QStringLiteral("FSI-ADV-001"), trIntel("Potential offline advisory version match"),
                                            QStringLiteral("outdated_components"), QStringLiteral("medium"), confidence,
                                            compPath, subject,
                                            trIntel("Component '%1' with observed version '%2' matched advisory record '%3' from the configured offline dataset (%4). Dataset summary: %5")
                                                .arg(m.componentName.left(160), m.matchedVersion.left(64), m.advisoryId.left(128), m.source.left(120), summary),
                                            trIntel("Verify component identity/version and advisory affected-version semantics against authoritative sources; do not treat this match as confirmed vulnerability applicability."),
                                            {m.applicabilityNote.isEmpty() ? trIntel("Version string match only; vulnerability applicability, exploitability and affected build configuration were not verified.") : m.applicabilityNote},
                                            {ev}, {QStringLiteral("component"), QStringLiteral("advisory")});
            f.affectedComponent = m.componentId;
            f.tags.append(QStringLiteral("advisory_dataset"));
            sink.add(std::move(f), capPerRule);
        }
    }

    // Deterministic order: severity, category, rule, path, offset, stable id.
    auto sevRank = [](const QString &s) {
        if (s == QStringLiteral("high"))
            return 0;
        if (s == QStringLiteral("medium"))
            return 1;
        if (s == QStringLiteral("low"))
            return 2;
        return 3;
    };
    std::sort(sink.findings.begin(), sink.findings.end(), [&](const FirmwareFinding &a, const FirmwareFinding &b) {
        const int ra = sevRank(a.severity);
        const int rb = sevRank(b.severity);
        if (ra != rb)
            return ra < rb;
        if (a.category != b.category)
            return a.category < b.category;
        if (a.ruleId != b.ruleId)
            return a.ruleId < b.ruleId;
        if (a.affectedPath != b.affectedPath)
            return a.affectedPath < b.affectedPath;
        const uint64_t oa = a.evidence.isEmpty() ? 0 : a.evidence.front().offset;
        const uint64_t ob = b.evidence.isEmpty() ? 0 : b.evidence.front().offset;
        if (oa != ob)
            return oa < ob;
        return a.id < b.id;
    });
    for (const QString &w : sink.warnings) {
        if (w == QStringLiteral("finding_cap")) {
            result.warnings.append(trIntel("Finding limit (%1) reached; additional findings were truncated.").arg(sink.maxFindings));
        } else if (w.startsWith(QStringLiteral("rule_cap:"))) {
            result.warnings.append(trIntel("Per-rule match limit reached for %1; additional matches were truncated.").arg(w.mid(9).left(80)));
        }
    }
    result.findings = sink.findings;
    if (input.components) {
        for (const AdvisoryMatch &a : input.components->advisories) {
            FirmwareAdvisoryRecord r;
            r.advisoryId = a.advisoryId;
            r.componentId = a.componentId;
            r.componentName = a.componentName;
            r.matchedVersion = a.matchedVersion;
            r.matchState = a.matchState;
            r.summary = a.summary;
            r.source = a.source;
            r.applicabilityNote = a.applicabilityNote;
            result.advisories.append(std::move(r));
        }
    }
    result.limitations.append(trIntel("Static security analysis only; no firmware, script or binary is executed, booted or emulated, and absence of findings does not establish that the firmware image is secure."));
    result.limitations.append(trIntel("Rules are bounded heuristic/structural checks with documented false-positive and false-negative limits; review evidence against the actual product and threat model."));
    result.limitations.append(trIntel("Offline vulnerability correlation is limited to an explicitly configured owner-supplied dataset and exact/prefix version string matching; no CVE, CVSS, exploitability or affected-product claim is fabricated."));
    result.ok = true;
    if (progress)
        progress(100, 100);
    return result;
}

} // namespace fs
