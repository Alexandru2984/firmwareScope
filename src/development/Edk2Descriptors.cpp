#include "development/Edk2Descriptors.h"

#include "lab/LabCommon.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QStringDecoder>

#include <algorithm>

namespace fs {
namespace {

constexpr qint64 kMaxDescriptorBytes = 4 * 1024 * 1024;
constexpr int kMaxDescriptorLines = 12000;
constexpr int kMaxLineLength = 4096;
constexpr int kMaxDeclarations = 8192;

QString normalizeArch(const QString &arch)
{
    const QString a = arch.trimmed().toUpper();
    if (a.isEmpty() || a == QStringLiteral("COMMON"))
        return {};
    return a.left(64);
}

void addDiag(Edk2DescriptorBase &m, const QString &severity, const QString &code, const QString &message,
             int line, const QString &raw)
{
    if (m.diagnostics.size() >= 512) {
        m.truncated = true;
        return;
    }
    DescriptorDiagnostic d;
    d.severity = severity;
    d.code = code;
    d.message = message.left(900);
    d.location.path = m.path;
    d.location.line = line;
    d.location.text = raw.left(240);
    d.category = QStringLiteral("parser");
    m.diagnostics.append(d);
}

bool readDescriptorText(const QString &path, QByteArray &bytes, QString &text, Edk2DescriptorBase &base, QString *error)
{
    base.kind = QString();
    base.path = path.left(500);
    base.ok = false;
    if (path.trimmed().isEmpty()) {
        if (error)
            *error = trDev("Descriptor path is empty.");
        addDiag(base, QStringLiteral("error"), QStringLiteral("empty_path"), trDev("Descriptor path is empty."), 0, {});
        return false;
    }
    QString rerr;
    if (!labReadRegularFile(path, kMaxDescriptorBytes, bytes, &rerr)) {
        if (error)
            *error = rerr;
        addDiag(base, QStringLiteral("error"), QStringLiteral("read_failed"), rerr, 0, {});
        return false;
    }
    base.size = bytes.size();
    base.sha256 = labSha256Bytes(bytes);
    if (bytes.contains('\0')) {
        const QString msg = trDev("Descriptor contains NUL bytes and is treated as binary/unsupported data.");
        if (error)
            *error = msg;
        addDiag(base, QStringLiteral("error"), QStringLiteral("binary_descriptor"), msg, 0, {});
        return false;
    }
    QStringDecoder decoder(QStringConverter::Utf8);
    text = decoder.decode(bytes);
    if (decoder.hasError()) {
        const QString msg = trDev("Descriptor is not valid UTF-8 text.");
        if (error)
            *error = msg;
        addDiag(base, QStringLiteral("error"), QStringLiteral("invalid_encoding"), msg, 0, {});
        return false;
    }
    if (text.size() > kMaxDescriptorBytes) {
        const QString msg = trDev("Descriptor text exceeds the bounded read size.");
        if (error)
            *error = msg;
        addDiag(base, QStringLiteral("error"), QStringLiteral("too_large"), msg, 0, {});
        return false;
    }
    if (error)
        error->clear();
    return true;
}

struct LogicalLine {
    int number = 0;
    QString raw;
    QString content; // comment-stripped, trimmed
    QString section;
    QString arch;
    QString archRaw;
    bool conditional = false;
    bool directive = false;
    bool macro = false;
};

QString stripComment(const QString &line)
{
    QChar quote;
    QChar prev;
    for (qsizetype i = 0; i < line.size(); ++i) {
        const QChar c = line.at(i);
        if (!quote.isNull()) {
            if (c == quote && prev != QLatin1Char('\\'))
                quote = QChar();
        } else if (c == QLatin1Char('"') || c == QLatin1Char('\'')) {
            quote = c;
        } else if (c == QLatin1Char('#')) {
            return line.left(i);
        }
        prev = c;
    }
    return line;
}

struct SectionHeader {
    QString name;
    QString arch;
};

SectionHeader parseSectionHeader(const QString &header)
{
    SectionHeader out;
    const QString inner = header.mid(1, header.size() - 2).trimmed();
    const qsizetype dot = inner.indexOf(QLatin1Char('.'));
    if (dot < 0) {
        out.name = inner.trimmed().toUpper();
        return out;
    }
    out.name = inner.left(dot).trimmed().toUpper();
    out.arch = normalizeArch(inner.mid(dot + 1));
    return out;
}

bool parseLineKeyValue(const QString &content, QString &key, QString &value)
{
    const qsizetype eq = content.indexOf(QLatin1Char('='));
    if (eq <= 0)
        return false;
    key = content.left(eq).trimmed();
    value = content.mid(eq + 1).trimmed();
    return !key.isEmpty();
}

QString sectionBase(const QString &section)
{
    return section.left(200);
}

bool isPcdSection(const QString &section)
{
    return section.startsWith(QStringLiteral("PCDS"));
}

QString pcdTypeFromSection(const QString &section)
{
    const QString s = section;
    if (s.contains(QStringLiteral("FEATUREFLAG")))
        return QStringLiteral("FeatureFlag");
    if (s.contains(QStringLiteral("FIXEDATBUILD")))
        return QStringLiteral("FixedAtBuild");
    if (s.contains(QStringLiteral("PATCHABLEINMODULE")))
        return QStringLiteral("PatchableInModule");
    if (s.contains(QStringLiteral("DYNAMICEX")))
        return QStringLiteral("DynamicExDefault");
    if (s.contains(QStringLiteral("DYNAMIC")))
        return QStringLiteral("DynamicDefault");
    return QStringLiteral("Unknown");
}

Edk2PcdDeclaration parsePcdDeclaration(const QString &content, const QString &arch, const QString &section, int line, const QString &raw)
{
    Edk2PcdDeclaration p;
    p.pcdType = pcdTypeFromSection(section);
    p.architecture = arch;
    p.raw = raw.left(240);
    p.line = line;
    QString token = content.trimmed();
    const qsizetype bar = token.indexOf(QLatin1Char('|'));
    if (bar >= 0) {
        p.value = token.mid(bar + 1).trimmed().left(300);
        token = token.left(bar).trimmed();
    }
    const qsizetype eq = token.indexOf(QLatin1Char('='));
    if (eq >= 0) {
        p.value = token.mid(eq + 1).trimmed().left(300);
        token = token.left(eq).trimmed();
    }
    const qsizetype dot = token.lastIndexOf(QLatin1Char('.'));
    if (dot > 0) {
        p.tokenSpace = token.left(dot).trimmed().left(160);
        p.name = token.mid(dot + 1).trimmed().left(160);
    } else {
        p.name = token.left(200);
    }
    return p;
}

struct ScanResult {
    QVector<LogicalLine> lines;
    bool ok = true;
    bool truncated = false;
};

ScanResult scanText(const QString &text, Edk2DescriptorBase &model, const CancellationToken &token)
{
    ScanResult out;
    const QStringList rawLines = text.split(QLatin1Char('\n'), Qt::KeepEmptyParts);
    if (rawLines.size() > kMaxDescriptorLines) {
        out.truncated = true;
        model.truncated = true;
        addDiag(model, QStringLiteral("warning"), QStringLiteral("line_bound"), trDev("Descriptor exceeds the %1-line bound; remaining lines were ignored.").arg(kMaxDescriptorLines), 0, {});
    }
    QString section;
    QString arch;
    QString archRaw;
    int conditionalDepth = 0;
    QSet<QString> seenSections;
    int number = 0;
    for (const QString &rawLine : rawLines.mid(0, kMaxDescriptorLines)) {
        token.throwIfCancelled();
        ++number;
        QString line = rawLine;
        if (line.endsWith(QLatin1Char('\r')))
            line.chop(1);
        if (line.size() > kMaxLineLength) {
            model.truncated = true;
            addDiag(model, QStringLiteral("warning"), QStringLiteral("line_too_long"), trDev("Descriptor line %1 exceeds the %2-character bound and was truncated.").arg(number).arg(kMaxLineLength), number, line.left(240));
            line = line.left(kMaxLineLength);
        }
        QString stripped = stripComment(line).trimmed();
        if (stripped.isEmpty())
            continue;
        LogicalLine ll;
        ll.number = number;
        ll.raw = line.left(240);
        ll.content = stripped.left(kMaxLineLength);
        if (stripped.startsWith(QLatin1Char('!'))) {
            ll.directive = true;
            ll.conditional = true;
            const QString d = stripped.section(QRegularExpression(QStringLiteral("\\s+")), 0, 0).toLower();
            if (d == QStringLiteral("!if") || d == QStringLiteral("!ifdef") || d == QStringLiteral("!ifndef"))
                ++conditionalDepth;
            else if (d == QStringLiteral("!endif")) {
                if (conditionalDepth > 0)
                    --conditionalDepth;
                else
                    addDiag(model, QStringLiteral("warning"), QStringLiteral("unmatched_conditional"), trDev("Unmatched !endif directive at line %1; conditional scope is not evaluated.").arg(number), number, ll.raw);
            } else if (d == QStringLiteral("!include")) {
                addDiag(model, QStringLiteral("warning"), QStringLiteral("unsupported_include"), trDev("!include at line %1 is preserved as data and is not resolved or executed.").arg(number), number, ll.raw);
            } else if (d == QStringLiteral("!error")) {
                addDiag(model, QStringLiteral("warning"), QStringLiteral("conditional_error_directive"), trDev("!error directive at line %1 is recorded as unsupported conditional data, not executed.").arg(number), number, ll.raw);
            }
            if (!model.conditionalDirectives.contains(stripped))
                model.conditionalDirectives.append(stripped.left(200));
            model.conditionalDirectives = model.conditionalDirectives.mid(0, 128);
            continue;
        }
        if (stripped.startsWith(QLatin1Char('[')) && stripped.endsWith(QLatin1Char(']')) && stripped.size() <= 240) {
            const SectionHeader sh = parseSectionHeader(stripped);
            section = sh.name;
            arch = sh.arch;
            const QString inner = stripped.mid(1, stripped.size() - 2).trimmed();
            const qsizetype dotPos = inner.indexOf(QLatin1Char('.'));
            archRaw = dotPos >= 0 ? inner.mid(dotPos + 1).trimmed() : QString();
            ll.section = section;
            ll.arch = arch;
            ll.archRaw = archRaw;
            ll.conditional = conditionalDepth > 0;
            if (!section.isEmpty() && !seenSections.contains(section + QLatin1Char('|') + arch)) {
                seenSections.insert(section + QLatin1Char('|') + arch);
                if (model.sectionsSeen.size() < 128)
                    model.sectionsSeen.append(section + (arch.isEmpty() ? QString() : QLatin1Char('.') + arch));
            }
            continue;
        }
        ll.section = section;
        ll.arch = arch;
        ll.archRaw = archRaw;
        ll.conditional = conditionalDepth > 0;
        ll.macro = stripped.contains(QStringLiteral("$(")) || stripped.contains(QStringLiteral("${"));
        if (ll.conditional) {
            model.conditionalDirectives.append(QStringLiteral("line %1: %2").arg(number).arg(stripped.left(180)));
            model.conditionalDirectives = model.conditionalDirectives.mid(0, 128);
        }
        if (ll.macro) {
            addDiag(model, QStringLiteral("info"), QStringLiteral("macro_expression_preserved"), trDev("Macro expression at line %1 is preserved as unresolved declaration data.").arg(number), number, ll.raw);
        }
        out.lines.append(ll);
    }
    return out;
}

void addUnsupportedSection(Edk2DescriptorBase &m, const QString &name, int line, const QString &raw)
{
    if (!m.unsupportedSections.contains(name) && m.unsupportedSections.size() < 128)
        m.unsupportedSections.append(name);
    addDiag(m, QStringLiteral("warning"), QStringLiteral("unsupported_section"), trDev("Descriptor section [%1] is not structurally interpreted; its lines are ignored except for generic diagnostics.").arg(name.left(120)), line, raw);
}

void checkDuplicateTokens(Edk2DescriptorBase &m, const QVector<Edk2DescriptorToken> &tokens, const QString &label)
{
    QSet<QString> seen;
    for (const Edk2DescriptorToken &t : tokens) {
        const QString key = t.name.toLower() + QLatin1Char('|') + t.architecture;
        if (t.name.isEmpty())
            continue;
        if (seen.contains(key)) {
            addDiag(m, QStringLiteral("warning"), QStringLiteral("duplicate_declaration"), trDev("Duplicate %1 declaration '%2'%3.").arg(label, t.name.left(120), t.architecture.isEmpty() ? QString() : QStringLiteral(" [") + t.architecture + QLatin1Char(']')), t.line, t.raw);
        } else {
            seen.insert(key);
        }
    }
}

QJsonArray tokenArray(const QVector<Edk2DescriptorToken> &tokens)
{
    QJsonArray out;
    for (const Edk2DescriptorToken &t : tokens) {
        out.append(QJsonObject{{QStringLiteral("section"), t.section},
                               {QStringLiteral("architecture"), t.architecture},
                               {QStringLiteral("name"), t.name.left(300)},
                               {QStringLiteral("value"), t.value.left(500)},
                               {QStringLiteral("raw"), t.raw.left(240)},
                               {QStringLiteral("line"), t.line},
                               {QStringLiteral("conditionalOrUnsupported"), t.conditionalOrUnsupported}});
    }
    return out;
}

QJsonArray diagnosticArray(const QVector<DescriptorDiagnostic> &diagnostics)
{
    QJsonArray out;
    for (const DescriptorDiagnostic &d : diagnostics.mid(0, 512))
        out.append(descriptorDiagnosticToJson(d));
    return out;
}

QJsonObject baseJson(const Edk2DescriptorBase &b, const QString &schema)
{
    return QJsonObject{
        {QStringLiteral("schema"), schema},
        {QStringLiteral("kind"), b.kind},
        {QStringLiteral("ok"), b.ok},
        {QStringLiteral("path"), b.path.left(500)},
        {QStringLiteral("sha256"), b.sha256},
        {QStringLiteral("size"), static_cast<double>(b.size)},
        {QStringLiteral("sectionsSeen"), QJsonArray::fromStringList(b.sectionsSeen)},
        {QStringLiteral("unsupportedSections"), QJsonArray::fromStringList(b.unsupportedSections)},
        {QStringLiteral("conditionalDirectives"), QJsonArray::fromStringList(b.conditionalDirectives)},
        {QStringLiteral("diagnostics"), diagnosticArray(b.diagnostics)},
        {QStringLiteral("limitations"), QJsonArray::fromStringList(b.limitations)},
        {QStringLiteral("truncated"), b.truncated},
        {QStringLiteral("declarationLevelOnly"), true},
    };
}

void appendUniqueString(QStringList &list, const QString &value)
{
    if (!value.isEmpty() && list.size() < 128 && !list.contains(value))
        list.append(value);
}

} // namespace

bool isEdk2DescriptorExtension(const QString &path)
{
    const QString lower = path.toLower();
    return lower.endsWith(QStringLiteral(".inf")) || lower.endsWith(QStringLiteral(".dec")) ||
           lower.endsWith(QStringLiteral(".dsc")) || lower.endsWith(QStringLiteral(".fdf"));
}

Edk2InfModel parseEdk2InfText(const QString &text, const QString &displayPath, const CancellationToken &token)
{
    Edk2InfModel m;
    m.kind = QStringLiteral("inf");
    m.path = displayPath.left(500);
    m.size = text.toUtf8().size();
    m.sha256 = labSha256Bytes(text.toUtf8());
    m.limitations = {trDev("INF inspection reports directly observed structural declarations only; it does not evaluate build semantics, macro expressions, conditional branches, library resolution or module behavior.")};
    const ScanResult scan = scanText(text, m, token);
    auto appendList = [&](QVector<Edk2DescriptorToken> &dst, const LogicalLine &ll, const QStringList &values) {
        for (const QString &v : values) {
            if (dst.size() >= kMaxDeclarations) {
                m.truncated = true;
                break;
            }
            Edk2DescriptorToken t;
            t.section = ll.section;
            t.architecture = ll.arch;
            t.name = v.left(300);
            t.raw = ll.raw;
            t.line = ll.number;
            t.conditionalOrUnsupported = ll.conditional || ll.macro;
            dst.append(t);
        }
    };
    auto splitTokens = [](const QString &s) {
        return s.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    };
    for (const LogicalLine &ll : scan.lines) {
        const QString sec = sectionBase(ll.section);
        if (sec == QStringLiteral("DEFINES")) {
            QString key, value;
            if (!parseLineKeyValue(ll.content, key, value)) {
                addDiag(m, QStringLiteral("warning"), QStringLiteral("malformed_declaration"), trDev("DEFINES line is not a key=value declaration."), ll.number, ll.raw);
                continue;
            }
            if (!ll.arch.isEmpty())
                appendUniqueString(m.architectures, ll.arch);
            const QString ku = key.toUpper();
            Edk2DescriptorToken t{ll.section, ll.arch, key, value.left(500), ll.raw, ll.number, ll.conditional || ll.macro};
            if (m.defines.size() < kMaxDeclarations)
                m.defines.append(t);
            if (!ll.conditional && !ll.macro) {
                if (ku == QStringLiteral("BASE_NAME"))
                    m.baseName = value.left(160);
                else if (ku == QStringLiteral("MODULE_TYPE"))
                    m.moduleType = value.toUpper().left(80);
                else if (ku == QStringLiteral("ENTRY_POINT"))
                    m.entryPoint = value.left(120);
                else if (ku == QStringLiteral("VERSION_STRING"))
                    m.versionString = value.left(80);
                else if (ku == QStringLiteral("LIBRARY_CLASS"))
                    m.libraryClassProperty = value.left(240);
                else if (ku == QStringLiteral("MODULE_UNI_FILE_GUID") || ku == QStringLiteral("UNI_FILE_GUID"))
                    m.moduleUniFileGuid = value.left(120);
            }
        } else if (sec == QStringLiteral("SOURCES")) {
            if (!ll.arch.isEmpty())
                appendUniqueString(m.architectures, ll.arch);
            {
                const QStringList tokens = splitTokens(ll.content);
                bool flagsMode = false;
                QVector<Edk2SourceDeclaration> lineSources;
                for (const QString &tokenStr : tokens) {
                    if (tokenStr == QStringLiteral("|")) {
                        flagsMode = true;
                        continue;
                    }
                    if (flagsMode) {
                        if (!lineSources.isEmpty()) {
                            const QString &cur = lineSources.last().suffixFlags;
                            lineSources.last().suffixFlags = (cur.isEmpty() ? tokenStr : cur + QLatin1Char(' ') + tokenStr).left(200);
                        }
                        continue;
                    }
                    Edk2SourceDeclaration s;
                    s.path = tokenStr.left(300);
                    s.architecture = ll.arch;
                    s.raw = ll.raw;
                    s.line = ll.number;
                    if (!s.path.isEmpty())
                        lineSources.append(s);
                }
                for (Edk2SourceDeclaration &s : lineSources) {
                    if (m.sources.size() >= kMaxDeclarations) {
                        m.truncated = true;
                        break;
                    }
                    if (ll.conditional || ll.macro)
                        addDiag(m, QStringLiteral("info"), QStringLiteral("conditional_source_preserved"), trDev("Source declaration at line %1 is inside a conditional or macro context and remains unexpanded.").arg(ll.number), ll.number, ll.raw);
                    m.sources.append(s);
                }
            }
        } else if (sec == QStringLiteral("PACKAGES")) {
            appendList(m.packages, ll, splitTokens(ll.content));
        } else if (sec == QStringLiteral("LIBRARYCLASSES")) {
            appendList(m.libraries, ll, splitTokens(ll.content));
        } else if (sec == QStringLiteral("PROTOCOLS")) {
            appendList(m.protocols, ll, splitTokens(ll.content));
        } else if (sec == QStringLiteral("GUIDS")) {
            appendList(m.guids, ll, splitTokens(ll.content));
        } else if (sec == QStringLiteral("PPIS")) {
            appendList(m.ppis, ll, splitTokens(ll.content));
        } else if (isPcdSection(sec)) {
            m.pcds.append(parsePcdDeclaration(ll.content, ll.arch, sec, ll.number, ll.raw));
        } else if (sec == QStringLiteral("DEPEX")) {
            if (m.depexDeclarations.size() < 256)
                m.depexDeclarations.append(ll.content.left(240));
        } else if (sec == QStringLiteral("BUILDOPTIONS")) {
            Edk2DescriptorToken t{ll.section, ll.arch, ll.content.left(300), QString(), ll.raw, ll.number, true};
            if (m.buildOptions.size() < 1024)
                m.buildOptions.append(t);
        } else {
            addUnsupportedSection(m, sec, ll.number, ll.raw);
        }
    }
    if (m.baseName.isEmpty())
        addDiag(m, QStringLiteral("warning"), QStringLiteral("missing_metadata"), trDev("INF DEFINES does not declare BASE_NAME."), 0, {});
    if (m.moduleType.isEmpty())
        addDiag(m, QStringLiteral("warning"), QStringLiteral("missing_metadata"), trDev("INF DEFINES does not declare MODULE_TYPE."), 0, {});
    if (m.sources.isEmpty())
        addDiag(m, QStringLiteral("warning"), QStringLiteral("missing_metadata"), trDev("INF Sources does not declare any source file."), 0, {});
    // Duplicates are reported explicitly while declaration order is preserved.
    {
        QSet<QString> seen;
        for (const Edk2SourceDeclaration &s : m.sources) {
            const QString key = s.path.toLower() + QLatin1Char('|') + s.architecture;
            if (seen.contains(key))
                addDiag(m, QStringLiteral("warning"), QStringLiteral("duplicate_declaration"), trDev("Duplicate source declaration '%1'%2.").arg(s.path.left(160), s.architecture.isEmpty() ? QString() : QStringLiteral(" [") + s.architecture + QLatin1Char(']')), s.line, s.raw);
            else
                seen.insert(key);
        }
    }
    for (const auto *list : {&m.packages, &m.libraries, &m.protocols, &m.guids, &m.ppis})
        checkDuplicateTokens(m, *list, QStringLiteral("reference"));
    m.ok = true;
    return m;
}

Edk2DecModel parseEdk2DecText(const QString &text, const QString &displayPath, const CancellationToken &token)
{
    Edk2DecModel m;
    m.kind = QStringLiteral("dec");
    m.path = displayPath.left(500);
    m.size = text.toUtf8().size();
    m.sha256 = labSha256Bytes(text.toUtf8());
    m.limitations = {trDev("DEC inspection reports declared package metadata, include paths, library classes, GUID/protocol/PPI names and PCD declarations only; macros, expressions, conditionals and generated PCD databases are not evaluated.")};
    const ScanResult scan = scanText(text, m, token);
    auto splitTokens = [](const QString &s) {
        return s.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    };
    for (const LogicalLine &ll : scan.lines) {
        const QString sec = sectionBase(ll.section);
        if (sec == QStringLiteral("DEFINES")) {
            QString key, value;
            if (!parseLineKeyValue(ll.content, key, value)) {
                addDiag(m, QStringLiteral("warning"), QStringLiteral("malformed_declaration"), trDev("DEC DEFINES line is not a key=value declaration."), ll.number, ll.raw);
                continue;
            }
            {
                const QString ku = key.toUpper();
                if (!ll.conditional && !ll.macro) {
                    if (ku == QStringLiteral("PACKAGE_NAME"))
                        m.packageName = value.left(160);
                    else if (ku == QStringLiteral("PACKAGE_GUID"))
                        m.packageGuid = value.left(120);
                    else if (ku == QStringLiteral("PACKAGE_VERSION"))
                        m.packageVersion = value.left(80);
                    else if (ku == QStringLiteral("PACKAGE_UNI_FILE"))
                        m.packageUniFile = value.left(200);
                }
            }
        } else if (sec == QStringLiteral("INCLUDES")) {
            if (!ll.arch.isEmpty())
                appendUniqueString(m.architectures, ll.arch);
            for (const QString &tok : splitTokens(ll.content)) {
                if (m.includes.size() >= kMaxDeclarations)
                    break;
                m.includes.append({ll.section, ll.arch, tok.left(300), QString(), ll.raw, ll.number, ll.conditional || ll.macro});
            }
        } else if (sec == QStringLiteral("LIBRARYCLASSES")) {
            if (!ll.arch.isEmpty())
                appendUniqueString(m.architectures, ll.arch);
            QString key, value;
            const qsizetype bar = ll.content.indexOf(QLatin1Char('|'));
            if (bar > 0) {
                key = ll.content.left(bar).trimmed();
                value = ll.content.mid(bar + 1).trimmed();
            } else if (!parseLineKeyValue(ll.content, key, value)) {
                addDiag(m, QStringLiteral("warning"), QStringLiteral("malformed_declaration"), trDev("DEC LibraryClasses line is not a Class|Header or Class=Header declaration."), ll.number, ll.raw);
                continue;
            }
            if (m.libraryClasses.size() < kMaxDeclarations)
                m.libraryClasses.append({ll.section, ll.arch, key.left(160), value.left(300), ll.raw, ll.number, ll.conditional || ll.macro});
        } else if (sec == QStringLiteral("GUIDS") || sec == QStringLiteral("PROTOCOLS") || sec == QStringLiteral("PPIS")) {
            if (!ll.arch.isEmpty())
                appendUniqueString(m.architectures, ll.arch);
            QString key, value;
            if (parseLineKeyValue(ll.content, key, value)) {
                Edk2DescriptorToken t{ll.section, ll.arch, key.left(200), value.left(400), ll.raw, ll.number, ll.conditional || ll.macro};
                auto &dst = sec == QStringLiteral("GUIDS") ? m.guids : (sec == QStringLiteral("PROTOCOLS") ? m.protocols : m.ppis);
                if (dst.size() < kMaxDeclarations)
                    dst.append(t);
            } else {
                for (const QString &tok : splitTokens(ll.content)) {
                    auto &dst = sec == QStringLiteral("GUIDS") ? m.guids : (sec == QStringLiteral("PROTOCOLS") ? m.protocols : m.ppis);
                    if (dst.size() >= kMaxDeclarations)
                        break;
                    dst.append({ll.section, ll.arch, tok.left(200), QString(), ll.raw, ll.number, ll.conditional || ll.macro});
                }
            }
        } else if (isPcdSection(sec)) {
            if (m.pcds.size() < kMaxDeclarations)
                m.pcds.append(parsePcdDeclaration(ll.content, ll.arch, sec, ll.number, ll.raw));
        } else {
            addUnsupportedSection(m, sec, ll.number, ll.raw);
        }
    }
    if (m.packageName.isEmpty())
        addDiag(m, QStringLiteral("warning"), QStringLiteral("missing_metadata"), trDev("DEC DEFINES does not declare PACKAGE_NAME."), 0, {});
    checkDuplicateTokens(m, m.libraryClasses, QStringLiteral("library class"));
    checkDuplicateTokens(m, m.guids, QStringLiteral("GUID"));
    checkDuplicateTokens(m, m.protocols, QStringLiteral("protocol"));
    checkDuplicateTokens(m, m.ppis, QStringLiteral("PPI"));
    qsizetype pcdsSeen = m.pcds.size();
    Q_UNUSED(pcdsSeen);
    m.ok = true;
    return m;
}

Edk2DscModel parseEdk2DscText(const QString &text, const QString &displayPath, const CancellationToken &token)
{
    Edk2DscModel m;
    m.kind = QStringLiteral("dsc");
    m.path = displayPath.left(500);
    m.size = text.toUtf8().size();
    m.sha256 = labSha256Bytes(text.toUtf8());
    m.limitations = {trDev("DSC inspection reports directly observed platform declarations and component/library references only. Conditional directives, macros, expressions, build-option semantics and final EDK II build behavior are not evaluated; trusted toolchain build manifests are separate.")};
    const ScanResult scan = scanText(text, m, token);
    const QStringList archTokens = {QStringLiteral("X64"), QStringLiteral("IA32"), QStringLiteral("AARCH64"), QStringLiteral("ARM"), QStringLiteral("RISCV64")};
    for (const LogicalLine &ll : scan.lines) {
        const QString sec = sectionBase(ll.section);
        if (sec == QStringLiteral("DEFINES")) {
            QString key, value;
            if (!parseLineKeyValue(ll.content, key, value)) {
                addDiag(m, QStringLiteral("warning"), QStringLiteral("malformed_declaration"), trDev("DSC DEFINES line is not a key=value declaration."), ll.number, ll.raw);
                continue;
            }
            if (m.defines.size() < kMaxDeclarations)
                m.defines.append({ll.section, ll.arch, key.left(200), value.left(500), ll.raw, ll.number, ll.conditional || ll.macro});
            if (ll.conditional || ll.macro)
                continue;
            const QString ku = key.toUpper();
            if (ku == QStringLiteral("PLATFORM_NAME"))
                m.platformName = value.left(160);
            else if (ku == QStringLiteral("PLATFORM_GUID"))
                m.platformGuid = value.left(120);
            else if (ku == QStringLiteral("PLATFORM_VERSION"))
                m.platformVersion = value.left(80);
            else if (ku == QStringLiteral("OUTPUT_DIRECTORY"))
                m.outputDirectory = value.left(200);
            else if (ku == QStringLiteral("FLASH_DEFINITION"))
                m.flashDefinition = value.left(300);
            else if (ku == QStringLiteral("SKUID_IDENTIFIER"))
                m.skuIdIdentifier = value.left(80);
            else if (ku == QStringLiteral("SUPPORTED_ARCHITECTURES") || ku == QStringLiteral("BUILD_TARGETS")) {
                QStringList parts = value.split(QLatin1Char('|'), Qt::SkipEmptyParts);
                for (const QString &p : parts) {
                    const QString t = p.trimmed().toUpper();
                    if (t.isEmpty())
                        continue;
                    if (ku == QStringLiteral("SUPPORTED_ARCHITECTURES"))
                        appendUniqueString(m.supportedArchitectures, t);
                    else
                        appendUniqueString(m.buildTargets, t);
                }
            }
        } else if (sec == QStringLiteral("LIBRARYCLASSES")) {
            QString key, value;
            if (!parseLineKeyValue(ll.content, key, value)) {
                addDiag(m, QStringLiteral("warning"), QStringLiteral("malformed_declaration"), trDev("DSC LibraryClasses line is not a key=value declaration."), ll.number, ll.raw);
                continue;
            }
            if (m.libraryClasses.size() < kMaxDeclarations)
                m.libraryClasses.append({ll.section, ll.arch, key.left(160), value.left(300), ll.raw, ll.number, ll.conditional || ll.macro});
        } else if (sec == QStringLiteral("COMPONENTS")) {
            if (ll.conditional || ll.macro) {
                if (m.conditionalOrUnsupportedDeclarations.size() < kMaxDeclarations)
                    m.conditionalOrUnsupportedDeclarations.append({ll.section, ll.arch, ll.content.left(300), QString(), ll.raw, ll.number, true});
                continue;
            }
            const QString content = ll.content.trimmed();
            // Component override/library block lines are recorded as conditional/unsupported declarations,
            // not interpreted; plain component module paths remain direct declarations.
            if (content == QStringLiteral("{") || content == QStringLiteral("}") ||
                content.startsWith(QStringLiteral("<")) || content.endsWith(QStringLiteral("{")) ||
                content.contains(QStringLiteral("=")) || content.contains(QStringLiteral("|"))) {
                if (m.conditionalOrUnsupportedDeclarations.size() < kMaxDeclarations)
                    m.conditionalOrUnsupportedDeclarations.append({ll.section, ll.arch, content.left(300), QString(), ll.raw, ll.number, true});
                addDiag(m, QStringLiteral("info"), QStringLiteral("component_block_preserved"), trDev("DSC component block/override syntax at line %1 is preserved as unresolved declaration data.").arg(ll.number), ll.number, ll.raw);
                continue;
            }
            if (m.components.size() < kMaxDeclarations)
                m.components.append({content.left(300), ll.arch, ll.raw, ll.number, false});
        } else if (isPcdSection(sec)) {
            if (m.pcds.size() < kMaxDeclarations)
                m.pcds.append(parsePcdDeclaration(ll.content, ll.arch, sec, ll.number, ll.raw));
        } else if (sec == QStringLiteral("BUILDOPTIONS")) {
            if (m.buildOptions.size() < kMaxDeclarations)
                m.buildOptions.append({ll.section, ll.arch, ll.content.left(300), QString(), ll.raw, ll.number, true});
            addDiag(m, QStringLiteral("info"), QStringLiteral("build_options_preserved"), trDev("DSC BuildOptions line at line %1 is preserved as unresolved declaration data and is not used as build configuration.").arg(ll.number), ll.number, ll.raw);
        } else {
            addUnsupportedSection(m, sec, ll.number, ll.raw);
        }
    }
    Q_UNUSED(archTokens);
    if (m.supportedArchitectures.isEmpty()) {
        for (const QString &s : m.sectionsSeen) {
            const qsizetype dot = s.indexOf(QLatin1Char('.'));
            if (dot >= 0) {
                const QString arch = s.mid(dot + 1);
                if (archTokens.contains(arch))
                    appendUniqueString(m.supportedArchitectures, arch);
            }
        }
        if (!m.supportedArchitectures.isEmpty())
            addDiag(m, QStringLiteral("info"), QStringLiteral("architectures_inferred_from_sections"), trDev("DSC supported architectures were not declared in Defines; observed architecture-qualified sections are listed separately as inferred."), 0, {});
    }
    if (m.platformName.isEmpty())
        addDiag(m, QStringLiteral("warning"), QStringLiteral("missing_metadata"), trDev("DSC DEFINES does not declare PLATFORM_NAME."), 0, {});
    if (m.components.isEmpty())
        addDiag(m, QStringLiteral("warning"), QStringLiteral("missing_metadata"), trDev("DSC Components does not declare any direct component path."), 0, {});
    // Duplicates (same path+arch) reported explicitly.
    {
        QSet<QString> seen;
        for (const Edk2ComponentDeclaration &c : m.components) {
            const QString key = c.path.toLower() + QLatin1Char('|') + c.architecture;
            if (seen.contains(key))
                addDiag(m, QStringLiteral("warning"), QStringLiteral("duplicate_declaration"), trDev("Duplicate DSC component declaration '%1'%2.").arg(c.path.left(160), c.architecture.isEmpty() ? QString() : QStringLiteral(" [") + c.architecture + QLatin1Char(']')), c.line, c.raw);
            else
                seen.insert(key);
        }
    }
    checkDuplicateTokens(m, m.libraryClasses, QStringLiteral("library class"));
    m.ok = true;
    return m;
}

Edk2FdfModel parseEdk2FdfText(const QString &text, const QString &displayPath, const CancellationToken &token)
{
    Edk2FdfModel m;
    m.kind = QStringLiteral("fdf");
    m.path = displayPath.left(500);
    m.size = text.toUtf8().size();
    m.sha256 = labSha256Bytes(text.toUtf8());
    m.limitations = {trDev("FDF inspection reports bounded declaration-level structure (FD/FV/capsule sections, layout lines, component references) only. It does not generate, reconstruct, modify or validate firmware image layout, evaluate conditional/macro expressions or prove final image placement.")};
    const ScanResult scan = scanText(text, m, token);
    QString lastSectionKey;
    QString currentKind;
    QString currentObject;
    for (const LogicalLine &ll : scan.lines) {
        const QString fullSection = ll.section + (ll.archRaw.isEmpty() ? QString() : QLatin1Char('.') + ll.archRaw);
        const QString sec = sectionBase(fullSection);
        if (fullSection != lastSectionKey) {
            lastSectionKey = fullSection;
            if (sec == QStringLiteral("DEFINES") || sec == QStringLiteral("COMPONENTS") || sec == QStringLiteral("RULES") || sec.startsWith(QStringLiteral("RULE"))) {
                currentKind.clear();
                currentObject.clear();
            } else if (sec.startsWith(QStringLiteral("FD."))) {
                currentKind = QStringLiteral("fd");
                currentObject = sec.mid(3).left(160);
                QJsonObject target = m.firmwareDevices.value(currentObject).toObject();
                target.insert(QStringLiteral("sourceLine"), ll.number);
                m.firmwareDevices.insert(currentObject, target);
            } else if (sec.startsWith(QStringLiteral("FV."))) {
                currentKind = QStringLiteral("fv");
                currentObject = sec.mid(3).left(160);
                QJsonObject target = m.firmwareVolumes.value(currentObject).toObject();
                target.insert(QStringLiteral("sourceLine"), ll.number);
                m.firmwareVolumes.insert(currentObject, target);
            } else if (sec.startsWith(QStringLiteral("CAPSULE."))) {
                currentKind = QStringLiteral("capsule");
                currentObject = sec.mid(8).left(160);
                QJsonObject target = m.capsules.value(currentObject).toObject();
                target.insert(QStringLiteral("sourceLine"), ll.number);
                m.capsules.insert(currentObject, target);
            } else {
                currentKind.clear();
                currentObject.clear();
            }
        }
        if (sec == QStringLiteral("DEFINES")) {
            QString key, value;
            if (parseLineKeyValue(ll.content, key, value) && m.defines.size() < kMaxDeclarations)
                m.defines.append({ll.section, ll.arch, key.left(200), value.left(500), ll.raw, ll.number, ll.conditional || ll.macro});
            continue;
        }
        if (currentKind == QStringLiteral("fd") || currentKind == QStringLiteral("fv") || currentKind == QStringLiteral("capsule")) {
            QString key, value;
            if (parseLineKeyValue(ll.content, key, value)) {
                QJsonObject target = currentKind == QStringLiteral("fd") ? m.firmwareDevices.value(currentObject).toObject()
                                                                         : (currentKind == QStringLiteral("fv") ? m.firmwareVolumes.value(currentObject).toObject()
                                                                                                                : m.capsules.value(currentObject).toObject());
                target.insert(key.left(120), value.left(500));
                target.insert(QStringLiteral("conditionalOrUnsupported"), ll.conditional || ll.macro);
                if (currentKind == QStringLiteral("fd"))
                    m.firmwareDevices.insert(currentObject, target);
                else if (currentKind == QStringLiteral("fv"))
                    m.firmwareVolumes.insert(currentObject, target);
                else
                    m.capsules.insert(currentObject, target);
                if (m.regions.size() < kMaxDeclarations)
                    m.regions.append({currentKind + QLatin1Char(':') + currentObject, ll.arch, key.left(200), value.left(400), ll.raw, ll.number, ll.conditional || ll.macro});
                if (key.compare(QStringLiteral("INF"), Qt::CaseInsensitive) == 0 && m.declaredFiles.size() < 512)
                    m.declaredFiles.append(value.left(300));
                continue;
            }
            if (ll.content.startsWith(QStringLiteral("INF "), Qt::CaseInsensitive) || ll.content.startsWith(QStringLiteral("FILE "), Qt::CaseInsensitive)) {
                const QString rest = ll.content.section(QLatin1Char(' '), 1).trimmed();
                if (m.components.size() < kMaxDeclarations)
                    m.components.append({rest.left(300), ll.arch, ll.raw, ll.number, ll.conditional || ll.macro});
                if (!rest.isEmpty() && m.declaredFiles.size() < 512)
                    m.declaredFiles.append(rest.left(300));
                continue;
            }
            if (m.regions.size() < kMaxDeclarations)
                m.regions.append({currentKind + QLatin1Char(':') + currentObject, ll.arch, ll.content.left(200), QString(), ll.raw, ll.number, ll.conditional || ll.macro});
            continue;
        }
        if (sec == QStringLiteral("COMPONENTS")) {
            if (m.components.size() < kMaxDeclarations)
                m.components.append({ll.content.left(300), ll.arch, ll.raw, ll.number, ll.conditional || ll.macro});
            continue;
        }
        if (sec == QStringLiteral("RULES") || sec.startsWith(QStringLiteral("RULE"))) {
            if (m.rules.size() < kMaxDeclarations)
                m.rules.append({ll.section, ll.arch, ll.content.left(300), QString(), ll.raw, ll.number, true});
            continue;
        }
        if (m.regions.size() < kMaxDeclarations)
            m.regions.append({sec, ll.arch, ll.content.left(200), QString(), ll.raw, ll.number, ll.conditional || ll.macro});
        else
            addUnsupportedSection(m, sec, ll.number, ll.raw);
    }
    if (m.firmwareDevices.isEmpty() && m.firmwareVolumes.isEmpty())
        addDiag(m, QStringLiteral("info"), QStringLiteral("no_fd_or_fv"), trDev("FDF declares no [FD.*] or [FV.*] structural blocks; only generic declarations were observed."), 0, {});
    m.ok = true;
    return m;
}

namespace {

template <typename Model>
bool fillFileBase(const QString &path, Model &model, QString &text, QByteArray &bytes)
{
    Edk2DescriptorBase &base = static_cast<Edk2DescriptorBase &>(model);
    return readDescriptorText(path, bytes, text, base, nullptr);
}

} // namespace

Edk2InfModel parseEdk2InfFile(const QString &path, const CancellationToken &token)
{
    Edk2InfModel m;
    m.kind = QStringLiteral("inf");
    m.path = path.left(500);
    m.limitations = {trDev("INF inspection reports directly observed structural declarations only; it does not evaluate build semantics, macro expressions, conditional branches, library resolution or module behavior.")};
    QByteArray bytes;
    QString text;
    if (!fillFileBase(path, m, text, bytes)) {
        m.ok = false;
        return m;
    }
    Edk2InfModel parsed = parseEdk2InfText(text, path, token);
    parsed.path = path.left(500);
    parsed.size = bytes.size();
    parsed.sha256 = labSha256Bytes(bytes);
    return parsed;
}

Edk2DecModel parseEdk2DecFile(const QString &path, const CancellationToken &token)
{
    Edk2DecModel m;
    m.kind = QStringLiteral("dec");
    m.path = path.left(500);
    m.limitations = {trDev("DEC inspection reports declared package metadata, include paths, library classes, GUID/protocol/PPI names and PCD declarations only; macros, expressions, conditionals and generated PCD databases are not evaluated.")};
    QByteArray bytes;
    QString text;
    if (!fillFileBase(path, m, text, bytes)) {
        m.ok = false;
        return m;
    }
    Edk2DecModel parsed = parseEdk2DecText(text, path, token);
    parsed.path = path.left(500);
    parsed.size = bytes.size();
    parsed.sha256 = labSha256Bytes(bytes);
    return parsed;
}

Edk2DscModel parseEdk2DscFile(const QString &path, const CancellationToken &token)
{
    Edk2DscModel m;
    m.kind = QStringLiteral("dsc");
    m.path = path.left(500);
    m.limitations = {trDev("DSC inspection reports directly observed platform declarations and component/library references only. Conditional directives, macros, expressions, build-option semantics and final EDK II build behavior are not evaluated; trusted toolchain build manifests are separate.")};
    QByteArray bytes;
    QString text;
    if (!fillFileBase(path, m, text, bytes)) {
        m.ok = false;
        return m;
    }
    Edk2DscModel parsed = parseEdk2DscText(text, path, token);
    parsed.path = path.left(500);
    parsed.size = bytes.size();
    parsed.sha256 = labSha256Bytes(bytes);
    return parsed;
}

Edk2FdfModel parseEdk2FdfFile(const QString &path, const CancellationToken &token)
{
    Edk2FdfModel m;
    m.kind = QStringLiteral("fdf");
    m.path = path.left(500);
    m.limitations = {trDev("FDF inspection reports bounded declaration-level structure (FD/FV/capsule sections, layout lines, component references) only. It does not generate, reconstruct, modify or validate firmware image layout, evaluate conditional/macro expressions or prove final image placement.")};
    QByteArray bytes;
    QString text;
    if (!fillFileBase(path, m, text, bytes)) {
        m.ok = false;
        return m;
    }
    Edk2FdfModel parsed = parseEdk2FdfText(text, path, token);
    parsed.path = path.left(500);
    parsed.size = bytes.size();
    parsed.sha256 = labSha256Bytes(bytes);
    return parsed;
}

QJsonObject edk2InfToJson(const Edk2InfModel &m)
{
    QJsonObject o = baseJson(m, QStringLiteral("firmwarescope.dev.edk2-inf.v1"));
    o.insert(QStringLiteral("baseName"), m.baseName);
    o.insert(QStringLiteral("moduleType"), m.moduleType);
    o.insert(QStringLiteral("entryPoint"), m.entryPoint);
    o.insert(QStringLiteral("versionString"), m.versionString);
    o.insert(QStringLiteral("libraryClassProperty"), m.libraryClassProperty);
    o.insert(QStringLiteral("moduleUniFileGuid"), m.moduleUniFileGuid);
    o.insert(QStringLiteral("architectures"), QJsonArray::fromStringList(m.architectures));
    o.insert(QStringLiteral("defines"), tokenArray(m.defines));
    QJsonArray sources;
    for (const Edk2SourceDeclaration &s : m.sources)
        sources.append(QJsonObject{{QStringLiteral("path"), s.path.left(300)}, {QStringLiteral("architecture"), s.architecture}, {QStringLiteral("suffixFlags"), s.suffixFlags}, {QStringLiteral("raw"), s.raw}, {QStringLiteral("line"), s.line}});
    o.insert(QStringLiteral("sources"), sources);
    o.insert(QStringLiteral("packages"), tokenArray(m.packages));
    o.insert(QStringLiteral("libraryClasses"), tokenArray(m.libraries));
    o.insert(QStringLiteral("protocols"), tokenArray(m.protocols));
    o.insert(QStringLiteral("guids"), tokenArray(m.guids));
    o.insert(QStringLiteral("ppis"), tokenArray(m.ppis));
    QJsonArray pcds;
    for (const Edk2PcdDeclaration &p : m.pcds)
        pcds.append(QJsonObject{{QStringLiteral("pcdType"), p.pcdType}, {QStringLiteral("tokenSpace"), p.tokenSpace}, {QStringLiteral("name"), p.name}, {QStringLiteral("value"), p.value}, {QStringLiteral("architecture"), p.architecture}, {QStringLiteral("raw"), p.raw}, {QStringLiteral("line"), p.line}});
    o.insert(QStringLiteral("pcds"), pcds);
    o.insert(QStringLiteral("depexDeclarations"), QJsonArray::fromStringList(m.depexDeclarations));
    o.insert(QStringLiteral("buildOptions"), tokenArray(m.buildOptions));
    return o;
}

QJsonObject edk2DecToJson(const Edk2DecModel &m)
{
    QJsonObject o = baseJson(m, QStringLiteral("firmwarescope.dev.edk2-dec.v1"));
    o.insert(QStringLiteral("packageName"), m.packageName);
    o.insert(QStringLiteral("packageGuid"), m.packageGuid);
    o.insert(QStringLiteral("packageVersion"), m.packageVersion);
    o.insert(QStringLiteral("packageUniFile"), m.packageUniFile);
    o.insert(QStringLiteral("architectures"), QJsonArray::fromStringList(m.architectures));
    o.insert(QStringLiteral("includes"), tokenArray(m.includes));
    o.insert(QStringLiteral("libraryClasses"), tokenArray(m.libraryClasses));
    o.insert(QStringLiteral("guids"), tokenArray(m.guids));
    o.insert(QStringLiteral("protocols"), tokenArray(m.protocols));
    o.insert(QStringLiteral("ppis"), tokenArray(m.ppis));
    QJsonArray pcds;
    for (const Edk2PcdDeclaration &p : m.pcds)
        pcds.append(QJsonObject{{QStringLiteral("pcdType"), p.pcdType}, {QStringLiteral("tokenSpace"), p.tokenSpace}, {QStringLiteral("name"), p.name}, {QStringLiteral("value"), p.value}, {QStringLiteral("architecture"), p.architecture}, {QStringLiteral("raw"), p.raw}, {QStringLiteral("line"), p.line}});
    o.insert(QStringLiteral("pcds"), pcds);
    return o;
}

QJsonObject edk2DscToJson(const Edk2DscModel &m)
{
    QJsonObject o = baseJson(m, QStringLiteral("firmwarescope.dev.edk2-dsc.v1"));
    o.insert(QStringLiteral("platformName"), m.platformName);
    o.insert(QStringLiteral("platformGuid"), m.platformGuid);
    o.insert(QStringLiteral("platformVersion"), m.platformVersion);
    o.insert(QStringLiteral("outputDirectory"), m.outputDirectory);
    o.insert(QStringLiteral("flashDefinition"), m.flashDefinition);
    o.insert(QStringLiteral("skuIdIdentifier"), m.skuIdIdentifier);
    o.insert(QStringLiteral("supportedArchitectures"), QJsonArray::fromStringList(m.supportedArchitectures));
    o.insert(QStringLiteral("buildTargets"), QJsonArray::fromStringList(m.buildTargets));
    o.insert(QStringLiteral("defines"), tokenArray(m.defines));
    o.insert(QStringLiteral("libraryClasses"), tokenArray(m.libraryClasses));
    QJsonArray comps;
    for (const Edk2ComponentDeclaration &c : m.components)
        comps.append(QJsonObject{{QStringLiteral("path"), c.path.left(300)}, {QStringLiteral("architecture"), c.architecture}, {QStringLiteral("raw"), c.raw}, {QStringLiteral("line"), c.line}, {QStringLiteral("conditionalOrUnsupported"), c.conditionalOrUnsupported}});
    o.insert(QStringLiteral("components"), comps);
    QJsonArray pcds;
    for (const Edk2PcdDeclaration &p : m.pcds)
        pcds.append(QJsonObject{{QStringLiteral("pcdType"), p.pcdType}, {QStringLiteral("tokenSpace"), p.tokenSpace}, {QStringLiteral("name"), p.name}, {QStringLiteral("value"), p.value}, {QStringLiteral("architecture"), p.architecture}, {QStringLiteral("raw"), p.raw}, {QStringLiteral("line"), p.line}});
    o.insert(QStringLiteral("pcds"), pcds);
    o.insert(QStringLiteral("buildOptions"), tokenArray(m.buildOptions));
    o.insert(QStringLiteral("conditionalOrUnsupportedDeclarations"), tokenArray(m.conditionalOrUnsupportedDeclarations));
    return o;
}

QJsonObject edk2FdfToJson(const Edk2FdfModel &m)
{
    QJsonObject o = baseJson(m, QStringLiteral("firmwarescope.dev.edk2-fdf.v1"));
    o.insert(QStringLiteral("defines"), tokenArray(m.defines));
    o.insert(QStringLiteral("firmwareDevices"), m.firmwareDevices);
    o.insert(QStringLiteral("firmwareVolumes"), m.firmwareVolumes);
    o.insert(QStringLiteral("capsules"), m.capsules);
    QJsonArray comps;
    for (const Edk2ComponentDeclaration &c : m.components)
        comps.append(QJsonObject{{QStringLiteral("path"), c.path.left(300)}, {QStringLiteral("architecture"), c.architecture}, {QStringLiteral("raw"), c.raw}, {QStringLiteral("line"), c.line}, {QStringLiteral("conditionalOrUnsupported"), c.conditionalOrUnsupported}});
    o.insert(QStringLiteral("components"), comps);
    o.insert(QStringLiteral("regions"), tokenArray(m.regions));
    o.insert(QStringLiteral("rules"), tokenArray(m.rules));
    o.insert(QStringLiteral("declaredFiles"), QJsonArray::fromStringList(m.declaredFiles));
    return o;
}

QJsonObject inspectEdk2DescriptorFile(const QString &path, const CancellationToken &token)
{
    const QString lower = path.toLower();
    if (lower.endsWith(QStringLiteral(".inf")))
        return edk2InfToJson(parseEdk2InfFile(path, token));
    if (lower.endsWith(QStringLiteral(".dec")))
        return edk2DecToJson(parseEdk2DecFile(path, token));
    if (lower.endsWith(QStringLiteral(".dsc")))
        return edk2DscToJson(parseEdk2DscFile(path, token));
    if (lower.endsWith(QStringLiteral(".fdf")))
        return edk2FdfToJson(parseEdk2FdfFile(path, token));
    Edk2DescriptorBase base;
    base.kind = QStringLiteral("unknown");
    base.path = path.left(500);
    base.ok = false;
    addDiag(base, QStringLiteral("error"), QStringLiteral("unsupported_descriptor"), trDev("Unsupported EDK II descriptor extension; supported extensions are .inf, .dec, .dsc and .fdf (case-insensitive)."), 0, {});
    return baseJson(base, QStringLiteral("firmwarescope.dev.edk2-descriptor.v1"));
}

} // namespace fs
