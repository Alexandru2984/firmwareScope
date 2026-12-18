#include "acpi/Aml.h"

#include "core/ProcessRunner.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryDir>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <unistd.h>

namespace fs {
namespace {

QString trAml(const char *text)
{
    return QCoreApplication::translate("Aml", text);
}

constexpr int kMaxPathLength = 256;
constexpr int kMaxTextLength = 512;

bool isAmlTableSignature(const QString &sig)
{
    return sig == QStringLiteral("DSDT") || sig == QStringLiteral("SSDT") || sig == QStringLiteral("PSDT");
}

bool readBoundedFile(const QString &path, uint64_t maxBytes, QByteArray &out, bool *truncated, QString *error)
{
    if (truncated)
        *truncated = false;
    out.clear();
    const QFileInfo fi(path);
    if (!fi.exists() || fi.isSymLink() || !fi.isFile()) {
        if (error)
            *error = trAml("Disassembler output is missing, not a regular file or is a symlink.");
        return false;
    }
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        if (error)
            *error = trAml("Cannot open disassembler output: %1").arg(f.errorString());
        return false;
    }
    const qint64 limit = static_cast<qint64>(std::min<uint64_t>(maxBytes, 64ULL * 1024 * 1024));
    out = f.read(limit + 1);
    if (static_cast<uint64_t>(out.size()) > maxBytes) {
        out.truncate(static_cast<qsizetype>(maxBytes));
        if (truncated)
            *truncated = true;
    }
    return true;
}

bool writeNewRegularFile(const QString &path, const QByteArray &bytes, QString *error)
{
    const QByteArray encoded = QFile::encodeName(path);
    const int fd = ::open(encoded.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        if (error)
            *error = trAml("Cannot create isolated ACPI input: %1").arg(QString::fromLocal8Bit(std::strerror(errno)));
        return false;
    }
    size_t written = 0;
    while (written < static_cast<size_t>(bytes.size())) {
        const ssize_t n = ::write(fd, bytes.constData() + written, static_cast<size_t>(bytes.size()) - written);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            ::unlink(encoded.constData());
            if (error)
                *error = trAml("Cannot write isolated ACPI input.");
            return false;
        }
        written += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
}

QString normalizeAslMember(const QString &raw)
{
    QString s = raw.trimmed();
    if (s.size() > kMaxPathLength)
        s = s.left(kMaxPathLength);
    return s;
}

bool isAsciiSegment(const QString &s)
{
    if (s.isEmpty() || s.size() > 128)
        return false;
    for (const QChar c : s) {
        const ushort u = c.unicode();
        if (!((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9') || u == '_' || u == '\\' || u == '^' || u == '.'))
            return false;
    }
    return true;
}

QString qualifyName(const QString &rawName, const QString &currentPath)
{
    QString name = rawName.trimmed();
    if (name.isEmpty() || name.size() > kMaxPathLength)
        return {};
    if (!isAsciiSegment(name))
        return {};
    if (name.startsWith(QLatin1Char('\\'))) {
        name.remove(0, 1);
        return name.isEmpty() ? QStringLiteral("\\") : QStringLiteral("\\") + name;
    }
    QString base = currentPath;
    while (name.startsWith(QLatin1Char('^'))) {
        name.remove(0, 1);
        const int slash = base.lastIndexOf(QLatin1Char('.'));
        if (slash > 0)
            base = base.left(slash);
        else
            base = QStringLiteral("\\");
    }
    if (base.isEmpty() || base == QStringLiteral("\\"))
        return QStringLiteral("\\") + name;
    return base + QLatin1Char('.') + name;
}

QString simpleNameOf(const QString &full)
{
    const int slash = full.lastIndexOf(QLatin1Char('.'));
    return slash >= 0 ? full.mid(slash + 1) : full;
}

bool isPowerRelated(const QString &name, const QString &kind)
{
    if (kind == QStringLiteral("PowerResource") || kind == QStringLiteral("Processor") || kind == QStringLiteral("ThermalZone"))
        return true;
    static const QStringList tokens = {
        QStringLiteral("_PWR"),
        QStringLiteral("_PRW"),
        QStringLiteral("_PS0"),
        QStringLiteral("_PS1"),
        QStringLiteral("_PS2"),
        QStringLiteral("_PS3"),
        QStringLiteral("_PSC"),
        QStringLiteral("_PSW"),
        QStringLiteral("_ON"),
        QStringLiteral("_OFF"),
        QStringLiteral("_DSW"),
        QStringLiteral("_TMP"),
        QStringLiteral("_SCP"),
        QStringLiteral("_TZP"),
        QStringLiteral("_GTS"),
        QStringLiteral("_BFS"),
        QStringLiteral("_S0_"),
        QStringLiteral("_S1_"),
        QStringLiteral("_S2_"),
        QStringLiteral("_S3_"),
        QStringLiteral("_S4_"),
        QStringLiteral("_S5_"),
        QStringLiteral("_PIC"),
        QStringLiteral("_PTS"),
        QStringLiteral("_WAK"),
        QStringLiteral("_REG"),
    };
    for (const QString &t : tokens) {
        if (name.contains(t, Qt::CaseInsensitive))
            return true;
    }
    return false;
}

bool isSecurityRelated(const QString &name, const QString &kind, const QString &detail)
{
    static const QStringList tokens = {
        QStringLiteral("TPM"),
        QStringLiteral("_DSM"),
        QStringLiteral("SEC"),
        QStringLiteral("SMM"),
        QStringLiteral("SMI"),
        QStringLiteral("LOCK"),
        QStringLiteral("SB_"),
        QStringLiteral("Secure"),
        QStringLiteral("NVAR"),
        QStringLiteral("NVRAM"),
    };
    for (const QString &t : tokens) {
        if (name.contains(t, Qt::CaseInsensitive) || detail.contains(t, Qt::CaseInsensitive))
            return true;
    }
    return kind == QStringLiteral("Mutex") ? false : false;
}

QString stripAslComments(const QString &line, bool &inBlockComment)
{
    QString out;
    qsizetype i = 0;
    while (i < line.size()) {
        if (inBlockComment) {
            const qsizetype end = line.indexOf(QStringLiteral("*/"), i);
            if (end < 0)
                return out;
            inBlockComment = false;
            i = end + 2;
            continue;
        }
        if (line.mid(i, 2) == QStringLiteral("/*")) {
            inBlockComment = true;
            i += 2;
            continue;
        }
        if (line.mid(i, 2) == QStringLiteral("//"))
            break;
        out.append(line.at(i++));
    }
    return out;
}

int countBraces(const QString &line, int &opens, int &closes)
{
    opens = closes = 0;
    bool inString = false;
    bool esc = false;
    for (const QChar c : line) {
        if (inString) {
            if (esc)
                esc = false;
            else if (c == QLatin1Char('\\'))
                esc = true;
            else if (c == QLatin1Char('"'))
                inString = false;
            continue;
        }
        if (c == QLatin1Char('"')) {
            inString = true;
            continue;
        }
        if (c == QLatin1Char('{'))
            ++opens;
        else if (c == QLatin1Char('}'))
            ++closes;
    }
    return opens - closes;
}

void parseAslInto(AmlAnalysisResult &result, const QByteArray &aslBytes, const AcpiTable &table, int tableIndex,
                  const AcpiTableDisassembly &disassembly, const AmlAnalysisOptions &options)
{
    struct ScopeFrame {
        int depth = 0;
        QString path;
        QString fieldRegion;
        int ownerMethodIndex = -1;
    };
    QVector<ScopeFrame> frames;
    QHash<QString, int> exactIndex;
    QSet<QString> keywords = {
        QStringLiteral("Scope"),
        QStringLiteral("Device"),
        QStringLiteral("Method"),
        QStringLiteral("Name"),
        QStringLiteral("OperationRegion"),
        QStringLiteral("Field"),
        QStringLiteral("IndexField"),
        QStringLiteral("BankField"),
        QStringLiteral("Processor"),
        QStringLiteral("PowerResource"),
        QStringLiteral("ThermalZone"),
        QStringLiteral("Mutex"),
        QStringLiteral("Event"),
        QStringLiteral("External"),
        QStringLiteral("Alias"),
        QStringLiteral("CreateField"),
        QStringLiteral("DefinitionBlock"),
        QStringLiteral("If"),
        QStringLiteral("Else"),
        QStringLiteral("ElseIf"),
        QStringLiteral("While"),
        QStringLiteral("Switch"),
        QStringLiteral("Case"),
        QStringLiteral("Default"),
        QStringLiteral("Return"),
        QStringLiteral("Store"),
        QStringLiteral("Notify"),
        QStringLiteral("Release"),
        QStringLiteral("Acquire"),
        QStringLiteral("Reset"),
        QStringLiteral("Sleep"),
        QStringLiteral("Stall"),
        QStringLiteral("Break"),
        QStringLiteral("Continue"),
        QStringLiteral("Noop"),
        QStringLiteral("BreakPoint"),
        QStringLiteral("Add"),
        QStringLiteral("Subtract"),
        QStringLiteral("Multiply"),
        QStringLiteral("Divide"),
        QStringLiteral("Mod"),
        QStringLiteral("Increment"),
        QStringLiteral("Decrement"),
        QStringLiteral("And"),
        QStringLiteral("Or"),
        QStringLiteral("Xor"),
        QStringLiteral("Not"),
        QStringLiteral("ShiftLeft"),
        QStringLiteral("ShiftRight"),
        QStringLiteral("LAnd"),
        QStringLiteral("LOr"),
        QStringLiteral("LNot"),
        QStringLiteral("LEqual"),
        QStringLiteral("LGreater"),
        QStringLiteral("LLess"),
        QStringLiteral("LGreatEqual"),
        QStringLiteral("LLessEqual"),
        QStringLiteral("ToInteger"),
        QStringLiteral("ToBuffer"),
        QStringLiteral("ToString"),
        QStringLiteral("Concatenate"),
        QStringLiteral("Mid"),
        QStringLiteral("Index"),
        QStringLiteral("DerefOf"),
        QStringLiteral("SizeOf"),
        QStringLiteral("ObjectType"),
        QStringLiteral("RefOf"),
        QStringLiteral("CondRefOf"),
        QStringLiteral("Match"),
        QStringLiteral("CopyObject"),
        QStringLiteral("ResourceTemplate"),
        QStringLiteral("Buffer"),
        QStringLiteral("Package"),
        QStringLiteral("VarPackage"),
        QStringLiteral("Unicode"),
        QStringLiteral("Timer"),
        QStringLiteral("SystemMemory"),
        QStringLiteral("SystemIO"),
        QStringLiteral("PCI_Config"),
        QStringLiteral("EmbeddedControl"),
        QStringLiteral("SMBus"),
        QStringLiteral("Function"),
        QStringLiteral("Serialized"),
        QStringLiteral("NotSerialized"),
        QStringLiteral("AnyAcc"),
        QStringLiteral("ByteAcc"),
        QStringLiteral("WordAcc"),
        QStringLiteral("DWordAcc"),
        QStringLiteral("QWordAcc"),
        QStringLiteral("BufferAcc"),
        QStringLiteral("Lock"),
        QStringLiteral("NoLock"),
        QStringLiteral("Preserve"),
        QStringLiteral("WriteAsOnes"),
        QStringLiteral("WriteAsZeros"),
        QStringLiteral("Zero"),
        QStringLiteral("One"),
        QStringLiteral("Ones"),
        QStringLiteral("Revision"),
        QStringLiteral("Local0"),
        QStringLiteral("Local1"),
        QStringLiteral("Local2"),
        QStringLiteral("Local3"),
        QStringLiteral("Local4"),
        QStringLiteral("Local5"),
        QStringLiteral("Local6"),
        QStringLiteral("Local7"),
        QStringLiteral("Arg0"),
        QStringLiteral("Arg1"),
        QStringLiteral("Arg2"),
        QStringLiteral("Arg3"),
        QStringLiteral("Arg4"),
        QStringLiteral("Arg5"),
        QStringLiteral("Arg6"),
    };
    const QRegularExpression declRe(QStringLiteral("^\\s*([A-Za-z][A-Za-z0-9]*)\\s*\\(\\s*([^,\\)]*)"));
    const QRegularExpression offsetRe(QStringLiteral("^\\s*([0-9A-Fa-f]{4,}):"));
    const QRegularExpression fieldUnitRe(QStringLiteral("^\\s*([A-Za-z_][A-Za-z0-9_]{2,})\\s*,\\s*([0-9]+)"));
    const QRegularExpression tokenRe(QStringLiteral("(?:\\\\|\\^)*[A-Za-z_][A-Za-z0-9_]{3,}"));
    const QStringList containerKinds = {QStringLiteral("Scope"), QStringLiteral("Device"), QStringLiteral("Method"),
                                        QStringLiteral("Processor"), QStringLiteral("PowerResource"),
                                        QStringLiteral("ThermalZone"), QStringLiteral("Field"),
                                        QStringLiteral("IndexField"), QStringLiteral("BankField")};
    const QStringList namedKinds = {QStringLiteral("Name"), QStringLiteral("OperationRegion"), QStringLiteral("Mutex"),
                                    QStringLiteral("Event"), QStringLiteral("Alias"), QStringLiteral("External"),
                                    QStringLiteral("CreateField"), QStringLiteral("DataTableRegion")};

    uint64_t currentAmlOffset = 0;
    int pendingOffsetObject = -1;
    bool inBlockComment = false;
    QString pendingScopePath;
    QString pendingContainerKind;
    QString pendingFieldRegion;
    bool pendingNamedContainer = false;
    int pendingOwnerMethod = -1;
    QStringList fieldOwners;
    int currentMethodIndex = -1;
    const QVector<QString> lines = QString::fromUtf8(aslBytes).split(QLatin1Char('\n'));
    for (QString rawLine : lines) {
        if (result.objects.size() >= options.maxObjects) {
            result.truncated = true;
            break;
        }
        if (rawLine.size() > 4096)
            rawLine = rawLine.left(4096);
        const QRegularExpressionMatch om = offsetRe.match(rawLine);
        if (om.hasMatch()) {
            bool ok = false;
            const qulonglong value = om.captured(1).toULongLong(&ok, 16);
            if (ok)
                currentAmlOffset = static_cast<uint64_t>(value);
            if (ok && pendingOffsetObject >= 0 && pendingOffsetObject < result.objects.size()) {
                result.objects[pendingOffsetObject].amlOffset = currentAmlOffset;
                result.objects[pendingOffsetObject].offsetApproximate = false;
                pendingOffsetObject = -1;
            }
            // Mixed listing lines carry raw bytes only; declarations follow on separate lines.
            const QString afterColon = rawLine.mid(om.capturedEnd());
            if (!afterColon.contains(QLatin1Char('(')) || afterColon.trimmed().startsWith(QStringLiteral("//")))
                continue;
        }
        const QString line = stripAslComments(rawLine, inBlockComment).trimmed();
        if (line.isEmpty())
            continue;
        const QString currentPath = frames.isEmpty() ? QStringLiteral("\\") : frames.back().path;
        const int currentMethod = frames.isEmpty() ? -1 : frames.back().ownerMethodIndex;
        int opens = 0, closes = 0;
        countBraces(line, opens, closes);

        // Field unit entries inside Field/IndexField/BankField blocks.
        if (!frames.isEmpty() && !frames.back().fieldRegion.isEmpty()) {
            const QRegularExpressionMatch fm = fieldUnitRe.match(line);
            if (fm.hasMatch() && result.objects.size() < options.maxObjects) {
                const QString unit = fm.captured(1);
                AmlObject obj;
                obj.kind = QStringLiteral("FieldUnit");
                obj.simpleName = unit;
                obj.name = qualifyName(unit, currentPath);
                obj.tableSignature = table.signature;
                obj.tableIndex = tableIndex;
                obj.amlOffset = currentAmlOffset;
                obj.offsetApproximate = false;
                obj.detail = trAml("Field unit in region %1, width %2 bit(s)").arg(frames.back().fieldRegion).arg(fm.captured(2));
                obj.sourceLine = line.left(kMaxTextLength);
                obj.fromExternalTool = true;
                obj.confidence = QStringLiteral("tool_interpretation");
                obj.powerRelated = isPowerRelated(obj.name, obj.kind);
                obj.securityRelated = isSecurityRelated(obj.name, obj.kind, obj.detail);
                if (obj.name.isEmpty())
                    obj.name = QStringLiteral("\\") + unit;
                exactIndex.insert(obj.name, static_cast<int>(result.objects.size()));
                result.objects.push_back(std::move(obj));
                pendingOffsetObject = -1;
            }
        }

        const QRegularExpressionMatch dm = declRe.match(line);
        if (dm.hasMatch()) {
            const QString kind = dm.captured(1);
            const QString rawName = dm.captured(2).trimmed();
            if (keywords.contains(kind) && !containerKinds.contains(kind) && !namedKinds.contains(kind)) {
                // Function-like statement, process references below.
            } else if (containerKinds.contains(kind) || namedKinds.contains(kind)) {
                QString fullName;
                if (kind == QStringLiteral("Field") || kind == QStringLiteral("IndexField") || kind == QStringLiteral("BankField")) {
                    fullName = currentPath;
                } else {
                    fullName = qualifyName(rawName, currentPath);
                }
                if (!fullName.isEmpty() && fullName != QStringLiteral("\\")) {
                    AmlObject obj;
                    obj.kind = kind == QStringLiteral("DataTableRegion") ? QStringLiteral("OperationRegion") : kind;
                    obj.name = fullName;
                    obj.simpleName = simpleNameOf(fullName);
                    obj.tableSignature = table.signature;
                    obj.tableIndex = tableIndex;
                    obj.amlOffset = currentAmlOffset;
                    obj.offsetApproximate = true;
                    obj.detail = line.left(kMaxTextLength);
                    obj.sourceLine = line.left(kMaxTextLength);
                    obj.fromExternalTool = true;
                    obj.external = kind == QStringLiteral("External");
                    obj.confidence = QStringLiteral("tool_interpretation");
                    obj.powerRelated = isPowerRelated(obj.name, obj.kind) || isPowerRelated(obj.detail, obj.kind);
                    obj.securityRelated = isSecurityRelated(obj.name, obj.kind, obj.detail);
                    const int objectIndex = static_cast<int>(result.objects.size());
                    if (!exactIndex.contains(obj.name))
                        exactIndex.insert(obj.name, objectIndex);
                    result.objects.push_back(std::move(obj));
                    pendingOffsetObject = objectIndex;
                    if (containerKinds.contains(kind)) {
                        pendingNamedContainer = !fullName.isEmpty() && fullName != currentPath;
                        pendingScopePath = fullName;
                        pendingContainerKind = kind;
                        pendingOwnerMethod = (kind == QStringLiteral("Method")) ? objectIndex : currentMethod;
                        if (kind == QStringLiteral("Field") || kind == QStringLiteral("IndexField") || kind == QStringLiteral("BankField")) {
                            const QStringList parts = rawName.split(QLatin1Char(','));
                            pendingFieldRegion = parts.value(0).trimmed().left(64);
                        } else {
                            pendingFieldRegion.clear();
                        }
                    }
                }
            }
        }

        // Brace scope tracking. If a container was pending and braces open, push a named frame.
        if (opens > 0) {
            for (int b = 0; b < opens; ++b) {
                ScopeFrame frame;
                frame.depth = frames.isEmpty() ? 1 : frames.back().depth + 1;
                const bool usePending = b == 0 && !pendingScopePath.isEmpty();
                frame.path = usePending ? pendingScopePath : currentPath;
                frame.fieldRegion = usePending ? pendingFieldRegion : QString();
                frame.ownerMethodIndex = usePending ? pendingOwnerMethod : (frames.isEmpty() ? -1 : frames.back().ownerMethodIndex);
                frames.push_back(frame);
                if (usePending) {
                    pendingScopePath.clear();
                    pendingFieldRegion.clear();
                    pendingContainerKind.clear();
                    pendingOwnerMethod = -1;
                }
            }
        }
        if (closes > 0) {
            for (int b = 0; b < closes && !frames.isEmpty(); ++b) {
                frames.pop_back();
            }
        }
        if (pendingOffsetObject >= 0 && !dm.hasMatch() && !line.isEmpty()) {
            const QString onlyBraces = QString(line).remove(QLatin1Char('{')).remove(QLatin1Char('}')).trimmed();
            if (!onlyBraces.isEmpty() && !om.hasMatch())
                pendingOffsetObject = -1;
        }
        if (line.contains(QLatin1Char('}')) && frames.isEmpty())
            currentMethodIndex = -1;
        // Track current method index for references only when no field block is active.
        if (!frames.isEmpty() && frames.back().fieldRegion.isEmpty())
            currentMethodIndex = frames.back().ownerMethodIndex;
        const int referenceOwner = currentMethodIndex >= 0 ? currentMethodIndex : -1;
        if (referenceOwner >= 0 && referenceOwner < result.objects.size() &&
            !(dm.hasMatch() && namedKinds.contains(dm.captured(1)))) {
            const QString noStrings = [&]() {
                QString s = line;
                static const QRegularExpression strRe(QStringLiteral("\"(?:\\\\.|[^\"\\\\])*\""));
                s.replace(strRe, QStringLiteral(" "));
                return s;
            }();
            auto it = tokenRe.globalMatch(noStrings);
            int guard = 0;
            while (it.hasNext() && guard++ < 64) {
                const QString token = it.next().captured(0);
                if (keywords.contains(token) || result.objects[referenceOwner].references.size() >= 16)
                    continue;
                if (!result.objects[referenceOwner].references.contains(token))
                    result.objects[referenceOwner].references.append(token.left(128));
            }
        }
    }

    // Resolve references against objects discovered so far (including external declarations).
    QHash<QString, QVector<int>> bySimple;
    for (int i = 0; i < result.objects.size(); ++i)
        bySimple[result.objects[i].simpleName].append(i);
    for (int i = 0; i < result.objects.size() && result.crossReferences.size() < options.maxReferences; ++i) {
        const AmlObject &obj = result.objects[i];
        if (obj.references.isEmpty())
            continue;
        for (const QString &token : obj.references) {
            if (result.crossReferences.size() >= options.maxReferences) {
                result.truncated = true;
                break;
            }
            int target = -1;
            bool ambiguous = false;
            const QString qualified = qualifyName(token, obj.name);
            if (!qualified.isEmpty() && exactIndex.contains(qualified))
                target = exactIndex.value(qualified);
            if (target < 0) {
                const QVector<int> candidates = bySimple.value(token.startsWith(QLatin1Char('\\')) ? simpleNameOf(token.left(128)) : token.left(128));
                if (candidates.size() == 1)
                    target = candidates.first();
                else if (candidates.size() > 1)
                    ambiguous = true;
            }
            if (target >= 0 && target != i) {
                AmlCrossReference ref;
                ref.fromName = obj.name;
                ref.toName = result.objects[target].name;
                ref.fromTable = obj.tableIndex;
                ref.toTable = result.objects[target].tableIndex;
                ref.kind = result.objects[target].kind == QStringLiteral("Method") ? QStringLiteral("calls") : QStringLiteral("uses");
                ref.resolved = true;
                result.crossReferences.push_back(std::move(ref));
            } else if (ambiguous) {
                AmlCrossReference ref;
                ref.fromName = obj.name;
                ref.toName = token.left(128);
                ref.fromTable = obj.tableIndex;
                ref.kind = QStringLiteral("ambiguous");
                ref.resolved = false;
                result.crossReferences.push_back(std::move(ref));
            }
        }
    }
    Q_UNUSED(disassembly);
    Q_UNUSED(currentMethodIndex);
}

} // namespace

IaslInfo discoverIasl(const QString &explicitPath)
{
    IaslInfo info;
    QStringList candidates;
    const QString explicitTrim = explicitPath.trimmed();
    const QFileInfo explicitInfo(explicitTrim);
    if (!explicitTrim.isEmpty()) {
        // Explicit configuration never falls back to other installations.
        if (explicitInfo.isDir()) {
            candidates << QDir(explicitTrim).absoluteFilePath(QStringLiteral("iasl"))
                       << QDir(explicitTrim).absoluteFilePath(QStringLiteral("bin/iasl"))
                       << QDir(explicitTrim).absoluteFilePath(QStringLiteral("support/iasl"));
        } else {
            candidates << explicitTrim;
        }
    } else {
        const QString envFile = qEnvironmentVariable("FIRMWARESCOPE_IASL").trimmed();
        if (!envFile.isEmpty())
            candidates << envFile;
        for (const char *var : {"FIRMWARESCOPE_IASL_DIR", "IASL_DIR"}) {
            const QString dir = QString::fromLocal8Bit(::getenv(var)).trimmed();
            if (!dir.isEmpty()) {
                candidates << QDir(dir).absoluteFilePath(QStringLiteral("iasl"))
                           << QDir(dir).absoluteFilePath(QStringLiteral("bin/iasl"))
                           << QDir(dir).absoluteFilePath(QStringLiteral("support/iasl"));
            }
        }
        const QString appData = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        if (!appData.isEmpty()) {
            const QDir tools(QDir(appData).absoluteFilePath(QStringLiteral("tools/iasl")));
            candidates << tools.absoluteFilePath(QStringLiteral("iasl"))
                       << tools.absoluteFilePath(QStringLiteral("bin/iasl"))
                       << tools.absoluteFilePath(QStringLiteral("support/iasl"))
                       << QDir(appData).absoluteFilePath(QStringLiteral("iasl/iasl"));
        }
        const QString onPath = QStandardPaths::findExecutable(QStringLiteral("iasl"));
        if (!onPath.isEmpty())
            candidates << onPath;
    }

    QString lastError;
    QSet<QString> seen;
    for (const QString &candidate : candidates) {
        const QString abs = QDir::cleanPath(QFileInfo(candidate).absoluteFilePath());
        if (abs.isEmpty() || seen.contains(abs))
            continue;
        seen.insert(abs);
        const QFileInfo fi(abs);
        if (fi.isSymLink()) {
            lastError = trAml("iASL candidate is a symbolic link and was not followed: %1").arg(abs);
            continue;
        }
        if (!fi.exists() || !fi.isFile() || !fi.isExecutable()) {
            lastError = trAml("iASL was not found or is not executable: %1").arg(abs);
            continue;
        }
        const ChildProcessResult probe = runChildProcess(abs, {QStringLiteral("-v")}, QString(), {}, CancellationToken{}, 5000, {}, true);
        if (!probe.started || probe.timedOut || probe.cancelled) {
            lastError = trAml("iASL version probe failed: %1").arg(probe.error);
            continue;
        }
        const QString text = QString::fromUtf8(probe.stderrBytes + probe.stdoutBytes);
        static const QRegularExpression versionRe(QStringLiteral("\\bversion\\s+(\\d{8})\\b"));
        const QRegularExpressionMatch m = versionRe.match(text);
        if (!m.hasMatch()) {
            lastError = trAml("Could not parse the iASL version from '%1'.").arg(abs);
            continue;
        }
        QFile bin(abs);
        if (!bin.open(QIODevice::ReadOnly)) {
            lastError = trAml("Cannot read iASL binary for checksum: %1").arg(bin.errorString());
            continue;
        }
        const QByteArray bytes = bin.read(64 * 1024 * 1024 + 1);
        if (bytes.size() > 64 * 1024 * 1024) {
            lastError = trAml("iASL binary exceeds the 64 MiB checksum bound.");
            continue;
        }
        info.valid = true;
        info.path = abs;
        info.version = m.captured(1);
        info.sha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(bytes.constData()), static_cast<size_t>(bytes.size())));
        info.provenance = trAml("ACPICA iasl %1 at %2 (SHA-256 %3); user/system-provided, version-probed by -v").arg(info.version, abs, info.sha256);
        info.error.clear();
        return info;
    }
    info.error = lastError.isEmpty() ? trAml("iASL is not installed or not configured. ACPICA disassembly is unavailable; bounded internal heuristic metadata remains active.") : lastError;
    return info;
}

bool extractAcpiTableBytes(const AcpiTable &table, QByteArray &out, QString *error)
{
    out.clear();
    if (!table.source) {
        if (error)
            *error = trAml("Table bytes are unavailable because no source owner was retained for this scan.");
        return false;
    }
    if (table.availableLength < 36 || table.availableLength > 64u * 1024u * 1024u) {
        if (error)
            *error = trAml("ACPI table length is outside supported extraction bounds.");
        return false;
    }
    if (!table.source->inRange(table.sourceOffset, table.availableLength)) {
        if (error)
            *error = trAml("ACPI table range lies outside its source snapshot.");
        return false;
    }
    const Bytes bytes = table.source->read(table.sourceOffset, table.availableLength);
    out = QByteArray(reinterpret_cast<const char *>(bytes.data()), static_cast<qsizetype>(bytes.size()));
    if (out.size() >= 4 && !out.left(4).startsWith(table.signature.toLatin1())) {
        if (error)
            *error = trAml("ACPI table signature changed between discovery and extraction.");
        return false;
    }
    return true;
}

AmlAnalysisResult analyzeAml(const AcpiScanResult &acpi, const AmlAnalysisOptions &options, const CancellationToken &token,
                             const ProgressFn &progress)
{
    AmlAnalysisResult result;
    const int maxTables = std::clamp(options.maxTables <= 0 ? 128 : options.maxTables, 1, 2048);
    const uint64_t maxTableBytes = std::clamp<uint64_t>(options.maxTableBytes == 0 ? 4ULL * 1024 * 1024 : options.maxTableBytes,
                                                        64, 64ULL * 1024 * 1024);
    const uint64_t maxAslPerTable = std::clamp<uint64_t>(options.maxAslBytesPerTable == 0 ? 4ULL * 1024 * 1024 : options.maxAslBytesPerTable,
                                                         64, 32ULL * 1024 * 1024);
    const uint64_t maxTotalAsl = std::clamp<uint64_t>(options.maxTotalAslBytes == 0 ? 16ULL * 1024 * 1024 : options.maxTotalAslBytes,
                                                      64, 64ULL * 1024 * 1024);
    const int maxObjects = std::clamp(options.maxObjects <= 0 ? 12000 : options.maxObjects, 16, 50000);
    AmlAnalysisOptions effective = options;
    effective.maxObjects = maxObjects;
    effective.maxReferences = std::clamp(options.maxReferences <= 0 ? 60000 : options.maxReferences, 16, 200000);

    IaslInfo iasl;
    if (options.useExternal)
        iasl = discoverIasl(options.iaslPath);
    result.iaslAvailable = iasl.valid;
    result.iaslVersion = iasl.version;
    result.iaslPath = iasl.path;
    result.iaslSha256 = iasl.sha256;
    if (options.useExternal && !iasl.valid && !iasl.error.isEmpty())
        result.warnings.append(iasl.error);

    QString tempRoot = options.tempDir.trimmed();
    if (tempRoot.isEmpty())
        tempRoot = QDir::tempPath();
    QDir().mkpath(tempRoot);
    QTemporaryDir temp(QDir(tempRoot).absoluteFilePath(QStringLiteral("firmwarescope-aml-XXXXXX")));
    if (!temp.isValid()) {
        result.error = trAml("Cannot create an isolated temporary directory for ACPI disassembly.");
        result.warnings.append(result.error);
    } else {
        QFile::setPermissions(temp.path(), QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    }

    uint64_t totalAslBytes = 0;
    const int tableCount = std::min<int>(static_cast<int>(acpi.tables.size()), maxTables);
    for (int i = 0; i < tableCount; ++i) {
        token.throwIfCancelled();
        const AcpiTable &table = acpi.tables[static_cast<size_t>(i)];
        AcpiTableDisassembly dis;
        dis.tableIndex = i;
        dis.signature = table.signature;
        dis.oemTableId = table.oemTableId;
        dis.checksumValid = table.checksumValid;
        dis.derived = table.derived;
        if (!isAmlTableSignature(table.signature)) {
            dis.backend = QStringLiteral("skipped");
            dis.status = QStringLiteral("skipped");
            dis.error = trAml("Non-AML ACPI table; structured fields are decoded by the internal table parser.");
            result.disassemblies.push_back(std::move(dis));
            if (progress)
                progress(static_cast<uint64_t>(i + 1), static_cast<uint64_t>(std::max(1, tableCount)));
            continue;
        }
        ++result.tablesEligible;
        QByteArray tableBytes;
        QString extractError;
        if (!extractAcpiTableBytes(table, tableBytes, &extractError)) {
            dis.backend = QStringLiteral("internal-heuristic");
            dis.status = QStringLiteral("failed");
            dis.error = extractError;
            ++result.failedCount;
            result.disassemblies.push_back(std::move(dis));
            continue;
        }
        if (static_cast<uint64_t>(tableBytes.size()) > maxTableBytes) {
            dis.backend = QStringLiteral("internal-heuristic");
            dis.status = QStringLiteral("skipped");
            dis.error = trAml("Table exceeds the per-table byte limit for disassembly.");
            result.truncated = true;
            result.disassemblies.push_back(std::move(dis));
            continue;
        }
        result.totalAmlBytes += static_cast<uint64_t>(std::max<qsizetype>(0, tableBytes.size() - 36));
        bool externalOk = false;
        QString externalErr;
        if (options.useExternal && iasl.valid && temp.isValid() && totalAslBytes < maxTotalAsl) {
            const QString inputPath = QDir(temp.path()).absoluteFilePath(QStringLiteral("table_%1.aml").arg(i));
            const QString prefix = QDir(temp.path()).absoluteFilePath(QStringLiteral("out_%1").arg(i));
            QString writeErr;
            if (!writeNewRegularFile(inputPath, tableBytes, &writeErr)) {
                externalErr = writeErr;
            } else {
                const ChildProcessResult run = runChildProcess(
                    iasl.path, {QStringLiteral("-d"), QStringLiteral("-l"), QStringLiteral("-p"), prefix, inputPath},
                    temp.path(), {}, token, std::clamp(options.timeoutPerTableMs <= 0 ? 15000 : options.timeoutPerTableMs, 1000, 120000),
                    {}, true);
                if (run.cancelled || token.cancelled()) {
                    result.error = trAml("ACPICA disassembly was cancelled; completed results are retained.");
                    result.warnings.append(result.error);
                    dis.backend = QStringLiteral("acpica-iasl");
                    dis.status = QStringLiteral("failed");
                    dis.error = result.error;
                    ++result.failedCount;
                    result.disassemblies.push_back(std::move(dis));
                    break;
                }
                if (!run.started || run.timedOut || !run.normalExit || run.exitCode != 0) {
                    QString tail = QString::fromUtf8(run.stderrBytes + run.stdoutBytes).trimmed().left(240);
                    externalErr = run.timedOut ? trAml("ACPICA iasl timed out after %1 ms.").arg(options.timeoutPerTableMs)
                                               : (run.started ? trAml("ACPICA iasl failed (exit code %1): %2").arg(run.exitCode).arg(tail)
                                                              : trAml("ACPICA iasl could not start: %1").arg(run.error));
                } else {
                    QByteArray aslBytes;
                    bool truncated = false;
                    QString readErr;
                    const QString dslPath = prefix + QStringLiteral(".dsl");
                    if (!readBoundedFile(dslPath, std::min<uint64_t>(maxAslPerTable, maxTotalAsl - totalAslBytes), aslBytes, &truncated, &readErr)) {
                        externalErr = readErr;
                    } else if (aslBytes.isEmpty()) {
                        externalErr = trAml("ACPICA iasl produced an empty ASL output.");
                    } else {
                        externalOk = true;
                        dis.backend = QStringLiteral("acpica-iasl");
                        dis.status = QStringLiteral("ok");
                        dis.aslText = QString::fromUtf8(aslBytes);
                        dis.aslSha256 = sha256Hex(Bytes(reinterpret_cast<const uint8_t *>(aslBytes.constData()), static_cast<size_t>(aslBytes.size())));
                        dis.truncated = truncated;
                        if (truncated)
                            result.truncated = true;
                        totalAslBytes += static_cast<uint64_t>(aslBytes.size());
                        ++result.disassembledCount;
                        result.usedExternal = true;
                        const int before = static_cast<int>(result.objects.size());
                        parseAslInto(result, aslBytes, table, i, dis, effective);
                        dis.objectCount = static_cast<int>(result.objects.size()) - before;
                    }
                }
            }
        }
        if (!externalOk) {
            // Bounded internal fallback: retain heuristic candidate metadata for this table.
            const int before = static_cast<int>(result.objects.size());
            static const QRegularExpression candRe(QStringLiteral("^([A-Za-z][A-Za-z0-9_ ]*)\\s+(\\S+)\\s+@0x([0-9A-Fa-f]+)$"));
            for (const QString &candidate : table.amlCandidates) {
                if (result.objects.size() >= effective.maxObjects) {
                    result.truncated = true;
                    break;
                }
                const QRegularExpressionMatch m = candRe.match(candidate);
                if (!m.hasMatch())
                    continue;
                AmlObject obj;
                obj.kind = m.captured(1).trimmed();
                obj.simpleName = m.captured(2).left(128);
                obj.name = obj.simpleName;
                obj.tableSignature = table.signature;
                obj.tableIndex = i;
                bool ok = false;
                const qulonglong offset = m.captured(3).toULongLong(&ok, 16);
                obj.amlOffset = ok ? static_cast<uint64_t>(offset) : 0;
                obj.offsetApproximate = true;
                obj.detail = trAml("Bounded internal heuristic byte-scan candidate; not decompiled or executed.");
                obj.confidence = QStringLiteral("heuristic");
                obj.fromExternalTool = false;
                obj.powerRelated = isPowerRelated(obj.name, obj.kind);
                obj.securityRelated = isSecurityRelated(obj.name, obj.kind, obj.detail);
                result.objects.push_back(std::move(obj));
            }
            dis.backend = QStringLiteral("internal-heuristic");
            dis.status = options.useExternal && iasl.valid ? QStringLiteral("fallback") : QStringLiteral("fallback");
            dis.truncated = table.amlTruncated;
            dis.objectCount = static_cast<int>(result.objects.size()) - before;
            dis.error = externalErr.isEmpty() ? trAml("ACPICA iasl not used or unavailable; internal heuristic metadata only.") : externalErr;
            if (!externalErr.isEmpty())
                result.warnings.append(trAml("%1 %2: %3").arg(table.signature, table.oemTableId, externalErr).left(512));
            ++result.fallbackCount;
        }
        if (result.disassemblies.size() < 512)
            result.disassemblies.push_back(std::move(dis));
        if (progress)
            progress(static_cast<uint64_t>(i + 1), static_cast<uint64_t>(std::max(1, tableCount)));
    }
    if (tableCount < static_cast<int>(acpi.tables.size())) {
        result.truncated = true;
        result.warnings.append(trAml("AML analysis stopped at the configured table limit (%1).").arg(maxTables));
    }
    for (const AmlObject &obj : result.objects) {
        if (obj.powerRelated && result.powerManagementObjects.size() < 256 && !result.powerManagementObjects.contains(obj.name))
            result.powerManagementObjects.append(obj.name);
        if (obj.securityRelated && result.securityRelatedObjects.size() < 256 && !result.securityRelatedObjects.contains(obj.name))
            result.securityRelatedObjects.append(obj.name);
    }
    if (result.usedExternal)
        result.backend = result.fallbackCount > 0 ? QStringLiteral("acpica-iasl+fallback") : QStringLiteral("acpica-iasl");
    else if (!result.objects.isEmpty() || result.tablesEligible > 0)
        result.backend = QStringLiteral("internal-heuristic");
    else
        result.backend = QStringLiteral("none");
    result.ok = result.error.isEmpty();
    int devices = 0, methods = 0, fields = 0, regions = 0;
    for (const AmlObject &obj : result.objects) {
        if (obj.kind == QStringLiteral("Device"))
            ++devices;
        else if (obj.kind == QStringLiteral("Method"))
            ++methods;
        else if (obj.kind == QStringLiteral("FieldUnit"))
            ++fields;
        else if (obj.kind == QStringLiteral("OperationRegion"))
            ++regions;
    }
    result.summary = trAml("Backend %1; %2 table(s) eligible, %3 ACPICA disassembled, %4 fallback; %5 object(s) (%6 device, %7 method, %8 field unit, %9 op-region); %10 cross-reference(s); %11 power, %12 security-related; %13 AML byte(s)%14.")
                         .arg(result.backend)
                         .arg(result.tablesEligible)
                         .arg(result.disassembledCount)
                         .arg(result.fallbackCount)
                         .arg(result.objects.size())
                         .arg(devices)
                         .arg(methods)
                         .arg(fields)
                         .arg(regions)
                         .arg(result.crossReferences.size())
                         .arg(result.powerManagementObjects.size())
                         .arg(result.securityRelatedObjects.size())
                         .arg(result.totalAmlBytes)
                         .arg(result.truncated ? trAml("; bounded/truncated") : QString());
    return result;
}

} // namespace fs
