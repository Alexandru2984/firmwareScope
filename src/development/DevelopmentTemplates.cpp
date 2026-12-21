#include "development/DevelopmentTemplates.h"

#include "core/Version.h"
#include "lab/LabCommon.h"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QTemporaryDir>

#include <algorithm>

namespace fs {
namespace {

const QString kMiniHeader = QStringLiteral(R"FS(/* FirmwareScope original minimal documented UEFI definitions for benign development templates.
 * Self-contained original code based on publicly documented UEFI 2.x table layouts. It supports
 * console output and read-only system-table observation only and never performs device I/O. */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef uint64_t EFI_STATUS;
typedef uint64_t EFI_PHYSICAL_ADDRESS;
typedef uint64_t EFI_VIRTUAL_ADDRESS;
typedef uint64_t UINTN;
typedef uint16_t CHAR16;
typedef void *EFI_HANDLE;
typedef struct { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; } EFI_GUID;

#define EFI_SUCCESS 0
#define EFI_DEVICE_ERROR (0x8000000000000000ULL | 7)

typedef struct {
  uint64_t Signature;
  uint32_t Revision;
  uint32_t HeaderSize;
  uint32_t CRC32;
  uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;
struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
  EFI_STATUS (*Reset)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *, uint8_t);
  EFI_STATUS (*OutputString)(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *, CHAR16 *);
  void *TestString;
  void *QueryMode;
  void *SetMode;
  void *SetAttribute;
  void *ClearScreen;
  void *SetCursorPosition;
  void *EnableCursor;
  void *Mode;
};

typedef struct {
  EFI_GUID VendorGuid;
  void *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef struct {
  EFI_TABLE_HEADER Hdr;
  CHAR16 *FirmwareVendor;
  uint32_t FirmwareRevision;
  EFI_HANDLE ConsoleInHandle;
  void *ConIn;
  EFI_HANDLE ConsoleOutHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
  EFI_HANDLE StandardErrorHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;
  void *RuntimeServices;
  void *BootServices;
  UINTN NumberOfTableEntries;
  EFI_CONFIGURATION_TABLE *ConfigurationTable;
} EFI_SYSTEM_TABLE;
)FS");

const QString kSupportHeader = QStringLiteral(R"FS(/* Original bounded console helper for FirmwareScope development templates. Output-only helper;
 * never parses commands, never writes firmware/NVRAM and never invokes host services. */
#pragma once
#include "FsDevMini.h"

static __attribute__((unused)) EFI_STATUS fsdev_put_ascii(EFI_SYSTEM_TABLE *st, const char *text)
{
    if (!st || !st->ConOut || !st->ConOut->OutputString || !text)
        return EFI_DEVICE_ERROR;
    CHAR16 wide[256];
    size_t n = 0;
    while (text[n] && n < 255) {
        wide[n] = (CHAR16)(unsigned char)text[n];
        ++n;
    }
    wide[n] = 0;
    return st->ConOut->OutputString(st->ConOut, wide);
}

static __attribute__((unused)) void fsdev_emit_line(EFI_SYSTEM_TABLE *st, const char *line)
{
    (void)fsdev_put_ascii(st, line ? line : "");
    (void)fsdev_put_ascii(st, "\r\n");
}

static __attribute__((unused)) void fsdev_append_text(char *buf, size_t cap, size_t *pos, const char *text)
{
    if (!buf || !pos || !text || cap == 0)
        return;
    while (*text && *pos + 1 < cap) {
        buf[*pos] = *text;
        ++*pos;
        ++text;
    }
    buf[*pos] = 0;
}

static __attribute__((unused)) void fsdev_append_hex64(char *buf, size_t cap, size_t *pos, uint64_t value)
{
    static const char hex[] = "0123456789abcdef";
    char tmp[17];
    int n = 0;
    if (value == 0)
        tmp[n++] = '0';
    while (value && n < 16) {
        tmp[n++] = hex[value & 15];
        value >>= 4;
    }
    while (n > 0 && *pos + 1 < cap)
        buf[(*pos)++] = tmp[--n];
    if (buf && cap > 0)
        buf[*pos] = 0;
}
)FS");

struct TemplateSpec {
    QString id;
    QString label;
    QString description;
    QString moduleDir;
    QString moduleName;
    QString sourceFile;
    QVector<QPair<QString, QString>> moduleSources; // only first is module primary; values contents generated separately
    bool hasLibrary = false;
    QVector<QString> expectedMarkers;
    QVector<QString> diagnosticMarkers;
};

QString decContent(const TemplateSpec &spec)
{
    QString s;
    s += QStringLiteral("[Defines]\n");
    s += QStringLiteral("PACKAGE_NAME = FsDevPkg\n");
    s += QStringLiteral("PACKAGE_GUID = 3a7c7f52-4f23-4d9b-a8f5-1f2c3d4e5f60\n");
    s += QStringLiteral("PACKAGE_VERSION = 0.1\n\n");
    s += QStringLiteral("[Includes]\nInclude\n\n");
    s += QStringLiteral("[LibraryClasses]\n");
    if (spec.hasLibrary)
        s += QStringLiteral("FsDevLibrary|Include/FsDevLibrary.h\n");
    s += QStringLiteral("\n[Guids]\n");
    s += QStringLiteral("gFsDevTemplateTokenGuid = { 8f0d5a7e-1c2b-4e6f-9a10-2b3c4d5e6f70 }\n\n");
    s += QStringLiteral("[Protocols]\n");
    s += QStringLiteral("gFsDevTemplateReadOnlyProtocolGuid = { 91a2b3c4-d5e6-4f70-8192-a3b4c5d6e7f8 }\n");
    return s;
}

QString dscContent(const TemplateSpec &spec)
{
    QString s;
    s += QStringLiteral("[Defines]\n");
    s += QStringLiteral("PLATFORM_NAME = FsDevPlatform\n");
    s += QStringLiteral("PLATFORM_GUID = 0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b\n");
    s += QStringLiteral("PLATFORM_VERSION = 0.1\n");
    s += QStringLiteral("SUPPORTED_ARCHITECTURES = X64\n");
    s += QStringLiteral("BUILD_TARGETS = DEBUG|RELEASE\n");
    s += QStringLiteral("OUTPUT_DIRECTORY = Build/FsDevPlatform\n");
    s += QStringLiteral("FLASH_DEFINITION = Platform/FsDevPlatform.fdf\n");
    s += QStringLiteral("SKUID_IDENTIFIER = DEFAULT\n\n");
    s += QStringLiteral("[LibraryClasses]\n");
    if (spec.hasLibrary) {
        s += QStringLiteral("  FsDevLibrary|Library/FsDevLibrary.inf\n");
    }
    s += QStringLiteral("\n[Components]\n");
    s += spec.moduleDir + QLatin1Char('/') + spec.moduleName + QStringLiteral(".inf\n");
    return s;
}

QString fdfContent(const TemplateSpec &spec)
{
    QString s;
    s += QStringLiteral("[Defines]\n");
    s += QStringLiteral("DEFINE FSDEV_FV_NAME = FsDevFirmware\n\n");
    s += QStringLiteral("[FD.FsDevFd]\n");
    s += QStringLiteral("BaseAddress = 0x00000000\n");
    s += QStringLiteral("Size = 0x00400000\n");
    s += QStringLiteral("BlockSize = 0x00001000\n");
    s += QStringLiteral("NumBlocks = 0x00000400\n\n");
    s += QStringLiteral("[FV.FsDevFv]\n");
    s += QStringLiteral("BlockSize = 0x00001000\n");
    s += QStringLiteral("FvAlignment = 0x00000010\n");
    s += QStringLiteral("FvNameGuid = 6c5b4a39-2817-4f60-95a4-b3c2d1e0f9a8\n");
    s += QStringLiteral("INF ") + spec.moduleDir + QLatin1Char('/') + spec.moduleName + QStringLiteral(".inf\n");
    return s;
}

QString readmeContent(const TemplateSpec &spec, const QString &projectId, const QString &projectName)
{
    QString s;
    s += QStringLiteral("# %1 — original FirmwareScope development template\n\n").arg(projectName);
    s += QStringLiteral("Template: `%1` (`%2`). Project identifier: `%3`.\n\n").arg(spec.id, spec.label, projectId);
    s += spec.description + QStringLiteral("\n\n");
    s += QStringLiteral("## Originality and safety\n\n");
    s += QStringLiteral("This project contains original benign source code and descriptors written for FirmwareScope. It is independent of proprietary firmware code and performs only console output and read-only observation of the supplied virtual UEFI system table. It does not access physical devices, network, NVRAM, firmware regions, boot protections or host services.\n\n");
    s += QStringLiteral("## Expected deterministic markers\n\n");
    for (const QString &m : spec.expectedMarkers)
        s += QStringLiteral("- `%1`\n").arg(m);
    s += QStringLiteral("\n## Files\n\n");
    s += QStringLiteral("- `project-manifest.json`: FirmwareScope development workspace manifest (original metadata).\n");
    s += QStringLiteral("- `FsDevPkg/FsDevPkg.dec`: package declaration for structural DEC inspection.\n");
    s += QStringLiteral("- `Platform/FsDevPlatform.dsc`: platform descriptor for structural DSC inspection.\n");
    s += QStringLiteral("- `Platform/FsDevPlatform.fdf`: declaration-level FDF structure for inspection only.\n");
    s += QStringLiteral("- `%1/%2.inf` and source files: module declaration and original C implementation.\n").arg(spec.moduleDir, spec.moduleName);
    s += QStringLiteral("- `Include/FsDevMini.h`, `Include/FsDevSupport.h`: self-contained documented UEFI console definitions/helpers.\n");
    if (spec.hasLibrary)
        s += QStringLiteral("- `Library/FsDevLibrary.inf`, `Library/FsDevLibrary.c`, `Include/FsDevLibrary.h`: original library/app relationship.\n");
    s += QStringLiteral("\n## Build and trust boundary\n\n");
    s += QStringLiteral("Opening or inspecting this project never executes source or build scripts. Controlled builds require an explicitly registered trusted local toolchain, a validated build profile and explicit workspace build authorization. Descriptor parsing is declaration-level only; macros, conditionals and EDK II build semantics are not evaluated by inspection.\n\n");
    s += QStringLiteral("Local controlled builds use the repository-owned freestanding PE/COFF backend with a registered local MinGW-w64 toolchain. A full registered EDK II BaseTools build backend is available only when a trusted EDK II tree is explicitly registered; the self-contained template header is not a substitute for upstream EDK II libraries.\n");
    return s;
}

QString appSourceFor(const TemplateSpec &spec)
{
    if (spec.id == QStringLiteral("minimal_console")) {
        return QStringLiteral(R"FS(/* Original minimal console application. Output only; returns cleanly. */
#include "FsDevSupport.h"

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    (void)imageHandle;
    if (!systemTable || !systemTable->ConOut)
        return EFI_DEVICE_ERROR;
    fsdev_emit_line(systemTable, "FSDEV:BEGIN:minimal_console");
    fsdev_emit_line(systemTable, "FSDEV:TEMPLATE=minimal_console");
    fsdev_emit_line(systemTable, "FSDEV:CONSOLE=original-benign-output");
    fsdev_emit_line(systemTable, "FSDEV:DONE:0");
    return EFI_SUCCESS;
}
)FS");
    }
    if (spec.id == QStringLiteral("versioned_hello")) {
        return QStringLiteral(R"FS(/* Original versioned hello application. Output only; deterministic message. */
#include "FsDevSupport.h"

#define FSDEV_APP_VERSION "1.0.0"

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    (void)imageHandle;
    if (!systemTable || !systemTable->ConOut)
        return EFI_DEVICE_ERROR;
    fsdev_emit_line(systemTable, "FSDEV:BEGIN:versioned_hello");
    fsdev_emit_line(systemTable, "FSDEV:TEMPLATE=versioned_hello");
    fsdev_emit_line(systemTable, "FSDEV:APP_VERSION=" FSDEV_APP_VERSION);
    fsdev_emit_line(systemTable, "FSDEV:MESSAGE=Hello from an original FirmwareScope template");
    fsdev_emit_line(systemTable, "FSDEV:DONE:0");
    return EFI_SUCCESS;
}
)FS");
    }
    if (spec.id == QStringLiteral("system_info_observer")) {
        return QStringLiteral(R"FS(/* Original read-only system-information observer. Reports only bounded virtual firmware metadata. */
#include "FsDevSupport.h"

static void emit_vendor(EFI_SYSTEM_TABLE *st, CHAR16 *vendor)
{
    char line[256];
    size_t pos = 0;
    fsdev_append_text(line, sizeof(line), &pos, "FSDEV:INFO:FIRMWARE_VENDOR=");
    if (vendor) {
        for (size_t i = 0; i < 40 && vendor[i]; ++i) {
            unsigned int c = (unsigned int)vendor[i];
            if (pos + 1 < sizeof(line))
                line[pos++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
        }
    }
    line[pos] = 0;
    fsdev_emit_line(st, line);
}

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    (void)imageHandle;
    if (!systemTable || !systemTable->ConOut)
        return EFI_DEVICE_ERROR;
    fsdev_emit_line(systemTable, "FSDEV:BEGIN:system_info_observer");
    fsdev_emit_line(systemTable, "FSDEV:TEMPLATE=system_info_observer");
    emit_vendor(systemTable, systemTable->FirmwareVendor);
    char line[256];
    size_t pos = 0;
    fsdev_append_text(line, sizeof(line), &pos, "FSDEV:INFO:FIRMWARE_REV=0x");
    fsdev_append_hex64(line, sizeof(line), &pos, systemTable->FirmwareRevision);
    fsdev_emit_line(systemTable, line);
    pos = 0;
    fsdev_append_text(line, sizeof(line), &pos, "FSDEV:INFO:TABLE_REV=0x");
    fsdev_append_hex64(line, sizeof(line), &pos, systemTable->Hdr.Revision);
    fsdev_emit_line(systemTable, line);
    pos = 0;
    fsdev_append_text(line, sizeof(line), &pos, "FSDEV:INFO:CONFIG_TABLES=");
    fsdev_append_hex64(line, sizeof(line), &pos, (uint64_t)systemTable->NumberOfTableEntries);
    fsdev_emit_line(systemTable, line);
    fsdev_emit_line(systemTable, "FSDEV:INFO:READ_ONLY=1");
    fsdev_emit_line(systemTable, "FSDEV:DONE:0");
    return EFI_SUCCESS;
}
)FS");
    }
    if (spec.id == QStringLiteral("diagnostic_markers")) {
        return QStringLiteral(R"FS(/* Original deterministic diagnostic-marker demonstration. Markers are static data,
 * emitted deterministically in order and are not commands or debugger hooks. */
#include "FsDevSupport.h"

static const char *const kDiagnosticMarkers[] = {
    "FSDEV:BEGIN:diagnostic_markers",
    "FSDEV:TEMPLATE=diagnostic_markers",
    "FSDEV:DIAG:PHASE=init",
    "FSDEV:DIAG:PHASE=emit",
    "FSDEV:DIAG:SAMPLE=0x1234",
    "FSDEV:DIAG:RESULT=DETERMINISTIC",
    "FSDEV:DONE:0",
};

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    (void)imageHandle;
    if (!systemTable || !systemTable->ConOut)
        return EFI_DEVICE_ERROR;
    for (unsigned int i = 0; i < (unsigned int)(sizeof(kDiagnosticMarkers) / sizeof(kDiagnosticMarkers[0])); ++i)
        fsdev_emit_line(systemTable, kDiagnosticMarkers[i]);
    return EFI_SUCCESS;
}
)FS");
    }
    if (spec.id == QStringLiteral("serial_observation")) {
        return QStringLiteral(R"FS(/* Original structured serial-observation demonstration. Emits deterministic key=value lines. */
#include "FsDevSupport.h"

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    (void)imageHandle;
    if (!systemTable || !systemTable->ConOut)
        return EFI_DEVICE_ERROR;
    fsdev_emit_line(systemTable, "FSDEV:BEGIN:serial_observation");
    fsdev_emit_line(systemTable, "FSDEV:TEMPLATE=serial_observation");
    fsdev_emit_line(systemTable, "FSDEV:SERIAL:CHANNEL=console");
    fsdev_emit_line(systemTable, "FSDEV:SERIAL:BOOT_ID=SAMPLE-0001");
    fsdev_emit_line(systemTable, "FSDEV:SERIAL:RESULT=OK");
    fsdev_emit_line(systemTable, "FSDEV:DONE:0");
    return EFI_SUCCESS;
}
)FS");
    }
    if (spec.id == QStringLiteral("library_application")) {
        return QStringLiteral(R"FS(/* Original application consuming the original FsDevLibrary library. */
#include "FsDevSupport.h"
#include "FsDevLibrary.h"

EFI_STATUS efi_main(EFI_HANDLE imageHandle, EFI_SYSTEM_TABLE *systemTable)
{
    (void)imageHandle;
    if (!systemTable || !systemTable->ConOut)
        return EFI_DEVICE_ERROR;
    char line[256];
    size_t pos = 0;
    fsdev_append_text(line, sizeof(line), &pos, "FSDEV:LIBRARY_MESSAGE=");
    fsdev_append_text(line, sizeof(line), &pos, fsdev_library_greeting());
    fsdev_emit_line(systemTable, "FSDEV:BEGIN:library_application");
    fsdev_emit_line(systemTable, "FSDEV:TEMPLATE=library_application");
    fsdev_emit_line(systemTable, line);
    pos = 0;
    fsdev_append_text(line, sizeof(line), &pos, "FSDEV:LIBRARY_VALUE=");
    fsdev_append_hex64(line, sizeof(line), &pos, (uint64_t)fsdev_library_value());
    fsdev_emit_line(systemTable, line);
    fsdev_emit_line(systemTable, "FSDEV:LIBRARY_RESULT=OK");
    fsdev_emit_line(systemTable, "FSDEV:DONE:0");
    return EFI_SUCCESS;
}
)FS");
    }
    return {};
}

QString libraryHeader()
{
    return QStringLiteral(R"FS(/* Original library interface for the FirmwareScope library-application template. */
#pragma once

const char *fsdev_library_greeting(void);
int fsdev_library_value(void);
)FS");
}

QString librarySource()
{
    return QStringLiteral(R"FS(/* Original benign library implementation: deterministic values, no hardware access. */
#include "FsDevLibrary.h"

const char *fsdev_library_greeting(void)
{
    return "original-library-result";
}

int fsdev_library_value(void)
{
    return 0x2a;
}
)FS");
}

QVector<TemplateSpec> templateSpecs()
{
    QVector<TemplateSpec> out;
    auto add = [&](const QString &id, const QString &label, const QString &description, const QString &dir, const QString &module, const QString &source,
                   bool hasLibrary, const QStringList &markers) {
        TemplateSpec s;
        s.id = id;
        s.label = label;
        s.description = description;
        s.moduleDir = dir;
        s.moduleName = module;
        s.sourceFile = source;
        s.hasLibrary = hasLibrary;
        for (const QString &m : markers) {
            s.expectedMarkers.append(m);
            if (m.startsWith(QStringLiteral("FSDEV:BEGIN:")) || m == QStringLiteral("FSDEV:DONE:0"))
                continue;
            s.diagnosticMarkers.append(m);
        }
        out.append(s);
    };
    add(QStringLiteral("minimal_console"), QStringLiteral("Minimal console application"),
        QStringLiteral("Smallest original UEFI application that writes deterministic console markers and returns cleanly."),
        QStringLiteral("Application/MinimalConsole"), QStringLiteral("MinimalConsole"), QStringLiteral("MinimalConsole.c"), false,
        {QStringLiteral("FSDEV:BEGIN:minimal_console"), QStringLiteral("FSDEV:TEMPLATE=minimal_console"), QStringLiteral("FSDEV:CONSOLE=original-benign-output"), QStringLiteral("FSDEV:DONE:0")});
    add(QStringLiteral("versioned_hello"), QStringLiteral("Versioned hello application"),
        QStringLiteral("Original console hello application with explicit application version and greeting markers."),
        QStringLiteral("Application/VersionedHello"), QStringLiteral("VersionedHello"), QStringLiteral("VersionedHello.c"), false,
        {QStringLiteral("FSDEV:BEGIN:versioned_hello"), QStringLiteral("FSDEV:TEMPLATE=versioned_hello"), QStringLiteral("FSDEV:APP_VERSION=1.0.0"), QStringLiteral("FSDEV:MESSAGE=Hello from an original FirmwareScope template"), QStringLiteral("FSDEV:DONE:0")});
    add(QStringLiteral("system_info_observer"), QStringLiteral("Read-only system-information observer"),
        QStringLiteral("Original application that prints bounded read-only UEFI system-table metadata from the isolated virtual machine."),
        QStringLiteral("Application/SystemInfoObserver"), QStringLiteral("SystemInfoObserver"), QStringLiteral("SystemInfoObserver.c"), false,
        {QStringLiteral("FSDEV:BEGIN:system_info_observer"), QStringLiteral("FSDEV:TEMPLATE=system_info_observer"), QStringLiteral("FSDEV:INFO:READ_ONLY=1"), QStringLiteral("FSDEV:DONE:0")});
    add(QStringLiteral("diagnostic_markers"), QStringLiteral("Deterministic diagnostic markers"),
        QStringLiteral("Original application emitting documented deterministic diagnostic markers from a static table."),
        QStringLiteral("Application/DiagnosticMarkers"), QStringLiteral("DiagnosticMarkers"), QStringLiteral("DiagnosticMarkers.c"), false,
        {QStringLiteral("FSDEV:BEGIN:diagnostic_markers"), QStringLiteral("FSDEV:TEMPLATE=diagnostic_markers"), QStringLiteral("FSDEV:DIAG:PHASE=init"), QStringLiteral("FSDEV:DIAG:PHASE=emit"), QStringLiteral("FSDEV:DIAG:SAMPLE=0x1234"), QStringLiteral("FSDEV:DIAG:RESULT=DETERMINISTIC"), QStringLiteral("FSDEV:DONE:0")});
    add(QStringLiteral("serial_observation"), QStringLiteral("Structured serial observation"),
        QStringLiteral("Original application that emits deterministic structured serial console observations."),
        QStringLiteral("Application/SerialObservation"), QStringLiteral("SerialObservation"), QStringLiteral("SerialObservation.c"), false,
        {QStringLiteral("FSDEV:BEGIN:serial_observation"), QStringLiteral("FSDEV:TEMPLATE=serial_observation"), QStringLiteral("FSDEV:SERIAL:CHANNEL=console"), QStringLiteral("FSDEV:SERIAL:BOOT_ID=SAMPLE-0001"), QStringLiteral("FSDEV:SERIAL:RESULT=OK"), QStringLiteral("FSDEV:DONE:0")});
    add(QStringLiteral("library_application"), QStringLiteral("Original library and application"),
        QStringLiteral("Original benign library module consumed by an application, with declared package/library/application metadata."),
        QStringLiteral("Application/FsDevLibraryApp"), QStringLiteral("FsDevLibraryApp"), QStringLiteral("FsDevLibraryApp.c"), true,
        {QStringLiteral("FSDEV:BEGIN:library_application"), QStringLiteral("FSDEV:TEMPLATE=library_application"), QStringLiteral("FSDEV:LIBRARY_MESSAGE=original-library-result"), QStringLiteral("FSDEV:LIBRARY_VALUE=2a"), QStringLiteral("FSDEV:LIBRARY_RESULT=OK"), QStringLiteral("FSDEV:DONE:0")});
    return out;
}

const TemplateSpec *findSpec(const QString &templateId, TemplateSpec &storage)
{
    for (const TemplateSpec &s : templateSpecs()) {
        if (s.id == templateId) {
            storage = s;
            return &storage;
        }
    }
    return nullptr;
}

QJsonObject templateInfoJson(const TemplateSpec &s)
{
    DevelopmentTemplateInfo info;
    info.id = s.id;
    info.name = s.label;
    info.description = s.description;
    info.moduleName = s.moduleName;
    info.supportedArchitectures = {QStringLiteral("X64")};
    for (const QString &m : s.expectedMarkers)
        info.expectedSerialMarkers.append(m);
    for (const QString &m : s.diagnosticMarkers)
        info.diagnosticMarkers.append(m);
    info.benignReadOnly = true;
    info.trustBoundary = trDev("Repository-owned original benign template; copied projects are not automatically authorized to build or execute.");
    return developmentTemplateToJson(info);
}

bool identifierToken(const QString &value, int maxLen = 64)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z][A-Za-z0-9_.-]{0,63}$"));
    return !value.isEmpty() && value.size() <= maxLen && re.match(value).hasMatch();
}

struct BuildOutput {
    bool ok = false;
    QString error;
    QVector<DevelopmentGeneratedFile> files;
    DevelopmentProjectManifest manifest;
};

BuildOutput generateFiles(const TemplateSpec &spec, const QString &projectId, const QString &projectName, const QString &architecture,
                          const QString &descriptionIn, const CancellationToken &token)
{
    BuildOutput out;
    if (!identifierToken(projectId) || !identifierToken(spec.id) || projectName.trimmed().isEmpty() || projectName.size() > 200)
        out.error = trDev("Project identifier, template identifier or project name is invalid.");
    if (architecture.toUpper() != QStringLiteral("X64"))
        out.error = trDev("Template '%1' supports only the X64 architecture in this milestone.").arg(spec.id.left(60));
    if (!out.error.isEmpty())
        return out;
    auto addFile = [&](const QString &path, const QByteArray &bytes) {
        DevelopmentGeneratedFile f;
        f.path = path;
        f.bytes = bytes;
        f.sha256 = labSha256Bytes(bytes);
        f.text = !bytes.contains('\0');
        out.files.append(f);
    };
    auto addText = [&](const QString &path, const QString &text) { addFile(path, text.toUtf8()); };
    addText(QStringLiteral("Include/FsDevMini.h"), kMiniHeader);
    addText(QStringLiteral("Include/FsDevSupport.h"), kSupportHeader);
    addText(QStringLiteral("FsDevPkg/FsDevPkg.dec"), decContent(spec));
    addText(QStringLiteral("Platform/FsDevPlatform.dsc"), dscContent(spec));
    addText(QStringLiteral("Platform/FsDevPlatform.fdf"), fdfContent(spec));
    addText(spec.moduleDir + QLatin1Char('/') + spec.sourceFile, appSourceFor(spec));
    QString inf;
    inf += QStringLiteral("[Defines]\n");
    inf += QStringLiteral("BASE_NAME = %1\n").arg(spec.moduleName);
    inf += QStringLiteral("MODULE_TYPE = UEFI_APPLICATION\n");
    inf += QStringLiteral("VERSION_STRING = 1.0\n");
    inf += QStringLiteral("ENTRY_POINT = efi_main\n\n");
    inf += QStringLiteral("[Sources]\n");
    inf += spec.sourceFile + QLatin1Char('\n');
    if (spec.hasLibrary) {
        inf += QStringLiteral("\n[LibraryClasses]\nFsDevLibrary\n");
    }
    inf += QStringLiteral("\n[Packages]\nFsDevPkg/FsDevPkg.dec\n");
    addText(spec.moduleDir + QLatin1Char('/') + spec.moduleName + QStringLiteral(".inf"), inf);
    QStringList declaredSources = {QStringLiteral("Include/FsDevMini.h"), QStringLiteral("Include/FsDevSupport.h"),
                                   spec.moduleDir + QLatin1Char('/') + spec.sourceFile};
    QStringList declaredLibs;
    if (spec.hasLibrary) {
        addText(QStringLiteral("Include/FsDevLibrary.h"), libraryHeader());
        addText(QStringLiteral("Library/FsDevLibrary.c"), librarySource());
        QString libInf;
        libInf += QStringLiteral("[Defines]\nBASE_NAME = FsDevLibrary\nMODULE_TYPE = UEFI_APPLICATION\nVERSION_STRING = 1.0\nLIBRARY_CLASS = FsDevLibrary\n\n");
        libInf += QStringLiteral("[Sources]\nFsDevLibrary.c\n\n[Packages]\nFsDevPkg/FsDevPkg.dec\n");
        addText(QStringLiteral("Library/FsDevLibrary.inf"), libInf);
        declaredSources << QStringLiteral("Include/FsDevLibrary.h") << QStringLiteral("Library/FsDevLibrary.c");
        declaredLibs << QStringLiteral("FsDevLibrary");
    }
    addText(QStringLiteral("README.md"), readmeContent(spec, projectId, projectName));
    DevelopmentProjectManifest manifest;
    manifest.workspaceId = projectId;
    manifest.projectId = projectId;
    manifest.projectName = projectName.trimmed();
    manifest.templateId = spec.id;
    manifest.sourceRoot = QStringLiteral(".");
    manifest.architecture = QStringLiteral("X64");
    manifest.packageName = QStringLiteral("FsDevPkg");
    manifest.moduleName = spec.moduleName;
    manifest.moduleInf = spec.moduleDir + QLatin1Char('/') + spec.moduleName + QStringLiteral(".inf");
    manifest.platformDsc = QStringLiteral("Platform/FsDevPlatform.dsc");
    manifest.flashDefinition = QStringLiteral("Platform/FsDevPlatform.fdf");
    manifest.moduleType = QStringLiteral("UEFI_APPLICATION");
    manifest.entryPoint = QStringLiteral("efi_main");
    manifest.description = descriptionIn.trimmed().isEmpty() ? spec.description : descriptionIn.trimmed().left(2000);
    manifest.trustClass = kTrustOwnerAuthored;
    manifest.buildAuthorized = false;
    manifest.revisionLabel = QStringLiteral("v1");
    manifest.createdAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    manifest.createdByVersion = QString::fromLatin1(kAppVersion);
    manifest.declaredSourceFiles = declaredSources;
    manifest.declaredIncludeDirectories = {QStringLiteral("Include")};
    manifest.declaredPackages = {QStringLiteral("FsDevPkg/FsDevPkg.dec")};
    manifest.declaredLibraryClasses = declaredLibs;
    for (const QString &m : spec.expectedMarkers)
        manifest.expectedSerialMarkers.append(m);
    for (const QString &m : spec.diagnosticMarkers)
        manifest.diagnosticMarkers.append(m);
    manifest.limitations = {
        trDev("Original self-contained template using a minimal documented UEFI header; it does not include proprietary firmware code or upstream EDK II libraries."),
        trDev("Opening or inspecting the project never executes source or scripts. Controlled build execution requires explicit authorization, a registered trusted local toolchain and a validated profile."),
        trDev("Descriptor inspection reports declarations only and does not evaluate EDK II macros, conditionals or final build/image semantics."),
    };
    manifest.metadata = QJsonObject{{QStringLiteral("originTemplateTrustClass"), QString::fromLatin1(kTrustRepositoryTemplate)},
                                    {QStringLiteral("originalRepositoryOwnedTemplate"), true},
                                    {QStringLiteral("proprietarySourceUsed"), false},
                                    {QStringLiteral("buildExecutionAutoEnabled"), false},
                                    {QStringLiteral("templateLabel"), spec.label}};
    addText(QStringLiteral("project-manifest.json"), QString::fromUtf8(QJsonDocument(developmentProjectManifestToJson(manifest)).toJson(QJsonDocument::Indented)));
    if (token.cancelled()) {
        out.error = trDev("Project generation was cancelled before completion.");
        out.files.clear();
        return out;
    }
    out.manifest = manifest;
    out.ok = true;
    return out;
}

} // namespace

QVector<DevelopmentTemplateInfo> developmentTemplates()
{
    QVector<DevelopmentTemplateInfo> out;
    for (const TemplateSpec &s : templateSpecs()) {
        DevelopmentTemplateInfo info;
        info.id = s.id;
        info.name = s.label;
        info.description = s.description;
        info.moduleName = s.moduleName;
        info.supportedArchitectures = {QStringLiteral("X64")};
        for (const QString &m : s.expectedMarkers)
            info.expectedSerialMarkers.append(m);
        for (const QString &m : s.diagnosticMarkers)
            info.diagnosticMarkers.append(m);
        info.trustBoundary = trDev("Repository-owned original benign template; copied projects are not automatically authorized to build or execute.");
        out.append(info);
    }
    return out;
}

bool developmentTemplateById(const QString &id, DevelopmentTemplateInfo *out)
{
    for (const DevelopmentTemplateInfo &t : developmentTemplates()) {
        if (t.id == id) {
            if (out)
                *out = t;
            return true;
        }
    }
    return false;
}

QJsonObject developmentTemplateToJson(const DevelopmentTemplateInfo &i)
{
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.template-info.v1")},
                       {QStringLiteral("id"), i.id},
                       {QStringLiteral("name"), i.name},
                       {QStringLiteral("description"), i.description},
                       {QStringLiteral("moduleName"), i.moduleName},
                       {QStringLiteral("supportedArchitectures"), QJsonArray::fromStringList(i.supportedArchitectures)},
                       {QStringLiteral("expectedSerialMarkers"), QJsonArray::fromStringList(i.expectedSerialMarkers)},
                       {QStringLiteral("diagnosticMarkers"), QJsonArray::fromStringList(i.diagnosticMarkers)},
                       {QStringLiteral("benignReadOnly"), i.benignReadOnly},
                       {QStringLiteral("trustBoundary"), i.trustBoundary}};
}

DevelopmentProjectPreview previewDevelopmentProject(const QString &templateId, const QString &projectId, const QString &projectName,
                                                    const QString &architecture, const CancellationToken &token)
{
    DevelopmentProjectPreview out;
    out.templateId = templateId;
    out.projectId = projectId;
    out.projectName = projectName;
    out.architecture = architecture.toUpper();
    TemplateSpec storage;
    const TemplateSpec *spec = findSpec(templateId, storage);
    if (!spec) {
        out.error = trDev("Unknown original development template '%1'.").arg(templateId.left(80));
        return out;
    }
    const BuildOutput generated = generateFiles(*spec, projectId, projectName, architecture, {}, token);
    if (!generated.ok) {
        out.error = generated.error;
        return out;
    }
    out.generated = generated.files;
    QJsonArray files;
    for (const DevelopmentGeneratedFile &f : generated.files) {
        out.files.append(f.path);
        QJsonObject fo{{QStringLiteral("path"), f.path}, {QStringLiteral("sha256"), f.sha256}, {QStringLiteral("size"), f.bytes.size()}, {QStringLiteral("text"), f.text}};
        if (f.text) {
            const QString previewText = QString::fromUtf8(f.bytes.left(600));
            fo.insert(QStringLiteral("preview"), previewText);
            fo.insert(QStringLiteral("previewTruncated"), f.bytes.size() > 600);
        }
        files.append(fo);
    }
    out.preview = QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.project-preview.v1")},
                              {QStringLiteral("templateId"), templateId},
                              {QStringLiteral("projectId"), projectId},
                              {QStringLiteral("projectName"), projectName},
                              {QStringLiteral("architecture"), out.architecture},
                              {QStringLiteral("fileCount"), files.size()},
                              {QStringLiteral("files"), files},
                              {QStringLiteral("buildExecutionEnabled"), false},
                              {QStringLiteral("overwritesExisting"), false}};
    out.ok = true;
    return out;
}

DevelopmentProjectCreateResult createDevelopmentProject(const DevelopmentProjectCreateOptions &options, const CancellationToken &token)
{
    DevelopmentProjectCreateResult out;
    out.templateId = options.templateId;
    out.projectId = options.projectId;
    out.buildAuthorized = false;
    out.limitations = {trDev("Project creation never enables build/execution. A project remains unauthorized until the owner explicitly authorizes controlled builds in the workspace."),
                       trDev("Original template sources are self-contained; full upstream EDK II library integration is not implied.")};
    if (options.workspaceDir.trimmed().isEmpty()) {
        out.error = trDev("Destination workspace directory is required.");
        return out;
    }
    if (options.templateId.trimmed().isEmpty() || !identifierToken(options.projectId))
        out.error = trDev("A valid original template id and project identifier are required.");
    if (options.projectName.trimmed().isEmpty() || options.projectName.size() > 200)
        out.error = trDev("Project name is missing or too long.");
    if (!out.error.isEmpty())
        return out;
    const QString destInput = options.workspaceDir.trimmed();
    const QString destAbs = QDir::cleanPath(QFileInfo(destInput).isAbsolute() ? destInput : QDir::current().absoluteFilePath(destInput));
    const QFileInfo destInfo(destAbs);
    if (destInfo.exists() || destInfo.isSymLink()) {
        out.error = trDev("Destination workspace already exists; project creation refuses to overwrite existing files.");
        return out;
    }
    const QString parent = QFileInfo(destAbs).absolutePath();
    const QFileInfo parentInfo(parent);
    if (!parentInfo.exists() || !parentInfo.isDir() || parentInfo.isSymLink() || !parentInfo.isWritable()) {
        out.error = trDev("Destination parent directory is missing, read-only or symbolic.");
        return out;
    }
    TemplateSpec storage;
    const TemplateSpec *spec = findSpec(options.templateId, storage);
    if (!spec) {
        out.error = trDev("Unknown original development template '%1'.").arg(options.templateId.left(80));
        return out;
    }
    const BuildOutput generated = generateFiles(*spec, options.projectId, options.projectName, options.architecture, options.description, token);
    if (!generated.ok) {
        out.error = generated.error;
        return out;
    }
    QTemporaryDir temp(parent + QStringLiteral("/.fsdev-create-XXXXXX"));
    if (!temp.isValid()) {
        out.error = trDev("Cannot create a temporary directory next to the project destination.");
        return out;
    }
    const QString tempRoot = temp.path();
    for (const DevelopmentGeneratedFile &f : generated.files) {
        if (token.cancelled()) {
            out.error = trDev("Project creation was cancelled before publishing the workspace.");
            return out;
        }
        const QString target = tempRoot + QLatin1Char('/') + f.path;
        const QFileInfo tfi(target);
        if (!QDir().mkpath(tfi.absolutePath())) {
            out.error = trDev("Cannot create project subdirectory for '%1'.").arg(f.path.left(200));
            return out;
        }
        QString werr;
        if (!labWriteFileAtomic(target, f.bytes, false, false, &werr)) {
            out.error = werr;
            return out;
        }
    }
    if (token.cancelled()) {
        out.error = trDev("Project creation was cancelled before publishing the workspace.");
        return out;
    }
    temp.setAutoRemove(false);
    if (QFileInfo::exists(destAbs) || QFileInfo(destAbs).isSymLink() || !QDir().rename(tempRoot, destAbs)) {
        QDir(tempRoot).removeRecursively();
        out.error = trDev("Cannot publish the new workspace atomically; destination may already exist.");
        return out;
    }
    out.ok = true;
    out.workspaceDir = destAbs;
    out.templateId = spec->id;
    out.projectId = options.projectId;
    out.buildAuthorized = false;
    out.manifestJson = QString::fromUtf8(QJsonDocument(developmentProjectManifestToJson(generated.manifest)).toJson(QJsonDocument::Indented));
    for (const DevelopmentGeneratedFile &f : generated.files)
        out.createdFiles.append(f.path);
    return out;
}

} // namespace fs
