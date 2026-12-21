#include "development/DevelopmentCapabilities.h"

#include "core/ProcessRunner.h"
#include "development/DevelopmentStore.h"
#include "development/DevelopmentToolchain.h"
#include "lab/LabCommon.h"
#include "lab/LabTooling.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>
#include <QStandardPaths>

#include <algorithm>

namespace fs {
namespace {

QString trCap(const char *text)
{
    return QCoreApplication::translate("DevelopmentCapabilities", text);
}

QString normalizedArch(const QString &a)
{
    const QString u = a.trimmed().toUpper();
    if (u == QStringLiteral("X86_64") || u == QStringLiteral("AMD64") || u == QStringLiteral("X64"))
        return QStringLiteral("X64");
    if (u == QStringLiteral("IA32") || u == QStringLiteral("X86") || u == QStringLiteral("I386"))
        return QStringLiteral("IA32");
    if (u == QStringLiteral("AARCH64") || u == QStringLiteral("ARM64"))
        return QStringLiteral("AARCH64");
    if (u == QStringLiteral("RISCV64") || u == QStringLiteral("RISCV"))
        return QStringLiteral("RISCV64");
    return u.left(32);
}

QJsonArray stringArray(const QStringList &list)
{
    return QJsonArray::fromStringList(list);
}

struct ProbeResult {
    QString executable;
    QString canonical;
    QString version;
    QString sha256;
    bool available = false;
};

ProbeResult probeExecutable(const QString &name, const CancellationToken &token)
{
    ProbeResult out;
    const QString found = QStandardPaths::findExecutable(name);
    if (found.isEmpty())
        return out;
    const QFileInfo fi(found);
    const QFileInfo canon(fi.canonicalFilePath());
    if (!fi.exists() || !fi.isExecutable() || !canon.exists() || !canon.isExecutable())
        return out;
    out.executable = found;
    out.canonical = canon.absoluteFilePath();
    qint64 size = 0;
    (void)labSha256File(out.canonical, 256LL * 1024 * 1024, out.sha256, &size);
    const ChildProcessResult r = runChildProcess(out.canonical, {QStringLiteral("--version")}, QString(), {{QStringLiteral("LC_ALL"), QStringLiteral("C")}}, token, 3000);
    if (r.started && r.normalExit && r.exitCode == 0) {
        const QString text = QString::fromUtf8(r.stdoutBytes + r.stderrBytes).trimmed();
        out.version = text.section(QLatin1Char('\n'), 0, 0).trimmed().left(200);
    }
    out.available = true;
    return out;
}

ProbeResult probeFirstExecutable(const QStringList &names, const CancellationToken &token)
{
    for (const QString &name : names) {
        if (token.cancelled())
            break;
        ProbeResult r = probeExecutable(name, token);
        if (r.available)
            return r;
    }
    return {};
}

bool trustedFirmwareFile(const QString &path, QString &sha, qint64 &size)
{
    sha.clear();
    size = 0;
    if (path.isEmpty())
        return false;
    const QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile() || fi.isSymLink() || fi.size() <= 0 || fi.size() > 32LL * 1024 * 1024)
        return false;
    if (!labSha256File(fi.canonicalFilePath(), 32LL * 1024 * 1024, sha, &size))
        return false;
    return !sha.isEmpty();
}

QString firstExisting(const QStringList &paths)
{
    for (const QString &p : paths) {
        const QFileInfo fi(p);
        if (fi.exists() && fi.isFile() && !fi.isSymLink())
            return fi.absoluteFilePath();
    }
    return {};
}

struct ArchSpec {
    QString id;
    QString display;
    int bits;
    QStringList formats;
    QString compilerId;
    QStringList compilerNames;
    QString emulatorName;
    QString platformId;
    QString platformName;
    QString machine;
    QStringList codePaths;
    QStringList varsPaths;
    QStringList limitations;
};

QVector<ArchSpec> archSpecs()
{
    return {
        {QStringLiteral("X64"), QStringLiteral("x86-64 (X64)"), 64, {QStringLiteral("PE32+ (x64)"), QStringLiteral("TE (x64)"), QStringLiteral("ELF64 x86-64")}, QStringLiteral("mingw-gcc"), {QStringLiteral("x86_64-w64-mingw32-gcc")}, QStringLiteral("qemu-system-x86_64"), QStringLiteral("x86_64_q35_ovmf"), QStringLiteral("x86-64 Q35 + trusted system OVMF"), QStringLiteral("q35"), {QStringLiteral("/usr/share/OVMF/OVMF_CODE_4M.fd"), QStringLiteral("/usr/share/OVMF/OVMF_CODE.fd")}, {QStringLiteral("/usr/share/OVMF/OVMF_VARS_4M.fd"), QStringLiteral("/usr/share/OVMF/OVMF_VARS.fd")}, {trCap("Verified local controlled builds use the repository freestanding PE/COFF backend. Full upstream EDK II BaseTools integration requires a registered verified EDK II tree and toolchain.")}},
        {QStringLiteral("IA32"), QStringLiteral("IA-32 (x86 32-bit)"), 32, {QStringLiteral("PE32 (i386)"), QStringLiteral("TE (i386)"), QStringLiteral("ELF32 x86")}, QStringLiteral("mingw-gcc"), {QStringLiteral("i686-w64-mingw32-gcc")}, QStringLiteral("qemu-system-i386"), QStringLiteral("ia32_q35_ovmf"), QStringLiteral("IA-32 Q35 + trusted 32-bit OVMF"), QStringLiteral("q35"), {QStringLiteral("/usr/share/OVMF/OVMF32_CODE_4M.fd"), QStringLiteral("/usr/share/OVMF/OVMF32_CODE.fd")}, {QStringLiteral("/usr/share/OVMF/OVMF32_VARS_4M.fd"), QStringLiteral("/usr/share/OVMF/OVMF32_VARS.fd")}, {trCap("Static IA-32 inspection is available; real IA-32 builds require an explicitly available trusted local compiler and upstream EDK II integration is not claimed without verified BaseTools.")}},
        {QStringLiteral("AARCH64"), QStringLiteral("AArch64 (ARM64)"), 64, {QStringLiteral("PE32+ (AArch64)"), QStringLiteral("ELF64 AArch64")}, QStringLiteral("aarch64-gcc"), {QStringLiteral("aarch64-linux-gnu-gcc"), QStringLiteral("aarch64-none-elf-gcc")}, QStringLiteral("qemu-system-aarch64"), QStringLiteral("aarch64_virt_qemu_efi"), QStringLiteral("AArch64 virt + trusted local QEMU EFI/AAVMF"), QStringLiteral("virt"), {QStringLiteral("/usr/share/AAVMF/AAVMF_CODE.fd"), QStringLiteral("/usr/share/AAVMF/AAVMF_CODE.ms.fd"), QStringLiteral("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd")}, {QStringLiteral("/usr/share/AAVMF/AAVMF_VARS.fd"), QStringLiteral("/usr/share/AAVMF/AAVMF_VARS.ms.fd")}, {trCap("AArch64 is statically recognized for inspection. No verified AArch64 compiler, emulator or matching trusted firmware was assumed; real runtime validation is enabled only when every prerequisite is explicitly present and validated.")}},
        {QStringLiteral("RISCV64"), QStringLiteral("RISC-V 64-bit"), 64, {QStringLiteral("PE32+ (RISC-V)"), QStringLiteral("ELF64 RISC-V")}, QStringLiteral("riscv64-gcc"), {QStringLiteral("riscv64-linux-gnu-gcc"), QStringLiteral("riscv64-unknown-elf-gcc")}, QStringLiteral("qemu-system-riscv64"), QStringLiteral("riscv64_virt_edk2"), QStringLiteral("RISC-V virt + trusted local EDK II firmware"), QStringLiteral("virt"), {QStringLiteral("/usr/share/qemu/edk2-riscv64-code.fd"), QStringLiteral("/usr/share/edk2/riscv64/RISCV_VIRT_CODE.fd")}, {QStringLiteral("/usr/share/qemu/edk2-riscv64-vars.fd"), QStringLiteral("/usr/share/edk2/riscv64/RISCV_VIRT_VARS.fd")}, {trCap("RISC-V 64-bit is statically recognized for inspection. No verified RISC-V compiler, emulator or matching trusted firmware was assumed; real runtime validation remains unavailable until those trusted prerequisites exist.")}},
    };
}

} // namespace

bool isKnownDevelopmentArchitecture(const QString &architecture)
{
    const QString a = normalizedArch(architecture);
    return a == QLatin1String(kArchX64) || a == QLatin1String(kArchIa32) || a == QLatin1String(kArchAArch64) || a == QLatin1String(kArchRiscV64);
}

QString normalizedDevelopmentArchitecture(const QString &architecture)
{
    return normalizedArch(architecture);
}

QString developmentEdk2ArchitectureToken(const QString &architecture)
{
    const QString a = normalizedArch(architecture);
    if (a == QStringLiteral("X64"))
        return QStringLiteral("X64");
    if (a == QStringLiteral("IA32"))
        return QStringLiteral("IA32");
    if (a == QStringLiteral("AARCH64"))
        return QStringLiteral("AARCH64");
    if (a == QStringLiteral("RISCV64"))
        return QStringLiteral("RISCV64");
    return {};
}

bool developmentBackendSupportsArchitecture(const QString &backend, const QString &architecture, QString *error)
{
    const QString arch = normalizedArch(architecture);
    if (!isKnownDevelopmentArchitecture(arch)) {
        if (error)
            *error = trCap("Unknown architecture '%1'; recognized architectures are X64, IA32, AARCH64 and RISCV64.").arg(architecture.left(32));
        return false;
    }
    if (backend == QLatin1String(kBackendFreestanding)) {
        if (arch != QLatin1String(kArchX64)) {
            if (error)
                *error = trCap("The repository freestanding PE/COFF backend supports only X64 in this milestone; architecture '%1' requires a verified upstream EDK II backend/toolchain.").arg(arch);
            return false;
        }
        return true;
    }
    if (backend == QLatin1String(kBackendUpstreamEdk2)) {
        if (developmentEdk2ArchitectureToken(arch).isEmpty()) {
            if (error)
                *error = trCap("Architecture '%1' is not a supported structured upstream EDK II build target.").arg(arch);
            return false;
        }
        return true;
    }
    if (error)
        *error = trCap("Unsupported build backend '%1' (allowed: trusted_local_freestanding_uefi, registered_edk2_tree).").arg(backend.left(80));
    return false;
}

QJsonObject DevelopmentArchitectureCapability::toJson() const
{
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.architecture-capability.v1")},
        {QStringLiteral("architecture"), architecture},
        {QStringLiteral("displayName"), displayName},
        {QStringLiteral("pointerBits"), pointerBits},
        {QStringLiteral("executableFormats"), stringArray(executableFormats)},
        {QStringLiteral("staticAnalysisSupport"), stringArray(staticAnalysisSupport)},
        {QStringLiteral("artifactValidationSupported"), artifactValidationSupported},
        {QStringLiteral("compilerId"), compilerId},
        {QStringLiteral("compilerPath"), compilerPath},
        {QStringLiteral("compilerVersion"), compilerVersion},
        {QStringLiteral("compilerSha256"), compilerSha256},
        {QStringLiteral("compilerAvailable"), compilerAvailable},
        {QStringLiteral("buildBackendStates"), buildBackendStates},
        {QStringLiteral("emulatorId"), emulatorId},
        {QStringLiteral("emulatorPath"), emulatorPath},
        {QStringLiteral("emulatorVersion"), emulatorVersion},
        {QStringLiteral("emulatorAvailable"), emulatorAvailable},
        {QStringLiteral("firmwareStatus"), firmwareStatus},
        {QStringLiteral("firmwarePaths"), stringArray(firmwarePaths)},
        {QStringLiteral("platformId"), platformId},
        {QStringLiteral("platformState"), platformState},
        {QStringLiteral("buildBackendAvailable"), buildBackendAvailable},
        {QStringLiteral("virtualPlatformAvailable"), virtualPlatformAvailable},
        {QStringLiteral("recordedCompletedBuilds"), recordedCompletedBuilds},
        {QStringLiteral("recordedPassedValidations"), recordedPassedValidations},
        {QStringLiteral("actualBuildVerified"), actualBuildVerified},
        {QStringLiteral("actualRuntimeVerified"), actualRuntimeVerified},
        {QStringLiteral("state"), state},
        {QStringLiteral("missingPrerequisites"), stringArray(missingPrerequisites)},
        {QStringLiteral("limitations"), stringArray(limitations)},
    };
}

QJsonObject DevelopmentVirtualPlatformCapability::toJson() const
{
    return QJsonObject{
        {QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.virtual-platform.v1")},
        {QStringLiteral("id"), id},
        {QStringLiteral("name"), name},
        {QStringLiteral("architecture"), architecture},
        {QStringLiteral("emulatorId"), emulatorId},
        {QStringLiteral("emulatorPath"), emulatorPath},
        {QStringLiteral("emulatorVersion"), emulatorVersion},
        {QStringLiteral("emulatorAvailable"), emulatorAvailable},
        {QStringLiteral("machine"), machine},
        {QStringLiteral("cpuModel"), cpuModel},
        {QStringLiteral("acceleration"), acceleration},
        {QStringLiteral("minMemoryMiB"), minMemoryMiB},
        {QStringLiteral("maxMemoryMiB"), maxMemoryMiB},
        {QStringLiteral("maxCpus"), maxCpus},
        {QStringLiteral("firmwareRole"), firmwareRole},
        {QStringLiteral("firmwareCodePath"), firmwareCodePath},
        {QStringLiteral("firmwareCodeSha256"), firmwareCodeSha256},
        {QStringLiteral("firmwareVarsPath"), firmwareVarsPath},
        {QStringLiteral("firmwareVarsSha256"), firmwareVarsSha256},
        {QStringLiteral("trustedFirmwareAvailable"), trustedFirmwareAvailable},
        {QStringLiteral("observationChannels"), stringArray(observationChannels)},
        {QStringLiteral("compatibleArtifactFormats"), stringArray(compatibleArtifactFormats)},
        {QStringLiteral("isolationCapabilities"), stringArray(isolationCapabilities)},
        {QStringLiteral("missingPrerequisites"), stringArray(missingPrerequisites)},
        {QStringLiteral("validationState"), validationState},
        {QStringLiteral("runnable"), runnable},
        {QStringLiteral("limitations"), stringArray(limitations)},
    };
}

QJsonObject DevelopmentArchitectureCatalog::toJson() const
{
    QJsonArray arches, plats;
    for (const auto &a : architectures)
        arches.append(a.toJson());
    for (const auto &p : platforms)
        plats.append(p.toJson());
    return QJsonObject{{QStringLiteral("schema"), schema},
                       {QStringLiteral("ok"), ok},
                       {QStringLiteral("discoveredAt"), discoveredAt},
                       {QStringLiteral("architectures"), arches},
                       {QStringLiteral("platforms"), plats},
                       {QStringLiteral("discoveryNote"), trCap("Capabilities are local read-only observations. Static format support, compiler discovery, build-backend readiness, emulator/firmware discovery and actual recorded build/runtime verification are reported independently; a discovered tool is not proof of successful execution.")}};
}

const DevelopmentVirtualPlatformCapability *findDevelopmentVirtualPlatform(
    const QVector<DevelopmentVirtualPlatformCapability> &platforms, const QString &id)
{
    for (const auto &p : platforms) {
        if (p.id == id)
            return &p;
    }
    return nullptr;
}

DevelopmentArchitectureCatalog inspectDevelopmentArchitectures(const QString &workspaceRoot, const CancellationToken &token)
{
    DevelopmentArchitectureCatalog out;
    out.discoveredAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    const LabOvmfCatalog ovmfCatalog = discoverLabOvmf({}, {}, {}, false, {}, token);
    bool trustedOvmfCode = false, trustedOvmfVars = false;
    QString ovmfCodePath, ovmfVarsPath, ovmfCodeSha, ovmfVarsSha;
    for (const LabOvmfEntry &e : ovmfCatalog.entries) {
        if (!e.trusted)
            continue;
        if (e.role == QStringLiteral("code") && !trustedOvmfCode) {
            trustedOvmfCode = true;
            ovmfCodePath = e.path;
            ovmfCodeSha = e.sha256;
        } else if (e.role == QStringLiteral("vars") && !trustedOvmfVars) {
            trustedOvmfVars = true;
            ovmfVarsPath = e.path;
            ovmfVarsSha = e.sha256;
        }
    }
    const LabQemuCapabilities x64Qemu = discoverLabQemu({}, token, 6000);
    QJsonObject edk2BackendState{{QStringLiteral("state"), QStringLiteral("unavailable")},
                                 {QStringLiteral("reason"), trCap("No registered verified local EDK II BaseTools source tree was supplied for capability discovery.")}};
    if (!workspaceRoot.trimmed().isEmpty() && QFileInfo::exists(developmentStorePath(workspaceRoot))) {
        DevelopmentStore store;
        if (store.openReadOnly(developmentStorePath(workspaceRoot), nullptr)) {
            for (const DevelopmentToolchainRecord &rec : store.listToolchains(nullptr)) {
                const QJsonObject val = validateDevelopmentToolchain(rec, QStringLiteral("registered_edk2_tree"), nullptr, token);
                if (val.value(QStringLiteral("readyEdk2")).toBool(false)) {
                    edk2BackendState = QJsonObject{{QStringLiteral("state"), QStringLiteral("available")},
                                                   {QStringLiteral("toolchainId"), rec.id},
                                                   {QStringLiteral("reason"), trCap("Registered local EDK II tree and BaseTools requirements validated; project build remains subject to per-build preflight and controlled invocation.")}};
                    break;
                }
            }
            store.close();
        }
    }
    const QVector<ArchSpec> specs = archSpecs();
    for (const ArchSpec &spec : specs) {
        token.throwIfCancelled();
        DevelopmentArchitectureCapability cap;
        cap.architecture = spec.id;
        cap.displayName = spec.display;
        cap.pointerBits = spec.bits;
        cap.executableFormats = spec.formats;
        cap.staticAnalysisSupport = {QStringLiteral("executable_format_inspection"), QStringLiteral("disassembly")};
        cap.artifactValidationSupported = true;
        cap.compilerId = spec.compilerId;
        cap.limitations = spec.limitations;
        const ProbeResult compiler = probeFirstExecutable(spec.compilerNames, token);
        cap.compilerAvailable = compiler.available;
        cap.compilerPath = compiler.executable;
        cap.compilerVersion = compiler.version;
        cap.compilerSha256 = compiler.sha256;
        if (!cap.compilerAvailable)
            cap.missingPrerequisites.append(trCap("Trusted local %1 compiler ('%2')").arg(spec.display, spec.compilerNames.join(QStringLiteral(", "))));

        DevelopmentVirtualPlatformCapability plat;
        plat.id = spec.platformId;
        plat.name = spec.platformName;
        plat.architecture = spec.id;
        plat.emulatorId = spec.emulatorName;
        plat.machine = spec.machine;
        plat.cpuModel = spec.id == QStringLiteral("X64") ? QStringLiteral("qemu64") : QStringLiteral("max");
        plat.acceleration = QStringLiteral("tcg");
        plat.observationChannels = {QStringLiteral("serial"), QStringLiteral("qmp_events"), QStringLiteral("virtual_acpi"), QStringLiteral("virtual_smbios"), QStringLiteral("virtual_memory_map")};
        plat.compatibleArtifactFormats = spec.formats;
        plat.isolationCapabilities = {QStringLiteral("no_network"), QStringLiteral("no_host_sharing"), QStringLiteral("no_usb_or_physical_passthrough"), QStringLiteral("read_only_firmware_and_application"), QStringLiteral("private_mutable_state"), QStringLiteral("process_group_cancellation")};
        bool emuAvailable = false;
        QString emuVersion;
        QString emuPath;
        if (spec.id == QStringLiteral("X64") && x64Qemu.found) {
            emuAvailable = true;
            emuPath = x64Qemu.executable;
            emuVersion = x64Qemu.version;
        } else {
            const ProbeResult emu = probeExecutable(spec.emulatorName, token);
            emuAvailable = emu.available;
            emuPath = emu.executable;
            emuVersion = emu.version;
        }
        plat.emulatorAvailable = emuAvailable;
        plat.emulatorPath = emuPath;
        plat.emulatorVersion = emuVersion;
        cap.emulatorId = spec.emulatorName;
        cap.emulatorPath = emuPath;
        cap.emulatorVersion = emuVersion;
        cap.emulatorAvailable = emuAvailable;
        if (!emuAvailable)
            plat.missingPrerequisites.append(trCap("Trusted local emulator executable '%1'").arg(spec.emulatorName));

        QString firmwareCode = firstExisting(spec.codePaths);
        QString firmwareVars = firstExisting(spec.varsPaths);
        QString codeSha, varsSha;
        qint64 codeSize = 0, varsSize = 0;
        bool codeOk = trustedFirmwareFile(firmwareCode, codeSha, codeSize);
        bool varsOk = trustedFirmwareFile(firmwareVars, varsSha, varsSize);
        if (spec.id == QStringLiteral("X64") && trustedOvmfCode && trustedOvmfVars) {
            firmwareCode = ovmfCodePath;
            firmwareVars = ovmfVarsPath;
            codeSha = ovmfCodeSha;
            varsSha = ovmfVarsSha;
            codeOk = true;
            varsOk = true;
        }
        // Only standard trusted-system locations are accepted here; arbitrary files remain unverified.
        plat.firmwareCodePath = codeOk ? firmwareCode : QString();
        plat.firmwareCodeSha256 = codeOk ? codeSha : QString();
        plat.firmwareVarsPath = varsOk ? firmwareVars : QString();
        plat.firmwareVarsSha256 = varsOk ? varsSha : QString();
        plat.trustedFirmwareAvailable = codeOk && varsOk;
        if (!codeOk || !varsOk) {
            const QStringList missing = codeOk ? spec.varsPaths : spec.codePaths;
            plat.missingPrerequisites.append(trCap("Matching trusted reference firmware artifacts (%1)").arg(missing.join(QStringLiteral(", ")).left(240)));
        }
        cap.firmwareStatus = plat.trustedFirmwareAvailable ? QStringLiteral("trusted_available") : QStringLiteral("unavailable");
        if (plat.trustedFirmwareAvailable)
            cap.firmwarePaths << plat.firmwareCodePath << plat.firmwareVarsPath;
        cap.platformId = plat.id;
        plat.runnable = emuAvailable && plat.trustedFirmwareAvailable;
        plat.validationState = plat.runnable ? QStringLiteral("available") : QStringLiteral("unavailable");
        plat.limitations = {trCap("Virtual observations are bounded software-emulation evidence, not physical hardware behavior or proof of general behavioral equivalence."),
                            trCap("Only trusted system/firmware artifacts discovered in standard locations are eligible; proprietary or unknown firmware is never executed.")};

        QJsonObject freestanding{{QStringLiteral("state"), QStringLiteral("unsupported_architecture")},
                                 {QStringLiteral("reason"), trCap("The repository freestanding PE/COFF backend supports X64 only.")}};
        if (spec.id == QStringLiteral("X64")) {
            freestanding = QJsonObject{{QStringLiteral("state"), cap.compilerAvailable ? QStringLiteral("available") : QStringLiteral("unavailable")},
                                       {QStringLiteral("reason"), cap.compilerAvailable ? trCap("Registered local MinGW compiler probe available; controlled builds still require registration, validation and explicit workspace authorization.") : trCap("Trusted local x86_64-w64-mingw32-gcc compiler was not found.")}};
        }
        cap.buildBackendStates.insert(QStringLiteral("trusted_local_freestanding_uefi"), freestanding);
        cap.buildBackendStates.insert(QStringLiteral("registered_edk2_tree"), edk2BackendState);
        const bool upstreamAvailable = edk2BackendState.value(QStringLiteral("state")).toString() == QStringLiteral("available");
        cap.buildBackendAvailable = (spec.id == QStringLiteral("X64") && cap.compilerAvailable) || upstreamAvailable;
        cap.virtualPlatformAvailable = plat.runnable;
        if (!cap.buildBackendAvailable)
            cap.missingPrerequisites.append(trCap("A verified build backend/toolchain for %1").arg(spec.display));
        if (!cap.virtualPlatformAvailable)
            cap.missingPrerequisites.append(trCap("A runnable trusted virtual platform for %1").arg(spec.display));

        if (!workspaceRoot.trimmed().isEmpty() && QFileInfo::exists(developmentStorePath(workspaceRoot))) {
            DevelopmentStore store;
            if (store.openReadOnly(developmentStorePath(workspaceRoot), nullptr)) {
                for (const DevelopmentBuildRecord &br : store.listBuilds(500, nullptr)) {
                    if (br.state != QStringLiteral("completed"))
                        continue;
                    const QJsonObject m = QJsonDocument::fromJson(br.manifestJson.toUtf8()).object();
                    QString buildArch = m.value(QStringLiteral("architecture")).toString();
                    if (buildArch.isEmpty())
                        buildArch = m.value(QStringLiteral("profile")).toObject().value(QStringLiteral("architecture")).toString();
                    if (normalizedArch(buildArch) == spec.id && buildArch.isEmpty() == false)
                        ++cap.recordedCompletedBuilds;
                }
                for (const DevelopmentValidationRecord &vr : store.listValidations(QString(), nullptr)) {
                    if (vr.state != QStringLiteral("passed"))
                        continue;
                    const QJsonObject r = QJsonDocument::fromJson(vr.resultJson.toUtf8()).object();
                    QString valArch = r.value(QStringLiteral("architecture")).toString();
                    if (valArch.isEmpty() && r.contains(QStringLiteral("firmware")))
                        valArch = QStringLiteral("X64");
                    if (normalizedArch(valArch) == spec.id)
                        ++cap.recordedPassedValidations;
                }
                store.close();
            }
        }
        cap.actualBuildVerified = cap.recordedCompletedBuilds > 0;
        cap.actualRuntimeVerified = cap.recordedPassedValidations > 0;
        if (cap.buildBackendAvailable && cap.virtualPlatformAvailable)
            cap.state = QStringLiteral("build_and_platform_available");
        else if (cap.buildBackendAvailable)
            cap.state = QStringLiteral("build_available");
        else
            cap.state = QStringLiteral("static_only");
        cap.limitations << trCap("This capability record does not by itself prove a successful build or runtime validation; actual verification counts come only from recorded completed builds and passed isolated validations in the inspected workspace.");
        out.architectures.append(cap);
        out.platforms.append(plat);
    }
    out.ok = true;
    return out;
}

QVector<DevelopmentArchitectureCapability> developmentArchitectureCapabilities(const QString &workspaceRoot,
                                                                               const CancellationToken &token)
{
    return inspectDevelopmentArchitectures(workspaceRoot, token).architectures;
}

QVector<DevelopmentVirtualPlatformCapability> developmentVirtualPlatforms(const QString &workspaceRoot,
                                                                          const CancellationToken &token)
{
    return inspectDevelopmentArchitectures(workspaceRoot, token).platforms;
}

QJsonObject DevelopmentEdk2Readiness::toJson() const
{
    return QJsonObject{{QStringLiteral("schema"), QStringLiteral("firmwarescope.dev.edk2-readiness.v1")},
                       {QStringLiteral("sourceFound"), sourceFound},
                       {QStringLiteral("sourceValid"), sourceValid},
                       {QStringLiteral("sourcePath"), sourcePath},
                       {QStringLiteral("baseToolsDirectoryPresent"), baseToolsDirectoryPresent},
                       {QStringLiteral("baseToolsBuilt"), baseToolsBuilt},
                       {QStringLiteral("wrapperPath"), wrapperPath},
                       {QStringLiteral("wrapperExecutable"), wrapperExecutable},
                       {QStringLiteral("toolsPresent"), toolsPresent},
                       {QStringLiteral("toolsExecutable"), toolsExecutable},
                       {QStringLiteral("buildEnvironmentCompatible"), buildEnvironmentCompatible},
                       {QStringLiteral("projectConfigurationAvailable"), projectConfigurationAvailable},
                       {QStringLiteral("verifiedBuild"), verifiedBuild},
                       {QStringLiteral("state"), state},
                       {QStringLiteral("missingPrerequisites"), stringArray(missingPrerequisites)},
                       {QStringLiteral("issues"), stringArray(issues)},
                       {QStringLiteral("limitations"), stringArray(limitations)}};
}

DevelopmentEdk2Readiness inspectDevelopmentEdk2Readiness(const QString &sourcePath, const CancellationToken &token)
{
    DevelopmentEdk2Readiness out;
    out.sourcePath = sourcePath.left(500);
    const QFileInfo fi(sourcePath);
    out.sourceFound = !sourcePath.trimmed().isEmpty() && fi.exists() && fi.isDir() && !fi.isSymLink();
    if (!out.sourceFound) {
        out.state = QStringLiteral("source_unavailable");
        out.missingPrerequisites << trCap("Registered local EDK II source directory (missing or symlink)");
        out.issues << trCap("EDK II source path is empty, missing, not a directory or symbolic.");
        return out;
    }
    const DevelopmentEdk2TreeInspection tree = inspectDevelopmentEdk2Tree(sourcePath, token);
    out.sourceValid = tree.valid;
    out.baseToolsDirectoryPresent = QFileInfo::exists(out.sourcePath + QStringLiteral("/BaseTools"));
    out.baseToolsBuilt = tree.baseToolsBuilt;
    out.wrapperPath = tree.wrapperPath;
    out.wrapperExecutable = !tree.wrapperPath.isEmpty() && QFileInfo(tree.wrapperPath).isFile() && QFileInfo(tree.wrapperPath).isExecutable() && !QFileInfo(tree.wrapperPath).isSymLink();
    if (!out.sourceValid)
        out.issues << (tree.error.isEmpty() ? trCap("EDK II source tree validation failed.") : tree.error);
    const QVector<QPair<QString, QString>> required = {
        {QStringLiteral("gcc"), QStringLiteral("gcc")}, {QStringLiteral("g++"), QStringLiteral("g++")}, {QStringLiteral("make"), QStringLiteral("make")}, {QStringLiteral("python3"), QStringLiteral("python3")}, {QStringLiteral("nasm"), QStringLiteral("nasm")}, {QStringLiteral("iasl"), QStringLiteral("iasl")}};
    out.toolsPresent = true;
    out.toolsExecutable = true;
    for (const auto &tool : required) {
        const QString found = QStandardPaths::findExecutable(tool.second);
        if (found.isEmpty()) {
            out.toolsPresent = false;
            out.toolsExecutable = false;
            out.missingPrerequisites << trCap("Required build tool '%1'").arg(tool.first);
            out.issues << trCap("Required tool '%1' was not found on PATH.").arg(tool.first);
            continue;
        }
        const QFileInfo tfi(found);
        if (!tfi.isExecutable() || !tfi.exists()) {
            out.toolsExecutable = false;
            out.issues << trCap("Required tool '%1' is not executable at a regular location.").arg(tool.first);
        }
    }
    if (!out.baseToolsDirectoryPresent)
        out.missingPrerequisites << trCap("EDK II BaseTools directory inside the registered source tree");
    if (!out.baseToolsBuilt)
        out.missingPrerequisites << trCap("Built EDK II BaseTools binaries (GenFv/build wrapper)");
    if (!out.wrapperExecutable)
        out.missingPrerequisites << trCap("Executable EDK II BaseTools wrapper");
    // Build environment compatibility is an observation of local prerequisites, not proof of compiler ABI success.
    out.buildEnvironmentCompatible = out.sourceValid && out.toolsPresent && out.toolsExecutable && out.baseToolsBuilt && out.wrapperExecutable;
    out.projectConfigurationAvailable = out.sourceValid && QFileInfo::exists(out.sourcePath + QStringLiteral("/MdePkg/MdePkg.dec")) &&
                                        QFileInfo::exists(out.sourcePath + QStringLiteral("/OvmfPkg/OvmfPkgX64.dsc"));
    if (!out.projectConfigurationAvailable)
        out.issues << trCap("Expected upstream EDK II package/platform configuration files (MdePkg.dec, OvmfPkgX64.dsc) were not observed in the registered tree.");
    out.verifiedBuild = false; // inspection never claims an actual successful upstream build
    if (!out.sourceValid)
        out.state = QStringLiteral("invalid_source");
    else if (!out.toolsPresent || !out.toolsExecutable)
        out.state = QStringLiteral("partial_missing_required_tools");
    else if (!out.baseToolsBuilt || !out.wrapperExecutable)
        out.state = QStringLiteral("partial_basetools_not_built");
    else if (!out.projectConfigurationAvailable)
        out.state = QStringLiteral("ready_for_controlled_build_attempt_limited_project_config");
    else
        out.state = QStringLiteral("ready_for_controlled_build");
    out.limitations = {trCap("Local readiness is observed from filesystem/executable/version probes only. Actual upstream EDK II project-build acceptance requires a real controlled build with a registered verified tree and BaseTools; fixture tests never substitute for it.")};
    return out;
}

} // namespace fs
