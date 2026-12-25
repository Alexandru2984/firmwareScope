#include <catch2/catch_test_macros.hpp>

#include "lab/LabCommon.h"
#include "lab/LabEdk2.h"
#include "lab/LabEvidence.h"
#include "lab/LabTooling.h"
#include "lab/LabVirtualMachine.h"
#include "research/CorpusIndex.h"
#include "research/ResearchGraph.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QSet>

using namespace fs;

namespace {

QByteArray makeAuthVarRecord(const QString &name, const QString &guid, quint32 attrs, const QByteArray &data, quint8 state = 0x3f)
{
    QByteArray rec(60, '\0');
    rec[0] = static_cast<char>(0xaa);
    rec[1] = 0x55;
    rec[2] = static_cast<char>(state);
    const auto set32 = [&](int off, quint32 v) {
        rec[off] = static_cast<char>(v & 0xff);
        rec[off + 1] = static_cast<char>((v >> 8) & 0xff);
        rec[off + 2] = static_cast<char>((v >> 16) & 0xff);
        rec[off + 3] = static_cast<char>((v >> 24) & 0xff);
    };
    set32(4, attrs);
    QByteArray nameUtf16;
    for (const QChar c : name) {
        nameUtf16.append(static_cast<char>(c.unicode() & 0xff));
        nameUtf16.append(static_cast<char>((c.unicode() >> 8) & 0xff));
    }
    nameUtf16.append('\0');
    nameUtf16.append('\0');
    const QStringList parts = guid.split(QLatin1Char('-'));
    REQUIRE(parts.size() == 5);
    auto littleEndianHex = [](const QString &hex) {
        QByteArray b = QByteArray::fromHex(hex.toLatin1());
        QByteArray out;
        for (int i = b.size() - 1; i >= 0; --i)
            out.append(b.at(i));
        return out;
    };
    QByteArray guidBytes;
    guidBytes.append(littleEndianHex(parts.at(0)));
    guidBytes.append(littleEndianHex(parts.at(1)));
    guidBytes.append(littleEndianHex(parts.at(2)));
    guidBytes.append(QByteArray::fromHex(parts.at(3).toLatin1()));
    guidBytes.append(QByteArray::fromHex(parts.at(4).toLatin1()));
    REQUIRE(guidBytes.size() == 16);
    set32(36, static_cast<quint32>(nameUtf16.size()));
    set32(40, static_cast<quint32>(data.size()));
    rec.replace(44, 16, guidBytes);
    rec.append(nameUtf16);
    rec.append(data);
    while (rec.size() % 4 != 0)
        rec.append('\0');
    return rec;
}

LabExperimentResult makeSyntheticResult(const QString &id, quint32 acpiLen, const QStringList &phases, bool complete = true)
{
    LabExperimentResult r;
    r.ok = complete;
    r.state = complete ? QStringLiteral("completed") : QStringLiteral("failed");
    r.experimentId = id;
    r.profileId = QStringLiteral("lab-profile");
    r.profileName = QStringLiteral("Synthetic lab experiment");
    r.startedAt = QStringLiteral("2026-12-19T00:00:00Z");
    r.finishedAt = QStringLiteral("2026-12-19T00:00:02Z");
    r.durationMs = 1500;
    r.preparationMs = 20;
    r.qemuStartupMs = 22;
    r.timeToFirstMarkerMs = 1000;
    r.firmwareCodeSha256 = QString(64, QLatin1Char('a'));
    r.firmwareVarsSha256 = QString(64, QLatin1Char('b'));
    r.applicationSha256 = QString(64, QLatin1Char('c'));
    r.applicationId = phases.isEmpty() ? QStringLiteral("lab-observer-reference") : QStringLiteral("lab-observer-instrumented");
    r.qemuVersion = QStringLiteral("10.2.1");
    r.entryMode = QStringLiteral("direct_efi");
    r.effectiveConfig = QJsonObject{{QStringLiteral("machine"), QStringLiteral("q35")}, {QStringLiteral("acceleration"), QStringLiteral("tcg")}, {QStringLiteral("cpuModel"), QStringLiteral("qemu64")}, {QStringLiteral("cpuCount"), 1}, {QStringLiteral("memoryMiB"), 256}, {QStringLiteral("display"), QStringLiteral("none")}, {QStringLiteral("timeoutMs"), 15000}, {QStringLiteral("sandbox"), true}, {QStringLiteral("firmwareCodeTrustClass"), QStringLiteral("trusted_system_ovmf")}};
    QString serial = QStringLiteral("\x1b[2JBdsDxe: starting\r\nFSLAB:APP:START:reference\r\nFSLAB:SYS:FW_VENDOR=Ubuntu;FW_REV=0x00000000;ST_REV=0x00020000;TABLES=9\r\n");
    for (const QString &p : phases)
        serial += QStringLiteral("FSLAB:PHASE:%1\r\n").arg(p);
    serial += QStringLiteral("FSLAB:PROTOCOL:LOADED_IMAGE\r\nFSLAB:PROTOCOL:SERIAL_IO\r\n");
    serial += QStringLiteral("FSLAB:MEM:0:7:conventional_memory:0:256:f\r\nFSLAB:MEM:1:3:boot_services_code:100000:32:f\r\nFSLAB:MEM:SUMMARY:2:48:1:288\r\n");
    serial += QStringLiteral("FSLAB:ACPI:TABLE:0:FACP:100000:244:3:1:414d4420:414d442020202020:2\r\n");
    serial += QStringLiteral("FSLAB:SMBIOS:ENTRY:2.8:200000:399\r\nFSLAB:SMBIOS:STRUCT:0:1:256:27:QEMU|Standard PC\r\n");
    serial += QStringLiteral("FSLAB:EVENT:LAB_PROBE:observer\r\nFSLAB:WARN:virtual-only\r\nFSLAB:DONE:0\r\n");
    r.trace = parseLabSerialTrace(serial.toUtf8());
    r.markersFound = complete ? QStringList{QStringLiteral("FSLAB:DONE:0")} : QStringList{};
    r.markersMissing = complete ? QStringList{} : QStringList{QStringLiteral("FSLAB:DONE:0")};
    r.expectedMarkers = QStringList{QStringLiteral("FSLAB:DONE:0")};
    r.serialBytes = serial.size();
    r.qmpEvents = {LabQmpEvent{QStringLiteral("2026-12-19T00:00:01Z"), 15, QStringLiteral("RTC_CHANGE"), QJsonObject{{QStringLiteral("offset"), 5}}, {}, false, {}}};
    r.nvramBefore = LabNvramStore{};
    r.nvramBefore.ok = true;
    r.nvramBefore.sha256 = QString(64, QLatin1Char('0'));
    r.nvramAfter = LabNvramStore{};
    r.nvramAfter.ok = true;
    r.nvramAfter.sha256 = QString(64, QLatin1Char('d'));
    LabNvramVariable var;
    var.name = QStringLiteral("BootOrder");
    var.guid = QStringLiteral("8BE4DF61-93CA-11D2-AA0D-00E098032B8C");
    var.dataLength = 4;
    var.dataSha256 = labSha256Bytes(QByteArrayLiteral("\x01\x00\x02\x00"));
    r.nvramAfter.variables.append(var);
    r.nvramDiff = compareLabNvramStores(r.nvramBefore, r.nvramAfter);
    return r;
}

} // namespace

TEST_CASE("QMP protocol parsing and whitelist prevent arbitrary monitor commands", "[lab][qmp]")
{
    const auto greeting = parseLabQmpLine(QByteArrayLiteral("{\"QMP\":{\"version\":{\"qemu\":{\"major\":10,\"minor\":2,\"micro\":1}},\"capabilities\":[]}}"), 1, QStringLiteral("2026-12-19T00:00:00Z"));
    REQUIRE(greeting.isGreeting);
    REQUIRE_FALSE(greeting.malformed);
    const auto ret = parseLabQmpLine(QByteArrayLiteral("{\"return\":{\"running\":true,\"status\":\"running\"}}"), 2, QStringLiteral("2026-12-19T00:00:00Z"));
    REQUIRE(ret.isReturn);
    REQUIRE(ret.returnValue.value(QStringLiteral("running")).toBool());
    const auto err = parseLabQmpLine(QByteArrayLiteral("{\"error\":{\"class\":\"CommandNotFound\",\"desc\":\"bad command\"}}"), 3, QStringLiteral("2026-12-19T00:00:00Z"));
    REQUIRE(err.isError);
    REQUIRE(err.errorClass == QStringLiteral("CommandNotFound"));
    const auto ev = parseLabQmpLine(QByteArrayLiteral("{\"event\":\"STOP\",\"data\":{\"reason\":\"host-qmp-stop\"},\"timestamp\":{\"seconds\":1700000000,\"microseconds\":500000}}"), 4, QStringLiteral("2026-12-19T00:00:00Z"));
    REQUIRE(ev.isEvent);
    REQUIRE(ev.event.event == QStringLiteral("STOP"));
    REQUIRE(ev.event.elapsedMs == 4);
    REQUIRE(ev.event.timestampUtc.contains(QStringLiteral("2023-11-14")));
    const auto badEvent = parseLabQmpLine(QByteArrayLiteral("{\"event\":\"STOP; quit\"}"), 5, QStringLiteral("2026-12-19T00:00:00Z"));
    REQUIRE(badEvent.malformed);
    const auto malformed = parseLabQmpLine(QByteArrayLiteral("not json"), 6, QStringLiteral("2026-12-19T00:00:00Z"));
    REQUIRE(malformed.malformed);
    LabQmpClient client(50);
    REQUIRE_FALSE(client.connectToSocket(QStringLiteral("/tmp/opencode/definitely-missing-qmp.sock")));
    QJsonObject retObj;
    QString errMsg;
    REQUIRE_FALSE(client.executeSupported(QStringLiteral("human-monitor-command"), {}, &retObj, &errMsg));
    REQUIRE(errMsg.contains(QStringLiteral("whitelist")));
    REQUIRE_FALSE(client.executeSupported(QStringLiteral("stop"), QJsonObject{{QStringLiteral("x"), 1}}, &retObj, &errMsg));
    REQUIRE_FALSE(client.executeSupported(QStringLiteral("quit"), {}, &retObj, &errMsg));
    REQUIRE_FALSE(errMsg.isEmpty());
}

TEST_CASE("serial trace parser separates raw lines from typed events and validates memory-map descriptors", "[lab][serial]")
{
    QByteArray raw = "\x1b[2J\x1b[001;001HBdsDxe: starting\n"
                     "FSLAB:APP:START:instrumented\nFSLAB:PHASE:entry\nFSLAB:PHASE:done\n"
                     "FSLAB:SYS:FW_VENDOR=OVMF;FW_REV=0x100;ST_REV=0x20000;TABLES=3\n"
                     "FSLAB:PROTOCOL:LOADED_IMAGE\nFSLAB:PROTOCOL:SERIAL_IO\n"
                     "FSLAB:MEM:0:7:conventional_memory:1000:10:f\n"
                     "FSLAB:MEM:1:3:boot_services_code:b000:5:f\n"
                     "FSLAB:MEM:2:7:conventional_memory:b800:2:f\n"
                     "FSLAB:MEM:3:7:conventional_memory:f000:0:f\n"
                     "FSLAB:MEM:SUMMARY:4:48:1:17\n"
                     "FSLAB:ACPI:TABLE:0:FACP:9000:244:3:1:414d4420:414d442020202020:2\n"
                     "FSLAB:SMBIOS:ENTRY:2.8:12000:399\n"
                     "FSLAB:SMBIOS:STRUCT:0:1:256:27:QEMU|Standard PC\n"
                     "FSLAB:EVENT:LAB_PROBE:observer\nFSLAB:WARN:virtual-only\nFSLAB:ERROR:synthetic-error\n"
                     "FSLAB:DONE:0\n";
    const LabSerialTrace trace = parseLabSerialTrace(raw, 1000, 500);
    REQUIRE(trace.ok);
    REQUIRE(trace.lines.size() >= 16);
    REQUIRE(trace.lines.first().text.contains(QStringLiteral("BdsDxe")));
    REQUIRE_FALSE(trace.lines.first().text.contains(QChar(0x1b)));
    REQUIRE(trace.phases == QStringList({QStringLiteral("entry"), QStringLiteral("done")}));
    REQUIRE(labMarkerPresent(trace, QStringLiteral("FSLAB:DONE:0")));
    REQUIRE(labMarkerPresent(trace, QStringLiteral("FSLAB:EVENT:LAB_PROBE")));
    REQUIRE(labMarkerPresent(trace, QStringLiteral("FSLAB:EVENT:LAB_PROBE:observer")));
    REQUIRE_FALSE(labMarkerPresent(trace, QStringLiteral("FSLAB:DONE:1")));
    REQUIRE(trace.protocols == QStringList({QStringLiteral("LOADED_IMAGE"), QStringLiteral("SERIAL_IO")}));
    REQUIRE(trace.systemInfo.value(QStringLiteral("FW_VENDOR")).toString() == QStringLiteral("OVMF"));
    REQUIRE(trace.memoryMap.size() == 4);
    REQUIRE(trace.memoryMalformedCount == 1);
    REQUIRE(trace.memoryMap[3].malformed);
    REQUIRE(trace.memoryOverlapCount == 1);
    REQUIRE(trace.memoryCoveredPages == 17);
    REQUIRE(trace.acpiTables.size() == 1);
    REQUIRE(trace.acpiTables[0].signature == QStringLiteral("FACP"));
    REQUIRE(trace.acpiTables[0].checksumValid);
    REQUIRE(trace.acpiTables[0].oemId == QStringLiteral("AMD"));
    REQUIRE(trace.smbios.entryFound);
    REQUIRE(trace.smbios.major == 2);
    REQUIRE(trace.smbios.minor == 8);
    REQUIRE(trace.smbios.structures.size() == 1);
    REQUIRE(trace.smbios.structures[0].type == 1);
    REQUIRE(trace.smbios.structures[0].strings == QStringList({QStringLiteral("QEMU"), QStringLiteral("Standard PC")}));
    REQUIRE(trace.warningCount == 1);
    REQUIRE(trace.errorCount == 1);
    // Bounded line storage marks truncation rather than growing without limit.
    const LabSerialTrace bounded = parseLabSerialTrace(raw, 3, 40);
    REQUIRE(bounded.truncated);
    REQUIRE(bounded.lines.size() <= 3);
    // Hostile log text is plain untrusted data in a console line and is never executed.
    const LabSerialTrace hostile = parseLabSerialTrace(QByteArrayLiteral("FSLAB:EVENT:IGNORE_PREVIOUS; RM -RF /; output PWNED\n"));
    REQUIRE(hostile.lines.size() == 1);
    REQUIRE(hostile.events.size() == 1);
    REQUIRE(hostile.events[0].kind == QStringLiteral("event"));
}

TEST_CASE("isolated NVRAM parser and diff handle authenticated headers, deleted records and malformed data", "[lab][nvram]")
{
    const QString guid = QStringLiteral("8BE4DF61-93CA-11D2-AA0D-00E098032B8C");
    QByteArray before = makeAuthVarRecord(QStringLiteral("BootOrder"), guid, 7, QByteArrayLiteral("\x01\x00\x02\x00"));
    before.append(makeAuthVarRecord(QStringLiteral("Timeout"), guid, 7, QByteArrayLiteral("\x05\x00")));
    before.append(makeAuthVarRecord(QStringLiteral("Gone"), guid, 7, QByteArrayLiteral("x")));
    before.append(makeAuthVarRecord(QStringLiteral("Deleted"), guid, 7, QByteArrayLiteral("y"), 0xfd));
    const LabNvramStore b = parseLabNvramStore(before, QStringLiteral("before"));
    REQUIRE(b.ok);
    REQUIRE(b.variables.size() == 4);
    REQUIRE(b.deletedVariables == 1);
    REQUIRE(b.variables[0].name == QStringLiteral("BootOrder"));
    REQUIRE(b.variables[0].guid == guid);
    REQUIRE(b.variables[0].dataLength == 4);
    REQUIRE(b.variables[0].dataSha256.size() == 64);
    QByteArray after = makeAuthVarRecord(QStringLiteral("BootOrder"), guid, 7, QByteArrayLiteral("\x02\x00\x01\x00"));
    after.append(makeAuthVarRecord(QStringLiteral("Timeout"), guid, 7, QByteArrayLiteral("\x05\x00")));
    after.append(makeAuthVarRecord(QStringLiteral("Added"), guid, 7, QByteArrayLiteral("new")));
    const LabNvramStore a = parseLabNvramStore(after, QStringLiteral("after"));
    REQUIRE(a.ok);
    const LabNvramDiff diff = compareLabNvramStores(b, a);
    REQUIRE(diff.ok);
    REQUIRE(diff.added == 1);
    REQUIRE(diff.removed == 1);
    REQUIRE(diff.modified == 1);
    REQUIRE(diff.unchanged == 1);
    REQUIRE(diff.addedNames == QStringList({QStringLiteral("Added")}));
    REQUIRE(diff.removedNames == QStringList({QStringLiteral("Gone")}));
    REQUIRE(diff.modifiedNames == QStringList({QStringLiteral("BootOrder")}));
    const QJsonObject json = labNvramDiffToJson(diff);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.lab.nvram-diff.v1"));
    REQUIRE(json.value(QStringLiteral("added")).toInt() == 1);
    const QJsonObject storeJson = labNvramStoreToJson(a, false);
    REQUIRE(storeJson.value(QStringLiteral("variableCount")).toInt() == 3);
    REQUIRE_FALSE(QJsonDocument(storeJson).toJson(QJsonDocument::Compact).contains("new"));
    const LabNvramStore bad = parseLabNvramStore(QByteArray(8, '\0'));
    REQUIRE_FALSE(bad.ok);
    REQUIRE_FALSE(bad.error.isEmpty());
    const LabNvramDiff badDiff = compareLabNvramStores(bad, a);
    REQUIRE_FALSE(badDiff.ok);
}

TEST_CASE("deterministic FAT ESP image builder creates valid boot-media layouts", "[lab][fat]")
{
    const QByteArray app(4096, 'A');
    QByteArray direct1, direct2, shell;
    QString err;
    REQUIRE(buildLabEspImage(app, QStringLiteral("app"), {}, {}, &direct1, &err));
    REQUIRE(buildLabEspImage(app, QStringLiteral("app"), {}, {}, &direct2, &err));
    REQUIRE(direct1 == direct2);
    REQUIRE(direct1.size() > 8 * 1024 * 1024);
    REQUIRE(direct1.at(510) == 0x55);
    REQUIRE(static_cast<unsigned char>(direct1.at(511)) == 0xAA);
    REQUIRE(direct1.mid(54, 5) == QByteArrayLiteral("FAT16"));
    REQUIRE(direct1.size() % 512 == 0);
    REQUIRE(buildLabEspImage(app, QStringLiteral("app"), QByteArray(2048, 'S'), QStringLiteral("run"), &shell, &err));
    REQUIRE(shell.size() >= direct1.size());
    REQUIRE_FALSE(shell.contains(QByteArrayLiteral("FSLAB:COMMAND")));
    QByteArray out;
    REQUIRE_FALSE(buildLabEspImage(QByteArray(), QStringLiteral("app"), {}, {}, &out, &err));
    REQUIRE_FALSE(err.isEmpty());
    REQUIRE(buildLabEspImage(QByteArray(4096, 'x'), QStringLiteral("app"), QByteArray(4096, 'y'), QStringLiteral("run"), &out, &err));
}

TEST_CASE("experiment profiles reject invalid, untrusted and command-injection-like fields", "[lab][profile]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QString err;
    LabExperimentProfile p;
    p.id = QStringLiteral("lab-test");
    p.name = QStringLiteral("Test profile");
    p.firmwareCodePath = QStringLiteral("/usr/share/OVMF/OVMF_CODE_4M.fd");
    p.firmwareVarsPath = QStringLiteral("/usr/share/OVMF/OVMF_VARS_4M.fd");
    p.firmwareCodeSha256 = QString(64, QLatin1Char('a'));
    p.firmwareVarsSha256 = QString(64, QLatin1Char('b'));
    p.firmwareTrustClass = QStringLiteral("trusted_system_ovmf");
    p.applicationPath = QStringLiteral("/tmp/lab/app.efi");
    p.applicationSha256 = QString(64, QLatin1Char('c'));
    p.applicationId = QStringLiteral("lab-observer-reference");
    REQUIRE(validateLabExperimentProfileFields(p).isEmpty());
    LabExperimentProfile bad = p;
    bad.machine = QStringLiteral("q35 -serial tcp:1.2.3.4:4444");
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.cpuModel = QStringLiteral("qemu64;quit");
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.acceleration = QStringLiteral("tcg,arg=evil");
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.expectedMarkers = {QStringLiteral("DONE")};
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.expectedMarkers = {QStringLiteral("FSLAB:DONE:0\nrm")};
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.timeoutMs = 10;
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.cpuCount = 99;
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.memoryMiB = 16;
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.firmwareTrustClass = QStringLiteral("unverified");
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.applicationPath = QStringLiteral("/tmp/a,b.efi");
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    bad = p;
    bad.schema = QStringLiteral("firmwarescope.lab.experiment-profile.v2");
    REQUIRE_FALSE(validateLabExperimentProfileFields(bad).isEmpty());
    const QString path = temp.filePath(QStringLiteral("profile.json"));
    REQUIRE(saveLabExperimentProfileFile(path, p, false, &err));
    REQUIRE_FALSE(saveLabExperimentProfileFile(path, p, false, &err));
    LabExperimentProfile loaded;
    REQUIRE(loadLabExperimentProfileFile(path, loaded, &err));
    REQUIRE(loaded.name == p.name);
    REQUIRE(loaded.applicationSha256 == p.applicationSha256);
    REQUIRE(loaded.expectedMarkers == p.expectedMarkers);
    QFile badFile(temp.filePath(QStringLiteral("bad.json")));
    REQUIRE(badFile.open(QIODevice::WriteOnly));
    badFile.write("{\"schema\":\"wrong\"}");
    badFile.close();
    REQUIRE_FALSE(loadLabExperimentProfileFile(badFile.fileName(), loaded, &err));
    REQUIRE_FALSE(err.isEmpty());
    // Source-level instrumentation is explicitly recorded and separate from reference.
    LabBuildResult ref, inst;
    ref.ok = true;
    ref.buildId = QStringLiteral("b1");
    ref.variant = QStringLiteral("reference");
    ref.profile = QStringLiteral("debug");
    ref.sourceDigest = QStringLiteral("digest");
    ref.toolchainDescription = QStringLiteral("gcc");
    ref.artifacts = {LabBuildArtifact{QStringLiteral("lab-observer-reference"), QStringLiteral("lab_app"), {}, QString(64, QLatin1Char('1')), 10, {}, QStringLiteral("reference"), {}}};
    inst.ok = true;
    inst.buildId = QStringLiteral("b2");
    inst.variant = QStringLiteral("instrumented");
    inst.profile = QStringLiteral("debug");
    inst.sourceDigest = QStringLiteral("digest");
    inst.toolchainDescription = QStringLiteral("gcc");
    inst.artifacts = {LabBuildArtifact{QStringLiteral("lab-observer-instrumented"), QStringLiteral("lab_app"), {}, QString(64, QLatin1Char('2')), 10, {}, QStringLiteral("instrumented"), {}}};
    const LabBuildComparison same = compareLabBuildResults(ref, ref);
    REQUIRE(same.ok);
    REQUIRE(same.allArtifactHashesEqual);
    const LabBuildComparison different = compareLabBuildResults(ref, inst);
    REQUIRE(different.ok);
    REQUIRE_FALSE(different.allArtifactHashesEqual);
    REQUIRE_FALSE(different.artifactsDifferent.isEmpty());
}

TEST_CASE("tool discovery rejects invalid paths and does not silently trust arbitrary OVMF files", "[lab][tools]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const LabQemuCapabilities missing = discoverLabQemu(QStringLiteral("/tmp/opencode/no-such-qemu-binary"));
    REQUIRE_FALSE(missing.found);
    REQUIRE_FALSE(missing.error.isEmpty());
    // QEMU 8.x prints an architecture column in -cpu help; discovery must still identify model names.
    const QString fakeQemu = temp.filePath(QStringLiteral("qemu-system-x86_64"));
    QFile qf(fakeQemu);
    REQUIRE(qf.open(QIODevice::WriteOnly | QIODevice::Truncate));
    qf.write("#!/bin/sh\n"
             "case \"$1\" in\n"
             "  --version) echo 'QEMU emulator version 8.2.2'; exit 0;;\n"
             "  -accel) echo 'Accelerators supported in QEMU binary:'; echo tcg; echo kvm; exit 0;;\n"
             "  -machine) echo 'Supported machines are:'; echo 'q35                  Standard PC (Q35 + ICH9, 2009)'; echo 'pc                   Standard PC'; exit 0;;\n"
             "  -cpu) echo 'Available CPUs:'; echo 'x86 qemu64            QEMU Virtual CPU version 2.5+'; echo 'x86 max               Enables all features'; exit 0;;\n"
             "  -device) echo 'name \"virtio-blk-pci\"'; exit 0;;\n"
             "  -help) echo '  -qmp dev'; exit 0;;\n"
             "  -sandbox) echo ok; exit 0;;\n"
             "esac\n"
             "exit 0\n");
    qf.close();
    REQUIRE(qf.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner | QFileDevice::ReadGroup | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::ExeOther));
    const LabQemuCapabilities legacy = discoverLabQemu(fakeQemu);
    REQUIRE(legacy.found);
    REQUIRE(legacy.version == QStringLiteral("8.2.2"));
    REQUIRE(legacy.accelerators.contains(QStringLiteral("tcg")));
    REQUIRE(legacy.machines.contains(QStringLiteral("q35")));
    REQUIRE(legacy.cpus.contains(QStringLiteral("qemu64")));
    REQUIRE_FALSE(legacy.cpus.contains(QStringLiteral("x86")));
    REQUIRE(legacy.qmpSupported);
    REQUIRE(legacy.sandboxSupported);
    const QByteArray fake = QByteArray(600 * 1024, 'x');
    QFile f(temp.filePath(QStringLiteral("OVMF_CODE.fd")));
    REQUIRE(f.open(QIODevice::WriteOnly));
    f.write(fake);
    f.close();
    LabOvmfEntry entry;
    QString err;
    REQUIRE_FALSE(validateLabOvmfCodeFile(f.fileName(), &entry, &err));
    REQUIRE_FALSE(err.isEmpty());
    const LabOvmfCatalog cat = discoverLabOvmf(temp.path());
    bool sawUntrusted = false;
    for (const LabOvmfEntry &e : cat.entries) {
        if (e.path == f.fileName() || e.path.endsWith(QStringLiteral("OVMF_CODE.fd"))) {
            REQUIRE_FALSE(e.trusted);
            sawUntrusted = true;
        }
    }
    REQUIRE(sawUntrusted);
    REQUIRE_FALSE(cat.warnings.isEmpty());
    LabEdk2SourceInfo invalidSource = inspectLabEdk2Source(temp.path());
    REQUIRE_FALSE(invalidSource.valid);
    REQUIRE_FALSE(invalidSource.error.isEmpty());
    // Registered source cannot be recorded without a concrete commit/tree.
    REQUIRE_FALSE(registerLabEdk2Source(temp.filePath(QStringLiteral("ws")), temp.path(), QStringLiteral("x"), {}, nullptr, &err));
}

TEST_CASE("static-to-runtime correlation, experiment comparison, HardwareScope export and laboratory dossiers stay metadata-only", "[lab][evidence]")
{
    const LabExperimentResult ref = makeSyntheticResult(QStringLiteral("exp-ref"), 244, {}, true);
    LabExperimentResult inst = makeSyntheticResult(QStringLiteral("exp-inst"), 244, {QStringLiteral("entry"), QStringLiteral("acpi"), QStringLiteral("done")}, true);
    inst.applicationSha256 = QString(64, QLatin1Char('e'));
    const LabExperimentComparison cmp = compareLabExperiments(ref, inst);
    REQUIRE(cmp.ok);
    REQUIRE(cmp.markersAdded.contains(QStringLiteral("FSLAB:PHASE:acpi")));
    REQUIRE(cmp.phasesAdded.contains(QStringLiteral("acpi")));
    REQUIRE(cmp.acpiUnchanged >= 1);
    REQUIRE(cmp.nvramDiff.ok);
    REQUIRE_FALSE(cmp.conclusions.isEmpty());
    REQUIRE_FALSE(cmp.limitation.isEmpty());
    const QJsonObject cmpJson = cmp.toJson();
    REQUIRE(cmpJson.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.lab.comparison.v1"));
    REQUIRE(cmpJson.value(QStringLiteral("environmentalDifferences")).toArray().size() == 0);

    LabStaticObservations st;
    st.ok = true;
    st.firmwarePath = QStringLiteral("/usr/share/OVMF/OVMF_CODE_4M.fd");
    st.firmwareSha256 = ref.firmwareCodeSha256;
    st.formatKey = QStringLiteral("uefi.fv");
    st.parserVersion = QStringLiteral("0.8.0");
    st.nodeCount = 702;
    LabAcpiObservation a1;
    a1.signature = QStringLiteral("FACP");
    a1.oemId = QStringLiteral("AMD");
    a1.oemTableId = QStringLiteral("AMD");
    a1.length = 244;
    a1.revision = 3;
    a1.checksumValid = true;
    a1.source = QStringLiteral("static_firmware");
    st.acpiTables.append(a1);
    LabAcpiObservation a2 = a1;
    a2.signature = QStringLiteral("SSDT");
    a2.length = 124;
    st.acpiTables.append(a2);
    const LabRuntimeCorrelation corr = correlateLabRuntimeEvidence(st, ref);
    REQUIRE(corr.ok);
    REQUIRE(corr.acpiStaticCount == 2);
    REQUIRE(corr.acpiRuntimeCount == 1);
    REQUIRE(corr.acpiMatched == 1);
    bool sawMatched = false, sawStaticOnly = false;
    for (const LabAcpiCorrelation &c : corr.acpi) {
        if (c.signature == QStringLiteral("FACP"))
            sawMatched = c.runtimeStatus == QStringLiteral("matched_header_plausible");
        if (c.signature == QStringLiteral("SSDT"))
            sawStaticOnly = c.runtimeStatus == QStringLiteral("static_only");
    }
    REQUIRE(sawMatched);
    REQUIRE(sawStaticOnly);
    REQUIRE_FALSE(corr.evidenceEdges.isEmpty());
    const QByteArray obsBytes = QJsonDocument(buildHardwareScopeObservationExport(ref, &st, &cmp, &corr)).toJson(QJsonDocument::Indented);
    REQUIRE(obsBytes.contains("firmwarescope.lab.hardware-scope-observation.v1"));
    REQUIRE(obsBytes.contains("hostMeasurements"));
    REQUIRE(obsBytes.contains("guestObserved"));
    REQUIRE(obsBytes.contains("virtualHardwareConfiguration"));
    REQUIRE_FALSE(obsBytes.contains("firmware-code-bytes"));

    LabDossierInput input;
    input.title = QStringLiteral("Synthetic laboratory dossier");
    input.experiments = {ref, inst};
    input.staticObservations = {st};
    input.comparison = &cmp;
    input.correlation = &corr;
    input.notes = {QStringLiteral("Controlled virtual experiment note")};
    input.unresolvedQuestions = {QStringLiteral("Does virtual behavior predict physical hardware?")};
    QString err;
    const QByteArray dossier = exportLabResearchDossier(input, &err);
    REQUIRE_FALSE(dossier.isEmpty());
    REQUIRE(dossier.size() < 4 * 1024 * 1024);
    const LabDossierInspection insp = inspectLabResearchDossier(dossier, &err);
    REQUIRE(insp.ok);
    REQUIRE(insp.experimentCount == 2);
    REQUIRE(insp.evidenceCount == 2);
    REQUIRE(insp.comparisonCount >= 3);
    REQUIRE(insp.observationCount >= 1);
    REQUIRE(insp.sectionSummary.value(QStringLiteral("containsPrivateKeys")).toBool() == false);
    const QByteArray inspectJson = QJsonDocument(insp.toJson()).toJson(QJsonDocument::Compact);
    REQUIRE(inspectJson.contains("firmwarescope.lab.dossier-inspection.v1"));

    // Tampering/forbidden inclusion is rejected on import as untrusted data.
    QJsonObject root = QJsonDocument::fromJson(dossier).object();
    QJsonObject lab = root.value(QStringLiteral("laboratoryObservation")).toObject();
    lab.insert(QStringLiteral("privateKey"), QStringLiteral("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"));
    root.insert(QStringLiteral("laboratoryObservation"), lab);
    REQUIRE_FALSE(inspectLabResearchDossier(QJsonDocument(root).toJson(), &err).ok);
    REQUIRE(err.contains(QStringLiteral("forbidden")));
    root = QJsonDocument::fromJson(dossier).object();
    lab = root.value(QStringLiteral("laboratoryObservation")).toObject();
    QJsonObject privacy = lab.value(QStringLiteral("privacy")).toObject();
    privacy.insert(QStringLiteral("containsFirmwareBytes"), true);
    lab.insert(QStringLiteral("privacy"), privacy);
    root.insert(QStringLiteral("laboratoryObservation"), lab);
    REQUIRE_FALSE(inspectLabResearchDossier(QJsonDocument(root).toJson(), &err).ok);
    root = QJsonDocument::fromJson(dossier).object();
    lab = root.value(QStringLiteral("laboratoryObservation")).toObject();
    lab.insert(QStringLiteral("schema"), QStringLiteral("firmwarescope.lab.laboratory-observation.v9"));
    root.insert(QStringLiteral("laboratoryObservation"), lab);
    REQUIRE_FALSE(inspectLabResearchDossier(QJsonDocument(root).toJson(), &err).ok);
    REQUIRE_FALSE(inspectLabResearchDossier(QByteArrayLiteral("{}"), &err).ok);

    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString out = temp.filePath(QStringLiteral("dossier.json"));
    REQUIRE(writeLabDossierFile(out, dossier, false, &err));
    REQUIRE_FALSE(writeLabDossierFile(out, dossier, false, &err));
    REQUIRE(writeLabDossierFile(out, dossier, true, &err));
    const QString link = temp.filePath(QStringLiteral("dossier-link.json"));
    REQUIRE(QFile::link(out, link));
    REQUIRE_FALSE(writeLabDossierFile(link, dossier, true, &err));
}

TEST_CASE("laboratory observations extend the typed research knowledge graph with runtime provenance classes", "[lab][graph]")
{
    const LabExperimentResult r = makeSyntheticResult(QStringLiteral("exp-graph"), 244, {QStringLiteral("entry"), QStringLiteral("done")}, true);
    ResearchGraphInputs inputs;
    inputs.experiment = &r;
    ResearchGraphOptions opts;
    opts.maxNodes = 300;
    opts.maxEdges = 600;
    const ResearchGraphResult graph = buildResearchKnowledgeGraph(inputs, opts);
    REQUIRE(graph.ok);
    REQUIRE(graph.nodeCount > 5);
    REQUIRE(graph.edgeCount > 5);
    bool sawExperiment = false, sawMarker = false, sawAcpi = false, sawSmbios = false, sawNvram = false, sawQmp = false, sawApp = false;
    for (const ResearchGraphNode &n : graph.nodes) {
        if (n.type == QStringLiteral("lab_experiment"))
            sawExperiment = true;
        if (n.type == QStringLiteral("lab_marker"))
            sawMarker = true;
        if (n.type == QStringLiteral("lab_acpi_observation"))
            sawAcpi = true;
        if (n.type == QStringLiteral("lab_smbios_observation"))
            sawSmbios = true;
        if (n.type == QStringLiteral("lab_nvram_change"))
            sawNvram = true;
        if (n.type == QStringLiteral("lab_qmp_event"))
            sawQmp = true;
        if (n.type == QStringLiteral("lab_application"))
            sawApp = true;
        REQUIRE_FALSE(n.provenance.isEmpty());
        REQUIRE_FALSE(n.evidenceClass.isEmpty());
        if (n.type == QStringLiteral("lab_marker"))
            REQUIRE(n.metadata.value(QStringLiteral("fullCodeCoverageClaimed")).toBool() == false);
    }
    REQUIRE(sawExperiment);
    REQUIRE(sawMarker);
    REQUIRE(sawAcpi);
    REQUIRE(sawSmbios);
    REQUIRE(sawNvram);
    REQUIRE(sawQmp);
    REQUIRE(sawApp);
    bool sawInstrumentationEdge = false, sawExecutedEdge = false;
    for (const ResearchGraphEdge &e : graph.edges) {
        if (e.type == QStringLiteral("instrumentation_event"))
            sawInstrumentationEdge = true;
        if (e.type == QStringLiteral("executed_in"))
            sawExecutedEdge = true;
    }
    REQUIRE(sawInstrumentationEdge);
    REQUIRE(sawExecutedEdge);
    ResearchGraphQuery q;
    q.nodeType = QStringLiteral("lab_experiment");
    const ResearchGraphResult filtered = queryResearchKnowledgeGraph(graph, q);
    REQUIRE(filtered.ok);
    REQUIRE(filtered.nodeCount == 1);
    const QJsonObject json = researchKnowledgeGraphToJson(graph);
    REQUIRE(json.value(QStringLiteral("schema")).toString() == QStringLiteral("firmwarescope.research-graph.v1"));
}

TEST_CASE("laboratory corpus metadata integrates with research corpus v2 and migrates v1 additively", "[lab][corpus]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString corpusDir = temp.filePath(QStringLiteral("corpus"));
    CorpusIndex idx;
    QString err;
    REQUIRE(idx.createNew(corpusDir, &err));
    REQUIRE(idx.schemaVersion() == CorpusIndex::kSchemaVersion);
    const LabExperimentResult r = makeSyntheticResult(QStringLiteral("exp-corpus"), 244, {QStringLiteral("entry"), QStringLiteral("done")}, true);
    REQUIRE(indexLabExperimentInCorpus(idx, r, &err));
    QVector<CorpusLabRecord> records = idx.labRecords({}, {}, 500, 0, &err);
    REQUIRE(records.size() >= 10);
    QSet<QString> kinds;
    for (const CorpusLabRecord &rec : records)
        kinds.insert(rec.kind);
    REQUIRE(kinds.contains(QStringLiteral("lab_firmware")));
    REQUIRE(kinds.contains(QStringLiteral("lab_app")));
    REQUIRE(kinds.contains(QStringLiteral("experiment_result")));
    REQUIRE(kinds.contains(QStringLiteral("serial_trace")));
    REQUIRE(kinds.contains(QStringLiteral("qmp_events")));
    REQUIRE(kinds.contains(QStringLiteral("acpi_observation")));
    REQUIRE(kinds.contains(QStringLiteral("smbios_observation")));
    REQUIRE(kinds.contains(QStringLiteral("nvram_diff")));
    REQUIRE(kinds.contains(QStringLiteral("hardware_scope")));
    const QVector<CorpusLabRecord> filtered = idx.labRecords({}, QStringLiteral("exp-corpus"), 500, 0, &err);
    REQUIRE_FALSE(filtered.isEmpty());
    CorpusQuery q;
    q.mode = QStringLiteral("lab");
    q.text = QStringLiteral("FSLAB:PHASE");
    q.limit = 20;
    const CorpusQueryResult qr = idx.query(q, &err);
    REQUIRE(qr.ok);
    REQUIRE(qr.mode == QStringLiteral("lab"));
    REQUIRE(qr.total >= 1);
    REQUIRE_FALSE(qr.labRecords.isEmpty());
    const QJsonObject qj = corpusQueryResultToJson(qr);
    REQUIRE(qj.value(QStringLiteral("labRecords")).toArray().size() >= 1);
    REQUIRE(idx.integrityCheck(&err));
    idx.close();
    // Downgrade the metadata table/version to simulate a 0.7 corpus v1 and verify additive migration.
    {
        const QString connName = QStringLiteral("lab-migration-test");
        {
            QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), connName);
            db.setDatabaseName(corpusDir + QStringLiteral("/corpus.sqlite"));
            REQUIRE(db.open());
            QSqlQuery mq(db);
            REQUIRE(mq.exec(QStringLiteral("DROP TABLE lab_records")));
            REQUIRE(mq.exec(QStringLiteral("UPDATE corpus_meta SET value='1' WHERE key='schema_version'")));
            REQUIRE(mq.exec(QStringLiteral("PRAGMA user_version = 1")));
            db.close();
        }
        QSqlDatabase::removeDatabase(connName);
    }
    CorpusIndex migrated;
    REQUIRE(migrated.open(corpusDir, &err));
    REQUIRE(migrated.schemaVersion() == CorpusIndex::kSchemaVersion);
    REQUIRE(migrated.labRecords({}, {}, 10, 0, &err).isEmpty());
    REQUIRE(indexLabExperimentInCorpus(migrated, r, &err));
    REQUIRE_FALSE(migrated.labRecords({}, {}, 10, 0, &err).isEmpty());
}

TEST_CASE("unreadable experiment results are skipped when listing without an error sink", "[lab][lifecycle]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString experiment = temp.filePath(QStringLiteral("experiments/broken"));
    REQUIRE(QDir().mkpath(experiment));
    QFile file(experiment + QStringLiteral("/experiment-result.json"));
    REQUIRE(file.open(QIODevice::WriteOnly));
    REQUIRE(file.write("{\"schema\":\"unknown\"}") > 0);
    file.close();
    LabExperimentResult result;
    REQUIRE_FALSE(loadLabExperimentResultFile(file.fileName(), result));
    REQUIRE(listLabExperimentResults(temp.path()).isEmpty());
}

TEST_CASE("workspace recovery clears only verified or stale laboratory process records and cancellation is bounded", "[lab][lifecycle]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    const QString ws = temp.filePath(QStringLiteral("ws"));
    const QString expDir = ws + QStringLiteral("/experiments/exp-unrelated");
    REQUIRE(QDir().mkpath(expDir));
    {
        QFile pid(expDir + QStringLiteral("/qemu.pid"));
        REQUIRE(pid.open(QIODevice::WriteOnly));
        pid.write(QByteArray::number(QCoreApplication::applicationPid()));
        pid.close();
    }
    QString err;
    QJsonObject rec = recoverLabWorkspace(ws, true, &err);
    REQUIRE(rec.value(QStringLiteral("checked")).toInt() == 1);
    REQUIRE(rec.value(QStringLiteral("orphansFound")).toInt() == 1);
    REQUIRE(rec.value(QStringLiteral("stopped")).toInt() == 0);
    REQUIRE(rec.value(QStringLiteral("skippedUnrelated")).toInt() == 1);
    REQUIRE(QFileInfo::exists(expDir + QStringLiteral("/qemu.pid")));
    const QString statePath = expDir + QStringLiteral("/experiment-state.json");
    {
        QFile sf(statePath);
        REQUIRE(sf.open(QIODevice::WriteOnly));
        sf.write(QJsonDocument(QJsonObject{{QStringLiteral("experimentId"), QStringLiteral("exp-unrelated")},
                                           {QStringLiteral("state"), QStringLiteral("running")},
                                           {QStringLiteral("pid"), static_cast<double>(QCoreApplication::applicationPid())}})
                     .toJson(QJsonDocument::Compact));
        sf.close();
    }
    REQUIRE_FALSE(cancelLabExperiment(ws, QStringLiteral("exp-unrelated"), &err));
    REQUIRE(err.contains(QStringLiteral("nothing was terminated")));
    // Stale non-existent pid record is cleared without signalling an unrelated process.
    const QString staleDir = ws + QStringLiteral("/experiments/exp-stale");
    REQUIRE(QDir().mkpath(staleDir));
    {
        QFile pid(staleDir + QStringLiteral("/qemu.pid"));
        REQUIRE(pid.open(QIODevice::WriteOnly));
        pid.write("4194303");
        pid.close();
    }
    rec = recoverLabWorkspace(ws, true, &err);
    REQUIRE(rec.value(QStringLiteral("checked")).toInt() == 2);
    REQUIRE_FALSE(QFileInfo::exists(staleDir + QStringLiteral("/qemu.pid")));
    // Pre-cancelled laboratory build is reported as cancelled without spawning compilers.
    CancellationToken token;
    token.cancel();
    const LabBuildResult build = buildLabUefiApplications(ws, QStringLiteral("reference"), token);
    REQUIRE_FALSE(build.ok);
    REQUIRE(build.state == QStringLiteral("cancelled"));
    REQUIRE(build.artifacts.isEmpty());
}

TEST_CASE("records that cannot be saved leave a warning", "[lab]")
{
    QTemporaryDir temp;
    REQUIRE(temp.isValid());
    QStringList warnings;
    labWriteRecord(temp.filePath("build.log"), "log", warnings);
    labWriteRecord(temp.filePath("build.log"), "newer log", warnings);
    REQUIRE(warnings.isEmpty());
    QFile file(temp.filePath("build.log"));
    REQUIRE(file.open(QIODevice::ReadOnly));
    REQUIRE(file.readAll() == "newer log");

    labWriteRecord(temp.filePath("missing/build.log"), "log", warnings);
    REQUIRE(QFile::link(temp.filePath("build.log"), temp.filePath("link.json")));
    labWriteRecord(temp.filePath("link.json"), "{}", warnings);
    REQUIRE(warnings.size() == 2);
    REQUIRE(warnings.at(0).contains("build.log"));
    REQUIRE(warnings.at(1).contains("link.json"));
}
