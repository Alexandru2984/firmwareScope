#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>

namespace fs::test {

void putU16(QByteArray &out, qsizetype offset, quint16 value);
void putU32(QByteArray &out, qsizetype offset, quint32 value);
void putU64(QByteArray &out, qsizetype offset, quint64 value);
QByteArray guidBytes(const char *canonical);

QByteArray makeSection(quint8 type, const QByteArray &payload);
QByteArray makeUiSection(const QString &name);
QByteArray makeFfsFile(const char *guid, quint8 type, quint8 attributes, const QByteArray &payload,
                       bool useExtendedSizeHeader = false);
QByteArray patchFileChecksums(QByteArray file, bool dataChecksum);
QByteArray makeFirmwareVolume(const QList<QByteArray> &files, const char *fsGuid = "8C8CE578-8A3D-4F1C-9935-896185C32DD3",
                              bool validChecksum = true, quint32 blockSize = 0x1000,
                              const char *extFvNameGuid = nullptr, int trailingFreeSpace = 0x100);
QByteArray makeStandardCompressionSection(const QByteArray &compressedPayload, quint32 uncompressedLength);
QByteArray makeUncompressedCompressionSection(const QByteArray &nestedSections);
QByteArray knownNestedSections();
QByteArray knownUefiCompressedStream();
QByteArray knownTianoCompressedStream();
QByteArray makeTianoGuidSection(const QByteArray &compressedStream, bool corruptCompressedData = false);
QByteArray makeLzmaGuidSection(const QByteArray &nestedSections, bool corruptCompressedData = false, int lzmaPreset = 6);
QByteArray zlibCompress(const QByteArray &input, int level = 6);
QByteArray makeAmdZlibGuidSection(const QByteArray &nestedSections, bool corruptCompressedData = false,
                                  bool corruptDeclaredSize = false,
                                  const char *guid = "CE3233F5-2CD6-4D87-9152-4A238BB6D1C4");
QByteArray makeUnsupportedGuidSection(const QByteArray &payload, const char *guid = "11111111-2222-3333-4444-555555555555",
                                      quint16 attributes = 0x0001);
QByteArray lzmaAloneCompress(const QByteArray &input, int preset = 6);

QByteArray makeAcpiTable(const char *signature, quint8 revision, const QByteArray &payload, bool validChecksum = true,
                         const QByteArray &oemId = QByteArray("FSTEST"), const QByteArray &oemTableId = QByteArray("FSTEST01"));
QByteArray makeRsdp(quint8 revision, bool validChecksum = true);
QByteArray makeMadt();

QByteArray makePe64();
QByteArray makeElf64();
QByteArray makeElf64WithRelocations();
QByteArray makeTeImage();

QByteArray makeDepex(const QList<QByteArray> &tokens);

bool writeFile(const QString &path, const QByteArray &bytes);

} // namespace fs::test
