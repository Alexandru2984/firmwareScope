#pragma once

#include "formats/EmbeddedFirmware.h"
#include "core/ProcessRunner.h"

#include <QElapsedTimer>
#include <QSet>

namespace fs::detail {

struct ProbeHit {
    EmbeddedFormat format = EmbeddedFormat::Unknown;
    QString id;
    QString description;
    QString evidence;
    Confidence confidence = Confidence::Heuristic;
    uint64_t offset = kInvalidOffset;
    uint64_t length = 0;
    QVariantMap details;
    bool valid = false;
};

/// Probe one format at a specific offset. Structural validation only; never trusts magic alone.
[[nodiscard]] ProbeHit probeFormatAt(const ByteSource &source, uint64_t offset, const EmbeddedLimits &limits,
                                     const CancellationToken &token, bool deep = true);

/// Scan a bounded prefix/range for structurally validated embedded format signatures.
[[nodiscard]] QVector<FormatCandidate> scanEmbeddedCandidates(const ByteSource &source, uint64_t start, uint64_t length,
                                                              const EmbeddedLimits &limits, const CancellationToken &token,
                                                              int maxCandidates, bool &truncated);

struct SourceView {
    std::shared_ptr<const ByteSource> source;
    uint64_t baseOffset = 0; // offset in original image when !derived
    uint64_t anchorOriginalOffset = kInvalidOffset;
    bool derived = false;
    QString provenance;
};

struct ParseContext {
    std::shared_ptr<const ByteSource> original;
    const EmbeddedLimits *limits = nullptr;
    const CancellationToken *token = nullptr;
    const ProgressFn *progress = nullptr;
    EmbeddedImageResult *result = nullptr;
    QElapsedTimer timer;
    uint64_t bytesRead = 0;
    uint64_t bytesDecompressed = 0;
    int metadataBytes = 0;
    int nestedImages = 0;
    int visitedFiles = 0;
    int guard = 0;
    bool truncated = false;
    bool stopped = false;
    QSet<QString> activeOffsets;

    [[nodiscard]] bool checkCancelAndBudget(const QString &where = {});
    [[nodiscard]] bool consumeMetadata(uint64_t bytes, const QString &where);
    [[nodiscard]] bool consumeDecompressed(uint64_t bytes, uint64_t compressedInput, const QString &where);
    [[nodiscard]] bool isStopped() const { return stopped || truncated; }
    void warn(const QString &message);
    void markTruncated(const QString &message);
    int addNode(int parent, EmbeddedNodeKind kind, const QString &name, const QString &path, const QString &formatId,
                const QString &description, const QString &provenance, uint64_t sourceOffset, uint64_t size,
                const QString &id = {});
    [[nodiscard]] QByteArray readSource(const ByteSource &source, uint64_t offset, uint64_t length, bool *ok = nullptr);
    [[nodiscard]] std::shared_ptr<EmbeddedContentReader> sliceReader(const SourceView &view, uint64_t offset, uint64_t length);
};

[[nodiscard]] bool parseEmbeddedView(ParseContext &ctx, const SourceView &view, int parent, int depth);

/// Individual format parsers. All return true when the format was recognized/parsed (even with
/// warnings); false leaves the view unparsed.
[[nodiscard]] bool parseTrx(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseUImage(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseAndroidBoot(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseAndroidSparse(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseFdt(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe,
                            bool fitMode);
[[nodiscard]] bool parseSquashFs(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseCramFs(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseCpio(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseExtFilesystem(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseUbi(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);

/// Logical LEB mapping used by the bounded UBIFS parser (offset relative to the view source).
struct UbifsLebRange {
    uint64_t offset = 0;
    uint64_t length = 0;
};

[[nodiscard]] bool parseUbifs(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseUbifsLebSet(ParseContext &ctx, const SourceView &view, const QVector<UbifsLebRange> &ranges,
                                    int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseIntelIfd(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parseCbfsContainer(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);
[[nodiscard]] bool parsePartitionTableContainer(ParseContext &ctx, const SourceView &view, int parent, int depth, const ProbeHit &probe);

/// Parse a compressed wrapper's payload and expose its decompressed bytes to nested parsers.
[[nodiscard]] bool parseCompressedWrapper(ParseContext &ctx, const SourceView &view, int parent, int depth,
                                          const ProbeHit &probe, CompressionKind kind);

/// Helpers shared by container parsers.
[[nodiscard]] SourceView sliceView(const SourceView &view, uint64_t offset, uint64_t length, const QString &provenance);
[[nodiscard]] SourceView derivedView(const QByteArray &bytes, uint64_t anchorOriginalOffset, const QString &provenance);
[[nodiscard]] uint64_t originalOffsetFor(const SourceView &view, uint64_t innerOffset);
[[nodiscard]] bool probeAtIsValid(const ByteSource &source, uint64_t offset, const EmbeddedLimits &limits,
                                  const CancellationToken &token, ProbeHit &hit);

} // namespace fs::detail
