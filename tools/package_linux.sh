#!/usr/bin/env bash
# Build a local CPack TGZ archive and verify its emitted SHA-256 checksum; never publishes or signs.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${1:-$SRC/build/release}"
OUT="${2:-/tmp/opencode/firmwareScope-artifacts}"

if [[ ! -f "$BUILD/CPackConfig.cmake" ]]; then
  echo "CPack config not found in $BUILD (build Release first)" >&2
  exit 2
fi
rm -rf "$OUT"
mkdir -p "$OUT"
cpack --config "$BUILD/CPackConfig.cmake" -G TGZ -B "$OUT"
for archive in "$OUT"/FirmwareScope-*.tar.gz; do
  [[ -f "$archive" ]] || { echo "no FirmwareScope archive produced" >&2; exit 1; }
  (cd "$OUT" && sha256sum -c "$(basename "$archive").sha256")
done
