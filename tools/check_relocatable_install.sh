#!/usr/bin/env bash
# Verify a relocated user-local installation: install into a temporary prefix, move it, and run
# read-only version/diagnostics checks. Never installs system-wide or touches $HOME.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: check_relocatable_install.sh <cmake-build-dir> <source-dir> [tmp-root]" >&2
  exit 2
fi
BUILD="$1"
SOURCE="$2"
TMP="${3:-/tmp/opencode/firmwarescope-relocatable}"
rm -rf "$TMP"
mkdir -p "$TMP/prefix-a"
cmake --install "$BUILD" --prefix "$TMP/prefix-a" >/dev/null
if [[ ! -x "$TMP/prefix-a/bin/firmwareScope" ]]; then
  echo "installed binary missing: $TMP/prefix-a/bin/firmwareScope" >&2
  exit 1
fi
mv "$TMP/prefix-a" "$TMP/prefix-b"
"$TMP/prefix-b/bin/firmwareScope" --version > "$TMP/version.txt"
grep -q '^FirmwareScope ' "$TMP/version.txt"
"$TMP/prefix-b/bin/firmwareScope" doctor --json > "$TMP/doctor.json"
python3 - "$TMP/doctor.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema"] == "firmwarescope.cli.doctor.v1", d
assert d["ok"] is True, d
ids = {c["id"]: c for c in d["checks"]}
for required in ("qt-runtime", "qt-sqlite", "capstone", "liblzma", "version-metadata"):
    assert ids.get(required, {}).get("status") == "ok", (required, ids.get(required))
assert "ghidra" in ids
PY
DOCS="$TMP/prefix-b/share/doc/FirmwareScope"
test -s "$DOCS/README.md"
test -s "$DOCS/limitations.md"
test -s "$DOCS/third-party-components.md"
if [[ -f "$TMP/prefix-b/share/applications/org.firmwarescope.FirmwareScope.desktop" ]]; then
  test -s "$TMP/prefix-b/share/icons/hicolor/scalable/apps/org.firmwarescope.FirmwareScope.svg"
  if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "$TMP/prefix-b/share/applications/org.firmwarescope.FirmwareScope.desktop"
  fi
elif [[ "${FIRMWARESCOPE_EXPECT_GUI:-0}" == "1" ]]; then
  echo "GUI desktop entry missing from relocated install" >&2
  exit 1
fi
rm -rf "$TMP"
echo "relocatable installation OK"
