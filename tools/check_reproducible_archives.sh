#!/usr/bin/env bash
# Build two independent normalized Release trees, package each with CPack TGZ and
# compare the resulting archives byte-for-byte. Never publishes, signs or installs.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="${FIRMWARESCOPE_ARCHIVE_REPRO_DIR:-/tmp/opencode/reproducible-archives}"
GUI="${FIRMWARESCOPE_REPRO_GUI:-ON}"
TARGETS="${FIRMWARESCOPE_REPRO_TARGETS:-firmwareScope}"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
export TZ=UTC
export LC_ALL=C

rm -rf "$ROOT/a" "$ROOT/b" "$ROOT/pkg-a" "$ROOT/pkg-b"
mkdir -p "$ROOT"

CMAKE_ARGS=(
  -G Ninja
  -DCMAKE_BUILD_TYPE=Release
  "-DFIRMWARESCOPE_BUILD_GUI=$GUI"
  -DFIRMWARESCOPE_BUILD_TESTS=OFF
  -DFIRMWARESCOPE_REPRODUCIBLE_BUILD=ON
)
if [[ -n "${FIRMWARESCOPE_DEPENDENCY_PREFIX:-}" ]]; then
  CMAKE_ARGS+=(
    "-DFIRMWARESCOPE_DEPENDENCY_PREFIX=${FIRMWARESCOPE_DEPENDENCY_PREFIX}"
    "-DCMAKE_PREFIX_PATH=${FIRMWARESCOPE_DEPENDENCY_PREFIX}"
    "-DQT_ADDITIONAL_PACKAGES_PREFIX_PATH=${FIRMWARESCOPE_DEPENDENCY_PREFIX}"
  )
  # A minimal extracted dependency prefix may supply Qt Quick module configs while
  # the base Qt package is taken from the system; point find_package at those modules.
  for _qt_mod in Qt6Qml Qt6Quick Qt6QmlModels Qt6QuickLayouts Qt6QuickControls2; do
    if [[ -d "${FIRMWARESCOPE_DEPENDENCY_PREFIX}/lib/x86_64-linux-gnu/cmake/${_qt_mod}" ]]; then
      CMAKE_ARGS+=("-D${_qt_mod}_DIR=${FIRMWARESCOPE_DEPENDENCY_PREFIX}/lib/x86_64-linux-gnu/cmake/${_qt_mod}")
    fi
  done
fi

for tree in a b; do
  cmake -S "$SRC" -B "$ROOT/$tree" "${CMAKE_ARGS[@]}" >/dev/null
  cmake --build "$ROOT/$tree" --target $TARGETS -j "${FIRMWARESCOPE_JOBS:-4}" >/dev/null
  cpack --config "$ROOT/$tree/CPackConfig.cmake" -G TGZ -B "$ROOT/pkg-$tree" >/dev/null
done

shopt -s nullglob
archives=("$ROOT"/pkg-a/FirmwareScope-*.tar.gz)
if [[ ${#archives[@]} -ne 1 ]]; then
  echo "expected exactly one TGZ archive from tree a, found ${#archives[@]}" >&2
  exit 1
fi
name="$(basename "${archives[0]}")"
other="$ROOT/pkg-b/$name"
if [[ ! -f "$other" ]]; then
  echo "tree b did not produce archive $name" >&2
  exit 1
fi
(cd "$ROOT/pkg-a" && sha256sum -c "$name.sha256") >/dev/null
(cd "$ROOT/pkg-b" && sha256sum -c "$name.sha256") >/dev/null
hash_a="$(sha256sum "${archives[0]}" | awk '{print $1}')"
hash_b="$(sha256sum "$other" | awk '{print $1}')"
size_a="$(stat -c %s "${archives[0]}")"
size_b="$(stat -c %s "$other")"
echo "$name $hash_a $hash_b sizeA=$size_a sizeB=$size_b"
if ! cmp -s "${archives[0]}" "$other"; then
  echo "reproducible archive mismatch for $name" >&2
  exit 1
fi
echo "reproducible archives verified"
