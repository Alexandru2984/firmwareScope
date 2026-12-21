#!/usr/bin/env bash
# Build two independent normalized Release trees, package each with CPack TGZ and
# compare the resulting archives byte-for-byte. Never publishes, signs or installs.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Deterministic disk-backed project-local scratch with owned marker and automatic cleanup.
# Explicit debugging retention: FIRMWARESCOPE_KEEP_TEMP=1 (or -- keep printed path) preserves this run.
BASE="${FIRMWARESCOPE_ARCHIVE_REPRO_BASE:-${FIRMWARESCOPE_REPRO_DIR:-${FIRMWARESCOPE_SCRATCH_DIR:-$SRC/.artifacts/scratch}}}"
GUI="${FIRMWARESCOPE_REPRO_GUI:-ON}"
TARGETS="${FIRMWARESCOPE_REPRO_TARGETS:-firmwareScope}"
EVIDENCE_DIR="${FIRMWARESCOPE_REPRO_EVIDENCE_DIR:-}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
export TZ=UTC
export LC_ALL=C
mkdir -p "$BASE"
KEEP_TEMP=0
case "${FIRMWARESCOPE_KEEP_TEMP:-0}" in 1|true|TRUE|yes|on) KEEP_TEMP=1 ;; esac
# Safe stale owned recovery: active concurrent runs (pid+start ticks+boot ID) and unmarked dirs are never touched.
if [[ -f "$SRC/tools/fs_scratch.py" ]] && command -v python3 >/dev/null 2>&1; then
  python3 "$SRC/tools/fs_scratch.py" recover --base "$BASE" --campaign "reproducible-archives" --quiet >/dev/null || true
fi
ROOT="$(mktemp -d "$BASE/reproducible-archives-XXXXXXXX")"
OWNER_TOKEN="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || printf '%s-%s' "$$" "$(date +%s%N)")"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
START_TICKS="$(sed 's/.*) //' /proc/$$/stat 2>/dev/null | awk '{print $20}' || true)"
RETAIN_JSON=false; [[ "$KEEP_TEMP" == "1" ]] && RETAIN_JSON=true
printf '{"schema":"firmwarescope.scratch-owner.v1","campaign":"reproducible-archives","ownerPid":%s,"ownerToken":"%s","ownerStartTicks":"%s","bootId":"%s","retain":%s,"path":"%s"}\n' "$$" "$OWNER_TOKEN" "$START_TICKS" "$BOOT_ID" "$RETAIN_JSON" "$ROOT" > "$ROOT/.firmwarescope-scratch-owner.json"
cleanup_owned_root() {
  if [[ "$KEEP_TEMP" == "1" ]]; then
    echo "SCRATCH RETAINED (debug): $ROOT" >&2
    return 0
  fi
  if [[ -L "$ROOT" || ! -f "$ROOT/.firmwarescope-scratch-owner.json" ]]; then
    echo "CLEANUP FAILURE: refusing to remove unowned scratch path: $ROOT" >&2
    return 1
  fi
  if ! grep -q "\"ownerToken\":\"$OWNER_TOKEN\"" "$ROOT/.firmwarescope-scratch-owner.json"; then
    echo "CLEANUP FAILURE: scratch owner marker token mismatch: $ROOT" >&2
    return 1
  fi
  if ! rm -rf -- "$ROOT"; then
    echo "CLEANUP FAILURE: could not remove owned scratch path: $ROOT" >&2
    return 1
  fi
  if [[ -e "$ROOT" ]]; then
    echo "CLEANUP FAILURE: owned scratch path still exists: $ROOT" >&2
    return 1
  fi
}
cleanup_with_status() { local rc=$?; if ! cleanup_owned_root; then [[ $rc == 0 ]] && rc=1; fi; exit "$rc"; }
trap cleanup_with_status EXIT
mkdir -p "$ROOT/a" "$ROOT/b"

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
if [[ -n "$EVIDENCE_DIR" ]]; then
  mkdir -p "$EVIDENCE_DIR"
  cp -f "${archives[0]}" "$EVIDENCE_DIR/$name"
  if [[ -f "${archives[0]}.sha256" ]]; then cp -f "${archives[0]}.sha256" "$EVIDENCE_DIR/$name.sha256"; fi
  printf '%s %s %s sizeA=%s sizeB=%s\n' "$name" "$hash_a" "$hash_b" "$size_a" "$size_b" > "$EVIDENCE_DIR/reproducible-archives.txt"
fi
echo "reproducible archives verified"
