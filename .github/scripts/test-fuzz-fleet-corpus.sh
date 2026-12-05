#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TOOL="$SCRIPT_DIR/fuzz-fleet-corpus.sh"
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT

mkdir -p "$TMP/u2-afl/afl-pawgreport/output/default/queue"
mkdir -p "$TMP/u3-afl/afl-pawgreport/output/default/queue"
printf 'shared\n' > "$TMP/u2-afl/afl-pawgreport/output/default/queue/a"
printf 'u2\n' > "$TMP/u2-afl/afl-pawgreport/output/default/queue/b"
printf 'shared\n' > "$TMP/u3-afl/afl-pawgreport/output/default/queue/c"
printf 'u3\n' > "$TMP/u3-afl/afl-pawgreport/output/default/queue/d"

"$TOOL" publish --engine afl --node U2 --hub "$TMP/hub" \
  --source-root "$TMP/u2-afl" pawgreport
sleep 1
"$TOOL" publish --engine afl --node U3 --hub "$TMP/hub" \
  --source-root "$TMP/u3-afl" pawgreport

[[ "$(find "$TMP/hub/objects/sha256" -type f | wc -l)" -eq 3 ]]
"$TOOL" stage --engine afl --hub "$TMP/hub" --out "$TMP/afl-union" pawgreport
[[ "$(find "$TMP/afl-union/pawgreport" -type f | wc -l)" -eq 3 ]]
"$TOOL" stage --engine afl --node U2 --hub "$TMP/hub" --out "$TMP/afl-u2" pawgreport
[[ "$(find "$TMP/afl-u2/pawgreport" -type f | wc -l)" -eq 2 ]]

mkdir -p "$TMP/u2-afl-latest/afl-pawgreport/output/default/queue"
printf 'u2-latest\n' > "$TMP/u2-afl-latest/afl-pawgreport/output/default/queue/e"
sleep 1
"$TOOL" publish --engine afl --node U2 --hub "$TMP/hub" \
  --source-root "$TMP/u2-afl-latest" pawgreport
"$TOOL" stage --engine afl --node U2 --hub "$TMP/hub" \
  --out "$TMP/afl-u2-latest" pawgreport
[[ "$(find "$TMP/afl-u2-latest/pawgreport" -type f | wc -l)" -eq 1 ]]

mkdir -p "$TMP/minimized"
printf 'optimized\n' > "$TMP/minimized/one"
"$TOOL" publish --engine afl --node optimized --hub "$TMP/hub" \
  --input-dir "$TMP/minimized" pawgreport
"$TOOL" stage --engine afl --node optimized --hub "$TMP/hub" \
  --out "$TMP/afl-optimized" pawgreport
[[ "$(find "$TMP/afl-optimized/pawgreport" -type f | wc -l)" -eq 1 ]]

mkdir -p "$TMP/u2-cfl/corpus-icc_pawgreport_fuzzer"
mkdir -p "$TMP/u3-cfl/corpus-icc_pawgreport_fuzzer"
printf 'shared\n' > "$TMP/u2-cfl/corpus-icc_pawgreport_fuzzer/a"
printf 'cfl-u2\n' > "$TMP/u2-cfl/corpus-icc_pawgreport_fuzzer/b"
printf 'shared\n' > "$TMP/u3-cfl/corpus-icc_pawgreport_fuzzer/c"
printf 'cfl-u3\n' > "$TMP/u3-cfl/corpus-icc_pawgreport_fuzzer/d"

"$TOOL" publish --engine cfl --node U2 --hub "$TMP/hub" \
  --source-root "$TMP/u2-cfl" pawg
sleep 1
"$TOOL" publish --engine cfl --node U3 --hub "$TMP/hub" \
  --source-root "$TMP/u3-cfl" pawg
"$TOOL" stage --engine cfl --hub "$TMP/hub" --out "$TMP/cfl-union" pawg
[[ "$(find "$TMP/cfl-union/corpus-icc_pawgreport_fuzzer" -type f | wc -l)" -eq 3 ]]

inventory="$($TOOL inventory --hub "$TMP/hub")"
grep -q '^Objects: 7$' <<< "$inventory"
grep -q '^Snapshots: 6$' <<< "$inventory"

AFL_BASE="$REPO_ROOT/afl"
BIN_DIR="$AFL_BASE/bin"
# shellcheck source=afl/targets.sh
source "$REPO_ROOT/afl/targets.sh"
# shellcheck source=cfl/fuzzers.sh
source "$REPO_ROOT/cfl/fuzzers.sh"

mapfile -t all_afl < <(afl_continuous_target_names)
mapfile -t all_cfl < <(cfl_resolve_fuzzers continuous)
sharded_afl=()
sharded_cfl=()
for shard in 1 2 3 4 5 6 7; do
  mapfile -t part_afl < <(afl_shard_targets "$shard" 7 "${all_afl[@]}")
  mapfile -t part_cfl < <(cfl_shard_fuzzers "$shard" 7 "${all_cfl[@]}")
  sharded_afl+=("${part_afl[@]}")
  sharded_cfl+=("${part_cfl[@]}")
done
[[ ${#sharded_afl[@]} -eq ${#all_afl[@]} ]]
[[ ${#sharded_cfl[@]} -eq ${#all_cfl[@]} ]]
[[ "$(printf '%s\n' "${sharded_afl[@]}" | sort -u | wc -l)" -eq ${#all_afl[@]} ]]
[[ "$(printf '%s\n' "${sharded_cfl[@]}" | sort -u | wc -l)" -eq ${#all_cfl[@]} ]]

echo "[OK] fuzz fleet corpus publish/stage test"
