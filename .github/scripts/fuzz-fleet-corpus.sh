#!/usr/bin/env bash
# Publish and stage target-specific AFL++ or LibFuzzer corpora across a VM fleet.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

ACTION=""
ENGINE=""
NODE=""
HUB=""
OUT=""
SOURCE_ROOT=""
INPUT_DIR=""
ALLOW_LIVE=0
APPEND=0
TARGETS=()

usage() {
  cat <<'EOF'
Usage:
  fuzz-fleet-corpus.sh publish --engine afl|cfl --node ID --hub DIR [TARGET...]
  fuzz-fleet-corpus.sh stage   --engine afl|cfl [--node ID] --hub DIR --out DIR [TARGET...]
  fuzz-fleet-corpus.sh inventory [--engine afl|cfl] --hub DIR

Options:
  --source-root DIR  override the local afl/ or cfl/ directory (test/staging use)
  --input-dir DIR    publish this minimized corpus; requires exactly one target
  --allow-live       publish while a matching fuzzing engine is running
  --append           allow stage output to contain existing files

publish stores immutable SHA-256 objects and one manifest. stage reads only the
latest manifest per selected node and writes hash-named files. It never stages
crashes, hangs, timeouts, or other findings as corpus inputs.
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die "$1 requires a value"
}

[[ $# -gt 0 ]] || { usage >&2; exit 2; }
ACTION="$1"
shift

while [[ $# -gt 0 ]]; do
  case "$1" in
    --engine) require_value "$1" "${2:-}"; ENGINE="$2"; shift 2 ;;
    --node) require_value "$1" "${2:-}"; NODE="$2"; shift 2 ;;
    --hub) require_value "$1" "${2:-}"; HUB="$2"; shift 2 ;;
    --out) require_value "$1" "${2:-}"; OUT="$2"; shift 2 ;;
    --source-root) require_value "$1" "${2:-}"; SOURCE_ROOT="$2"; shift 2 ;;
    --input-dir) require_value "$1" "${2:-}"; INPUT_DIR="$2"; shift 2 ;;
    --allow-live) ALLOW_LIVE=1; shift ;;
    --append) APPEND=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; TARGETS+=("$@"); break ;;
    -*) die "unknown option: $1" ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

case "$ACTION" in
  publish|stage|inventory) ;;
  *) die "action must be publish, stage, or inventory" ;;
esac
[[ -n "$HUB" ]] || die "--hub is required"
HUB="$(realpath -m "$HUB")"

if [[ "$ACTION" != inventory || -n "$ENGINE" ]]; then
  case "$ENGINE" in
    afl|cfl) ;;
    *) die "--engine must be afl or cfl" ;;
  esac
fi
if [[ -n "$NODE" && ! "$NODE" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
  die "invalid node ID: $NODE"
fi
if [[ "$ACTION" == publish ]]; then
  [[ -n "$NODE" ]] || die "publish requires an explicit --node (for example U2)"
  if [[ -n "$SOURCE_ROOT" && -n "$INPUT_DIR" ]]; then
    die "use only one of --source-root and --input-dir"
  fi
fi
if [[ "$ACTION" == stage ]]; then
  [[ -n "$OUT" ]] || die "stage requires --out"
  OUT="$(realpath -m "$OUT")"
fi

normalize_targets() {
  local target resolved

  if [[ "$ENGINE" == afl ]]; then
    AFL_BASE="${SOURCE_ROOT:-$REPO_ROOT/afl}"
    BIN_DIR="$AFL_BASE/bin"
    # shellcheck source=afl/targets.sh
    source "$REPO_ROOT/afl/targets.sh"
    if [[ ${#TARGETS[@]} -eq 0 ]]; then
      mapfile -t TARGETS < <(afl_target_names)
    fi
    for target in "${TARGETS[@]}"; do
      afl_configure_target "$target" >/dev/null || die "unknown AFL target: $target"
    done
  else
    # shellcheck source=cfl/fuzzers.sh
    source "$REPO_ROOT/cfl/fuzzers.sh"
    if [[ ${#TARGETS[@]} -eq 0 ]]; then
      mapfile -t TARGETS < <(cfl_list_continuous_fuzzers)
    else
      resolved="$(cfl_resolve_fuzzers "${TARGETS[@]}")" || exit 1
      mapfile -t TARGETS <<< "$resolved"
    fi
  fi
}

engine_is_live() {
  local cmdline
  while IFS= read -r -d '' cmdline; do
    if [[ "$ENGINE" == afl ]]; then
      cat -- "$cmdline" 2>/dev/null | tr '\0' ' ' | grep -q 'afl-fuzz' && return 0
    else
      cat -- "$cmdline" 2>/dev/null | tr '\0' ' ' |
        grep -Eq '/icc_[[:alnum:]_]+_fuzzer([[:space:]]|$)|/tsan_corpus_runner([[:space:]]|$)' && return 0
    fi
  done < <(find /proc -maxdepth 2 -path '/proc/[0-9]*/cmdline' -type f -print0 2>/dev/null)
  return 1
}

target_source_dirs() {
  local target="$1"
  local root

  if [[ -n "$INPUT_DIR" ]]; then
    [[ -d "$INPUT_DIR" ]] && printf '%s\0' "$INPUT_DIR"
    return
  fi

  if [[ "$ENGINE" == afl ]]; then
    root="${SOURCE_ROOT:-$REPO_ROOT/afl}"
    find "$root/afl-$target/output" -mindepth 2 -maxdepth 2 -type d -name queue -print0 2>/dev/null || true
  else
    root="${SOURCE_ROOT:-$REPO_ROOT/cfl}"
    if [[ -d "$root/corpus-$target" ]]; then
      printf '%s\0' "$root/corpus-$target"
    fi
  fi
}

store_object() {
  local file="$1"
  local hash="$2"
  local object_dir="$HUB/objects/sha256/${hash:0:2}"
  local object="$object_dir/$hash"
  local tmp_object

  mkdir -p "$object_dir"
  if [[ ! -f "$object" ]]; then
    tmp_object="$(mktemp "$object_dir/.object.XXXXXX")"
    cp -- "$file" "$tmp_object"
    if [[ "$(sha256sum "$tmp_object" | cut -d' ' -f1)" != "$hash" ]]; then
      rm -f -- "$tmp_object"
      die "input changed while publishing: $file"
    fi
    if ! mv -n -- "$tmp_object" "$object"; then
      rm -f -- "$tmp_object"
    fi
    rm -f -- "$tmp_object"
  fi
  [[ -f "$object" ]] || die "failed to store object: $hash"
}

publish() {
  local stamp snapshot_dir tmp_manifest final_manifest manifest target dir file hash size
  local published=0

  normalize_targets
  if [[ -n "$INPUT_DIR" ]]; then
    [[ ${#TARGETS[@]} -eq 1 ]] || die "--input-dir requires exactly one target"
    INPUT_DIR="$(realpath -e "$INPUT_DIR")" || die "input directory not found: $INPUT_DIR"
  fi
  if [[ "$ALLOW_LIVE" -eq 0 ]] && engine_is_live; then
    die "$ENGINE fuzzers are running; stop them or use --allow-live"
  fi

  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  snapshot_dir="$HUB/snapshots/$ENGINE/$NODE"
  mkdir -p "$snapshot_dir"
  manifest="$snapshot_dir/$stamp.tsv"
  while [[ -e "$manifest" ]]; do
    sleep 1
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    manifest="$snapshot_dir/$stamp.tsv"
  done
  tmp_manifest="$(mktemp "$snapshot_dir/.${stamp}.XXXXXX")"
  final_manifest=""
  trap 'rm -f -- "${tmp_manifest:-}" "${final_manifest:-}"' EXIT
  {
    printf '# engine=%s\n' "$ENGINE"
    printf '# node=%s\n' "$NODE"
    printf '# created_utc=%s\n' "$stamp"
    printf '# source_revision=%s\n' "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || printf unknown)"
  } > "$tmp_manifest"

  for target in "${TARGETS[@]}"; do
    while IFS= read -r -d '' dir; do
      while IFS= read -r -d '' file; do
        hash="$(sha256sum "$file" | cut -d' ' -f1)"
        size="$(stat -c %s "$file")"
        store_object "$file" "$hash"
        printf '%s\t%s\t%s\n' "$target" "$hash" "$size" >> "$tmp_manifest"
        published=$((published + 1))
      done < <(find "$dir" -maxdepth 1 -type f ! -name 'README*' -print0 2>/dev/null | sort -z)
    done < <(target_source_dirs "$target")
  done

  [[ "$published" -gt 0 ]] || die "no corpus files found for the selected target(s)"

  final_manifest="$(mktemp "$snapshot_dir/.${stamp}.final.XXXXXX")"
  {
    sed -n '/^#/p' "$tmp_manifest"
    sed -n '/^[^#]/p' "$tmp_manifest" | sort -u -k1,1 -k2,2
  } > "$final_manifest"
  mv -- "$final_manifest" "$manifest"
  final_manifest=""
  rm -f -- "$tmp_manifest"
  trap - EXIT

  echo "[OK] published $published source file(s)"
  echo "     Manifest: $manifest"
  echo "     Unique entries: $(sed -n '/^[^#]/p' "$manifest" | wc -l)"
}

selected_manifests() {
  local engine_root="$HUB/snapshots/$ENGINE"
  local node_dir latest

  [[ -d "$engine_root" ]] || return 0
  while IFS= read -r -d '' node_dir; do
    if [[ -n "$NODE" && "$(basename "$node_dir")" != "$NODE" ]]; then
      continue
    fi
    latest="$(find "$node_dir" -maxdepth 1 -type f -name '*.tsv' -printf '%f\n' | sort | tail -1)"
    [[ -n "$latest" ]] && printf '%s\0' "$node_dir/$latest"
  done < <(find "$engine_root" -mindepth 1 -maxdepth 1 -type d -print0 | sort -z)
}

target_selected() {
  local needle="$1" target
  [[ ${#TARGETS[@]} -eq 0 ]] && return 0
  for target in "${TARGETS[@]}"; do
    [[ "$target" == "$needle" ]] && return 0
  done
  return 1
}

stage() {
  local manifest target hash size object dest_dir dest staged=0 manifests=0

  normalize_targets
  mkdir -p "$OUT"
  if [[ "$APPEND" -eq 0 ]] && find "$OUT" -mindepth 1 -print -quit | grep -q .; then
    die "stage output is not empty (use --append to add hash-named files): $OUT"
  fi

  while IFS= read -r -d '' manifest; do
    manifests=$((manifests + 1))
    while IFS=$'\t' read -r target hash size; do
      [[ "$target" == \#* || -z "$target" ]] && continue
      target_selected "$target" || continue
      [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || die "invalid hash in $manifest"
      [[ "$size" =~ ^[0-9]+$ ]] || die "invalid size in $manifest"
      object="$HUB/objects/sha256/${hash:0:2}/$hash"
      [[ -f "$object" ]] || die "missing object for $hash"
      [[ "$(stat -c %s "$object")" == "$size" ]] || die "size mismatch for $hash"
      if [[ "$ENGINE" == cfl ]]; then
        dest_dir="$OUT/corpus-$target"
      else
        dest_dir="$OUT/$target"
      fi
      mkdir -p "$dest_dir"
      dest="$dest_dir/$hash"
      if [[ ! -e "$dest" ]]; then
        if ! ln "$object" "$dest" 2>/dev/null; then
          cp -- "$object" "$dest"
        fi
        staged=$((staged + 1))
      fi
    done < "$manifest"
  done < <(selected_manifests)

  [[ "$manifests" -gt 0 ]] || die "no matching manifests found under $HUB"
  echo "[OK] staged $staged unique object(s) from $manifests latest node manifest(s)"
  echo "     Output: $OUT"
}

inventory() {
  local objects=0 bytes=0 snapshots=0
  [[ -d "$HUB" ]] || die "hub not found: $HUB"
  if [[ -d "$HUB/objects/sha256" ]]; then
    read -r objects bytes < <(find "$HUB/objects/sha256" -type f -printf '%s\n' |
      awk '{n++; b+=$1} END {print n+0, b+0}')
  fi
  if [[ -d "$HUB/snapshots" ]]; then
    if [[ -n "$ENGINE" ]]; then
      snapshots="$(find "$HUB/snapshots/$ENGINE" -type f -name '*.tsv' 2>/dev/null | wc -l)"
    else
      snapshots="$(find "$HUB/snapshots" -type f -name '*.tsv' 2>/dev/null | wc -l)"
    fi
  fi
  printf 'Hub: %s\nObjects: %s\nBytes: %s\nSnapshots: %s\n' "$HUB" "$objects" "$bytes" "$snapshots"
}

case "$ACTION" in
  publish) publish ;;
  stage) stage ;;
  inventory) inventory ;;
esac
