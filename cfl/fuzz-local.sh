#!/bin/bash
#
# fuzz-local.sh - Run ICC fuzzers sequentially on local or prepared storage
#
# Runs one or more LibFuzzer harnesses one at a time to prevent OOM on
# WSL/constrained systems. LibFuzzer -workers/-jobs handle per-fuzzer
# parallelism within each harness.
#
# Usage:
#   ./fuzz-local.sh                           # continuous fuzzers, 4 workers, 4h each
#   ./fuzz-local.sh all                       # continuous plus bounded QA fuzzers
#   ./fuzz-local.sh qa                        # bounded QA fuzzers only
#   ./fuzz-local.sh icc_dump_fuzzer           # single fuzzer
#   ./fuzz-local.sh --time 3600 dump toxml
#   ./fuzz-local.sh --workers 8 --time 600    # 8 workers per fuzzer, 10 min each
#
# Options:
#   -t, --time SECONDS       max_total_time per fuzzer (default: 14400)
#   -w, --workers N          concurrent LibFuzzer workers (default: 4)
#   -j, --jobs N             LibFuzzer jobs (default: workers)
#   -r, --storage DIR        root with bin/, dict/, corpus-* (default: cfl/)
#   -m, --rss MB             RSS limit per worker (default: fuzzer options)
#   -s, --sanitizer MODE     address (default), memory, or thread
#   --timeout SECONDS        per-input timeout (default: fuzzer options)
#   --max-len BYTES          maximum generated input length
#   --dictionary FILE        override the target dictionary
#   --corpus-dir DIR         exact corpus path; requires one fuzzer
#   --artifact-prefix PREFIX exact artifact prefix; requires one fuzzer
#   --profraw-dir DIR        address-build profile output directory
#   --profile-file FILE      exact profile template; requires one fuzzer
#   --tmp-dir DIR            exact FUZZ_TMPDIR; requires one fuzzer
#   --sanitizer-options TEXT exact ASAN/MSAN/TSAN options
#   --detect-leaks 0|1       LibFuzzer and ASan leak setting (default: 0)
#   --install-seeds 0|1      add curated seeds to the corpus (default: 1)
#   --reload 0|1             reload corpus during fuzzing (default: 1)
#   --use-counters 0|1       enable coverage counters (default: 1)
#   --use-value-profile 0|1  enable value-profile guidance (default: 1)
#   --print-final-stats 0|1  print LibFuzzer final statistics (default: 1)
#   --libfuzzer-arg ARG      append an advanced argument; repeatable
#   --shard I/N              run only stable shard I of N (1-based)
#   -h, --help               show this help

# Do not use set -e: fuzzer non-zero exits are expected when crashes are found.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=cfl/fuzzers.sh
source "$SCRIPT_DIR/fuzzers.sh"

STORAGE_DIR="$SCRIPT_DIR"
FUZZ_SECONDS=14400
WORKERS=4
JOBS=""
RSS_LIMIT=""
TIMEOUT_OVERRIDE=""
MAX_LEN_OVERRIDE=""
DICT_OVERRIDE=""
CORPUS_DIR_OVERRIDE=""
ARTIFACT_PREFIX_OVERRIDE=""
PROFRAW_DIR_OVERRIDE=""
PROFILE_FILE_OVERRIDE=""
TMP_DIR_OVERRIDE=""
SANITIZER_OPTIONS_OVERRIDE=""
DETECT_LEAKS=0
INSTALL_SEEDS=1
RELOAD=1
USE_COUNTERS=1
USE_VALUE_PROFILE=1
PRINT_FINAL_STATS=1
LIBFUZZER_ARGS=()
SHARD_INDEX=""
SHARD_COUNT=""
SANITIZER_MODE="${CFL_SANITIZER:-address}"
TARGETS=()

usage() {
  sed -n '3,/^$/p' "$0" | sed 's/^# \?//'
}

require_value() {
  if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
    echo "ERROR: $1 requires a value" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -t|--time) require_value "$1" "${2:-}"; FUZZ_SECONDS="$2"; shift 2 ;;
    -w|--workers) require_value "$1" "${2:-}"; WORKERS="$2"; shift 2 ;;
    -j|--jobs) require_value "$1" "${2:-}"; JOBS="$2"; shift 2 ;;
    -r|--storage) require_value "$1" "${2:-}"; STORAGE_DIR="$2"; shift 2 ;;
    -m|--rss) require_value "$1" "${2:-}"; RSS_LIMIT="$2"; shift 2 ;;
    -s|--sanitizer) require_value "$1" "${2:-}"; SANITIZER_MODE="$2"; shift 2 ;;
    --timeout) require_value "$1" "${2:-}"; TIMEOUT_OVERRIDE="$2"; shift 2 ;;
    --max-len) require_value "$1" "${2:-}"; MAX_LEN_OVERRIDE="$2"; shift 2 ;;
    --dictionary|--dict) require_value "$1" "${2:-}"; DICT_OVERRIDE="$2"; shift 2 ;;
    --corpus-dir) require_value "$1" "${2:-}"; CORPUS_DIR_OVERRIDE="$2"; shift 2 ;;
    --artifact-prefix) require_value "$1" "${2:-}"; ARTIFACT_PREFIX_OVERRIDE="$2"; shift 2 ;;
    --profraw-dir) require_value "$1" "${2:-}"; PROFRAW_DIR_OVERRIDE="$2"; shift 2 ;;
    --profile-file) require_value "$1" "${2:-}"; PROFILE_FILE_OVERRIDE="$2"; shift 2 ;;
    --tmp-dir) require_value "$1" "${2:-}"; TMP_DIR_OVERRIDE="$2"; shift 2 ;;
    --sanitizer-options) require_value "$1" "${2:-}"; SANITIZER_OPTIONS_OVERRIDE="$2"; shift 2 ;;
    --detect-leaks) require_value "$1" "${2:-}"; DETECT_LEAKS="$2"; shift 2 ;;
    --install-seeds) require_value "$1" "${2:-}"; INSTALL_SEEDS="$2"; shift 2 ;;
    --reload) require_value "$1" "${2:-}"; RELOAD="$2"; shift 2 ;;
    --use-counters) require_value "$1" "${2:-}"; USE_COUNTERS="$2"; shift 2 ;;
    --use-value-profile) require_value "$1" "${2:-}"; USE_VALUE_PROFILE="$2"; shift 2 ;;
    --print-final-stats) require_value "$1" "${2:-}"; PRINT_FINAL_STATS="$2"; shift 2 ;;
    --libfuzzer-arg) require_value "$1" "${2:-}"; LIBFUZZER_ARGS+=("$2"); shift 2 ;;
    --shard)
      require_value "$1" "${2:-}"
      if [[ ! "$2" =~ ^([0-9]+)/([0-9]+)$ ]]; then
        echo "ERROR: --shard requires I/N, for example 1/7" >&2
        exit 2
      fi
      SHARD_INDEX="${BASH_REMATCH[1]}"
      SHARD_COUNT="${BASH_REMATCH[2]}"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    --) shift; TARGETS+=("$@"); break ;;
    -*) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

for numeric_value in "$FUZZ_SECONDS" "$WORKERS" "${JOBS:-1}" \
    "${RSS_LIMIT:-1}" "${TIMEOUT_OVERRIDE:-1}" "${MAX_LEN_OVERRIDE:-0}"; do
  if [[ ! "$numeric_value" =~ ^[0-9]+$ ]]; then
    echo "ERROR: numeric options require non-negative integers" >&2
    exit 2
  fi
done
if [[ "$FUZZ_SECONDS" -lt 1 || "$WORKERS" -lt 1 ||
      ( -n "$JOBS" && "$JOBS" -lt 1 ) ]]; then
  echo "ERROR: time, workers, and jobs must be positive integers" >&2
  exit 2
fi
for boolean_value in "$DETECT_LEAKS" "$INSTALL_SEEDS" "$RELOAD" "$USE_COUNTERS" \
    "$USE_VALUE_PROFILE" "$PRINT_FINAL_STATS"; do
  if [[ "$boolean_value" != "0" && "$boolean_value" != "1" ]]; then
    echo "ERROR: boolean LibFuzzer options must be 0 or 1" >&2
    exit 2
  fi
done
if [[ -n "$PROFRAW_DIR_OVERRIDE" && -n "$PROFILE_FILE_OVERRIDE" ]]; then
  echo "ERROR: use only one of --profraw-dir and --profile-file" >&2
  exit 2
fi
JOBS="${JOBS:-$WORKERS}"

case "$SANITIZER_MODE" in
  address|asan) SANITIZER_MODE=address ;;
  memory|msan) SANITIZER_MODE=memory ;;
  thread|tsan) SANITIZER_MODE=thread ;;
esac

FUZZER_LIST="$(cfl_resolve_fuzzers "${TARGETS[@]}")" || exit 1
mapfile -t FUZZERS <<< "$FUZZER_LIST"
if [[ -n "$SHARD_INDEX" ]]; then
  mapfile -t FUZZERS < <(cfl_shard_fuzzers "$SHARD_INDEX" "$SHARD_COUNT" "${FUZZERS[@]}")
fi
if [[ ${#FUZZERS[@]} -eq 0 ]]; then
  echo "ERROR: shard $SHARD_INDEX/$SHARD_COUNT contains no selected fuzzers" >&2
  exit 1
fi

if [[ ${#FUZZERS[@]} -ne 1 ]] &&
   [[ -n "$CORPUS_DIR_OVERRIDE" || -n "$ARTIFACT_PREFIX_OVERRIDE" ||
      -n "$PROFILE_FILE_OVERRIDE" || -n "$TMP_DIR_OVERRIDE" ]]; then
  echo "ERROR: exact corpus, artifact, profile, and temporary paths require one fuzzer" >&2
  exit 2
fi
if [[ "$SANITIZER_MODE" != "address" &&
      ( -n "$PROFRAW_DIR_OVERRIDE" || -n "$PROFILE_FILE_OVERRIDE" ) ]]; then
  echo "ERROR: coverage profile overrides require --sanitizer address" >&2
  exit 2
fi
if [[ "$SANITIZER_MODE" == "thread" &&
      ( -n "$DICT_OVERRIDE" || ${#LIBFUZZER_ARGS[@]} -gt 0 ) ]]; then
  echo "ERROR: dictionaries and LibFuzzer arguments do not apply to TSan replay" >&2
  exit 2
fi
if [[ -n "$DICT_OVERRIDE" ]]; then
  if [[ ! -f "$DICT_OVERRIDE" ]]; then
    echo "ERROR: dictionary not found: $DICT_OVERRIDE" >&2
    exit 2
  fi
  DICT_OVERRIDE="$(realpath -e "$DICT_OVERRIDE")"
fi
if [[ "$SANITIZER_MODE" == "address" && -n "$PROFILE_FILE_OVERRIDE" &&
      "$PROFILE_FILE_OVERRIDE" != "/dev/null" &&
      ( "$WORKERS" -gt 1 || "$JOBS" -gt 1 ) &&
      "$PROFILE_FILE_OVERRIDE" != *%p* ]]; then
  echo "ERROR: multi-process --profile-file requires %p" >&2
  exit 2
fi

if [ ! -d "$STORAGE_DIR" ]; then
  echo "[FAIL] Fuzz storage directory not found: $STORAGE_DIR"
  exit 1
fi
STORAGE_DIR="$(cd "$STORAGE_DIR" && pwd)"

case "$SANITIZER_MODE" in
  address) BIN_SUBDIR="bin" ;;
  memory) BIN_SUBDIR="bin-msan" ;;
  thread) BIN_SUBDIR="bin-tsan" ;;
  *) echo "[FAIL] sanitizer must be address, memory, or thread"; exit 1 ;;
esac

BIN_DIR="$STORAGE_DIR/$BIN_SUBDIR"
if [ ! -d "$BIN_DIR" ]; then
  BIN_DIR="$SCRIPT_DIR/$BIN_SUBDIR"
fi

DICT_DIR="$STORAGE_DIR/dict"
if [ ! -d "$DICT_DIR" ]; then
  DICT_DIR="$SCRIPT_DIR"
fi

if [ "$STORAGE_DIR" = "$SCRIPT_DIR" ]; then
  case "$SANITIZER_MODE" in
    address) RUN_ROOT="$SCRIPT_DIR/runs/fuzz-local" ;;
    memory) RUN_ROOT="$SCRIPT_DIR/runs-msan/fuzz-local" ;;
    thread) RUN_ROOT="$SCRIPT_DIR/runs-tsan/fuzz-local" ;;
  esac
else
  RUN_ROOT="$STORAGE_DIR"
fi
LOG_DIR="$RUN_ROOT/logs"
PROFRAW_DIR="$RUN_ROOT/profraw"
ARTIFACT_DIR="$RUN_ROOT/artifacts"
mkdir -p "$LOG_DIR" "$PROFRAW_DIR" "$ARTIFACT_DIR"

missing=0
for f in "${FUZZERS[@]}"; do
  if [ ! -x "$BIN_DIR/$f" ]; then
    echo "[FAIL] Binary not found: $BIN_DIR/$f"
    missing=$((missing + 1))
  elif [[ "$(cfl_profile_mutator_state "$f" "$SANITIZER_MODE" "$BIN_DIR/$f")" == "missing" ]]; then
    echo "[FAIL] Structured ICC mutator missing: $BIN_DIR/$f"
    missing=$((missing + 1))
  fi
done
if [ "$missing" -gt 0 ]; then
  echo "       Run: ./cfl/build.sh --sanitizer $SANITIZER_MODE --keep-iccdev"
  exit 1
fi

TOTAL_MEM_KB=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
TOTAL_MEM_MB=$((TOTAL_MEM_KB / 1024))
MAX_RSS_LIMIT=0
for f in "${FUZZERS[@]}"; do
  fuzzer_rss="${RSS_LIMIT:-$(cfl_option_rss_limit "$SCRIPT_DIR" "$f")}"
  [ "$fuzzer_rss" -gt "$MAX_RSS_LIMIT" ] && MAX_RSS_LIMIT="$fuzzer_rss"
done
DEMAND_MB=$((WORKERS * MAX_RSS_LIMIT))
if [ "$DEMAND_MB" -gt "$((TOTAL_MEM_MB * 80 / 100))" ]; then
  echo "[FAIL] workers($WORKERS) x max rss_limit(${MAX_RSS_LIMIT}MB) = ${DEMAND_MB}MB"
  echo "       exceeds 80% of system memory (${TOTAL_MEM_MB}MB)"
  echo "       Reduce -w or override -m. Example: -w $((TOTAL_MEM_MB * 70 / 100 / MAX_RSS_LIMIT))"
  exit 1
fi

echo ""
echo "ICC LibFuzzer - Local Session"
echo "----------------------------------------------------------------"
echo "  Storage:    $STORAGE_DIR ($(df -h "$STORAGE_DIR" | tail -1 | awk '{print $4}') free)"
echo "  Binaries:   $BIN_DIR"
echo "  Dicts:      $DICT_DIR"
echo "  Fuzzers:    ${#FUZZERS[@]} (sequential, one at a time)"
if [[ -n "$SHARD_INDEX" ]]; then
  echo "  Shard:      $SHARD_INDEX/$SHARD_COUNT"
fi
echo "  Jobs:       $JOBS per fuzzer"
echo "  Workers:    $WORKERS concurrent per fuzzer"
echo "  Time:       ${FUZZ_SECONDS}s per fuzzer"
echo "  RSS limit:  per-fuzzer options${RSS_LIMIT:+ (override ${RSS_LIMIT}MB)}"
echo "  Peak mem:   ${DEMAND_MB} MB (${WORKERS}w x ${MAX_RSS_LIMIT}MB)"
echo "  System mem: ${TOTAL_MEM_MB} MB"
echo "  Logs:       $LOG_DIR/"
echo "  Artifacts:  $ARTIFACT_DIR/"
echo "  Work dirs:  $RUN_ROOT/work/<fuzzer>/"
echo "----------------------------------------------------------------"
echo ""

TOTAL=0
PASS=0

for f in "${FUZZERS[@]}"; do
  TOTAL=$((TOTAL + 1))

  corpus="$CORPUS_DIR_OVERRIDE"
  if [[ -z "$corpus" && "$STORAGE_DIR" = "$SCRIPT_DIR" ]]; then
    corpus="$(cfl_corpus_dir "$SCRIPT_DIR" "$f")"
  elif [[ -z "$corpus" ]]; then
    corpus="$STORAGE_DIR/corpus-${f}"
  fi
  corpus="$(realpath -m "$corpus")"
  mkdir -p "$corpus"
  if [[ "$INSTALL_SEEDS" -eq 1 ]]; then
    cfl_install_curated_seeds "$SCRIPT_DIR" "$f" "$corpus"
  fi
  read -r CORPUS_FILES CORPUS_BYTES CORPUS_LARGEST < <(cfl_corpus_stats "$corpus")

  dict=""
  if [[ "$SANITIZER_MODE" != "thread" ]]; then
    if [[ -n "$DICT_OVERRIDE" ]]; then
      dict="$DICT_OVERRIDE"
    elif dict_candidate="$(cfl_resolve_dict "$DICT_DIR" "$f")"; then
      dict="$dict_candidate"
    elif dict_candidate="$(cfl_resolve_dict "$SCRIPT_DIR" "$f")"; then
      dict="$dict_candidate"
    fi
  fi
  dict_args=()
  [ -n "$dict" ] && dict_args=("-dict=$dict")

  log="$LOG_DIR/${f}.log"
  work_dir="${TMP_DIR_OVERRIDE:-$RUN_ROOT/work/$f}"
  work_dir="$(realpath -m "$work_dir")"

  artifact_prefix="$ARTIFACT_DIR/"
  if [[ -n "$ARTIFACT_PREFIX_OVERRIDE" ]]; then
    if [[ "$ARTIFACT_PREFIX_OVERRIDE" == */ ]]; then
      artifact_prefix="$(realpath -m "$ARTIFACT_PREFIX_OVERRIDE")/"
    else
      artifact_prefix="$(realpath -m "$ARTIFACT_PREFIX_OVERRIDE")"
    fi
  fi
  if [[ "$artifact_prefix" == */ ]]; then
    artifact_output_dir="${artifact_prefix%/}"
  else
    artifact_output_dir="$(dirname "$artifact_prefix")"
  fi

  profraw_dir="${PROFRAW_DIR_OVERRIDE:-$PROFRAW_DIR}"
  profraw_dir="$(realpath -m "$profraw_dir")"
  profile_file="$profraw_dir/${f}_%m_%p.profraw"
  if [[ -n "$PROFILE_FILE_OVERRIDE" ]]; then
    if [[ "$PROFILE_FILE_OVERRIDE" == "/dev/null" ]]; then
      profile_file=/dev/null
    else
      profile_file="$(realpath -m "$PROFILE_FILE_OVERRIDE")"
    fi
  fi
  mkdir -p "$work_dir" "$artifact_output_dir"
  if [[ "$SANITIZER_MODE" == "address" && "$profile_file" != "/dev/null" ]]; then
    mkdir -p "$(dirname "$profile_file")"
  fi

  FUZZER_TIMEOUT="${TIMEOUT_OVERRIDE:-$(cfl_option_timeout "$SCRIPT_DIR" "$f")}"
  FUZZER_RSS="${RSS_LIMIT:-$(cfl_option_rss_limit "$SCRIPT_DIR" "$f")}"
  FUZZER_MAX_LEN="$(cfl_effective_max_len \
    "${MAX_LEN_OVERRIDE:-$(cfl_option_max_len "$SCRIPT_DIR" "$f")}" "$corpus")"
  FUZZER_ASAN="${SANITIZER_OPTIONS_OVERRIDE:-$(cfl_asan_options "$f" "$DETECT_LEAKS")}"
  MUTATOR_STATE="$(cfl_profile_mutator_state "$f" "$SANITIZER_MODE" "$BIN_DIR/$f")"

  echo "[${TOTAL}/${#FUZZERS[@]}] $f jobs=$JOBS workers=$WORKERS time=${FUZZ_SECONDS}s timeout=${FUZZER_TIMEOUT}s rss=${FUZZER_RSS}MB max_len=${FUZZER_MAX_LEN} dict=$(basename "${dict:-none}") mutator=$MUTATOR_STATE"
  echo "    Seeds: files=$CORPUS_FILES bytes=$CORPUS_BYTES largest=$CORPUS_LARGEST; seed execution precedes mutation"

  export FUZZ_TMPDIR="$work_dir"
  rc=0
  if [ "$SANITIZER_MODE" = "thread" ]; then
    unset ASAN_OPTIONS UBSAN_OPTIONS MSAN_OPTIONS LLVM_PROFILE_FILE
    export TSAN_OPTIONS="${SANITIZER_OPTIONS_OVERRIDE:-halt_on_error=1:history_size=7}"
    (cd "$work_dir" && timeout --kill-after=10s $((FUZZ_SECONDS + FUZZER_TIMEOUT))s \
      "$BIN_DIR/$f" "$FUZZ_SECONDS" "$corpus") > "$log" 2>&1 || rc=$?
  else
    cmd=(
      "$BIN_DIR/$f"
      "-max_total_time=$FUZZ_SECONDS"
      "-print_final_stats=$PRINT_FINAL_STATS"
      "-detect_leaks=$DETECT_LEAKS"
      "-timeout=$FUZZER_TIMEOUT"
      "-rss_limit_mb=$FUZZER_RSS"
      "-reload=$RELOAD"
      "-use_counters=$USE_COUNTERS"
      "-use_value_profile=$USE_VALUE_PROFILE"
      "-max_len=$FUZZER_MAX_LEN"
      -create_missing_dirs=1
      "-artifact_prefix=$artifact_prefix"
    )
    if [[ "$JOBS" -ne 1 || "$WORKERS" -ne 1 ]]; then
      cmd+=("-jobs=$JOBS" "-workers=$WORKERS")
    fi
    cmd+=("${LIBFUZZER_ARGS[@]}" "${dict_args[@]}" "$corpus")
    if [ "$SANITIZER_MODE" = "memory" ]; then
      unset ASAN_OPTIONS UBSAN_OPTIONS TSAN_OPTIONS LLVM_PROFILE_FILE
      export MSAN_OPTIONS="${SANITIZER_OPTIONS_OVERRIDE:-halt_on_error=1:abort_on_error=1:symbolize=1:exit_code=86}"
    else
      unset MSAN_OPTIONS TSAN_OPTIONS
      export LLVM_PROFILE_FILE="$profile_file"
      export ASAN_OPTIONS="$FUZZER_ASAN"
      export UBSAN_OPTIONS="halt_on_error=0,print_stacktrace=1"
    fi
    (cd "$work_dir" && timeout --kill-after=10s $((FUZZ_SECONDS + FUZZER_TIMEOUT))s \
      "${cmd[@]}") > "$log" 2>&1 || rc=$?
  fi

  cov=$(grep -oP 'cov: \K[0-9]+' "$log" 2>/dev/null | tail -1)
  execs=$(grep -oP 'stat::number_of_executed_units:\s*\K[0-9]+' "$log" 2>/dev/null | sort -rn | head -1)
  ubsan=$(grep -c 'runtime error' "$log" 2>/dev/null || true)

  if [ "$rc" -eq 0 ]; then
    printf "    [OK]   cov=%-6s execs=%-12s ubsan=%s\n" "${cov:-?}" "${execs:-?}" "${ubsan:-0}"
    PASS=$((PASS + 1))
  else
    printf "    [EXIT] exit=%-4d cov=%-6s execs=%-12s ubsan=%s\n" "$rc" "${cov:-?}" "${execs:-?}" "${ubsan:-0}"
  fi
  echo ""
done

echo "-- Summary ------------------------------------------------------"
for f in "${FUZZERS[@]}"; do
  log="$LOG_DIR/${f}.log"
  if [ -f "$log" ]; then
    cov=$(grep -oP 'cov: \K[0-9]+' "$log" 2>/dev/null | tail -1)
    execs=$(grep -oP 'stat::number_of_executed_units:\s*\K[0-9]+' "$log" 2>/dev/null | sort -rn | head -1)
    ubsan=$(grep -c 'runtime error' "$log" 2>/dev/null || true)
    printf "  %-35s cov=%-6s execs=%-12s ubsan=%s\n" "$f" "${cov:-?}" "${execs:-?}" "${ubsan:-0}"
  fi
done

echo ""
if [[ "$artifact_prefix" == */ ]]; then
  artifact_scan_dir="${artifact_prefix%/}"
  artifact_stem=""
else
  artifact_scan_dir="$(dirname "$artifact_prefix")"
  artifact_stem="$(basename "$artifact_prefix")"
fi
crashes=$(find "$artifact_scan_dir" -maxdepth 1 -type f -name "${artifact_stem}crash-*" 2>/dev/null | wc -l)
leaks=$(find "$artifact_scan_dir" -maxdepth 1 -type f -name "${artifact_stem}leak-*" 2>/dev/null | wc -l)
ooms=$(find "$artifact_scan_dir" -maxdepth 1 -type f -name "${artifact_stem}oom-*" 2>/dev/null | wc -l)
timeouts=$(find "$artifact_scan_dir" -maxdepth 1 -type f -name "${artifact_stem}timeout-*" 2>/dev/null | wc -l)
slow_units=$(find "$artifact_scan_dir" -maxdepth 1 -type f -name "${artifact_stem}slow-unit-*" 2>/dev/null | wc -l)
artifacts=$((crashes + leaks + ooms + timeouts + slow_units))
echo "  Artifacts: $artifacts files (crash=$crashes leak=$leaks oom=$ooms timeout=$timeouts slow-unit=$slow_units)"
echo "  Disk free: $(df -h "$STORAGE_DIR" | tail -1 | awk '{print $4}')"
echo ""
echo "[*] Done. $PASS/$TOTAL fuzzers completed cleanly."
echo ""
echo "Next steps:"
echo "  Check artifacts:      find $artifact_scan_dir -maxdepth 1 -type f -name '${artifact_stem}*' -print"

if [[ "$PASS" -ne "$TOTAL" ]]; then
  exit 1
fi
