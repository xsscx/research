#!/usr/bin/env bash
# cfl/start.sh - Start one or more CFL LibFuzzer binaries in the background.
#
# Usage:
#   ./cfl/start.sh <fuzzer|alias|continuous|qa|all> [options]
#
# Examples:
#   ./cfl/start.sh                            # continuous fuzzers
#   ./cfl/start.sh dump
#   ./cfl/start.sh icc_dump_fuzzer --time 3600 --workers 4
#   ./cfl/start.sh all --time 600
#
# Options:
#   --time SECONDS     max_total_time; 0 means run until stopped (default: 0)
#   --workers N        LibFuzzer workers per fuzzer (default: 1)
#   --jobs N           LibFuzzer jobs per fuzzer (default: workers)
#   --rss MB           override rss_limit_mb per worker (default: fuzzer options)
#   --timeout SECONDS  override per-input timeout (default: fuzzer options)
#   --max-len BYTES    override max_len passed to LibFuzzer (default: fuzzer options)
#   --dictionary FILE  override the target dictionary
#   --corpus-dir DIR   override the corpus for one selected fuzzer
#   --artifact-prefix PREFIX
#                      exact LibFuzzer artifact prefix for one selected fuzzer
#   --profraw-dir DIR  address-build coverage directory; files use %m_%p
#   --profile-file FILE
#                      exact LLVM_PROFILE_FILE template; multi-process needs %p
#   --tmp-dir DIR      FUZZ_TMPDIR for one selected fuzzer
#   --runs-dir DIR     run state directory (default: cfl/runs[-msan|-tsan])
#   --sanitizer MODE   address (default), memory, or thread
#                      thread replays the corpus and logs progress every 10s
#   --detect-leaks 0|1 LibFuzzer and ASan leak setting (default: 1)
#   --sanitizer-options TEXT
#                      exact ASAN/MSAN/TSAN options
#   --install-seeds 0|1
#                      add curated seeds to the corpus (default: 1)
#   --reload 0|1       reload the corpus during fuzzing (default: 1)
#   --use-counters 0|1 enable coverage counters (default: 1)
#   --use-value-profile 0|1
#                      enable value-profile guidance (default: 1)
#   --print-final-stats 0|1
#                      print LibFuzzer final statistics (default: 1)
#   --libfuzzer-arg ARG
#                      append one advanced LibFuzzer argument; repeatable
#   --shard I/N        run only stable shard I of N (1-based)
#   --foreground       run a single fuzzer in the foreground
#   -h, --help         show help

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=cfl/fuzzers.sh
source "$SCRIPT_DIR/fuzzers.sh"

FUZZ_SECONDS=0
WORKERS=1
JOBS=""
RSS_LIMIT=""
TIMEOUT_OVERRIDE=""
MAX_LEN=""
DICT_OVERRIDE=""
CORPUS_DIR_OVERRIDE=""
ARTIFACT_PREFIX_OVERRIDE=""
PROFRAW_DIR_OVERRIDE=""
PROFILE_FILE_OVERRIDE=""
TMP_DIR_OVERRIDE=""
SANITIZER_OPTIONS_OVERRIDE=""
DETECT_LEAKS=1
INSTALL_SEEDS=1
RELOAD=1
USE_COUNTERS=1
USE_VALUE_PROFILE=1
PRINT_FINAL_STATS=1
LIBFUZZER_ARGS=()
SHARD_INDEX=""
SHARD_COUNT=""
RUNS_DIR="$SCRIPT_DIR/runs"
RUNS_DIR_EXPLICIT=0
SANITIZER_MODE="${CFL_SANITIZER:-address}"
FOREGROUND=0
TARGETS=()

usage() {
  sed -n '2,/^$/p' "$0" | sed 's/^# \?//'
  echo ""
  echo "Available fuzzers:"
  cfl_list_fuzzers | sed 's/^/  /'
}

require_value() {
  if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
    echo "ERROR: $1 requires a value" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --time|-t) require_value "$1" "${2:-}"; FUZZ_SECONDS="$2"; shift 2 ;;
    --workers|-w) require_value "$1" "${2:-}"; WORKERS="$2"; shift 2 ;;
    --jobs|-j) require_value "$1" "${2:-}"; JOBS="$2"; shift 2 ;;
    --rss|-m) require_value "$1" "${2:-}"; RSS_LIMIT="$2"; shift 2 ;;
    --timeout) require_value "$1" "${2:-}"; TIMEOUT_OVERRIDE="$2"; shift 2 ;;
    --max-len) require_value "$1" "${2:-}"; MAX_LEN="$2"; shift 2 ;;
    --dictionary|--dict) require_value "$1" "${2:-}"; DICT_OVERRIDE="$2"; shift 2 ;;
    --corpus-dir) require_value "$1" "${2:-}"; CORPUS_DIR_OVERRIDE="$2"; shift 2 ;;
    --artifact-prefix) require_value "$1" "${2:-}"; ARTIFACT_PREFIX_OVERRIDE="$2"; shift 2 ;;
    --profraw-dir) require_value "$1" "${2:-}"; PROFRAW_DIR_OVERRIDE="$2"; shift 2 ;;
    --profile-file) require_value "$1" "${2:-}"; PROFILE_FILE_OVERRIDE="$2"; shift 2 ;;
    --tmp-dir) require_value "$1" "${2:-}"; TMP_DIR_OVERRIDE="$2"; shift 2 ;;
    --runs-dir) require_value "$1" "${2:-}"; RUNS_DIR="$2"; RUNS_DIR_EXPLICIT=1; shift 2 ;;
    --sanitizer) require_value "$1" "${2:-}"; SANITIZER_MODE="$2"; shift 2 ;;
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
    --foreground) FOREGROUND=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) echo "ERROR: Unknown option: $1" >&2; usage >&2; exit 1 ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

for numeric_value in "$FUZZ_SECONDS" "$WORKERS" "${JOBS:-1}" \
    "${RSS_LIMIT:-1}" "${TIMEOUT_OVERRIDE:-1}" "${MAX_LEN:-0}"; do
  if [[ ! "$numeric_value" =~ ^[0-9]+$ ]]; then
    echo "ERROR: numeric options require non-negative integers" >&2
    exit 2
  fi
done
if [[ "$WORKERS" -lt 1 || ( -n "$JOBS" && "$JOBS" -lt 1 ) ]]; then
  echo "ERROR: --workers and --jobs must be positive integers" >&2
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

case "$SANITIZER_MODE" in
  address|asan) SANITIZER_MODE=address ;;
  memory|msan) SANITIZER_MODE=memory ;;
  thread|tsan) SANITIZER_MODE=thread ;;
esac

case "$SANITIZER_MODE" in
  address) BIN_DIR="$SCRIPT_DIR/bin" ;;
  memory)
    BIN_DIR="$SCRIPT_DIR/bin-msan"
    if [[ "$RUNS_DIR_EXPLICIT" -eq 0 ]]; then
      RUNS_DIR="$SCRIPT_DIR/runs-msan"
    fi
    ;;
  thread)
    BIN_DIR="$SCRIPT_DIR/bin-tsan"
    if [[ "$FUZZ_SECONDS" == "0" ]]; then
      FUZZ_SECONDS=600
    fi
    if [[ "$RUNS_DIR_EXPLICIT" -eq 0 ]]; then
      RUNS_DIR="$SCRIPT_DIR/runs-tsan"
    fi
    ;;
  *) echo "ERROR: --sanitizer must be address, memory, or thread" >&2; exit 1 ;;
esac

if [[ $# -gt 0 ]]; then
  TARGETS+=("$@")
fi

JOBS="${JOBS:-$WORKERS}"

if [[ ${#TARGETS[@]} -eq 0 ]]; then
  FUZZER_LIST="$(cfl_resolve_fuzzers continuous)" || exit 1
else
  FUZZER_LIST="$(cfl_resolve_fuzzers "${TARGETS[@]}")" || exit 1
fi
mapfile -t FUZZERS <<< "$FUZZER_LIST"
if [[ -n "$SHARD_INDEX" ]]; then
  mapfile -t FUZZERS < <(cfl_shard_fuzzers "$SHARD_INDEX" "$SHARD_COUNT" "${FUZZERS[@]}")
fi
if [[ ${#FUZZERS[@]} -eq 0 ]]; then
  echo "ERROR: shard $SHARD_INDEX/$SHARD_COUNT contains no selected fuzzers" >&2
  exit 1
fi
if [[ -n "$SHARD_INDEX" ]]; then
  echo "[*] Fleet shard: $SHARD_INDEX/$SHARD_COUNT (${#FUZZERS[@]} fuzzer(s))"
fi
if [[ "$FOREGROUND" -eq 1 && ${#FUZZERS[@]} -ne 1 ]]; then
  echo "ERROR: --foreground requires exactly one fuzzer" >&2
  exit 1
fi
if [[ ${#FUZZERS[@]} -ne 1 ]] &&
   [[ -n "$CORPUS_DIR_OVERRIDE" || -n "$ARTIFACT_PREFIX_OVERRIDE" ||
      -n "$PROFILE_FILE_OVERRIDE" || -n "$TMP_DIR_OVERRIDE" ]]; then
  echo "ERROR: exact corpus, artifact, profile, and temporary paths require exactly one fuzzer" >&2
  exit 2
fi
if [[ "$SANITIZER_MODE" != "address" &&
      ( -n "$PROFRAW_DIR_OVERRIDE" || -n "$PROFILE_FILE_OVERRIDE" ) ]]; then
  echo "ERROR: coverage profile overrides require --sanitizer address" >&2
  exit 2
fi
if [[ "$SANITIZER_MODE" == "thread" &&
      ( -n "$DICT_OVERRIDE" || ${#LIBFUZZER_ARGS[@]} -gt 0 ) ]]; then
  echo "ERROR: dictionaries and LibFuzzer arguments do not apply to deterministic TSan replay" >&2
  exit 2
fi
if [[ -n "$DICT_OVERRIDE" ]]; then
  if [[ ! -f "$DICT_OVERRIDE" ]]; then
    echo "ERROR: dictionary not found: $DICT_OVERRIDE" >&2
    exit 2
  fi
  DICT_OVERRIDE="$(realpath -e "$DICT_OVERRIDE")"
fi

mkdir -p "$RUNS_DIR"

start_fuzzer() {
  local fuzzer="$1"
  local bin="$BIN_DIR/$fuzzer"
  local corpus
  local dict
  local dict_args=()
  local run_dir="$RUNS_DIR/$fuzzer"
  local artifact_dir="$run_dir/artifacts"
  local profraw_dir="$run_dir/profraw"
  local artifact_prefix
  local artifact_output_dir
  local profile_file
  local tmp_dir
  local mutator_state
  local log="$run_dir/current.log"
  local pid_file="$run_dir/fuzzer.pid"
  local timeout_value
  local rss_limit
  local max_len
  local corpus_files
  local corpus_bytes
  local corpus_largest
  local asan_options
  local wall_limit
  local cmd=()
  local pid

  if [[ ! -x "$bin" ]]; then
    echo "[FAIL] $fuzzer binary not found: $bin"
    if [[ "$SANITIZER_MODE" == "address" ]]; then
      if [[ -x "$SCRIPT_DIR/bin-msan/$fuzzer" ]]; then
        echo "       An MSan build exists; rerun with --sanitizer memory"
        return 1
      fi
      if [[ -x "$SCRIPT_DIR/bin-tsan/$fuzzer" ]]; then
        echo "       A TSan build exists; rerun with --sanitizer thread"
        return 1
      fi
    fi
    echo "       Run ./cfl/build.sh first"
    return 1
  fi

  artifact_prefix="$artifact_dir/"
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
  profraw_dir="${PROFRAW_DIR_OVERRIDE:-$profraw_dir}"
  profraw_dir="$(realpath -m "$profraw_dir")"
  profile_file="$profraw_dir/${fuzzer}_%m_%p.profraw"
  if [[ -n "$PROFILE_FILE_OVERRIDE" ]]; then
    if [[ "$PROFILE_FILE_OVERRIDE" == "/dev/null" ]]; then
      profile_file=/dev/null
    else
      profile_file="$(realpath -m "$PROFILE_FILE_OVERRIDE")"
    fi
  fi
  if [[ "$SANITIZER_MODE" == "address" &&
        ( "$WORKERS" -gt 1 || "$JOBS" -gt 1 ) &&
        "$profile_file" != "/dev/null" && "$profile_file" != *%p* ]]; then
    echo "[FAIL] $fuzzer multi-process coverage needs %p in --profile-file" >&2
    return 1
  fi
  tmp_dir="${TMP_DIR_OVERRIDE:-$run_dir}"
  tmp_dir="$(realpath -m "$tmp_dir")"

  mkdir -p "$run_dir" "$artifact_dir" "$artifact_output_dir" "$tmp_dir"
  if [[ "$SANITIZER_MODE" == "address" && "$profile_file" != "/dev/null" ]]; then
    mkdir -p "$(dirname "$profile_file")"
  fi

  if cfl_pid_is_running "$pid_file" "$fuzzer"; then
    pid=$(cat "$pid_file")
    echo "[SKIP] $fuzzer already running (pid $pid)"
    return 0
  fi

  corpus="${CORPUS_DIR_OVERRIDE:-$(cfl_corpus_dir "$SCRIPT_DIR" "$fuzzer")}"
  corpus="$(realpath -m "$corpus")"
  mkdir -p "$corpus"
  if [[ "$INSTALL_SEEDS" -eq 1 ]]; then
    cfl_install_curated_seeds "$SCRIPT_DIR" "$fuzzer" "$corpus"
  fi
  read -r corpus_files corpus_bytes corpus_largest < <(cfl_corpus_stats "$corpus")

  if [[ "$SANITIZER_MODE" != "thread" ]]; then
    if [[ -n "$DICT_OVERRIDE" ]]; then
      dict="$DICT_OVERRIDE"
      dict_args=("-dict=$dict")
    elif dict=$(cfl_resolve_dict "$SCRIPT_DIR" "$fuzzer"); then
      dict_args=("-dict=$dict")
    fi
  fi

  timeout_value="${TIMEOUT_OVERRIDE:-$(cfl_option_timeout "$SCRIPT_DIR" "$fuzzer")}"
  rss_limit="${RSS_LIMIT:-$(cfl_option_rss_limit "$SCRIPT_DIR" "$fuzzer")}"
  max_len="$(cfl_effective_max_len \
    "${MAX_LEN:-$(cfl_option_max_len "$SCRIPT_DIR" "$fuzzer")}" "$corpus")"
  asan_options="${SANITIZER_OPTIONS_OVERRIDE:-$(cfl_asan_options "$fuzzer" "$DETECT_LEAKS")}"
  mutator_state="$(cfl_profile_mutator_state "$fuzzer" "$SANITIZER_MODE" "$bin")"
  if [[ "$mutator_state" == "missing" ]]; then
    echo "[FAIL] $fuzzer is missing LLVMFuzzerCustomMutator: $bin" >&2
    echo "       Rebuild with: ./cfl/build.sh --sanitizer $SANITIZER_MODE --keep-iccdev" >&2
    return 1
  fi

  if [[ "$SANITIZER_MODE" == "thread" ]]; then
    wall_limit=$((FUZZ_SECONDS + timeout_value))
    cmd=(timeout --kill-after=10s "${wall_limit}s" "$bin" "$FUZZ_SECONDS" "$corpus")
  else
    cmd=(
      "$bin"
      "-print_final_stats=$PRINT_FINAL_STATS"
      "-detect_leaks=$DETECT_LEAKS"
      "-timeout=$timeout_value"
      "-rss_limit_mb=$rss_limit"
      "-reload=$RELOAD"
      "-use_counters=$USE_COUNTERS"
      "-use_value_profile=$USE_VALUE_PROFILE"
      "-max_len=$max_len"
      -create_missing_dirs=1
      "-artifact_prefix=$artifact_prefix"
    )
    if [[ "$JOBS" -ne 1 || "$WORKERS" -ne 1 ]]; then
      cmd+=("-jobs=$JOBS" "-workers=$WORKERS")
    fi
    if [[ "$FUZZ_SECONDS" != "0" ]]; then
      cmd+=("-max_total_time=$FUZZ_SECONDS")
    fi
    cmd+=("${LIBFUZZER_ARGS[@]}" "${dict_args[@]}" "$corpus")
  fi

  printf '%q ' "${cmd[@]}" > "$run_dir/cmd.txt"
  printf '\n' >> "$run_dir/cmd.txt"
  printf '    Work directory: %s\n' "$run_dir"
  printf '    Command:'
  printf ' %q' "${cmd[@]}"
  printf '\n'
  printf '%s\n' "$artifact_prefix" > "$run_dir/artifact-prefix.txt"
  printf '%s\n' "$profile_file" > "$run_dir/profile-file.txt"
  printf '%s\n' "$tmp_dir" > "$run_dir/tmp-dir.txt"
  printf '%s\n' "$corpus" > "$run_dir/corpus-dir.txt"
  printf 'files=%s bytes=%s largest=%s\n' \
    "$corpus_files" "$corpus_bytes" "$corpus_largest" > "$run_dir/corpus-stats.txt"
  printf '%s\n' "${dict:-}" > "$run_dir/dictionary.txt"
  printf '%s\n' "$mutator_state" > "$run_dir/mutator.txt"
  date +%s > "$run_dir/start.time"
  rm -f "$run_dir/stop.time"

  if [[ "$FOREGROUND" -eq 1 ]]; then
    echo "[*] Starting $fuzzer in foreground"
    echo "[*] Corpus: $corpus"
    echo "[*] Seed scan: files=$corpus_files bytes=$corpus_bytes largest=$corpus_largest"
    echo "[*] Parallel: jobs=$JOBS workers=$WORKERS"
    echo "[*] Phase: LibFuzzer executes the seed corpus before mutation"
    echo "[*] Options: timeout=$timeout_value rss_limit_mb=$rss_limit max_len=$max_len"
    echo "[*] Dictionary: ${dict:-none}"
    echo "[*] Mutator: $mutator_state"
    echo "[*] Log: stdout/stderr"
    export FUZZ_TMPDIR="$tmp_dir"
    if [[ "$SANITIZER_MODE" == "thread" ]]; then
      unset ASAN_OPTIONS UBSAN_OPTIONS MSAN_OPTIONS LLVM_PROFILE_FILE
      export TSAN_OPTIONS="${SANITIZER_OPTIONS_OVERRIDE:-halt_on_error=1:history_size=7}"
    elif [[ "$SANITIZER_MODE" == "memory" ]]; then
      unset ASAN_OPTIONS UBSAN_OPTIONS TSAN_OPTIONS LLVM_PROFILE_FILE
      export MSAN_OPTIONS="${SANITIZER_OPTIONS_OVERRIDE:-halt_on_error=1:abort_on_error=1:symbolize=1:exit_code=86}"
    else
      unset MSAN_OPTIONS TSAN_OPTIONS
      export LLVM_PROFILE_FILE="$profile_file"
      export ASAN_OPTIONS="$asan_options"
      export UBSAN_OPTIONS="halt_on_error=0,print_stacktrace=1"
    fi
    cd "$run_dir"
    exec "${cmd[@]}"
  fi

  echo "[*] Starting $fuzzer"
  echo "    Corpus: $corpus"
  echo "    Seeds:  files=$corpus_files bytes=$corpus_bytes largest=$corpus_largest"
  echo "    Parallel: jobs=$JOBS workers=$WORKERS"
  echo "    Phase:  seed execution precedes mutation"
  echo "    Options: timeout=$timeout_value rss_limit_mb=$rss_limit max_len=$max_len"
  echo "    Dict:    ${dict:-none}"
  echo "    Mutator: $mutator_state"
  echo "    Log:    $log"
  echo "    Runs:   $run_dir"

  if [[ "$SANITIZER_MODE" == "thread" ]]; then
    (cd "$run_dir" && exec setsid env -u ASAN_OPTIONS -u UBSAN_OPTIONS -u MSAN_OPTIONS \
        FUZZ_TMPDIR="$tmp_dir" \
        TSAN_OPTIONS="${SANITIZER_OPTIONS_OVERRIDE:-halt_on_error=1:history_size=7}" \
        "${cmd[@]}") > "$log" 2>&1 &
  elif [[ "$SANITIZER_MODE" == "memory" ]]; then
    (cd "$run_dir" && exec setsid env -u ASAN_OPTIONS -u UBSAN_OPTIONS -u TSAN_OPTIONS \
        -u LLVM_PROFILE_FILE \
        FUZZ_TMPDIR="$tmp_dir" \
        MSAN_OPTIONS="${SANITIZER_OPTIONS_OVERRIDE:-halt_on_error=1:abort_on_error=1:symbolize=1:exit_code=86}" \
        "${cmd[@]}") > "$log" 2>&1 &
  else
    (cd "$run_dir" && exec setsid env -u MSAN_OPTIONS -u TSAN_OPTIONS \
        FUZZ_TMPDIR="$tmp_dir" \
        LLVM_PROFILE_FILE="$profile_file" \
        ASAN_OPTIONS="$asan_options" \
        UBSAN_OPTIONS="halt_on_error=0,print_stacktrace=1" \
        "${cmd[@]}") > "$log" 2>&1 &
  fi
  pid=$!
  echo "$pid" > "$pid_file"
  echo "    PID:    $pid"
}

ERRORS=0
for fuzzer in "${FUZZERS[@]}"; do
  start_fuzzer "$fuzzer" || ERRORS=$((ERRORS + 1))
done

if [[ "$ERRORS" -gt 0 ]]; then
  echo "[FAIL] $ERRORS fuzzer(s) failed to start"
  exit 1
fi

echo "[OK] Requested CFL fuzzers started"
