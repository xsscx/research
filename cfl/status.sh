#!/usr/bin/env bash
# cfl/status.sh - Show actionable status for CFL LibFuzzer sessions.
#
# Usage: ./cfl/status.sh [fuzzer|alias|all] [--detail] [--json]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=cfl/fuzzers.sh
source "$SCRIPT_DIR/fuzzers.sh"

RUNS_DIR="$SCRIPT_DIR/runs"
RUNS_DIR_EXPLICIT=0
SANITIZER_MODE="${CFL_SANITIZER:-address}"
DETAIL=0
JSON=0
TARGETS=()
STATUS_SEPARATOR=$'\034'

usage() {
  sed -n '2,5p' "$0" | sed 's/^# \?//'
  echo ""
  echo "Options:"
  echo "  --runs-dir DIR   run state directory (default: cfl/runs[-msan|-tsan])"
  echo "  --sanitizer MODE address (default), memory, or thread"
  echo "  --detail         show paths and latest actionable log event"
  echo "  --json           emit stable machine-readable status"
  echo "  -h, --help       show help"
}

require_value() {
  if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
    echo "ERROR: $1 requires a value" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --runs-dir) require_value "$1" "${2:-}"; RUNS_DIR="$2"; RUNS_DIR_EXPLICIT=1; shift 2 ;;
    --sanitizer) require_value "$1" "${2:-}"; SANITIZER_MODE="$2"; shift 2 ;;
    --detail) DETAIL=1; shift ;;
    --json) JSON=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "ERROR: Unknown option: $1" >&2; exit 1 ;;
    *) TARGETS+=("$1"); shift ;;
  esac
done

case "$SANITIZER_MODE" in
  address|asan) SANITIZER_MODE=address; BIN_DIR="$SCRIPT_DIR/bin" ;;
  memory|msan) SANITIZER_MODE=memory; BIN_DIR="$SCRIPT_DIR/bin-msan"; [[ "$RUNS_DIR_EXPLICIT" -eq 1 ]] || RUNS_DIR="$SCRIPT_DIR/runs-msan" ;;
  thread|tsan) SANITIZER_MODE=thread; BIN_DIR="$SCRIPT_DIR/bin-tsan"; [[ "$RUNS_DIR_EXPLICIT" -eq 1 ]] || RUNS_DIR="$SCRIPT_DIR/runs-tsan" ;;
  *) echo "ERROR: --sanitizer must be address, memory, or thread" >&2; exit 1 ;;
esac

FUZZER_LIST="$(cfl_resolve_fuzzers "${TARGETS[@]:-all}")" || exit 1
mapfile -t FUZZERS <<< "$FUZZER_LIST"

json_escape() {
  local s="${1:-}"
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  printf '%s' "$s"
}

count_artifacts() {
  local dir="$1"
  local pattern="$2"
  find "$dir" -maxdepth 1 -type f -name "$pattern" 2>/dev/null | wc -l
}

read_run_value() {
  local file="$1"
  [[ -f "$file" ]] || return 1
  head -n 1 "$file" 2>/dev/null
}

latest_relevant_event() {
  local run_dir="$1"
  local artifact_dir="${2:-$run_dir}"
  local event=""
  local log
  local candidate

  while IFS= read -r -d '' log; do
    while IFS= read -r candidate; do
      if [[ "$candidate" == *"artifact_prefix="* || "$candidate" == *"Test unit written to"* ]]; then
        [[ "$candidate" == *"$run_dir/"* || "$candidate" == *"$artifact_dir/"* ]] || continue
      fi
      event="$candidate"
      break
    done < <(
      LC_ALL=C grep -Eai \
        'ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|MemorySanitizer|ThreadSanitizer|libFuzzer)|SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|MemorySanitizer|ThreadSanitizer|libFuzzer)|runtime error:|WARNING: ThreadSanitizer|DEADLYSIGNAL|Test unit written to|DEDUP_TOKEN:|ALARM:' \
        "$log" 2>/dev/null | tac || true
    )
    [[ -n "$event" ]] && break
  done < <(find "$run_dir" -maxdepth 1 \( -name 'current.log' -o -name 'fuzz-*.log' \) -type f -print0 2>/dev/null | sort -z)

  if [[ -z "$event" && -f "$run_dir/current.log" ]]; then
    event=$(tail -n 1 "$run_dir/current.log" 2>/dev/null || true)
  fi
  event=$(printf '%s' "$event" | LC_ALL=C tr -cd '\11\12\15\40-\176')
  printf '%s' "$event"
}

process_start_epoch() {
  local pid="$1"
  local etimes
  etimes=$(ps -p "$pid" -o etimes= 2>/dev/null | awk '{print $1}' || true)
  [[ "$etimes" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$(($(date +%s) - etimes))"
}

collect_status() {
  local fuzzer="$1"
  local run_dir="$RUNS_DIR/$fuzzer"
  local pid_file="$run_dir/fuzzer.pid"
  local corpus
  local corpus_count=0
  local profile_file
  local profraw_dir
  local profraw_pattern
  local profraw_count=0
  local status="STOPPED"
  local pid="-"
  local runtime="-"
  local now
  local start_time
  local stop_time=""
  local proc_start=""
  local artifact_prefix="$run_dir/artifacts/"
  local artifact_dir
  local artifact_stem
  local crash_count=0
  local leak_count=0
  local oom_count=0
  local timeout_count=0
  local slow_count=0
  local other_count=0
  local artifact_count=0
  local event=""
  local action=""
  local warn=""
  local mutator_state
  local fields=()

  if cfl_pid_is_running "$pid_file" "$fuzzer"; then
    pid=$(cat "$pid_file")
    status="RUNNING"
    proc_start=$(process_start_epoch "$pid" || true)
  elif [[ ! -d "$run_dir" ]]; then
    status="NOT_STARTED"
  elif [[ -f "$pid_file" && ! -f "$run_dir/stop.time" ]]; then
    status="STALE"
  fi

  [[ -f "$run_dir/stop.time" ]] && stop_time=$(cat "$run_dir/stop.time" 2>/dev/null || true)
  if [[ -f "$run_dir/start.time" ]]; then
    now=$(date +%s)
    start_time=$(cat "$run_dir/start.time")
    if [[ "$start_time" =~ ^[0-9]+$ ]]; then
      if [[ "$status" == "RUNNING" && "$proc_start" =~ ^[0-9]+$ ]]; then
        runtime="$((now - proc_start))s"
        if (( start_time + 60 < proc_start )); then
          warn="start.time predates live process"
        fi
      elif [[ "$stop_time" =~ ^[0-9]+$ && "$stop_time" -ge "$start_time" ]]; then
        runtime="$((stop_time - start_time))s"
      else
        runtime="$((now - start_time))s"
      fi
    fi
  fi

  corpus=$(read_run_value "$run_dir/corpus-dir.txt" || cfl_corpus_dir "$SCRIPT_DIR" "$fuzzer")
  if [[ -d "$corpus" ]]; then
    corpus_count=$(find "$corpus" -type f 2>/dev/null | wc -l)
  fi

  artifact_prefix=$(read_run_value "$run_dir/artifact-prefix.txt" || printf '%s\n' "$artifact_prefix")
  if [[ "$artifact_prefix" == */ ]]; then
    artifact_dir="${artifact_prefix%/}"
    artifact_stem=""
  else
    artifact_dir=$(dirname "$artifact_prefix")
    artifact_stem=$(basename "$artifact_prefix")
  fi
  if [[ -d "$artifact_dir" ]]; then
    artifact_count=$(count_artifacts "$artifact_dir" "${artifact_stem}*")
    crash_count=$(count_artifacts "$artifact_dir" "${artifact_stem}crash-*")
    leak_count=$(count_artifacts "$artifact_dir" "${artifact_stem}leak-*")
    oom_count=$(count_artifacts "$artifact_dir" "${artifact_stem}oom-*")
    timeout_count=$(count_artifacts "$artifact_dir" "${artifact_stem}timeout-*")
    slow_count=$(count_artifacts "$artifact_dir" "${artifact_stem}slow-unit-*")
    other_count=$((artifact_count - crash_count - leak_count - oom_count - timeout_count - slow_count))
    [[ "$other_count" -lt 0 ]] && other_count=0
  fi
  profile_file=$(read_run_value "$run_dir/profile-file.txt" || printf '%s\n' "$run_dir/profraw/${fuzzer}_%m_%p.profraw")
  if [[ "$profile_file" != "/dev/null" ]]; then
    profraw_dir=$(dirname "$profile_file")
    profraw_pattern=$(basename "$profile_file")
    profraw_pattern=${profraw_pattern//%m/*}
    profraw_pattern=${profraw_pattern//%p/*}
    if [[ -d "$profraw_dir" ]]; then
      profraw_count=$(find "$profraw_dir" -maxdepth 1 -type f -name "$profraw_pattern" 2>/dev/null | wc -l)
    fi
  fi

  mutator_state=$(cfl_profile_mutator_state "$fuzzer" "$SANITIZER_MODE" "$BIN_DIR/$fuzzer")
  if [[ "$mutator_state" == "missing" ]]; then
    [[ -n "$warn" ]] && warn+="; "
    warn+="LLVMFuzzerCustomMutator missing; rebuild $SANITIZER_MODE binaries"
  fi

  event=$(latest_relevant_event "$run_dir" "$artifact_dir")
  event=${event//$'\t'/ }
  event=${event//$'\n'/ }

  if [[ "$mutator_state" == "missing" ]]; then
    action="$SCRIPT_DIR/build.sh --sanitizer $SANITIZER_MODE --keep-iccdev"
  elif [[ "$crash_count" -gt 0 || "$leak_count" -gt 0 ]]; then
    action="$SCRIPT_DIR/status.sh $fuzzer --detail"
  elif [[ "$oom_count" -gt 0 || "$timeout_count" -gt 0 ]]; then
    printf -v action 'find %q -maxdepth 1 -type f \( -name %q -o -name %q \) -print' \
      "$artifact_dir" "${artifact_stem}oom-*" "${artifact_stem}timeout-*"
  elif [[ "$slow_count" -gt 0 ]]; then
    printf -v action 'find %q -maxdepth 1 -type f -name %q -print' \
      "$artifact_dir" "${artifact_stem}slow-unit-*"
  elif [[ "$status" == "STALE" ]]; then
    action="$SCRIPT_DIR/stop.sh $fuzzer --reap"
  elif [[ "$status" == "STOPPED" ]]; then
    action="$SCRIPT_DIR/start.sh $fuzzer"
  elif [[ "$status" == "RUNNING" ]]; then
    action="$SCRIPT_DIR/stop.sh $fuzzer"
  else
    action="$SCRIPT_DIR/start.sh $fuzzer"
  fi

  fields=(
    "$fuzzer" "$status" "$pid" "$runtime" "$corpus_count" "$artifact_count"
    "$crash_count" "$leak_count" "$oom_count" "$timeout_count" "$slow_count"
    "$other_count" "$profraw_count" "$mutator_state" "$corpus" "$artifact_prefix"
    "$profile_file" "$run_dir" "$event" "$action" "$warn"
  )
  (IFS="$STATUS_SEPARATOR"; printf '%s\n' "${fields[*]}")
}

STATUSES=()
while IFS= read -r line; do
  STATUSES+=("$line")
done < <(
  for fuzzer in "${FUZZERS[@]}"; do
    collect_status "$fuzzer"
  done
)

if [[ "$JSON" -eq 1 ]]; then
  echo '{"schema_version":1,"fuzzers":['
  first=1
  for row in "${STATUSES[@]}"; do
    IFS="$STATUS_SEPARATOR" read -r fuzzer status pid runtime corpus_count artifact_count crash_count leak_count oom_count timeout_count slow_count other_count profraw_count mutator_state corpus artifact_prefix profile_file run_dir event action warn <<< "$row"
    [[ "$first" -eq 0 ]] && echo ','
    first=0
    printf '  {"name":"%s","state":"%s","pid":"%s","runtime":"%s","corpus_count":%s,"artifacts":{"total":%s,"crash":%s,"leak":%s,"oom":%s,"timeout":%s,"slow_unit":%s,"other":%s},"profraw_count":%s,"mutator":"%s","corpus":"%s","artifact_prefix":"%s","profile_file":"%s","run_dir":"%s","latest_event":"%s","action":"%s","warning":"%s"}' \
      "$(json_escape "$fuzzer")" "$(json_escape "$status")" "$(json_escape "$pid")" "$(json_escape "$runtime")" \
      "$corpus_count" "$artifact_count" "$crash_count" "$leak_count" "$oom_count" "$timeout_count" "$slow_count" "$other_count" "$profraw_count" \
      "$(json_escape "$mutator_state")" "$(json_escape "$corpus")" "$(json_escape "$artifact_prefix")" "$(json_escape "$profile_file")" \
      "$(json_escape "$run_dir")" "$(json_escape "$event")" "$(json_escape "$action")" "$(json_escape "$warn")"
  done
  echo ''
  echo ']}'
  exit 0
fi

printf "%-32s %-11s %8s %10s %9s %31s %7s %-10s\n" "Fuzzer" "State" "PID" "Runtime" "Corpus" "Artifacts c/l/o/t/s/other" "Profraw" "Mutator"
printf "%-32s %-11s %8s %10s %9s %31s %7s %-10s\n" "------" "-----" "---" "-------" "------" "---------------------------" "-------" "-------"
for row in "${STATUSES[@]}"; do
  IFS="$STATUS_SEPARATOR" read -r fuzzer status pid runtime corpus_count artifact_count crash_count leak_count oom_count timeout_count slow_count other_count profraw_count mutator_state corpus artifact_prefix profile_file run_dir event action warn <<< "$row"
  printf "%-32s %-11s %8s %10s %9s %5s/%s/%s/%s/%s/%-5s %7s %-10s\n" \
    "$fuzzer" "$status" "$pid" "$runtime" "$corpus_count" \
    "$crash_count" "$leak_count" "$oom_count" "$timeout_count" "$slow_count" "$other_count" "$profraw_count" "$mutator_state"
done

echo ""
for row in "${STATUSES[@]}"; do
  IFS="$STATUS_SEPARATOR" read -r fuzzer status pid runtime corpus_count artifact_count crash_count leak_count oom_count timeout_count slow_count other_count profraw_count mutator_state corpus artifact_prefix profile_file run_dir event action warn <<< "$row"
  if [[ "$status" == "STALE" || "$crash_count" -gt 0 || "$leak_count" -gt 0 || "$oom_count" -gt 0 || "$timeout_count" -gt 0 || "$slow_count" -gt 0 || -n "$warn" ]]; then
    echo "[$fuzzer] $status"
    [[ -n "$warn" ]] && echo "  [WARN] $warn"
    echo "  Artifacts: crash=$crash_count leak=$leak_count oom=$oom_count timeout=$timeout_count slow-unit=$slow_count other=$other_count"
    [[ -n "$event" ]] && echo "  Event:     $event"
    echo "  Action:    $action"
    echo ""
  fi
done

if [[ "$DETAIL" -eq 1 ]]; then
  for row in "${STATUSES[@]}"; do
    IFS="$STATUS_SEPARATOR" read -r fuzzer status pid runtime corpus_count artifact_count crash_count leak_count oom_count timeout_count slow_count other_count profraw_count mutator_state corpus artifact_prefix profile_file run_dir event action warn <<< "$row"
    echo "[$fuzzer] $status"
    echo "  PID:       $pid"
    echo "  Runtime:   $runtime"
    echo "  Corpus:    $corpus_count files ($corpus)"
    echo "  Artifacts: total=$artifact_count crash=$crash_count leak=$leak_count oom=$oom_count timeout=$timeout_count slow-unit=$slow_count other=$other_count"
    echo "  Prefix:    $artifact_prefix"
    echo "  Profraw:   $profraw_count ($profile_file)"
    echo "  Mutator:   $mutator_state"
    echo "  Log:       $run_dir/current.log"
    [[ -n "$event" ]] && echo "  Event:     $event"
    [[ -n "$warn" ]] && echo "  Warning:   $warn"
    echo "  Action:    $action"
    echo ""
  done
fi
