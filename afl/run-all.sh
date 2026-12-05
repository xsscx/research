#!/bin/bash
# afl/run-all.sh - Run AFL++ targets from a fresh state, then report
#
# Usage: ./afl/run-all.sh [target|continuous|qa|all] [--seconds N] [--report-root DIR]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AFL_BASE="${AFL_BASE:-$REPO_ROOT/afl}"
SECONDS_PER_TARGET="${AFL_RUN_ALL_SECONDS:-300}"
REPORT_ROOT="${AFL_RUN_ALL_REPORT_ROOT:-$AFL_BASE/reports/generated/afl-report-$(date -u +%Y%m%dT%H%M%SZ)}"
JOBS="${AFL_RUN_ALL_JOBS:-2}"
REPORT_TARGET_TIMEOUT="${AFL_RUN_ALL_REPORT_TARGET_TIMEOUT:-${AFL_REPORT_TARGET_TIMEOUT:-3600}}"
PARALLEL="${AFL_RUN_ALL_PARALLEL:-1}"
PARALLEL_EXPLICIT=0
MODE="${AFL_RUN_ALL_MODE:-default}"
STRATEGY="${AFL_RUN_ALL_STRATEGY:-}"
SCHEDULE="${AFL_RUN_ALL_SCHEDULE:-}"
MOPT="${AFL_RUN_ALL_MOPT:-0}"
FRESH_MODE="${AFL_RUN_ALL_FRESH:-1}"
RESEED="${AFL_RUN_ALL_RESEED:-0}"
CMPLOG_AUTO="${AFL_RUN_ALL_CMPLOG_AUTO:-0}"
TESTCACHE_SIZE="${AFL_RUN_ALL_TESTCACHE_SIZE:-256}"
MUTATOR="${AFL_RUN_ALL_MUTATOR:-}"
MUTATOR_ONLY="${AFL_RUN_ALL_MUTATOR_ONLY:-0}"
RUN_ALL_SEED_LIMIT="${AFL_RUN_ALL_SEED_LIMIT:-}"
RUN_ALL_SEED_MAX_BYTES="${AFL_RUN_ALL_SEED_MAX_BYTES:-}"
RUN_REPORT=1
RUN_COVERAGE=1
TARGET_FILTER=""
TARGET_SET="continuous"
FILTER_NOT_STARTED=0
LOW_COVERAGE=""
DRY_RUN=0
SHARD_INDEX=""
SHARD_COUNT=""

source "$REPO_ROOT/afl/targets.sh"

usage() {
    sed -n '2,5p' "$0" | sed 's/^# \?//'
    echo ""
    echo "Options:"
    echo "  continuous       run transform/profile/image targets; default"
    echo "  qa               run the bounded JSON configuration targets"
    echo "  all              run continuous and QA targets"
    echo "  --seconds N       AFL_RUN_TIME per target; default ${SECONDS_PER_TARGET}"
    echo "  --report-root DIR write logs and generated report under DIR"
    echo "  --jobs N          report coverage replay/build jobs; default ${JOBS}"
    echo "  --report-target-timeout N  per-target report coverage timeout in seconds; 0 disables; default ${REPORT_TARGET_TIMEOUT}"
    echo "  --parallel N      AFL instances per target; default ${PARALLEL}"
    echo "  --mode NAME       start.sh campaign preset"
    echo "  --strategy NAME   set AFL mutation strategy: explore, exploit, or switch seconds"
    echo "  --schedule NAME   set AFL_POWER_SCHEDULE, for example rare or explore"
    echo "  --mopt            enable MOpt adaptive mutation"
    echo "  --mopt-secs N     deprecated alias for --mopt"
    echo "  --fresh           archive input/output before each target; default"
    echo "  --resume          resume existing queues instead of archiving outputs"
    echo "  --reseed          add configured target seeds before starting each target"
    echo "  --cmplog-auto     use matching afl/bin-cmplog binary when available"
    echo "  --testcache-size N  set AFL_TESTCACHE_SIZE in MB; default ${TESTCACHE_SIZE}"
    echo "  --mutator NAME|FILE use icc on compatible raw-profile targets or an explicit library"
    echo "  --mutator-only     disable AFL++ native mutation stages on selected targets"
    echo "  --seed-limit N    override per-directory seed sample size"
    echo "  --seed-max-bytes N  override target maximum seed size"
    echo "  --coverage-boost  plateau preset: --fresh --reseed --mode cmplog --mopt"
    echo "  --shard I/N       run only stable shard I of N (1-based)"
    echo "  --not-started     run only targets without existing fuzzer_stats"
    echo "  --low-coverage N  run only targets with best bitmap coverage below N percent"
    echo "  --no-report       run fuzzers only"
    echo "  --no-coverage     report stats/maps/triage only"
    echo "  --dry-run         print targets and commands without running"
    echo "  --help, -h        show help"
    echo ""
    afl_print_targets
}

target_known() {
    local needle="$1"
    local target
    for target in "${AFL_TARGETS[@]}"; do
        if [[ "$target" == "$needle" ]]; then
            return 0
        fi
    done
    return 1
}

stat_value() {
    local stats="$1"
    local key="$2"
    awk -F: -v key="$key" '{
        k=$1
        gsub(/[ \t]+$/, "", k)
        if (k == key) {
            gsub(/^[ \t]+/, "", $2)
            print $2
            exit
        }
    }' "$stats" 2>/dev/null || true
}

target_has_stats() {
    local output_dir="$1"
    find "$output_dir" -mindepth 2 -maxdepth 2 -name fuzzer_stats -type f -print -quit 2>/dev/null | grep -q .
}

target_best_bitmap() {
    local output_dir="$1"
    local stats value best="0"

    while IFS= read -r -d '' stats; do
        value="$(stat_value "$stats" bitmap_cvg)"
        value="${value%\%}"
        if [[ "$value" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
            best="$(awk -v a="$best" -v b="$value" 'BEGIN { print (b > a) ? b : a }')"
        fi
    done < <(find "$output_dir" -mindepth 2 -maxdepth 2 -name fuzzer_stats -type f -print0 2>/dev/null || true)

    printf '%s' "$best"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        continuous) TARGET_FILTER=""; TARGET_SET="continuous"; shift ;;
        qa) TARGET_FILTER=""; TARGET_SET="qa"; shift ;;
        all) TARGET_FILTER=""; TARGET_SET="all"; shift ;;
        --seconds)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ || "$2" -lt 1 ]]; then
                echo "ERROR: --seconds requires a positive integer" >&2
                exit 1
            fi
            SECONDS_PER_TARGET="$2"
            shift 2
            ;;
        --report-root) REPORT_ROOT="${2:-}"; shift 2 ;;
        --jobs)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ || "$2" -lt 1 ]]; then
                echo "ERROR: --jobs requires a positive integer" >&2
                exit 1
            fi
            JOBS="$2"
            shift 2
            ;;
        --report-target-timeout)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ ]]; then
                echo "ERROR: --report-target-timeout requires a non-negative integer" >&2
                exit 1
            fi
            REPORT_TARGET_TIMEOUT="$2"
            shift 2
            ;;
        --parallel)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ || "$2" -lt 1 ]]; then
                echo "ERROR: --parallel requires a positive integer" >&2
                exit 1
            fi
            PARALLEL="$2"
            PARALLEL_EXPLICIT=1
            shift 2
            ;;
        --mode) MODE="${2:-}"; shift 2 ;;
        --strategy) STRATEGY="${2:-}"; shift 2 ;;
        --schedule) SCHEDULE="${2:-}"; shift 2 ;;
        --mopt) MOPT=1; shift ;;
        --mopt-secs)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ ]]; then
                echo "ERROR: --mopt-secs requires a non-negative integer" >&2
                exit 1
            fi
            MOPT=1
            shift 2
            ;;
        --fresh) FRESH_MODE=1; shift ;;
        --resume) FRESH_MODE=0; shift ;;
        --reseed) RESEED=1; shift ;;
        --cmplog-auto) CMPLOG_AUTO=1; shift ;;
        --testcache-size)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ ]]; then
                echo "ERROR: --testcache-size requires a non-negative integer" >&2
                exit 1
            fi
            TESTCACHE_SIZE="$2"
            shift 2
            ;;
        --mutator)
            if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
                echo "ERROR: --mutator requires icc or a library path" >&2
                exit 1
            fi
            MUTATOR="$2"
            shift 2
            ;;
        --mutator-only) MUTATOR_ONLY=1; shift ;;
        --seed-limit)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ ]]; then
                echo "ERROR: --seed-limit requires a non-negative integer" >&2
                exit 1
            fi
            RUN_ALL_SEED_LIMIT="$2"
            shift 2
            ;;
        --seed-max-bytes)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ ]]; then
                echo "ERROR: --seed-max-bytes requires a non-negative integer" >&2
                exit 1
            fi
            RUN_ALL_SEED_MAX_BYTES="$2"
            shift 2
            ;;
        --coverage-boost)
            FRESH_MODE=1
            RESEED=1
            CMPLOG_AUTO=1
            [[ "$MODE" == "default" ]] && MODE="cmplog"
            MOPT=1
            shift
            ;;
        --shard)
            if [[ $# -lt 2 || ! "$2" =~ ^([0-9]+)/([0-9]+)$ ]]; then
                echo "ERROR: --shard requires I/N, for example 1/7" >&2
                exit 1
            fi
            SHARD_INDEX="${BASH_REMATCH[1]}"
            SHARD_COUNT="${BASH_REMATCH[2]}"
            shift 2
            ;;
        --not-started) FILTER_NOT_STARTED=1; shift ;;
        --low-coverage)
            if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
                echo "ERROR: --low-coverage requires a numeric percent threshold" >&2
                exit 1
            fi
            LOW_COVERAGE="$2"
            shift 2
            ;;
        --no-report) RUN_REPORT=0; shift ;;
        --no-coverage) RUN_COVERAGE=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --help|-h) usage; exit 0 ;;
        -*) echo "ERROR: Unknown option: $1" >&2; usage >&2; exit 1 ;;
        *) TARGET_FILTER="$1"; TARGET_SET="target"; shift ;;
    esac
done

case "$MODE" in
    default|explore|exploit|rare|fast|cmplog|diverse|mopt)
        ;;
    *)
        echo "ERROR: unknown campaign mode: $MODE" >&2
        exit 1
        ;;
esac
if [[ -n "$STRATEGY" &&
      "$STRATEGY" != "explore" &&
      "$STRATEGY" != "exploit" &&
      ! "$STRATEGY" =~ ^[0-9]+$ ]]; then
    echo "ERROR: strategy must be explore, exploit, or switch seconds: $STRATEGY" >&2
    exit 1
fi
case "$SCHEDULE" in
    ""|explore|fast|exploit|seek|rare|mmopt|coe|lin|quad)
        ;;
    *)
        echo "ERROR: unsupported AFL++ power schedule: $SCHEDULE" >&2
        exit 1
        ;;
esac
if [[ "$MODE" == "diverse" && ( -n "$STRATEGY" || -n "$SCHEDULE" ) ]]; then
    echo "ERROR: diverse mode cannot be combined with --strategy or --schedule" >&2
    exit 1
fi
if [[ "$MODE" == "diverse" && "$PARALLEL_EXPLICIT" -eq 0 ]]; then
    PARALLEL=8
fi
if [[ "$MUTATOR_ONLY" != "0" && "$MUTATOR_ONLY" != "1" ]]; then
    echo "ERROR: AFL_RUN_ALL_MUTATOR_ONLY must be 0 or 1" >&2
    exit 1
fi
if [[ "$MUTATOR_ONLY" == "1" && -z "$MUTATOR" ]]; then
    echo "ERROR: --mutator-only requires --mutator" >&2
    exit 1
fi
if [[ -n "$SHARD_INDEX" &&
      ( "$SHARD_INDEX" -lt 1 || "$SHARD_COUNT" -lt 1 || "$SHARD_INDEX" -gt "$SHARD_COUNT" ) ]]; then
    echo "ERROR: --shard index must be between 1 and the shard count" >&2
    exit 1
fi

if [[ -n "$TARGET_FILTER" ]] && ! target_known "$TARGET_FILTER"; then
    echo "ERROR: Unknown target '$TARGET_FILTER'" >&2
    afl_print_targets >&2
    exit 1
fi

targets=()
if [[ -n "$TARGET_FILTER" ]]; then
    targets=("$TARGET_FILTER")
else
    for target in "${AFL_TARGETS[@]}"; do
        if [[ "$TARGET_SET" == "continuous" ]] && afl_target_is_qa_only "$target"; then
            continue
        fi
        if [[ "$TARGET_SET" == "qa" ]] && ! afl_target_is_qa_only "$target"; then
            continue
        fi
        set +eu
        afl_configure_target "$target" >/dev/null 2>&1
        set -eu
        if [[ -z "${AFL_DIR:-}" ]]; then
            continue
        fi
        if [[ "$FILTER_NOT_STARTED" -eq 1 ]] && target_has_stats "$AFL_DIR/output"; then
            continue
        fi
        if [[ -n "$LOW_COVERAGE" ]]; then
            best_bitmap="$(target_best_bitmap "$AFL_DIR/output")"
            if ! awk -v best="$best_bitmap" -v limit="$LOW_COVERAGE" 'BEGIN { exit(best < limit ? 0 : 1) }'; then
                continue
            fi
        fi
        targets+=("$target")
    done
fi

if [[ -n "$SHARD_INDEX" ]]; then
    mapfile -t targets < <(afl_shard_targets "$SHARD_INDEX" "$SHARD_COUNT" "${targets[@]}")
    if [[ ${#targets[@]} -eq 0 ]]; then
        echo "ERROR: shard $SHARD_INDEX/$SHARD_COUNT contains no selected targets" >&2
        exit 1
    fi
fi

mkdir -p "$REPORT_ROOT/logs"

echo "[*] AFL run-all"
echo "    Target set: $TARGET_SET"
echo "    Targets: ${#targets[@]}"
[[ -n "$SHARD_INDEX" ]] && echo "    Shard: $SHARD_INDEX/$SHARD_COUNT"
echo "    Seconds: $SECONDS_PER_TARGET per target"
echo "    Parallel: $PARALLEL instance(s)"
echo "    Campaign mode: $MODE"
if [[ "$FRESH_MODE" -eq 0 ]]; then
    echo "    Mode: resume existing queues"
else
    echo "    Mode: fresh archived runs"
fi
if [[ -n "$SCHEDULE" ]]; then
    echo "    Schedule: $SCHEDULE"
fi
if [[ -n "$STRATEGY" ]]; then
    echo "    Strategy: $STRATEGY"
fi
if [[ "$MOPT" -ne 0 ]]; then
    echo "    MOpt: enabled"
fi
if [[ "$RESEED" -ne 0 ]]; then
    echo "    Reseed: enabled"
fi
if [[ "$CMPLOG_AUTO" -ne 0 ]]; then
    echo "    CmpLog auto: enabled"
fi
if [[ "$TESTCACHE_SIZE" != "0" ]]; then
    echo "    Test cache: ${TESTCACHE_SIZE} MB"
fi
if [[ -n "$MUTATOR" ]]; then
    echo "    Mutator: $MUTATOR"
    if [[ "$MUTATOR" == "icc" && -z "$TARGET_FILTER" ]]; then
        echo "    Mutator scope: compatible raw ICC targets"
    fi
fi
if [[ "$FILTER_NOT_STARTED" -eq 1 ]]; then
    echo "    Filter: not-started"
fi
if [[ -n "$LOW_COVERAGE" ]]; then
    echo "    Filter: best bitmap coverage < ${LOW_COVERAGE}%"
fi
echo "    AFL base: $AFL_BASE"
echo "    Report root: $REPORT_ROOT"

for target in "${targets[@]}"; do
    log="$REPORT_ROOT/logs/$target-fuzz.log"
    cmd=(env AFL_BASE="$AFL_BASE" AFL_FRESH="$FRESH_MODE" AFL_RESEED="$RESEED" AFL_RUN_TIME="$SECONDS_PER_TARGET" AFL_NO_UI=1 AFL_TESTCACHE_SIZE="$TESTCACHE_SIZE" AFL_CAMPAIGN_MODE="$MODE")
    if [[ -n "$STRATEGY" ]]; then
        cmd+=(AFL_MUTATION_STRATEGY="$STRATEGY")
    fi
    if [[ -n "$SCHEDULE" ]]; then
        cmd+=(AFL_POWER_SCHEDULE="$SCHEDULE")
    fi
    if [[ "$MOPT" -ne 0 ]]; then
        cmd+=(AFL_MOPT=1)
    fi
    if [[ "$CMPLOG_AUTO" -ne 0 ]]; then
        cmd+=(AFL_CMPLOG_AUTO=1 AFL_CMPLOG_ONLY_NEW="${AFL_CMPLOG_ONLY_NEW:-1}")
    fi
    if [[ -n "$MUTATOR" ]]; then
        if [[ "$MUTATOR" != "icc" ]] || afl_target_accepts_icc_mutator "$target"; then
            cmd+=(AFL_MUTATOR="$MUTATOR" AFL_MUTATOR_ONLY="$MUTATOR_ONLY")
        elif [[ -n "$TARGET_FILTER" ]]; then
            echo "ERROR: the ICC mutator cannot be used with non-ICC target: $target" >&2
            exit 1
        fi
    fi
    if [[ -n "$RUN_ALL_SEED_LIMIT" ]]; then
        cmd+=(AFL_SEED_LIMIT="$RUN_ALL_SEED_LIMIT")
    fi
    if [[ -n "$RUN_ALL_SEED_MAX_BYTES" ]]; then
        cmd+=(AFL_SEED_MAX_BYTES="$RUN_ALL_SEED_MAX_BYTES")
    fi
    cmd+=("$REPO_ROOT/afl/start.sh" "$target")
    if [[ "$PARALLEL" -gt 1 ]]; then
        cmd+=("--parallel" "$PARALLEL")
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] '
        printf '%q ' "${cmd[@]}"
        printf '\n'
        continue
    fi

    echo "[*] Running $target for ${SECONDS_PER_TARGET}s"
    if "${cmd[@]}" > "$log" 2>&1; then
        echo "    log: $log"
    else
        echo "WARN: $target failed; see $log" >&2
    fi
done

if [[ "$DRY_RUN" -eq 1 || "$RUN_REPORT" -eq 0 ]]; then
    exit 0
fi

report_args=(all "--report-root" "$REPORT_ROOT" "--jobs" "$JOBS")
if [[ "$RUN_COVERAGE" -eq 0 ]]; then
    report_args+=("--no-coverage")
else
    report_args+=("--target-timeout" "$REPORT_TARGET_TIMEOUT")
fi

"$REPO_ROOT/afl/report.sh" "${report_args[@]}"
