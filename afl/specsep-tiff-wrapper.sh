#!/usr/bin/env bash
# AFL wrapper for iccSpecSepToTiff TIFF-input fuzzing.
#
# Assembly appends the channel number to argv[4], so the existing TIFF-input
# lane stages @@ as spec_1. The split lane passes @@ directly to --split and
# uses a fresh output directory for each AFL execution.

set -euo pipefail

split=0
if [[ $# -eq 2 && "$1" == "--split" ]]; then
    split=1
    shift
elif [[ $# -ne 1 ]]; then
    echo "Usage: $0 [--split] input.tif" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
SPECSEP_BIN="${ICC_SPECSEP_BIN:-$REPO_ROOT/afl/bin/iccSpecSepToTiff}"

if [[ ! -x "$SPECSEP_BIN" ]]; then
    echo "iccSpecSepToTiff not found: $SPECSEP_BIN" >&2
    exit 2
fi

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/afl-specsep-tiff.XXXXXX")"
cleanup() {
    rm -rf -- "$tmp_dir"
}
trap cleanup EXIT

run_specsep() {
    local status signal

    if "$SPECSEP_BIN" "$@"; then
        return 0
    else
        status=$?
    fi

    # Bash otherwise converts a child signal into a normal 128+N exit, hiding
    # the crash from AFL. iccSpecSepToTiff uses 255 for ordinary CLI errors.
    if ((status > 128 && status < 193)); then
        signal=$((status - 128))
        cleanup
        trap - EXIT
        kill -s "$signal" "$BASHPID"
    fi
    return "$status"
}

if [[ "$split" -eq 1 ]]; then
    run_specsep --split "$1" "$tmp_dir/bands"
    exit 0
fi

cp -- "$1" "$tmp_dir/spec_1"

input_size="$(wc -c < "$1")"
mode="${ICC_SPECSEP_MODE:-auto}"
if [[ "$mode" == "auto" ]]; then
    if [[ "$input_size" -gt 0 ]]; then
        mode="$(od -A n -t u1 -j "$((input_size - 1))" -N 1 "$1")"
        mode="${mode//[[:space:]]/}"
    else
        mode=0
    fi
fi
if [[ ! "$mode" =~ ^[0-9]+$ || "$mode" -gt 15 ]]; then
    echo "ICC_SPECSEP_MODE must be auto or an integer from 0 through 15" >&2
    exit 2
fi

compress="${ICC_SPECSEP_COMPRESS:-$((mode & 1))}"
separate="${ICC_SPECSEP_SEP:-$(((mode >> 1) & 1))}"
tiles="${ICC_SPECSEP_TILES:-$(((mode >> 2) & 1))}"
bigtiff="${ICC_SPECSEP_BIGTIFF:-$(((mode >> 3) & 1))}"
options=()
[[ "$tiles" == "1" ]] && options+=(--tiles 16 16)
[[ "$bigtiff" == "1" ]] && options+=(--bigtiff)

run_specsep "${options[@]}" \
    "$tmp_dir/out.tif" \
    "$compress" \
    "$separate" \
    "$tmp_dir/spec_" \
    1 1 1
