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
run_specsep "$tmp_dir/out.tif" 0 0 "$tmp_dir/spec_" 1 1 1
