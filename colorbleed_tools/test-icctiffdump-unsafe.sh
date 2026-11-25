#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "$0")" && pwd)"
source_icc="${COLORBLEED_TEST_ICC:-$script_dir/iccDEV/Testing/sRGB_v4_ICC_preference.icc}"
no_profile_tiff="${COLORBLEED_NO_PROFILE_TIFF:-$script_dir/../docs/Testing/test-data/rgb-4x4-8bit.tif}"
out_root="${COLORBLEED_TIFF_TEST_OUTDIR:-$(mktemp -d)}"
configs="${COLORBLEED_CONFIGS:-release debug sanitizer}"
timeout_seconds="${COLORBLEED_TIMEOUT_SECONDS:-45}"
failures=0
passes=0

require() {
    local path="$1"
    if [ ! -e "$path" ]; then
        printf '[FAIL] missing required path: %s\n' "$path" >&2
        exit 66
    fi
}

for command_name in cmp jq python3 rg sha256sum stat timeout; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        printf '[FAIL] missing required command: %s\n' "$command_name" >&2
        exit 69
    fi
done
require "$source_icc"
require "$no_profile_tiff"
source_bytes=$(stat -Lc '%s' "$source_icc")

mkdir -p "$out_root/fixtures"
python3 "$script_dir/generate-tiff-regression-fixtures.py" \
    --source-icc "$source_icc" --out-dir "$out_root/fixtures"
valid_tiff_sha=$(sha256sum "$out_root/fixtures/valid.tif" | awk '{print $1}')
valid_tiff_bytes=$(stat -Lc '%s' "$out_root/fixtures/valid.tif")
no_profile_tiff_sha=$(sha256sum "$no_profile_tiff" | awk '{print $1}')
no_profile_tiff_bytes=$(stat -Lc '%s' "$no_profile_tiff")
printf 'config\tcase\texit_code\tresult\n' >"$out_root/results.tsv"

record() {
    local config="$1"
    local case_name="$2"
    local rc="$3"
    local result="$4"
    printf '%s\t%s\t%s\t%s\n' "$config" "$case_name" "$rc" "$result" \
        >>"$out_root/results.tsv"
    if [ "$result" = PASS ]; then
        passes=$((passes + 1))
    else
        failures=$((failures + 1))
        printf '[FAIL] %s/%s rc=%s\n' "$config" "$case_name" "$rc" >&2
    fi
}

check() {
    local config="$1"
    local case_name="$2"
    local message="$3"
    shift 3
    if ! "$@" >/dev/null; then
        record "$config" "$case_name:$message" - FAIL
    fi
}

run_case() {
    local config="$1"
    local case_name="$2"
    local expected_rc="$3"
    shift 3
    local case_dir="$out_root/$config/$case_name"
    local rc=0
    mkdir -p "$case_dir"
    if env COLORBLEED_STRICT_SANITIZERS=1 timeout "$timeout_seconds" "$@" \
        >"$case_dir/stdout" 2>"$case_dir/stderr"; then
        rc=0
    else
        rc=$?
    fi
    printf '%s' "$rc" >"$case_dir/exit-code"
    if [ "$rc" -eq "$expected_rc" ]; then
        record "$config" "$case_name" "$rc" PASS
    else
        record "$config" "$case_name" "$rc" FAIL
    fi
}

for config in $configs; do
    tool="$script_dir/bin/$config/iccTiffDump_unsafe"
    require "$tool"
    config_dir="$out_root/$config"
    mkdir -p "$config_dir"

    valid_out="$config_dir/valid.icc"
    run_case "$config" valid 0 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/valid.tif" "$valid_out"
    # shellcheck disable=SC2016  # Variables are jq arguments.
    check "$config" valid evidence jq -e \
        --arg valid_tiff_sha "$valid_tiff_sha" \
        --argjson valid_tiff_bytes "$valid_tiff_bytes" \
        '.schema == "colorbleed-tiff-evidence/v1" and
        .outcome == "clean" and .tiff.directoriesRead == 1 and
        .inputIdentity.algorithm == "sha256" and
        .inputIdentity.status == "complete" and
        .inputIdentity.complete == true and
        .inputIdentity.sha256 == $valid_tiff_sha and
        .inputIdentity.bytesHashed == $valid_tiff_bytes and
        .inputIdentity.expectedBytes == $valid_tiff_bytes and
        .inputIdentity.sizeMatchesPreflight == true and
        .inputIdentity.stableThroughProcessing == true and
        .tiff.iccDirectories == 1 and .tiff.selectedDirectory == 0 and
        .tiff.bigTiff == false and .tiff.bigEndian == false and
        .icc.bytes == .icc.carrierBytes and .icc.sha256 == .icc.carrierSha256 and
        .icc.headerDeclaredProfileBytes == .icc.carrierBytes and
        .icc.declaredProfileBytes == .icc.carrierBytes and .icc.trailingBytes == 0 and
        .icc.carrierBytesMultipleOf4 == true and
        .icc.headerDeclaredProfileBytesMultipleOf4 == true and
        .icc.declaredProfileBytesMultipleOf4 == true and
        .icc.declaredProfileSha256 == .icc.carrierSha256 and
        .icc.lengthStatus == "exact" and .icc.hashesComputed == true and
        .icc.profileHeader.available == true and
        .icc.profileHeader.signature == "acsp" and
        .icc.profileHeader.signatureValid == true and
        .icc.profileHeader.profileClass == "spac" and
        .icc.profileHeader.dataColorSpace == "RGB " and
        .icc.profileHeader.pcs == "Lab " and
        .icc.profileHeader.tagTableWithinCarrier == true and
        .icc.profileHeader.tagTableWithinDeclaredProfile == true and
        .icc.tagDirectory.available == true and
        .icc.tagDirectory.parsedEntries == .icc.profileHeader.tagCount and
        .icc.tagDirectory.reportedEntries == .icc.tagDirectory.parsedEntries and
        .icc.tagDirectory.reportLimitReached == false and
        .icc.tagDirectory.duplicateSignaturesObserved == 0 and
        .icc.tagDirectory.headerCountMatchesParsed == true and
        ([.icc.tagDirectory.entries[] |
            .offsetAligned and .offsetAtOrAfterTagTable and
            .endWithinCarrier and .endWithinDeclaredProfile and .loaded and
            (.typeSignature != null)] | all) and
        .icc.tagDataLayout.analysisStatus == "complete" and
        .icc.tagDataLayout.reason == null and
        .icc.tagDataLayout.proofComplete == true and
        .icc.tagDataLayout.declaredEntries == .icc.profileHeader.tagCount and
        .icc.tagDataLayout.examinedEntries == .icc.profileHeader.tagCount and
        .icc.tagDataLayout.reportLimitReached == false and
        .icc.tagDataLayout.uniqueRangesObserved == .icc.profileHeader.tagCount and
        .icc.tagDataLayout.exactSharedReferencesObserved == 0 and
        .icc.tagDataLayout.duplicateSignatureReferencesObserved == 0 and
        .icc.tagDataLayout.partialOverlapPairsObserved == 0 and
        .icc.tagDataLayout.sequenceBreaksObserved == 0 and
        .icc.tagDataLayout.unexpectedGapBytesObserved == 0 and
        .icc.tagDataLayout.nonZeroPaddingBytesObserved == 0 and
        .icc.tagDataLayout.duplicateSignaturesAbsent == true and
        .icc.tagDataLayout.allTagDataRangesWithinDeclaredProfile == true and
        .icc.tagDataLayout.firstTagDataImmediatelyAfterTagTable == true and
        .icc.tagDataLayout.uniqueTagDataRangesContiguous == true and
        .icc.tagDataLayout.onlyExactSharedRangesOverlap == true and
        .icc.tagDataLayout.allPaddingBytesZero == true and
        .icc.tagDataLayout.lastPaddedEndMatchesDeclaredProfile == true and
        .icc.tagDataLayout.lastPaddedEndOffset == .icc.declaredProfileBytes and
        .extractionSet.requested == false and
        .extractionSet.outputDirectory == null and
        .extractionSet.artifactsObserved == 0 and
        .extractionSet.artifactsPublished == 0 and
        .icc.extracted == true and .icc.opened == true and
        .icc.tagsLoaded == true and .icc.validation == "valid" and
        .qaFlags.declaredLengthMatchesCarrier == true and
        .qaFlags.declaredLengthUsable == true and
        .telemetry.inputFileBytes > .icc.carrierBytes and
        .telemetry.iccCarrierBytesObserved == .icc.carrierBytes and
        .telemetry.iccFieldsHashed == 1 and
        .telemetry.iccHashInputBytes == (2 * .icc.carrierBytes) and
        .telemetry.selectedBytesStaged == .icc.carrierBytes and
        .telemetry.selectedBytesPublished == .icc.carrierBytes and
        .telemetry.timingMicroseconds.inputHash > 0 and
        .telemetry.timingMicroseconds.totalChild > 0 and
        .telemetry.resourceUsage.maxResidentSetKb > 0 and
        .sandbox.exitCode == 0 and .sandbox.crashed == false' \
        "$config_dir/valid/stdout"
    check "$config" valid byte-equality cmp -s "$source_icc" "$valid_out"
    check "$config" valid digest test \
        "$(jq -r .icc.sha256 "$config_dir/valid/stdout")" = \
        "$(sha256sum "$source_icc" | awk '{print $1}')"

    input_hash_limited_out="$config_dir/input-hash-limited.icc"
    run_case "$config" input-hash-limited 0 env \
        COLORBLEED_MAX_INPUT_HASH_BYTES=1 \
        "$tool" --evidence-json "$out_root/fixtures/valid.tif" \
        "$input_hash_limited_out"
    check "$config" input-hash-limited byte-equality cmp -s \
        "$source_icc" "$input_hash_limited_out"
    # shellcheck disable=SC2016  # $valid_tiff_bytes is a jq argument.
    check "$config" input-hash-limited evidence jq -e \
        --argjson valid_tiff_bytes "$valid_tiff_bytes" \
        '.inputIdentity.status == "size-limit-exceeded" and
         .inputIdentity.complete == false and
         .inputIdentity.sha256 == null and
         .inputIdentity.bytesHashed == 0 and
         .inputIdentity.byteLimit == 1 and
         .inputIdentity.expectedBytes == $valid_tiff_bytes and
         .inputIdentity.sizeMatchesPreflight == true and
         .inputIdentity.stableThroughProcessing == null and
         .icc.extracted == true and .icc.opened == true and
         .icc.tagsLoaded == true and .sandbox.exitCode == 0' \
        "$config_dir/input-hash-limited/stdout"

    for format_case in classic-big-endian bigtiff-little-endian \
        bigtiff-big-endian; do
        case "$format_case" in
            classic-big-endian)
                fixture_name=valid-big-endian.tif
                expected_big_tiff=false
                expected_big_endian=true
                ;;
            bigtiff-little-endian)
                fixture_name=valid-bigtiff-little-endian.tif
                expected_big_tiff=true
                expected_big_endian=false
                ;;
            bigtiff-big-endian)
                fixture_name=valid-bigtiff-big-endian.tif
                expected_big_tiff=true
                expected_big_endian=true
                ;;
        esac
        fixture_sha256=$(sha256sum "$out_root/fixtures/$fixture_name" | \
            awk '{print $1}')
        fixture_bytes=$(stat -Lc '%s' "$out_root/fixtures/$fixture_name")
        format_out="$config_dir/$format_case.icc"
        run_case "$config" "$format_case" 0 "$tool" --evidence-json --qa-flags \
            "$out_root/fixtures/$fixture_name" "$format_out"
        check "$config" "$format_case" byte-equality cmp -s \
            "$source_icc" "$format_out"
        # shellcheck disable=SC2016  # Variables are jq arguments.
        check "$config" "$format_case" evidence jq -e \
            --argjson expected_big_tiff "$expected_big_tiff" \
            --argjson expected_big_endian "$expected_big_endian" \
            --argjson source_bytes "$source_bytes" \
            --arg fixture_sha256 "$fixture_sha256" \
            --argjson fixture_bytes "$fixture_bytes" \
            '.inputIdentity.status == "complete" and
             .inputIdentity.sha256 == $fixture_sha256 and
             .inputIdentity.bytesHashed == $fixture_bytes and
             .inputIdentity.expectedBytes == $fixture_bytes and
             .inputIdentity.stableThroughProcessing == true and
             .tiff.bigTiff == $expected_big_tiff and
             .tiff.bigEndian == $expected_big_endian and
             .tiff.directoriesRead == 1 and .tiff.mainDirectories == 1 and
             .tiff.subIfdDirectories == 0 and .tiff.graphComplete == true and
             .tiff.directories[0].width == 1 and
             .tiff.directories[0].height == 1 and
             .tiff.directories[0].bitsPerSample == 8 and
             .tiff.directories[0].samplesPerPixel == 3 and
             .tiff.directories[0].blockCount == 1 and
             .icc.carrierBytes == $source_bytes and .icc.extracted == true and
             .icc.tagDataLayout.analysisStatus == "complete" and
             .icc.tagDataLayout.proofComplete == true and
             .icc.tagDataLayout.uniqueTagDataRangesContiguous == true and
             .icc.tagDataLayout.onlyExactSharedRangesOverlap == true and
             .icc.tagDataLayout.allPaddingBytesZero == true and
             .qaFlags.byteExactExtraction == true and
             .qaFlags.directoryGraphComplete == true and
             .sandbox.exitCode == 0' "$config_dir/$format_case/stdout"
    done

    shared_out="$config_dir/exact-shared-range.icc"
    run_case "$config" exact-shared-range 0 "$tool" --evidence-json \
        "$out_root/fixtures/exact-shared-range.tif" "$shared_out"
    check "$config" exact-shared-range byte-equality cmp -s \
        "$out_root/fixtures/exact-shared-range.icc" "$shared_out"
    check "$config" exact-shared-range evidence jq -e \
        '.icc.tagDataLayout.analysisStatus == "complete" and
         .icc.tagDataLayout.proofComplete == true and
         .icc.tagDataLayout.declaredEntries == 10 and
         .icc.tagDataLayout.examinedEntries == 10 and
         .icc.tagDataLayout.uniqueRangesObserved == 9 and
         .icc.tagDataLayout.exactSharedReferencesObserved == 1 and
         ([.icc.tagDataLayout.entries[] | select(.sharesExactRange)] | length) == 2 and
         .icc.tagDataLayout.partialOverlapPairsObserved == 0 and
         .icc.tagDataLayout.uniqueTagDataRangesContiguous == true and
         .icc.tagDataLayout.onlyExactSharedRangesOverlap == true and
         .icc.tagDataLayout.allPaddingBytesZero == true and
         .sandbox.exitCode == 0' "$config_dir/exact-shared-range/stdout"

    gap_out="$config_dir/layout-gap.icc"
    run_case "$config" layout-gap 0 "$tool" --evidence-json \
        "$out_root/fixtures/layout-gap.tif" "$gap_out"
    check "$config" layout-gap byte-equality cmp -s \
        "$out_root/fixtures/layout-gap.icc" "$gap_out"
    check "$config" layout-gap evidence jq -e \
        '.icc.tagDataLayout.analysisStatus == "complete" and
         .icc.tagDataLayout.proofComplete == true and
         .icc.tagDataLayout.sequenceBreaksObserved == 1 and
         .icc.tagDataLayout.unexpectedGapBytesObserved == 4 and
         .icc.tagDataLayout.firstTagDataImmediatelyAfterTagTable == true and
         .icc.tagDataLayout.uniqueTagDataRangesContiguous == false and
         .icc.tagDataLayout.onlyExactSharedRangesOverlap == true and
         .icc.tagDataLayout.allPaddingBytesZero == true and
         .icc.tagDataLayout.lastPaddedEndMatchesDeclaredProfile == true and
         .sandbox.exitCode == 0' "$config_dir/layout-gap/stdout"

    padding_out="$config_dir/nonzero-padding.icc"
    run_case "$config" nonzero-padding 0 "$tool" --evidence-json \
        "$out_root/fixtures/nonzero-padding.tif" "$padding_out"
    check "$config" nonzero-padding byte-equality cmp -s \
        "$out_root/fixtures/nonzero-padding.icc" "$padding_out"
    check "$config" nonzero-padding evidence jq -e \
        '.icc.tagDataLayout.analysisStatus == "complete" and
         .icc.tagDataLayout.proofComplete == true and
         .icc.tagDataLayout.paddingBytesExamined == 4 and
         .icc.tagDataLayout.nonZeroPaddingBytesObserved == 1 and
         .icc.tagDataLayout.uniqueTagDataRangesContiguous == true and
         .icc.tagDataLayout.allPaddingBytesZero == false and
         .sandbox.exitCode == 0' "$config_dir/nonzero-padding/stdout"

    overlap_out="$config_dir/partial-overlap.icc"
    run_case "$config" partial-overlap 0 "$tool" --evidence-json \
        "$out_root/fixtures/partial-overlap.tif" "$overlap_out"
    check "$config" partial-overlap byte-equality cmp -s \
        "$out_root/fixtures/partial-overlap.icc" "$overlap_out"
    check "$config" partial-overlap evidence jq -e \
        '.icc.tagDataLayout.analysisStatus == "complete" and
         .icc.tagDataLayout.proofComplete == true and
         .icc.tagDataLayout.exactSharedReferencesObserved == 0 and
         .icc.tagDataLayout.partialOverlapPairsObserved == 1 and
         ([.icc.tagDataLayout.entries[] |
             select(.partialOverlapObserved)] | length) == 2 and
         .icc.tagDataLayout.uniqueTagDataRangesContiguous == false and
         .icc.tagDataLayout.onlyExactSharedRangesOverlap == false and
         .sandbox.exitCode == 0' "$config_dir/partial-overlap/stdout"

    duplicate_out="$config_dir/duplicate-signature.icc"
    run_case "$config" duplicate-signature 0 "$tool" --evidence-json \
        "$out_root/fixtures/duplicate-signature.tif" "$duplicate_out"
    check "$config" duplicate-signature byte-equality cmp -s \
        "$out_root/fixtures/duplicate-signature.icc" "$duplicate_out"
    check "$config" duplicate-signature evidence jq -e \
        '.icc.tagDataLayout.analysisStatus == "complete" and
         .icc.tagDataLayout.duplicateSignatureReferencesObserved == 1 and
         ([.icc.tagDataLayout.entries[] |
             select(.duplicateSignature)] | length) == 2 and
         .icc.tagDataLayout.duplicateSignaturesAbsent == false and
         .icc.tagDataLayout.uniqueTagDataRangesContiguous == true and
         .icc.validation == "warning" and .sandbox.exitCode == 0' \
        "$config_dir/duplicate-signature/stdout"

    bounded_out="$config_dir/bounded-tag-layout.icc"
    run_case "$config" bounded-tag-layout 0 "$tool" --evidence-json \
        "$out_root/fixtures/bounded-tag-layout.tif" "$bounded_out"
    check "$config" bounded-tag-layout byte-equality cmp -s \
        "$out_root/fixtures/bounded-tag-layout.icc" "$bounded_out"
    check "$config" bounded-tag-layout evidence jq -e \
        '.icc.tagDataLayout.analysisStatus == "bounded" and
         .icc.tagDataLayout.reason == "report-limit" and
         .icc.tagDataLayout.proofComplete == false and
         .icc.tagDataLayout.declaredEntries == 257 and
         .icc.tagDataLayout.examinedEntries == 256 and
         .icc.tagDataLayout.entryLimit == 256 and
         .icc.tagDataLayout.reportLimitReached == true and
         (.icc.tagDataLayout.entries | length) == 256 and
         .icc.tagDataLayout.exactSharedReferencesObserved == 247 and
         .icc.tagDataLayout.duplicateSignaturesAbsent == null and
         .icc.tagDataLayout.firstTagDataImmediatelyAfterTagTable == null and
         .icc.tagDataLayout.uniqueTagDataRangesContiguous == null and
         .icc.tagDataLayout.onlyExactSharedRangesOverlap == null and
         .icc.tagDataLayout.allPaddingBytesZero == null and
         .icc.tagDataLayout.lastPaddedEndMatchesDeclaredProfile == null and
         .sandbox.exitCode == 0' "$config_dir/bounded-tag-layout/stdout"

    truncated_table_out="$config_dir/truncated-tag-table.icc"
    run_case "$config" truncated-tag-table 4 "$tool" --evidence-json \
        "$out_root/fixtures/truncated-tag-table.tif" "$truncated_table_out"
    check "$config" truncated-tag-table byte-equality cmp -s \
        "$out_root/fixtures/truncated-tag-table.icc" "$truncated_table_out"
    check "$config" truncated-tag-table evidence jq -e \
        '.icc.tagDataLayout.analysisStatus == "unavailable" and
         .icc.tagDataLayout.reason == "tag-table-outside-declared-profile" and
         .icc.tagDataLayout.proofComplete == false and
         .icc.tagDataLayout.declaredEntries == 1 and
         .icc.tagDataLayout.examinedEntries == 0 and
         (.icc.tagDataLayout.entries | length) == 0 and
         .icc.tagDataLayout.uniqueTagDataRangesContiguous == null and
         .icc.tagDataLayout.allPaddingBytesZero == null and
         .sandbox.exitCode == 4' "$config_dir/truncated-tag-table/stdout"

    run_case "$config" no-profile 0 "$tool" --evidence-json "$no_profile_tiff"
    # shellcheck disable=SC2016  # Variables are jq arguments.
    check "$config" no-profile evidence jq -e \
        --arg no_profile_tiff_sha "$no_profile_tiff_sha" \
        --argjson no_profile_tiff_bytes "$no_profile_tiff_bytes" \
        '.inputIdentity.status == "complete" and
        .inputIdentity.sha256 == $no_profile_tiff_sha and
        .inputIdentity.bytesHashed == $no_profile_tiff_bytes and
        .inputIdentity.stableThroughProcessing == true and
        .tiff.iccDirectories == 0 and .icc.extracted == false and
        .icc.sha256 == null and .icc.carrierBytes == 0 and
        .icc.carrierBytesMultipleOf4 == null and
        .icc.headerDeclaredProfileBytes == null and
        .icc.headerDeclaredProfileBytesMultipleOf4 == null and
        .icc.declaredProfileBytes == null and .icc.trailingBytes == null and
        .icc.declaredProfileBytesMultipleOf4 == null and
        .icc.lengthStatus == "not-present" and
        .icc.profileHeader.available == false and
        .icc.tagDataLayout.analysisStatus == "unavailable" and
        .icc.tagDataLayout.reason == "no-selected-icc" and
        .icc.tagDataLayout.proofComplete == false and
        .telemetry.iccCarrierBytesObserved == 0 and
        .sandbox.exitCode == 0' \
        "$config_dir/no-profile/stdout"

    run_case "$config" missing-input 66 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/does-not-exist.tif"
    check "$config" missing-input evidence jq -e \
        '.outcome == "soft-failure" and .sandbox.exitCode == 66 and
         .inputIdentity.status == "not-attempted" and
         .inputIdentity.complete == false and
         .inputIdentity.sha256 == null and
         .inputIdentity.bytesHashed == 0 and
         .inputIdentity.stableThroughProcessing == null and
         .tiff.directoriesRead == 0 and .tiff.iccFieldLimitExceeded == false and
         .icc.extracted == false and .qaFlags.geometryReported == false' \
        "$config_dir/missing-input/stdout"

    run_case "$config" non-regular-input 2 "$tool" --evidence-json \
        "$out_root/fixtures"
    check "$config" non-regular-input evidence jq -e \
        '.inputIdentity.status == "not-regular" and
         .inputIdentity.complete == false and
         .inputIdentity.sha256 == null and
         .inputIdentity.bytesHashed == 0 and
         .inputIdentity.expectedBytes == null and
         .inputIdentity.sizeMatchesPreflight == null and
         .inputIdentity.stableThroughProcessing == null and
         .tiff.directoriesRead == 0 and .sandbox.exitCode == 2' \
        "$config_dir/non-regular-input/stdout"

    no_profile_out="$config_dir/no-profile.icc"
    run_case "$config" no-profile-export 3 "$tool" --evidence-json \
        "$no_profile_tiff" "$no_profile_out"
    check "$config" no-profile-export no-output test ! -e "$no_profile_out"
    check "$config" no-profile-export evidence jq -e \
        '.outcome == "soft-failure" and .sandbox.exitCode == 3' \
        "$config_dir/no-profile-export/stdout"

    malformed_out="$config_dir/malformed.icc"
    run_case "$config" malformed 4 "$tool" --evidence-json \
        "$out_root/fixtures/malformed.tif" "$malformed_out"
    check "$config" malformed byte-equality cmp -s \
        "$out_root/fixtures/malformed.icc" "$malformed_out"
    check "$config" malformed evidence jq -e \
        '.icc.extracted == true and .icc.opened == false and
         .icc.headerDeclaredProfileBytes > .icc.carrierBytes and
         .icc.declaredProfileBytes == .icc.carrierBytes and
         .icc.trailingBytes == 0 and
         .icc.lengthStatus == "declared-length-exceeds-carrier" and
         .icc.profileHeader.available == false and
         .icc.tagDirectory.available == false and
         .sandbox.exitCode == 4' "$config_dir/malformed/stdout"

    short_out="$config_dir/short-header.icc"
    run_case "$config" short-header 4 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/short-header.tif" "$short_out"
    check "$config" short-header byte-equality cmp -s \
        "$out_root/fixtures/short-header.icc" "$short_out"
    check "$config" short-header evidence jq -e \
        '.icc.carrierBytes == 3 and .icc.headerDeclaredProfileBytes == null and
         .icc.declaredProfileBytes == 3 and .icc.trailingBytes == 0 and
         .icc.carrierBytesMultipleOf4 == false and
         .icc.headerDeclaredProfileBytesMultipleOf4 == null and
         .icc.declaredProfileBytesMultipleOf4 == false and
         .icc.lengthStatus == "short-header" and .icc.hashesComputed == true and
         .icc.profileHeader.available == false and
         .qaFlags.declaredLengthMatchesCarrier == null and
         .qaFlags.declaredLengthUsable == false and
         .qaFlags.profileHeaderSignatureValid == null and
         .qaFlags.tagTableWithinCarrier == null and
         .sandbox.exitCode == 4' "$config_dir/short-header/stdout"

    missing_count_out="$config_dir/missing-tag-count.icc"
    run_case "$config" missing-tag-count 4 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/missing-tag-count.tif" "$missing_count_out"
    check "$config" missing-tag-count byte-equality cmp -s \
        "$out_root/fixtures/missing-tag-count.icc" "$missing_count_out"
    check "$config" missing-tag-count evidence jq -e \
        '.icc.carrierBytes == 128 and .icc.headerDeclaredProfileBytes == 128 and
         .icc.declaredProfileBytes == 128 and .icc.trailingBytes == 0 and
         .icc.carrierBytesMultipleOf4 == true and
         .icc.headerDeclaredProfileBytesMultipleOf4 == true and
         .icc.declaredProfileBytesMultipleOf4 == true and
         .icc.lengthStatus == "declared-length-missing-tag-count" and
         .icc.profileHeader.available == true and
         .icc.profileHeader.signatureValid == true and
         .icc.profileHeader.tagCount == null and
         .icc.tagDirectory.available == false and
         .qaFlags.declaredLengthMatchesCarrier == true and
         .qaFlags.declaredLengthUsable == false and
         .qaFlags.tagTableWithinCarrier == null and
         .sandbox.exitCode == 4' "$config_dir/missing-tag-count/stdout"

    below_header_out="$config_dir/below-header.icc"
    run_case "$config" below-header 4 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/below-header.tif" "$below_header_out"
    check "$config" below-header byte-equality cmp -s \
        "$out_root/fixtures/below-header.icc" "$below_header_out"
    check "$config" below-header evidence jq -e \
        '.icc.carrierBytes == 132 and .icc.headerDeclaredProfileBytes == 64 and
         .icc.declaredProfileBytes == 132 and .icc.trailingBytes == 0 and
         .icc.lengthStatus == "declared-length-below-header" and
         .icc.profileHeader.available == true and
         .icc.profileHeader.signatureValid == true and
         .icc.profileHeader.tagCount == 9 and
         .icc.profileHeader.tagTableWithinCarrier == false and
         .icc.profileHeader.tagTableWithinDeclaredProfile == false and
         .qaFlags.declaredLengthMatchesCarrier == false and
         .qaFlags.declaredLengthUsable == false and
         .sandbox.exitCode == 4' "$config_dir/below-header/stdout"

    zero_out="$config_dir/zero-declared.icc"
    run_case "$config" zero-declared 4 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/zero-declared.tif" "$zero_out"
    check "$config" zero-declared byte-equality cmp -s \
        "$out_root/fixtures/zero-declared.icc" "$zero_out"
    check "$config" zero-declared evidence jq -e \
        '.icc.headerDeclaredProfileBytes == 0 and
         .icc.declaredProfileBytes == .icc.carrierBytes and
         .icc.trailingBytes == 0 and .icc.lengthStatus == "zero-declared-length" and
         .icc.profileHeader.available == true and
         .icc.profileHeader.signatureValid == true and
         .icc.profileHeader.tagTableWithinCarrier == false and
         .icc.profileHeader.tagTableWithinDeclaredProfile == false and
         .qaFlags.declaredLengthMatchesCarrier == false and
         .qaFlags.declaredLengthUsable == false and
         .sandbox.exitCode == 4' "$config_dir/zero-declared/stdout"

    trailing_out="$config_dir/trailing-carrier.icc"
    run_case "$config" trailing-carrier 0 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/trailing-carrier.tif" "$trailing_out"
    check "$config" trailing-carrier byte-equality cmp -s \
        "$out_root/fixtures/trailing-carrier.icc" "$trailing_out"
    check "$config" trailing-carrier evidence jq -e \
        '.icc.carrierBytes == (.icc.headerDeclaredProfileBytes + 7) and
         .icc.declaredProfileBytes == .icc.headerDeclaredProfileBytes and
         .icc.trailingBytes == 7 and
         .icc.carrierBytesMultipleOf4 == false and
         .icc.headerDeclaredProfileBytesMultipleOf4 == true and
         .icc.declaredProfileBytesMultipleOf4 == true and
         .icc.lengthStatus == "trailing-carrier-data" and
         .icc.declaredProfileSha256 != .icc.carrierSha256 and
         .icc.trailingSha256 != null and
         .icc.profileHeader.tagTableWithinDeclaredProfile == true and
         .icc.tagDirectory.available == true and
         ([.icc.tagDirectory.entries[] | .endWithinDeclaredProfile] | all) and
         .icc.tagDataLayout.analysisStatus == "complete" and
         .icc.tagDataLayout.proofComplete == true and
         .icc.tagDataLayout.lastPaddedEndOffset == .icc.declaredProfileBytes and
         .icc.tagDataLayout.lastPaddedEndMatchesDeclaredProfile == true and
         .qaFlags.declaredLengthMatchesCarrier == false and
         .qaFlags.declaredLengthUsable == true and
         .qaFlags.trailingCarrierDataObserved == true and
         .sandbox.exitCode == 0' "$config_dir/trailing-carrier/stdout"

    noncompliant_out="$config_dir/noncompliant.icc"
    run_case "$config" noncompliant 6 "$tool" --evidence-json \
        "$out_root/fixtures/noncompliant.tif" "$noncompliant_out"
    check "$config" noncompliant byte-equality cmp -s \
        "$out_root/fixtures/noncompliant.icc" "$noncompliant_out"
    check "$config" noncompliant evidence jq -e '.icc.extracted == true and
        (.icc.validation == "non-compliant" or .icc.validation == "critical-error") and
        .sandbox.exitCode == 6' "$config_dir/noncompliant/stdout"

    nested_out="$config_dir/nested.icc"
    run_case "$config" nested-depth-512 5 "$tool" --evidence-json \
        "$out_root/fixtures/nested-depth-512.tif" "$nested_out"
    check "$config" nested-depth-512 byte-equality cmp -s \
        "$out_root/fixtures/nested-depth-512.icc" "$nested_out"
    check "$config" nested-depth-512 evidence jq -e \
        '.icc.extracted == true and .icc.opened == true and
        .icc.tagsLoaded == false and
        .icc.tagDataLayout.analysisStatus == "complete" and
        .icc.tagDataLayout.proofComplete == true and
        .sandbox.exitCode == 5' \
        "$config_dir/nested-depth-512/stdout"

    multiple_out="$config_dir/multiple.icc"
    run_case "$config" multiple-icc 0 "$tool" --evidence-json \
        "$out_root/fixtures/multiple-icc.tif" "$multiple_out"
    check "$config" multiple-icc byte-equality cmp -s "$source_icc" "$multiple_out"
    check "$config" multiple-icc evidence jq -e \
        '.tiff.directoriesRead == 2 and .tiff.iccDirectories == 2 and
         .tiff.iccFieldLimitExceeded == false and
         .tiff.selectedDirectory == 0 and
         [.tiff.directories[].icc.lengthStatus] == ["exact", "exact"] and
         .telemetry.iccCarrierBytesObserved == (2 * .icc.carrierBytes) and
         .telemetry.iccFieldsHashed == 2 and
         .telemetry.iccHashInputBytes == (4 * .icc.carrierBytes)' \
         "$config_dir/multiple-icc/stdout"

    extract_all_duplicates="$config_dir/extract-all-duplicates-output"
    run_case "$config" extract-all-duplicates 0 "$tool" --evidence-json \
        --extract-all "$extract_all_duplicates" \
        "$out_root/fixtures/multiple-icc.tif"
    extract_all_first=$(jq -r \
        '.extractionSet.artifacts[0].filename' \
        "$config_dir/extract-all-duplicates/stdout")
    extract_all_second=$(jq -r \
        '.extractionSet.artifacts[1].filename' \
        "$config_dir/extract-all-duplicates/stdout")
    check "$config" extract-all-duplicates first-byte-equality cmp -s \
        "$source_icc" "$extract_all_duplicates/$extract_all_first"
    check "$config" extract-all-duplicates second-byte-equality cmp -s \
        "$source_icc" "$extract_all_duplicates/$extract_all_second"
    check "$config" extract-all-duplicates artifact-count test \
        "$(find "$extract_all_duplicates" -mindepth 1 -maxdepth 1 \
            -type f -printf x | wc -c)" -eq 2
    # shellcheck disable=SC2016  # $source_bytes is a jq argument.
    check "$config" extract-all-duplicates evidence jq -e \
        --argjson source_bytes "$source_bytes" \
        '.extractionSet.requested == true and
         .extractionSet.stagingComplete == true and
         .extractionSet.published == true and
         .extractionSet.aggregateLimitExceeded == false and
         .extractionSet.artifactsObserved == 2 and
         .extractionSet.artifactsStaged == 2 and
         .extractionSet.artifactsPublished == 2 and
         .extractionSet.duplicateDigests == 1 and
         .extractionSet.bytesObserved == (2 * $source_bytes) and
         .extractionSet.bytesStaged == (2 * $source_bytes) and
         .extractionSet.bytesPublished == (2 * $source_bytes) and
         .extractionSet.artifacts[0].duplicateOf == null and
         .extractionSet.artifacts[1].duplicateOf == 0 and
         .extractionSet.artifacts[0].filename !=
             .extractionSet.artifacts[1].filename and
         ([.extractionSet.artifacts[] |
             .kind == "main-ifd" and .staged and .published and
             (.filename | endswith(".icc"))] | all) and
         .icc.extracted == true and .icc.opened == true and
         .telemetry.extractionSetBytesStaged == (2 * $source_bytes) and
         .telemetry.extractionSetBytesPublished == (2 * $source_bytes) and
         .sandbox.exitCode == 0' \
        "$config_dir/extract-all-duplicates/stdout"

    extract_all_distinct="$config_dir/extract-all-distinct-output"
    run_case "$config" extract-all-distinct 0 "$tool" --evidence-json \
        --extract-all "$extract_all_distinct" \
        "$out_root/fixtures/mixed-limit.tif"
    extract_distinct_first=$(jq -r \
        '.extractionSet.artifacts[0].filename' \
        "$config_dir/extract-all-distinct/stdout")
    extract_distinct_second=$(jq -r \
        '.extractionSet.artifacts[1].filename' \
        "$config_dir/extract-all-distinct/stdout")
    check "$config" extract-all-distinct first-byte-equality cmp -s \
        "$source_icc" "$extract_all_distinct/$extract_distinct_first"
    check "$config" extract-all-distinct second-byte-equality cmp -s \
        "$out_root/fixtures/trailing-carrier.icc" \
        "$extract_all_distinct/$extract_distinct_second"
    check "$config" extract-all-distinct evidence jq -e \
        '.extractionSet.requested == true and
         .extractionSet.stagingComplete == true and
         .extractionSet.published == true and
         .extractionSet.artifactsPublished == 2 and
         .extractionSet.duplicateDigests == 0 and
         .extractionSet.artifacts[0].sha256 !=
             .extractionSet.artifacts[1].sha256 and
         ([.extractionSet.artifacts[].duplicateOf] | all(. == null)) and
         .sandbox.exitCode == 0' \
        "$config_dir/extract-all-distinct/stdout"

    extract_all_malformed="$config_dir/extract-all-malformed-output"
    run_case "$config" extract-all-malformed 4 "$tool" --evidence-json \
        --extract-all "$extract_all_malformed" \
        "$out_root/fixtures/malformed.tif"
    extract_malformed_name=$(jq -r \
        '.extractionSet.artifacts[0].filename' \
        "$config_dir/extract-all-malformed/stdout")
    check "$config" extract-all-malformed byte-equality cmp -s \
        "$out_root/fixtures/malformed.icc" \
        "$extract_all_malformed/$extract_malformed_name"
    check "$config" extract-all-malformed evidence jq -e \
        '.extractionSet.stagingComplete == true and
         .extractionSet.published == true and
         .extractionSet.artifactsPublished == 1 and
         .icc.extracted == true and .icc.opened == false and
         .sandbox.exitCode == 4' \
        "$config_dir/extract-all-malformed/stdout"

    extract_all_truncated="$config_dir/extract-all-truncated-output"
    run_case "$config" extract-all-truncated 8 "$tool" --evidence-json \
        --extract-all "$extract_all_truncated" \
        "$out_root/fixtures/truncated-chain.tif"
    check "$config" extract-all-truncated no-output test \
        ! -e "$extract_all_truncated"
    check "$config" extract-all-truncated evidence jq -e \
        '.tiff.graphComplete == false and
         .extractionSet.artifactsObserved == 1 and
         .extractionSet.artifactsStaged == 1 and
         .extractionSet.stagingComplete == false and
         .extractionSet.published == false and
         .extractionSet.artifactsPublished == 0 and
         .icc.extracted == false and .sandbox.exitCode == 8' \
        "$config_dir/extract-all-truncated/stdout"
    if find "$config_dir" -maxdepth 1 \
        -name 'extract-all-truncated-output.tmp-*' -print -quit | rg -q .; then
        record "$config" extract-all-truncated:temporary-leak - FAIL
    fi

    extract_all_existing="$config_dir/extract-all-existing-output"
    mkdir "$extract_all_existing"
    printf sentinel >"$extract_all_existing/sentinel"
    run_case "$config" extract-all-existing 7 "$tool" --evidence-json \
        --extract-all "$extract_all_existing" \
        "$out_root/fixtures/valid.tif"
    check "$config" extract-all-existing unchanged test \
        "$(cat "$extract_all_existing/sentinel")" = sentinel
    check "$config" extract-all-existing artifact-count test \
        "$(find "$extract_all_existing" -mindepth 1 -maxdepth 1 \
            -type f -printf x | wc -c)" -eq 1
    check "$config" extract-all-existing evidence jq -e \
        '.extractionSet.stagingComplete == true and
         .extractionSet.published == false and
         .extractionSet.artifactsPublished == 0 and
         .icc.extracted == false and .icc.opened == false and
         .sandbox.exitCode == 7' \
        "$config_dir/extract-all-existing/stdout"
    if find "$config_dir" -maxdepth 1 \
        -name 'extract-all-existing-output.tmp-*' -print -quit | rg -q .; then
        record "$config" extract-all-existing:temporary-leak - FAIL
    fi

    extract_all_limited="$config_dir/extract-all-limited-output"
    run_case "$config" extract-all-limited 7 env \
        COLORBLEED_MAX_EXTRACT_ALL_BYTES="$source_bytes" \
        "$tool" --evidence-json --extract-all "$extract_all_limited" \
        "$out_root/fixtures/multiple-icc.tif"
    check "$config" extract-all-limited no-output test \
        ! -e "$extract_all_limited"
    # shellcheck disable=SC2016  # $source_bytes is a jq argument.
    check "$config" extract-all-limited evidence jq -e \
        --argjson source_bytes "$source_bytes" \
        '.extractionSet.aggregateLimitExceeded == true and
         .extractionSet.byteLimit == $source_bytes and
         .extractionSet.artifactsObserved == 2 and
         .extractionSet.artifactsStaged == 1 and
         .extractionSet.artifactsPublished == 0 and
         .extractionSet.bytesObserved == (2 * $source_bytes) and
         .extractionSet.bytesStaged == $source_bytes and
         .extractionSet.bytesPublished == 0 and
         .extractionSet.published == false and
         .sandbox.exitCode == 7' \
        "$config_dir/extract-all-limited/stdout"
    if find "$config_dir" -maxdepth 1 \
        -name 'extract-all-limited-output.tmp-*' -print -quit | rg -q .; then
        record "$config" extract-all-limited:temporary-leak - FAIL
    fi

    extract_all_field_limit="$config_dir/extract-all-field-limit-output"
    run_case "$config" extract-all-field-limit 9 env \
        COLORBLEED_MAX_ICC_BYTES="$source_bytes" \
        "$tool" --evidence-json --extract-all "$extract_all_field_limit" \
        "$out_root/fixtures/mixed-limit.tif"
    check "$config" extract-all-field-limit no-output test \
        ! -e "$extract_all_field_limit"
    # shellcheck disable=SC2016  # $source_bytes is a jq argument.
    check "$config" extract-all-field-limit evidence jq -e \
        --argjson source_bytes "$source_bytes" \
        '.tiff.iccFieldLimitExceeded == true and
         .extractionSet.artifactsObserved == 2 and
         .extractionSet.artifactsStaged == 1 and
         .extractionSet.artifactsPublished == 0 and
         .extractionSet.bytesObserved > $source_bytes and
         .extractionSet.bytesStaged == $source_bytes and
         .extractionSet.bytesPublished == 0 and
         .extractionSet.artifacts[1].tooLarge == true and
         .extractionSet.artifacts[1].sha256 == null and
         .extractionSet.artifacts[1].filename == null and
         .extractionSet.published == false and
         .sandbox.exitCode == 9' \
        "$config_dir/extract-all-field-limit/stdout"
    if find "$config_dir" -maxdepth 1 \
        -name 'extract-all-field-limit-output.tmp-*' -print -quit | rg -q .; then
        record "$config" extract-all-field-limit:temporary-leak - FAIL
    fi

    extract_all_no_profile="$config_dir/extract-all-no-profile-output"
    run_case "$config" extract-all-no-profile 3 "$tool" --evidence-json \
        --extract-all "$extract_all_no_profile" "$no_profile_tiff"
    check "$config" extract-all-no-profile no-output test \
        ! -e "$extract_all_no_profile"
    check "$config" extract-all-no-profile evidence jq -e \
        '.tiff.iccDirectories == 0 and
         .extractionSet.requested == true and
         .extractionSet.artifactsObserved == 0 and
         .extractionSet.artifactsStaged == 0 and
         .extractionSet.published == false and
         .icc.extracted == false and .sandbox.exitCode == 3' \
        "$config_dir/extract-all-no-profile/stdout"

    mixed_limit_out="$config_dir/mixed-limit.icc"
    run_case "$config" mixed-later-oversize 9 env \
        COLORBLEED_MAX_ICC_BYTES="$source_bytes" \
        "$tool" --evidence-json "$out_root/fixtures/mixed-limit.tif" \
        "$mixed_limit_out"
    check "$config" mixed-later-oversize no-output test ! -e "$mixed_limit_out"
    # shellcheck disable=SC2016  # $source_bytes is a jq variable.
    check "$config" mixed-later-oversize evidence jq -e \
        --argjson source_bytes "$source_bytes" \
        '.tiff.directoriesRead == 2 and .tiff.mainDirectories == 2 and
         .tiff.iccDirectories == 2 and .tiff.mainChainComplete == true and
         .tiff.graphComplete == true and .tiff.iccFieldLimitExceeded == true and
         [.tiff.directories[].icc.tooLarge] == [false, true] and
         [.tiff.directories[].icc.hashesComputed] == [true, false] and
         .icc.tooLarge == false and .icc.extracted == false and
         .telemetry.iccFieldsHashed == 1 and
         .telemetry.selectedBytesStaged == $source_bytes and
         .telemetry.selectedBytesPublished == 0 and
         .sandbox.exitCode == 9' "$config_dir/mixed-later-oversize/stdout"
    if find "$config_dir" -maxdepth 1 -name 'mixed-limit.icc.tmp-*' \
        -print -quit | rg -q .; then
        record "$config" mixed-later-oversize:temporary-leak - FAIL
    fi

    subifd_out="$config_dir/subifd.icc"
    run_case "$config" subifd-icc 0 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/subifd-icc.tif" "$subifd_out"
    check "$config" subifd-icc byte-equality cmp -s "$source_icc" "$subifd_out"
    check "$config" subifd-icc evidence jq -e \
        '.tiff.directoriesRead == 2 and .tiff.mainDirectories == 1 and
         .tiff.subIfdDirectories == 1 and .tiff.subIfdReferences == 1 and
         .tiff.iccDirectories == 1 and .tiff.selectedDirectory == 1 and
         .tiff.selectedDirectoryKind == "sub-ifd" and .tiff.graphComplete == true and
         .tiff.directories[0].kind == "main-ifd" and
         .tiff.directories[0].width == 2 and .tiff.directories[0].height == 3 and
         .tiff.directories[0].pixelCount == 6 and
         .tiff.directories[1].kind == "sub-ifd" and
         .tiff.directories[1].parentDirectory == 0 and
         .tiff.directories[1].depth == 1 and
         .tiff.directories[1].icc.bytes > 0 and
         .tiff.directories[1].icc.carrierBytes == .icc.carrierBytes and
         .tiff.directories[1].icc.lengthStatus == "exact" and
         .qaFlags.imageMetadataOnly == true and .qaFlags.decodedPixels == 0 and
         .qaFlags.decodedBytes == 0 and .qaFlags.byteExactExtraction == true and
         .qaFlags.selectedFieldStagedComplete == true and
         .qaFlags.declaredLengthMatchesCarrier == true and
         .qaFlags.trailingCarrierDataObserved == false and
         .qaFlags.fieldHashesComputed == true and
         .qaFlags.profileHeaderSignatureValid == true and
         .qaFlags.tagDirectoryReportComplete == true and
         .qaFlags.reportedTagOffsetsAligned == true and
         .qaFlags.reportedTagsWithinCarrier == true and
         .qaFlags.reportedTagsWithinDeclaredProfile == true and
         .qaFlags.geometryReported == true and
         .qaFlags.directoryGraphComplete == true and
         .sandbox.exitCode == 0' "$config_dir/subifd-icc/stdout"

    cyclic_out="$config_dir/cyclic-subifd.icc"
    run_case "$config" cyclic-subifd 0 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/cyclic-subifd.tif" "$cyclic_out"
    check "$config" cyclic-subifd byte-equality cmp -s "$source_icc" "$cyclic_out"
    check "$config" cyclic-subifd evidence jq -e \
        '.tiff.directoriesRead == 2 and .tiff.subIfdReferences == 2 and
         .tiff.cycleReferences == 1 and .tiff.graphComplete == true and
         .qaFlags.cycleReferencesObserved == true and
         .sandbox.exitCode == 0' "$config_dir/cyclic-subifd/stdout"

    depth_out="$config_dir/subifd-depth-limit.icc"
    run_case "$config" subifd-depth-limit 8 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/subifd-depth-limit.tif" "$depth_out"
    check "$config" subifd-depth-limit no-output test ! -e "$depth_out"
    # shellcheck disable=SC2016  # $source_bytes is a jq argument.
    check "$config" subifd-depth-limit evidence jq -e \
        --argjson source_bytes "$source_bytes" \
        '.tiff.directoriesRead == 17 and .tiff.mainDirectories == 1 and
         .tiff.subIfdDirectories == 16 and .tiff.subIfdReferences == 17 and
         .tiff.selectedDirectory == 0 and .tiff.mainChainComplete == true and
         .tiff.subIfdTraversalComplete == false and
         .tiff.graphComplete == false and
         .tiff.directoryLimitReached == false and
         .tiff.depthLimitReached == true and .tiff.subIfdDepthLimit == 16 and
         .icc.carrierBytes == $source_bytes and .icc.extracted == false and
         .icc.tagDataLayout.analysisStatus == "complete" and
         .icc.tagDataLayout.proofComplete == true and
         .qaFlags.selectedFieldStagedComplete == true and
         .qaFlags.artifactPublished == false and
         .qaFlags.directoryGraphComplete == false and
         .qaFlags.depthLimitReached == true and
         .telemetry.selectedBytesStaged == $source_bytes and
         .telemetry.selectedBytesPublished == 0 and
         .sandbox.exitCode == 8' "$config_dir/subifd-depth-limit/stdout"
    if find "$config_dir" -maxdepth 1 \
        -name 'subifd-depth-limit.icc.tmp-*' -print -quit | rg -q .; then
        record "$config" subifd-depth-limit:temporary-leak - FAIL
    fi

    run_case "$config" directory-cap 8 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/directory-cap.tif" "$config_dir/directory-cap.icc"
    check "$config" directory-cap no-output test ! -e "$config_dir/directory-cap.icc"
    check "$config" directory-cap evidence jq -e \
        '.tiff.directoriesRead == 256 and .tiff.mainDirectories == 256 and
         .tiff.mainChainComplete == false and .tiff.graphComplete == false and
         .tiff.directoryLimitReached == true and .icc.extracted == false and
         .qaFlags.directoryLimitReached == true and
         .sandbox.exitCode == 8' "$config_dir/directory-cap/stdout"

    run_case "$config" truncated-subifd 8 "$tool" --evidence-json --qa-flags \
        "$out_root/fixtures/truncated-subifd.tif" "$config_dir/truncated-subifd.icc"
    check "$config" truncated-subifd no-output test \
        ! -e "$config_dir/truncated-subifd.icc"
    check "$config" truncated-subifd evidence jq -e \
        '.sandbox.exitCode == 8 and .tiff.mainChainComplete == true and
         .tiff.subIfdTraversalComplete == false and .tiff.graphComplete == false and
         .tiff.errors > 0 and .icc.extracted == false and
         .qaFlags.directoryGraphComplete == false' \
        "$config_dir/truncated-subifd/stdout"

    run_case "$config" qa-flags-requires-evidence 64 "$tool" --qa-flags \
        "$out_root/fixtures/valid.tif"

    run_case "$config" truncated-chain 8 "$tool" --evidence-json \
        "$out_root/fixtures/truncated-chain.tif" "$config_dir/truncated.icc"
    check "$config" truncated-chain no-output test ! -e "$config_dir/truncated.icc"
    truncated_chain_sha=$(sha256sum "$out_root/fixtures/truncated-chain.tif" | \
        awk '{print $1}')
    truncated_chain_bytes=$(stat -Lc '%s' \
        "$out_root/fixtures/truncated-chain.tif")
    # shellcheck disable=SC2016  # Variables are jq arguments.
    check "$config" truncated-chain evidence jq -e \
        --arg truncated_chain_sha "$truncated_chain_sha" \
        --argjson truncated_chain_bytes "$truncated_chain_bytes" \
        '.inputIdentity.status == "complete" and
         .inputIdentity.sha256 == $truncated_chain_sha and
         .inputIdentity.bytesHashed == $truncated_chain_bytes and
         .inputIdentity.stableThroughProcessing == true and
         .sandbox.exitCode == 8 and .tiff.errors > 0 and
         .icc.extracted == false' "$config_dir/truncated-chain/stdout"

    existing_out="$config_dir/existing.icc"
    printf 'sentinel' >"$existing_out"
    run_case "$config" existing-output 7 "$tool" --evidence-json \
        "$out_root/fixtures/valid.tif" "$existing_out"
    check "$config" existing-output unchanged test "$(cat "$existing_out")" = sentinel
    if find "$config_dir" -maxdepth 1 -name '*.tmp-*' -print -quit | rg -q .; then
        record "$config" existing-output:temporary-leak - FAIL
    fi

    run_case "$config" escaped-description 0 "$tool" --verbose \
        "$out_root/fixtures/escaped-description.tif"
    check "$config" escaped-description escaped-text rg -F \
        'bad\n\x1B[31mX!!' "$config_dir/escaped-description/stdout"
    if rg -q "$(printf '\033')" "$config_dir/escaped-description/stdout" \
        "$config_dir/escaped-description/stderr"; then
        record "$config" escaped-description:control-byte - FAIL
    fi

    odd_path="$out_root/fixtures/name_with_"$'\n'"newline-$config.tif"
    cp "$out_root/fixtures/valid.tif" "$odd_path"
    run_case "$config" escaped-path 0 "$tool" --verbose "$odd_path"
    check "$config" escaped-path escaped-text rg -F \
        "name_with_\\nnewline-$config.tif" "$config_dir/escaped-path/stdout"

    oversize_out="$config_dir/oversize.icc"
    run_case "$config" oversize-limit 9 env COLORBLEED_MAX_ICC_BYTES=1024 \
        "$tool" --evidence-json "$out_root/fixtures/multiple-icc.tif" "$oversize_out"
    check "$config" oversize-limit no-output test ! -e "$oversize_out"
    check "$config" oversize-limit evidence jq -e \
        '.tiff.directoriesRead == 2 and .tiff.mainDirectories == 2 and
        .tiff.iccDirectories == 2 and .tiff.mainChainComplete == true and
        .tiff.graphComplete == true and .tiff.iccFieldLimitExceeded == true and
        [.tiff.directories[].icc.tooLarge] == [true, true] and
        [.tiff.directories[].icc.hashesComputed] == [false, false] and
        [.tiff.directories[].icc.lengthStatus] == ["exact", "exact"] and
        .icc.tooLarge == true and .icc.extracted == false and
        .icc.tagDataLayout.analysisStatus == "unavailable" and
        .icc.tagDataLayout.reason == "field-limit-exceeded" and
        .icc.tagDataLayout.proofComplete == false and
        .telemetry.iccFieldsHashed == 0 and .telemetry.iccHashInputBytes == 0 and
        .telemetry.selectedBytesStaged == 0 and
        .sandbox.exitCode == 9' "$config_dir/oversize-limit/stdout"

    if rg -n 'runtime error:|ERROR: AddressSanitizer|SUMMARY: UndefinedBehaviorSanitizer|CRASH DETECTED' \
        "$config_dir" >"$config_dir/sanitizer-findings.txt"; then
        record "$config" sanitizer-findings - FAIL
    fi
done

printf 'output_root=%s\n' "$out_root"
printf 'passes=%s failures=%s\n' "$passes" "$failures"
if [ "$failures" -ne 0 ]; then
    exit 1
fi
printf '[OK] iccTiffDump_unsafe regression suite passed\n'
