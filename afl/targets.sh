#!/bin/bash
# Shared AFL++ target definitions for iccDEV tool binaries.

AFL_ICCAPPLY_ARGS_CONFIG="${AFL_ICCAPPLY_ARGS_CONFIG:-$REPO_ROOT/afl/iccapply-args.conf}"
if [[ ! -r "$AFL_ICCAPPLY_ARGS_CONFIG" ]]; then
    echo "ERROR: iccApply argument config is not readable: $AFL_ICCAPPLY_ARGS_CONFIG" >&2
    return 1
fi
# shellcheck source=afl/iccapply-args.conf
source "$AFL_ICCAPPLY_ARGS_CONFIG"
AFL_ICCFROMCUBE_ARGS_CONFIG="${AFL_ICCFROMCUBE_ARGS_CONFIG:-$REPO_ROOT/afl/iccfromcube-args.conf}"
if [[ ! -r "$AFL_ICCFROMCUBE_ARGS_CONFIG" ]]; then
    echo "ERROR: iccFromCube argument config is not readable: $AFL_ICCFROMCUBE_ARGS_CONFIG" >&2
    return 1
fi
# shellcheck source=afl/iccfromcube-args.conf
source "$AFL_ICCFROMCUBE_ARGS_CONFIG"

AFL_TARGETS=(
    benchapply
    applynamedcmm
    applynamedcmm-lab-preview
    applynamedcmm-v5-brdf
    applynamedcmm-named-spectral
    applynamedcmm-debugcalc
    applynamedcmm-cfg
    applynamedcmm-hybrid-chain
    applynamedcmm-hybrid-pcc
    applyprofiles
    applyprofiles-fast
    applyprofiles-deep
    applyprofiles-cfg
    applyprofiles-search
    applyprofiles-hybrid-embedded
    applyprofiles-hybrid-pcc
    applyprofiles-row
    applysearch
    applysearch-noinit
    applysearch-cfg
    applysearch-fast
    applysearch-hybrid-pcc
    applysearch-weight-positive
    applysearch-weight-positive-fast
    applysearch-weight-zero
    applysearch-weight-negative
    applysearch-weight-nan
    applytolink
    applytolink-v5
    applytolink-cube
    applytolink-subprofile-single
    applytolink-subprofile-repeat
    applytolink-cube-rgb-chain
    dump
    dump-diag
    dump-read
    fromcube
    fromjson
    fromjson-noid
    fromxml
    fromxml-includes
    fromxml-noid
    heifdump
    heifdump-extract
    jpegdump
    jpegdump-inject
    pawgreport
    pawgreport-fast
    pawgreport-text
    pngdump
    pngdump-inject
    profileplot
    profileplot-graph
    profileplot-raster
    profilevisualize
    profilevisualize-fast
    roundtrip
    roundtrip-mpe
    specseptotiff
    specseptotiff-compress
    specseptotiff-desc
    specseptotiff-harvest
    specseptotiff-sep
    specseptotiff-short
    specseptotiff-tiles
    specseptotiff-bigtiff
    specseptotiff-tiff
    specseptotiff-split
    tiffdump
    tiffdump-extract
    tiffdump-ifd
    tiffdump-list
    tojson
    toxml
    toxml-fast
    v5dspobs
)

afl_print_targets() {
    echo "Available targets:"
    echo "  benchapply       - iccBenchApply (BPC and luminance intent columns)"
    echo "  applynamedcmm    - iccApplyNamedCmm (fixed data, fuzz ICC profile)"
    echo "  applynamedcmm-lab-preview - iccApplyNamedCmm (Lab float data, preview intent 20)"
    echo "  applynamedcmm-v5-brdf - iccApplyNamedCmm (V5 BRDF-direct profile lane)"
    echo "  applynamedcmm-named-spectral - iccApplyNamedCmm (named spectral over-black lane)"
    echo "  applynamedcmm-debugcalc - iccApplyNamedCmm (float/linear calculator trace lane)"
    echo "  applynamedcmm-cfg - iccApplyNamedCmm (-cfg JSON config lane)"
    echo "  applynamedcmm-hybrid-chain - iccApplyNamedCmm (fixed v5 profile, fuzz second profile)"
    echo "  applynamedcmm-hybrid-pcc - iccApplyNamedCmm hybrid v5/PCC lane"
    echo "  applyprofiles    - iccApplyProfiles (fixed TIFF, fuzz ICC profile)"
    echo "  applyprofiles-fast - iccApplyProfiles (small ICC profile lane)"
    echo "  applyprofiles-deep - iccApplyProfiles (large ICC profile lane)"
    echo "  applyprofiles-cfg - iccApplyProfiles (-cfg JSON config lane)"
    echo "  applyprofiles-search - iccApplyProfiles (spectral inverse-search JSON lane)"
    echo "  applyprofiles-hybrid-embedded - iccApplyProfiles hybrid embedded/PCC argv lane"
    echo "  applyprofiles-hybrid-pcc - iccApplyProfiles hybrid -exportcfg PCC lane"
    echo "  applyprofiles-row - iccApplyProfiles (-threads row-apply lane)"
    echo "  applysearch      - iccApplySearch (fixed data, fuzz ICC profiles)"
    echo "  applysearch-noinit - iccApplySearch (float/linear destination, no -INIT)"
    echo "  applysearch-cfg  - iccApplySearch (-cfg JSON config lane)"
    echo "  applysearch-fast - iccApplySearch (small/no-trim search lane)"
    echo "  applysearch-hybrid-pcc - iccApplySearch hybrid v5/PCC lane"
    echo "  applysearch-weight-positive - iccApplySearch (fuzz PCC profile, fixed weight 1)"
    echo "  applysearch-weight-positive-fast - iccApplySearch (small/no-trim weight 1 lane)"
    echo "  applysearch-weight-zero - iccApplySearch (fuzz PCC profile, fixed weight 0)"
    echo "  applysearch-weight-negative - iccApplySearch (fuzz PCC profile, fixed weight -1)"
    echo "  applysearch-weight-nan - iccApplySearch (fuzz PCC profile, fixed finite max-float weight)"
    echo "  applytolink      - iccApplyToLink (DeviceLink/.cube generation)"
    echo "  applytolink-v5   - iccApplyToLink (v5 extended-range DeviceLink)"
    echo "  applytolink-cube - iccApplyToLink (.cube text generation)"
    echo "  applytolink-subprofile-single - iccApplyToLink (one profile, selector 1002)"
    echo "  applytolink-subprofile-repeat - iccApplyToLink (same fuzzed profile twice, selector 1002)"
    echo "  applytolink-cube-rgb-chain - iccApplyToLink (.cube from three RGB profiles)"
    echo "  dump             - iccDumpProfile (ICC binary -> text dump)"
    echo "  dump-diag        - iccDumpProfile (--diag size/load diagnostics)"
    echo "  dump-read        - iccDumpProfile (--read eager profile load)"
    echo "  fromcube         - iccFromCube (.cube LUT text -> ICC)"
    echo "  fromjson         - iccFromJson (ICC JSON -> binary)"
    echo "  fromjson-noid    - iccFromJson (-noid save policy)"
    echo "  fromxml          - iccFromXml (ICC XML -> binary)"
    echo "  fromxml-includes - iccFromXml (fixed external TXT/XML include tree)"
    echo "  fromxml-noid     - iccFromXml (-noid save policy)"
    echo "  heifdump         - iccHeifDump (HEIF/HEIC/AVIF -> ICC extraction)"
    echo "  heifdump-extract - iccHeifDump (isolated raw ICC output lane)"
    echo "  jpegdump         - iccJpegDump (JPEG -> ICC extraction)"
    echo "  jpegdump-inject  - iccJpegDump (--write-icc injection lane)"
    echo "  pawgreport       - iccPawgReport (PAWG profile assessment)"
    echo "  pawgreport-fast  - iccPawgReport (small/no-trim profile assessment lane)"
    echo "  pawgreport-text  - iccPawgReport (default text report lane)"
    echo "  pngdump          - iccPngDump (PNG -> ICC extraction)"
    echo "  pngdump-inject   - iccPngDump (--write-icc injection lane)"
    echo "  profileplot      - iccProfilePlot (descriptor list JSON lane)"
    echo "  profileplot-graph - iccProfilePlot (graph JSON lane)"
    echo "  profileplot-raster - iccProfilePlot (CLUT raster/raw-output lane)"
    echo "  profilevisualize - iccProfileVisualize (ICC profile visualization)"
    echo "  profilevisualize-fast - iccProfileVisualize (small/no-trim visualization lane)"
    echo "  roundtrip        - iccRoundTrip (ICC binary round-trip)"
    echo "  roundtrip-mpe    - iccRoundTrip (MPE round-trip lane)"
    echo "  specseptotiff    - iccSpecSepToTiff (fixed spectral TIFFs, fuzz embedded ICC)"
    echo "  specseptotiff-compress - iccSpecSepToTiff (compressed output lane)"
    echo "  specseptotiff-desc - iccSpecSepToTiff (descending channel range lane)"
    echo "  specseptotiff-harvest - iccSpecSepToTiff (gray300 spectral TIFF lane)"
    echo "  specseptotiff-sep - iccSpecSepToTiff (separated planes lane)"
    echo "  specseptotiff-short - iccSpecSepToTiff (short-range compatibility lane)"
    echo "  specseptotiff-tiles - iccSpecSepToTiff (tiled output lane)"
    echo "  specseptotiff-bigtiff - iccSpecSepToTiff (BigTIFF output lane)"
    echo "  specseptotiff-tiff - iccSpecSepToTiff (fuzz spectral TIFF input via wrapper)"
    echo "  specseptotiff-split - iccSpecSepToTiff (--split multi-sample TIFF into bands)"
    echo "  tiffdump         - iccTiffDump (TIFF -> ICC extraction)"
    echo "  tiffdump-extract - iccTiffDump (TIFF -> saved embedded ICC extraction)"
    echo "  tiffdump-ifd     - iccTiffDump (explicit second-directory lane)"
    echo "  tiffdump-list    - iccTiffDump (directory inventory lane)"
    echo "  tojson           - iccToJson (ICC binary -> JSON)"
    echo "  toxml            - iccToXml (ICC binary -> XML)"
    echo "  toxml-fast       - iccToXml (small/no-trim XML conversion lane)"
    echo "  v5dspobs         - iccV5DspObsToV4Dsp (fuzz v5 display profile)"
}

afl_target_names() {
    printf '%s\n' "${AFL_TARGETS[@]}"
}

afl_target_is_qa_only() {
    case "$1" in
        applynamedcmm-cfg|applyprofiles-cfg|applyprofiles-search|applysearch-cfg)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

afl_target_accepts_icc_mutator() {
    case "$1" in
        benchapply|applynamedcmm|applynamedcmm-lab-preview|applynamedcmm-v5-brdf|\
        applynamedcmm-named-spectral|applynamedcmm-debugcalc)
            return 0
            ;;
        applynamedcmm-hybrid-chain|namedcmm-hybrid-chain|\
        applynamedcmm-hybrid-pcc|namedcmm-hybrid-pcc)
            return 0
            ;;
        applyprofiles|profiles|applyprofiles-fast|profiles-fast|\
        applyprofiles-deep|profiles-deep)
            return 0
            ;;
        applyprofiles-hybrid-pcc|profiles-hybrid-pcc|\
        applyprofiles-row|profiles-row)
            return 0
            ;;
        applysearch|search|applysearch-noinit|applysearch-fast|search-fast|\
        applysearch-hybrid-pcc|search-hybrid-pcc)
            return 0
            ;;
        applysearch-weight|search-weight|\
        applysearch-weight-positive|search-weight-positive|\
        applysearch-weight-positive-fast|search-weight-positive-fast)
            return 0
            ;;
        applysearch-weight-zero|search-weight-zero|\
        applysearch-weight-negative|search-weight-negative|\
        applysearch-weight-nan|search-weight-nan)
            return 0
            ;;
        applytolink|applytolink-v5|applytolink-cube|\
        applytolink-subprofile-single|applytolink-subprofile-repeat|\
        applytolink-cube-rgb-chain)
            return 0
            ;;
        dump|dump-diag|dump-read|pawgreport|pawgreport-fast|pawgreport-text)
            return 0
            ;;
        profileplot|profileplot-graph|profileplot-raster)
            return 0
            ;;
        profilevisualize|profilevisualize-fast|roundtrip|roundtrip-mpe)
            return 0
            ;;
        specseptotiff|spec|specseptotiff-compress|specseptotiff-desc)
            return 0
            ;;
        specseptotiff-harvest|specseptotiff-sep|specseptotiff-short)
            return 0
            ;;
        specseptotiff-tiles|specseptotiff-bigtiff)
            return 0
            ;;
        tojson|toxml|toxml-fast|v5dspobs)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

afl_continuous_target_names() {
    local target

    for target in "${AFL_TARGETS[@]}"; do
        if ! afl_target_is_qa_only "$target"; then
            printf '%s\n' "$target"
        fi
    done
}

afl_qa_target_names() {
    local target

    for target in "${AFL_TARGETS[@]}"; do
        if afl_target_is_qa_only "$target"; then
            printf '%s\n' "$target"
        fi
    done
}

afl_shard_targets() {
    local index="$1"
    local count="$2"
    shift 2
    local ordinal=0
    local target

    if [[ ! "$index" =~ ^[0-9]+$ || ! "$count" =~ ^[0-9]+$ ||
          "$index" -lt 1 || "$count" -lt 1 || "$index" -gt "$count" ]]; then
        echo "ERROR: shard index must be between 1 and the shard count" >&2
        return 1
    fi

    for target in "$@"; do
        ordinal=$((ordinal + 1))
        if [[ $(( (ordinal - 1) % count + 1 )) -eq "$index" ]]; then
            printf '%s\n' "$target"
        fi
    done
}

afl_first_existing() {
    local candidate
    for candidate in "$@"; do
        if [[ -e "$candidate" ]]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    printf '%s' "$1"
}

afl_ics_package_roots() {
    local configured_root="${AFL_ICS_ROOT:-${AFL_ICS_POC_ROOT:-}}"
    local candidate

    if [[ -n "$configured_root" ]]; then
        if [[ -d "$configured_root/packages" ]]; then
            printf '%s\n' "$configured_root/packages"
        elif [[ -d "$configured_root" ]]; then
            printf '%s\n' "$configured_root"
        fi
        return 0
    fi

    for candidate in "$REPO_ROOT/ICS-POC" "$REPO_ROOT/ics/packages"; do
        [[ -d "$candidate" ]] && printf '%s\n' "$candidate"
    done
}

afl_append_seed_dir_once() {
    local candidate="$1"
    local existing

    for existing in "${SEED_DIRS[@]}"; do
        [[ "$existing" == "$candidate" ]] && return 0
    done
    SEED_DIRS+=("$candidate")
}

afl_append_ics_seed_dirs() {
    local extension="$1"
    local package_root
    local seed_dir

    while IFS= read -r package_root; do
        while IFS= read -r seed_dir; do
            afl_append_seed_dir_once "$seed_dir"
        done < <(
            find "$package_root" -type f -name "*.$extension" -printf '%h\n' 2>/dev/null |
                sort -u
        )
    done < <(afl_ics_package_roots)
}

afl_append_heif_external_seed_dirs() {
    local configured_dirs="${ICCDEV_HEIF_SEED_DIRS:-}"
    local seed_dir
    local seed_dirs=()

    [[ -n "$configured_dirs" ]] || return 0

    IFS=':' read -r -a seed_dirs <<< "$configured_dirs"
    for seed_dir in "${seed_dirs[@]}"; do
        if [[ -n "$seed_dir" && -d "$seed_dir" ]]; then
            afl_append_seed_dir_once "$seed_dir"
        elif [[ -n "$seed_dir" ]]; then
            echo "[WARN] HEIF seed directory not found: $seed_dir" >&2
        fi
    done
}

afl_configure_target() {
    local target="$1"
    local tmp_root="${AFL_TMP_ROOT:-$AFL_BASE/tmp}"
    local tmp_prefix="$tmp_root/afl-${target}-$$"
    AFL_TMP_PREFIX="$tmp_prefix"
    local rgb_data="/home/xss/research/docs/iccDEV/Tools/test-data/test-data-rgb-8bit.txt"
    local rgb_8_legacy_data="/home/xss/research/docs/Testing/test-data/rgb-8bit.txt"
    local rgb_16_data="/home/xss/research/docs/iccDEV/Tools/test-data/test-data-rgb-16bit.txt"
    local rgb_float_data="/home/xss/research/docs/iccDEV/Tools/test-data/test-data-rgb-float.txt"
    local named_silver_data="/home/xss/research/iccDEV/Testing/Named/NamedColorSilverOnly.txt"
    local srgb_profile="/home/xss/research/test-profiles/sRGB_v4_ICC_preference.icc"
    local fixed_tiff="/home/xss/research/test-profiles/tiff-codecs/seed-tiff-none-rgb-8x8.tif"
    local fixed_observer="/home/xss/research/test-profiles/XYZ_float-D65_2deg-Part1.icc"
    local fixed_jpeg
    local fixed_plot_profile
    local iccdev_testing_dir
    local named_support_dir
    local hybrid_source_dir
    local hybrid_support_dir
    local fromxml_kind
    local fromxml_fixture
    local fromxml_detail

    mkdir -p "$tmp_root"

    fixed_jpeg="$(afl_first_existing \
        "$REPO_ROOT/test-profiles/p0-2225-cve-2021-30942-colorsync-uninit-mem.jpg" \
        "$REPO_ROOT/fuzz/graphics/jpg/2x2-rgb--sRGB_v4_ICC_preference.jpg")"
    fixed_plot_profile="/home/xss/research/test-profiles/sRGB_v4_ICC_preference.icc"
    iccdev_testing_dir="$(afl_first_existing \
        "$REPO_ROOT/iccDEV/Testing" \
        "$REPO_ROOT/afl/iccDEV/Testing")"
    named_support_dir="$REPO_ROOT/afl/support/named"
    hybrid_source_dir="$(afl_first_existing \
        "$REPO_ROOT/iccDEV/Testing/hybrid" \
        "$REPO_ROOT/afl/iccDEV/Testing/hybrid")"
    hybrid_support_dir="/home/xss/research/afl/support/hybrid"

    BINARY=""
    AFL_WORK_DIR="$REPO_ROOT"
    AFL_DIR="$AFL_BASE/afl-$target"
    AFL_COVERAGE_CACHE_KEY=""
    DICT=""
    TARGET_NOTE=""
    SEED_MAX_BYTES=0
    SEED_LIMIT=200
    AFL_DISABLE_TRIM_TARGET=0
    AFL_FAST_CAL_TARGET=0
    AFL_EXPAND_HAVOC_TARGET=0
    AFL_SKIP_DETERMINISTIC_TARGET=0
    AFL_NO_FORKSRV_TARGET=0
    AFL_SKIP_BIN_CHECK_TARGET=0
    AFL_INSTRUMENTED_BINARY=""
    AFL_TARGET_TIMEOUT=0
    SEED_DRY_RUN_TARGET=0
    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=0
    SEED_DRY_RUN_TIMEOUT=5
    SEED_DRY_RUN_ISOLATE_INPUT_TARGET=0
    SEED_FILES_SKIP_DRY_RUN_TARGET=0
    SEED_INCLUDE_REGEX=""
    SEED_EXCLUDE_REGEX=""
    SEED_REQUIRE_JPEG_ICC=0
    REQUIRED_FILES=()
    SEED_FILES=()
    SEED_DIRS=()
    SEED_FIND_MAXDEPTH=1
    SEED_FILE_TYPE_REGEX=""
    AFL_ARGS=()
    HYBRID_NEEDS_SUPPORT=0
    FROMXML_INCLUDES_NEEDS_SUPPORT=0
    ISOLATED_WORK_NEEDS_SUPPORT=0
    ISOLATED_WORK_FILES=()
    NAMED_SUPPORT_NEEDS=0
    NAMED_SOURCE_DIR="$iccdev_testing_dir/Named"
    NAMED_COLOR_PROFILE="$named_support_dir/NamedColor.icc"
    NAMED_COLOR_V4_PROFILE="$named_support_dir/NamedColorV4.icc"
    FROMXML_INCLUDES_MANIFEST="$REPO_ROOT/afl/fromxml-includes.manifest"
    FROMXML_INCLUDES_SOURCE_DIR="$(afl_first_existing \
        "$REPO_ROOT/iccDEV/Testing" \
        "$REPO_ROOT/afl/iccDEV/Testing")"
    FROMXML_INCLUDES_SUPPORT_DIR="$AFL_BASE/support/fromxml-includes"
    ICCDEV_TESTING_DIR="$iccdev_testing_dir"
    HYBRID_SOURCE_DIR="$hybrid_source_dir"
    HYBRID_SUPPORT_DIR="$hybrid_support_dir"
    HYBRID_CONFIG_DIR="$hybrid_support_dir/config"
    HYBRID_DATA_DIR="$hybrid_support_dir/Data"
    HYBRID_ICC_DIR="$hybrid_support_dir/ICC"
    HYBRID_RESULTS_DIR="$hybrid_support_dir/Results"
    HYBRID_MS_TIFF="$hybrid_support_dir/Results/MS_smCows.tif"
    HYBRID_SEARCH_TIFF="$hybrid_support_dir/Data/afl-search-source.tif"
    HYBRID_CMYK_DATA="$hybrid_support_dir/Data/cmykGrays.txt"
    HYBRID_CMYK_REF="$hybrid_support_dir/Results/cmykGraysRef.txt"
    HYBRID_CMYK_PROFILE="$hybrid_support_dir/ICC/CMYK_Hybrid_Profile.icc"
    HYBRID_LAB_D50="$hybrid_support_dir/ICC/Lab_float-D50_2deg.icc"
    HYBRID_LAB_D93="$hybrid_support_dir/ICC/Lab_float-D93_2deg-MAT.icc"
    HYBRID_LAB_F11="$hybrid_support_dir/ICC/Lab_float-F11_2deg-MAT.icc"
    HYBRID_LAB_ILLUMA="$hybrid_support_dir/ICC/Lab_float-IllumA_2deg-MAT.icc"
    HYBRID_SPEC_D50="$hybrid_support_dir/ICC/Spec380_10_730-D50_2deg.icc"
    HYBRID_SPEC_F11="$hybrid_support_dir/ICC/Spec400_10_700-F11_2deg-Abs.icc"
    HYBRID_SPEC_ILLUMA="$hybrid_support_dir/ICC/Spec400_10_700-IllumA_2deg-Abs.icc"
    HYBRID_SENTINEL_ICC="$AFL_BASE/support/nonicc-seed.icc"
    HYBRID_SENTINEL_TIFF="$AFL_BASE/support/nontiff-seed.tif"
    HYBRID_SRGB="/home/xss/research/iccDEV/Testing/sRGB_v4_ICC_preference.icc"
    AFL_TARGET_ARGS_CONFIG="$REPO_ROOT/afl/targets.sh"

    case "$target" in
        benchapply)
            BINARY="$BIN_DIR/iccBenchApply"
            AFL_DIR="$AFL_BASE/afl-benchapply"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_FILES=("$srgb_profile")
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=1048576
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            SEED_DRY_RUN_TARGET=1
            SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
            TARGET_NOTE="BenchApply argv lane: fuzzes one profile with intent code 140 so the BPC tens column and luminance hundreds column are both exercised."
            ;;
        applynamedcmm|applynamedcmm-lab-preview|applynamedcmm-v5-brdf|applynamedcmm-named-spectral|\
        applynamedcmm-debugcalc|applynamedcmm-cfg|namedcmm-cfg)
            BINARY="$BIN_DIR/iccApplyNamedCmm"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=1048576
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile)'
            REQUIRED_FILES=("$rgb_16_data")
            if [[ "$target" == applynamedcmm-lab-preview ]]; then
                AFL_DIR="$AFL_BASE/afl-applynamedcmm-lab-preview"
                SEED_FILES=("/home/xss/research/test-profiles/iccdev-cli-preview-gamut-lab.icc")
                SEED_DIRS=()
                REQUIRED_FILES=("/home/xss/research/docs/iccDEV/Tools/test-data/test-data-lab-float.txt" "${SEED_FILES[@]}")
                SEED_MAX_BYTES=65536
                SEED_DRY_RUN_TARGET=1
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                TARGET_NOTE="ApplyNamedCmm Lab preview lane: icEncodeFloat, Lab data, and preview perceptual selector 20."
            elif [[ "$target" == applynamedcmm-cfg || "$target" == namedcmm-cfg ]]; then
                AFL_DIR="$AFL_BASE/afl-applynamedcmm-cfg"
                AFL_WORK_DIR="$AFL_BASE/work/applynamedcmm-cfg/root"
                ISOLATED_WORK_NEEDS_SUPPORT=1
                NAMED_SUPPORT_NEEDS=1
                ISOLATED_WORK_FILES=(
                    "$REPO_ROOT/test-profiles/sRGB_D65_MAT.icc"
                    "$rgb_data"
                    "$REPO_ROOT/docs/Testing/test-data/rgb-float.txt"
                    "$REPO_ROOT/fuzz/graphics/icc/sbo-CIccCalculatorFunc-Apply-IccMpeCalc_cpp-Line3873.icc"
                    "$NAMED_COLOR_V4_PROFILE"
                )
                DICT="$REPO_ROOT/cfl/icc_cfg.dict"
                SEED_MAX_BYTES=262144
                SEED_FILE_TYPE_REGEX='^(JSON text data|ASCII text)'
                SEED_LIMIT=300
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                SEED_DRY_RUN_TARGET=1
                SEED_INCLUDE_REGEX='(^|/)(connect-config-complete|applynamedcmm-|sbo-repro-applynamedcmm|array-not-object|empty-object|invalid-syntax|null-value|missing-profilesequence|wrong-types|type-confusion-all-fields|empty-arrays|null-all-fields|null-sections|empty-string-paths|nonexistent-profile|path-traversal-|extreme-|negative-nan-infinity|envvars-extreme-values|deep-profile-chain)'
                [[ -z "${AFL_INPUT_FORMAT:-}" ]] && AFL_INPUT_FORMAT="text"
                [[ -z "${AFL_MAX_LENGTH:-}" ]] && AFL_MAX_LENGTH=65536
                SEED_EXCLUDE_REGEX='output-to-file\.json$'
                SEED_DIRS=(
                    "$REPO_ROOT/docs/Testing/json-configs"
                    "$REPO_ROOT/docs/Testing/malformed-json"
                )
                REQUIRED_FILES=()
                TARGET_NOTE="ApplyNamedCmm JSON config lane: fuzzes the first-class -cfg command-line mode."
            elif [[ "$target" == applynamedcmm-named-spectral ]]; then
                AFL_DIR="$AFL_BASE/afl-applynamedcmm-named-spectral"
                NAMED_SUPPORT_NEEDS=1
                SEED_FILES=("$NAMED_COLOR_PROFILE")
                SEED_DIRS=("$named_support_dir")
                SEED_LIMIT=64
                SEED_DRY_RUN_TARGET=1
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                REQUIRED_FILES=("$named_silver_data" "${SEED_FILES[@]}")
                TARGET_NOTE="ApplyNamedCmm named-color lane: fixed Silver input and tetrahedral interpolation use packed selector 1000123 to exercise explicit V5 named spectral over-black application; exit-zero screening removes profiles without the requested color or member."
            elif [[ "$target" == applynamedcmm-v5-brdf ]]; then
                AFL_DIR="$AFL_BASE/afl-applynamedcmm-v5-brdf"
                SEED_FILES=("$REPO_ROOT/extended-test-profiles/tag-checks/dtob-brdf.icc")
                SEED_DIRS=()
                SEED_MAX_BYTES=4096
                SEED_FILES_SKIP_DRY_RUN_TARGET=1
                SEED_DRY_RUN_TARGET=1
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                REQUIRED_FILES=("$rgb_16_data" "${SEED_FILES[@]}")
                TARGET_NOTE="ApplyNamedCmm V5 BRDF lane: 16-bit-v2 output, tetrahedral interpolation, V5 sub-profile selection, BRDF-direct lookup, and absolute intent use the tracked bDB0 fixture."
            elif [[ "$target" == applynamedcmm-debugcalc ]]; then
                AFL_DIR="$AFL_BASE/afl-applynamedcmm-debugcalc"
                SEED_FILES=("$REPO_ROOT/test-profiles/argbCalc.icc")
                SEED_FILES_SKIP_DRY_RUN_TARGET=1
                REQUIRED_FILES=("$rgb_float_data")
                SEED_MAX_BYTES=262144
                SEED_LIMIT=96
                SEED_DRY_RUN_TARGET=1
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                AFL_TARGET_TIMEOUT=1000
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                TARGET_NOTE="ApplyNamedCmm calculator lane: float output, linear interpolation, and -debugcalc exercise calculator tracing and non-integer encoding paths with a one-second execution limit."
            else
                SEED_FILES=("$srgb_profile")
                SEED_FILES_SKIP_DRY_RUN_TARGET=1
                SEED_DRY_RUN_TARGET=1
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                TARGET_NOTE="ApplyNamedCmm ICC lane: 16-bit-v2 data output, linear interpolation, and perceptual intent exercise a complete apply path; incompatible profiles are removed by exit-zero seed screening."
            fi
            ;;
        applynamedcmm-hybrid-chain|namedcmm-hybrid-chain)
            BINARY="$BIN_DIR/iccApplyNamedCmm"
            AFL_DIR="$AFL_BASE/afl-applynamedcmm-hybrid-chain"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            HYBRID_NEEDS_SUPPORT=1
            SEED_MAX_BYTES=1048576
            SEED_LIMIT=200
            SEED_DRY_RUN_TARGET=1
            SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
            SEED_FIND_MAXDEPTH=2
            SEED_DIRS=(
                "$ICCDEV_TESTING_DIR"
                "$HYBRID_ICC_DIR"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_FILES=("$HYBRID_SPEC_D50")
            SEED_FILES_SKIP_DRY_RUN_TARGET=1
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            REQUIRED_FILES=("$HYBRID_CMYK_DATA" "$HYBRID_CMYK_PROFILE")
            TARGET_NOTE="Hybrid NamedCmm chain lane: exports embedded data, explicitly selects the fixed CMYK V5 spectral transform with intent 10103, then fuzzes the second profile with no-D2Bx intent 10."
            ;;
        applynamedcmm-hybrid-pcc|namedcmm-hybrid-pcc)
            BINARY="$BIN_DIR/iccApplyNamedCmm"
            AFL_DIR="$AFL_BASE/afl-applynamedcmm-hybrid-pcc"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            HYBRID_NEEDS_SUPPORT=1
            SEED_MAX_BYTES=1048576
            SEED_LIMIT=300
            SEED_DRY_RUN_TARGET=1
            SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
            SEED_FIND_MAXDEPTH=2
            SEED_DIRS=(
                "$ICCDEV_TESTING_DIR"
                "$HYBRID_ICC_DIR"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_FILES=("$HYBRID_SPEC_D50")
            SEED_FILES_SKIP_DRY_RUN_TARGET=1
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile) 5\.'
            REQUIRED_FILES=("$HYBRID_CMYK_DATA" "$HYBRID_CMYK_PROFILE" "$HYBRID_SPEC_D50")
            TARGET_NOTE="Hybrid NamedCmm PCC lane: applies the fixed CMYK profile with environment variables, fuzzes V5 PCC profiles from iccDEV and an available ICS-POC checkout, and retains only seeds that build and apply the full transform."
            ;;
        applyprofiles|profiles|applyprofiles-fast|profiles-fast|applyprofiles-deep|profiles-deep|applyprofiles-cfg|profiles-cfg|applyprofiles-search|profiles-search|applyprofiles-hybrid-embedded|profiles-hybrid-embedded|applyprofiles-hybrid-pcc|profiles-hybrid-pcc|applyprofiles-row|profiles-row)
            BINARY="$BIN_DIR/iccApplyProfiles"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=1048576
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            REQUIRED_FILES=("$fixed_tiff")
            case "$target" in
                applyprofiles-fast|profiles-fast)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles-fast"
                    SEED_MAX_BYTES=262144
                    SEED_LIMIT=300
                    SEED_DRY_RUN_TARGET=1
                    TARGET_NOTE="Fast ApplyProfiles lane: 8-bit, uncompressed, chunky, non-embedded, linear output with only seeds <= 256 KiB copied into a fresh corpus."
                    ;;
                applyprofiles-deep|profiles-deep)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles-deep"
                    SEED_LIMIT=200
                    SEED_DRY_RUN_TARGET=1
                    TARGET_NOTE="Deep ApplyProfiles lane: 16-bit, LZW-compressed, chunky, embedded, tetrahedral output uses saturation intent without D2Bx/B2Dx and seeds up to 1 MiB."
                    ;;
                applyprofiles-cfg|profiles-cfg)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles-cfg"
                    AFL_WORK_DIR="$AFL_BASE/work/applyprofiles-cfg/root"
                    ISOLATED_WORK_NEEDS_SUPPORT=1
                    ISOLATED_WORK_FILES=(
                        "$REPO_ROOT/test-profiles/sRGB_D65_MAT.icc"
                        "$fixed_tiff"
                        "$REPO_ROOT/docs/Testing/test-data/rgb-4x4-8bit.tif"
                        "$REPO_ROOT/fuzz/graphics/icc/sbo-CIccCalculatorFunc-Apply-IccMpeCalc_cpp-Line3873.icc"
                    )
                    DICT="$REPO_ROOT/cfl/icc_cfg.dict"
                    SEED_MAX_BYTES=262144
                    SEED_FILE_TYPE_REGEX='^(JSON text data|ASCII text)'
                    SEED_LIMIT=300
                    AFL_DISABLE_TRIM_TARGET=1
                    AFL_FAST_CAL_TARGET=1
                    SEED_DRY_RUN_TARGET=1
                    SEED_INCLUDE_REGEX='(^|/)(connect-config-complete|applyprofiles-|sbo-repro-applyprofiles|ce-|hmse-|hpwr-|sem_mut_|array-not-object|empty-object|invalid-syntax|null-value|missing-profilesequence|wrong-types|type-confusion-all-fields|empty-arrays|null-all-fields|null-sections|empty-string-paths|nonexistent-profile|path-traversal-|extreme-|negative-nan-infinity|envvars-extreme-values|deep-profile-chain)'
                    [[ -z "${AFL_INPUT_FORMAT:-}" ]] && AFL_INPUT_FORMAT="text"
                    [[ -z "${AFL_MAX_LENGTH:-}" ]] && AFL_MAX_LENGTH=65536
                    SEED_EXCLUDE_REGEX='output-to-file\.json$'
                    SEED_DIRS=(
                        "$REPO_ROOT/docs/Testing/json-configs"
                        "$REPO_ROOT/docs/Testing/malformed-json"
                    )
                    TARGET_NOTE="ApplyProfiles JSON config lane: fuzzes the documented -threads N -cfg config_file shape from the iccApplyProfiles CLI."
                    ;;
                applyprofiles-search|profiles-search)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles-search"
                    AFL_WORK_DIR="$HYBRID_SUPPORT_DIR"
                    DICT="$REPO_ROOT/cfl/icc_cfg.dict"
                    HYBRID_NEEDS_SUPPORT=1
                    SEED_FILES=("$REPO_ROOT/afl/applyprofiles-search.json")
                    SEED_DIRS=()
                    SEED_MAX_BYTES=65536
                    SEED_FILE_TYPE_REGEX='^(JSON text data|ASCII text)'
                    SEED_LIMIT=1
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    SEED_DRY_RUN_TIMEOUT=30
                    AFL_TARGET_TIMEOUT=30000
                    AFL_DISABLE_TRIM_TARGET=1
                    AFL_FAST_CAL_TARGET=1
                    AFL_EXPAND_HAVOC_TARGET=1
                    AFL_SKIP_DETERMINISTIC_TARGET=1
                    [[ -z "${AFL_INPUT_FORMAT:-}" ]] && AFL_INPUT_FORMAT="text"
                    [[ -z "${AFL_MAX_LENGTH:-}" ]] && AFL_MAX_LENGTH=65536
                    REQUIRED_FILES=(
                        "$HYBRID_SOURCE_DIR"
                        "$REPO_ROOT/fuzz/graphics/tif/1x1-rgb8--Rec2020rgbSpectral.tiff"
                        "${SEED_FILES[@]}"
                    )
                    TARGET_NOTE="ApplyProfiles spectral-search lane: fuzzes a known-good useSearch JSON config against a 1x1 TIFF with an embedded spectral profile, three-profile inverse chain, initial transform, and four weighted PCCs added upstream in #2498. The 30-second timeout preserves this path on slower MSan and WSL2 hosts."
                    ;;
                applyprofiles-hybrid-embedded|profiles-hybrid-embedded)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles-hybrid-embedded"
                    DICT="$REPO_ROOT/cfl/icc_tiffdump_fuzzer.dict"
                    HYBRID_NEEDS_SUPPORT=1
                    SEED_MAX_BYTES=0
                    SEED_LIMIT=300
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    SEED_DRY_RUN_TIMEOUT=120
                    AFL_TARGET_TIMEOUT=120000
                    AFL_FAST_CAL_TARGET=1
                    AFL_EXPAND_HAVOC_TARGET=1
                    AFL_SKIP_DETERMINISTIC_TARGET=1
                    SEED_FILES=("$HYBRID_MS_TIFF")
                    SEED_FILE_TYPE_REGEX='^(TIFF image data|Big TIFF image data)'
                    SEED_DIRS=()
                    REQUIRED_FILES=("$HYBRID_SOURCE_DIR" "$HYBRID_SRGB")
                    TARGET_NOTE="Hybrid ApplyProfiles embedded/PCC lane: fuzzes the full-size generated multispectral TIFF with fast calibration, immediate expanded havoc, and no enhanced deterministic inference stage."
                    ;;
                applyprofiles-hybrid-pcc|profiles-hybrid-pcc)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles-hybrid-pcc"
                    HYBRID_NEEDS_SUPPORT=1
                    SEED_MAX_BYTES=524288
                    SEED_LIMIT=1
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    SEED_DRY_RUN_TIMEOUT=30
                    AFL_TARGET_TIMEOUT=30000
                    SEED_FILES=("$HYBRID_ICC_DIR/MultSpectralRGB.icc")
                    SEED_DIRS=()
                    REQUIRED_FILES=("$HYBRID_SOURCE_DIR" "$HYBRID_SRGB")
                    TARGET_NOTE="Hybrid ApplyProfiles PCC lane: places the fuzzed MultSpectralRGB profile after -PCC and screens the complete embedded-to-sRGB transform before launch."
                    ;;
                applyprofiles-row|profiles-row)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles-row"
                    SEED_MAX_BYTES=524288
                    SEED_LIMIT=300
                    TARGET_NOTE="Row ApplyProfiles lane: uses four explicit workers to exercise deterministic row/batched CMM Apply."
                    SEED_DRY_RUN_TARGET=1
                    ;;
                profiles)
                    AFL_DIR="$AFL_BASE/afl-applyprofiles"
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    SEED_FILES=("$srgb_profile")
                    SEED_EXCLUDE_REGEX='^sRGB_v4_ICC_preference\.icc$'
                    TARGET_NOTE="ApplyProfiles ICC lane: float, compressed, planar, embedded, tetrahedral output with BPC exercises every high-value image argv option."
                    ;;
                *)
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    SEED_FILES=("$srgb_profile")
                    SEED_EXCLUDE_REGEX='^sRGB_v4_ICC_preference\.icc$'
                    TARGET_NOTE="ApplyProfiles ICC lane: float, compressed, planar, embedded, tetrahedral output with BPC exercises every high-value image argv option."
                    ;;
            esac
            ;;
        applysearch|search|applysearch-noinit|applysearch-cfg|search-cfg|applysearch-fast|search-fast|applysearch-hybrid-pcc|search-hybrid-pcc|applysearch-weight|search-weight|applysearch-weight-positive|search-weight-positive|applysearch-weight-positive-fast|search-weight-positive-fast|applysearch-weight-zero|search-weight-zero|applysearch-weight-negative|search-weight-negative|applysearch-weight-nan|search-weight-nan)
            BINARY="$BIN_DIR/iccApplySearch"
            if [[ "$target" == "search" ]]; then
                AFL_DIR="$AFL_BASE/afl-search"
            elif [[ "$target" == applysearch-cfg || "$target" == search-cfg ]]; then
                AFL_DIR="$AFL_BASE/afl-applysearch-cfg"
            elif [[ "$target" == applysearch-fast || "$target" == search-fast ]]; then
                AFL_DIR="$AFL_BASE/afl-applysearch-fast"
            elif [[ "$target" == applysearch-noinit ]]; then
                AFL_DIR="$AFL_BASE/afl-applysearch-noinit"
            elif [[ "$target" == applysearch-hybrid-pcc || "$target" == search-hybrid-pcc ]]; then
                AFL_DIR="$AFL_BASE/afl-applysearch-hybrid-pcc"
            elif [[ "$target" == applysearch-weight-positive-fast ]]; then
                AFL_DIR="$AFL_BASE/afl-applysearch-weight-positive-fast"
            elif [[ "$target" == search-weight-positive-fast ]]; then
                AFL_DIR="$AFL_BASE/afl-applysearch-weight-positive-fast"
            elif [[ "$target" == applysearch-weight* ]]; then
                AFL_DIR="$AFL_BASE/afl-$target"
            elif [[ "$target" == search-weight* ]]; then
                AFL_DIR="$AFL_BASE/afl-applysearch-weight-${target#search-weight-}"
            else
                AFL_DIR="$AFL_BASE/afl-applysearch"
            fi
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/cfl/corpus-icc_applysearch_fuzzer"
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=1048576
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            REQUIRED_FILES=("$rgb_data" "$srgb_profile")
            if [[ "$target" == applysearch-cfg || "$target" == search-cfg ]]; then
                AFL_WORK_DIR="$AFL_BASE/work/applysearch-cfg/root"
                ISOLATED_WORK_NEEDS_SUPPORT=1
                ISOLATED_WORK_FILES=("$REPO_ROOT/test-profiles/sRGB_D65_MAT.icc")
                DICT="$REPO_ROOT/cfl/icc_cfg.dict"
                SEED_MAX_BYTES=262144
                SEED_FILE_TYPE_REGEX='^(JSON text data|ASCII text)'
                SEED_LIMIT=300
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                SEED_DRY_RUN_TARGET=1
                SEED_INCLUDE_REGEX='(^|/)(connect-config-complete|applysearch-|pccweight-|searchapply-|array-not-object|empty-object|invalid-syntax|null-value|missing-profilesequence|wrong-types|type-confusion-all-fields|empty-arrays|null-all-fields|null-sections|empty-string-paths|nonexistent-profile|path-traversal-|extreme-|negative-nan-infinity|envvars-extreme-values|deep-profile-chain)'
                [[ -z "${AFL_INPUT_FORMAT:-}" ]] && AFL_INPUT_FORMAT="text"
                [[ -z "${AFL_MAX_LENGTH:-}" ]] && AFL_MAX_LENGTH=65536
                SEED_EXCLUDE_REGEX='output-to-file\.json$'
                SEED_DIRS=(
                    "$REPO_ROOT/docs/Testing/json-configs"
                    "$REPO_ROOT/docs/Testing/malformed-json"
                )
                REQUIRED_FILES=()
                TARGET_NOTE="ApplySearch JSON config lane: fuzzes the first-class -cfg command-line mode."
            elif [[ "$target" == applysearch-noinit ]]; then
                SEED_FILES=("$srgb_profile")
                SEED_FILES_SKIP_DRY_RUN_TARGET=1
                REQUIRED_FILES=("$rgb_float_data" "$srgb_profile")
                SEED_MAX_BYTES=262144
                SEED_LIMIT=96
                SEED_DRY_RUN_TARGET=1
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                TARGET_NOTE="ApplySearch no-init lane: fuzzes the destination profile with float data and linear interpolation while omitting -INIT."
            elif [[ "$target" == applysearch-hybrid-pcc || "$target" == search-hybrid-pcc ]]; then
                DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
                HYBRID_NEEDS_SUPPORT=1
                SEED_MAX_BYTES=524288
                SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
                SEED_LIMIT=64
                SEED_DRY_RUN_TARGET=1
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                AFL_MAX_LENGTH=65536
                SEED_FILES=(
                    "$HYBRID_LAB_D50"
                    "$HYBRID_LAB_D93"
                    "$HYBRID_LAB_F11"
                    "$HYBRID_LAB_ILLUMA"
                )
                SEED_DIRS=(
                    "$HYBRID_ICC_DIR"
                )
                REQUIRED_FILES=("$HYBRID_SOURCE_DIR" "$HYBRID_SRGB")
                TARGET_NOTE="Hybrid ApplySearch lane: fuzzes the first PCC weight profile in the known-good spectral search command-line shape, with fast calibration and trim disabled."
            elif [[ "$target" == applysearch-weight* || "$target" == search-weight* ]]; then
                local weight_value="1"
                local weight_corpus_dir="$REPO_ROOT/cfl/corpus-icc_applysearch_weight_fuzzer"
                case "$target" in
                    *zero) weight_value="0" ;;
                    *negative) weight_value="-1" ;;
                    *nan) weight_value="3.402823e+38" ;;
                esac
                SEED_MAX_BYTES=8192
                SEED_LIMIT=0
                SEED_FILES=(
                    "$REPO_ROOT/test-profiles/sRgbEncoding.icc"
                    "$REPO_ROOT/test-profiles/sRgbEncodingOverrides.icc"
                    "$REPO_ROOT/test-profiles/issue-809-vendor-flags-cwe681.icc"
                )
                SEED_FILES_SKIP_DRY_RUN_TARGET=1
                SEED_DIRS=()
                if [[ -d "$weight_corpus_dir" ]]; then
                    SEED_DIRS=("$weight_corpus_dir")
                fi
                REQUIRED_FILES=("$rgb_8_legacy_data" "$srgb_profile" "${SEED_FILES[@]}")
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                AFL_MAX_LENGTH=8192
                if [[ "$target" == *positive-fast ]]; then
                    SEED_MAX_BYTES=512
                    SEED_LIMIT=96
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    AFL_MAX_LENGTH=2048
                    REQUIRED_FILES=("$rgb_float_data" "$srgb_profile" "${SEED_FILES[@]}")
                    TARGET_NOTE="Fast weight-positive apply-search lane: tiny valid PCC seeds plus optional screened CFL weight corpus entries, shorter float data, AFL_FAST_CAL=1, AFL_DISABLE_TRIM=1."
                elif [[ "$target" == *nan ]]; then
                    SEED_LIMIT=96
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    TARGET_NOTE="Extreme-weight apply-search target: @@ is the fuzzed PCC profile; fixed finite max-float weight is $weight_value because iccApplySearch rejects nan/inf at argument parsing; explicit seeds and optional screened CFL entries keep calibration tractable."
                else
                    if [[ "$weight_value" == "1" ]]; then
                        SEED_LIMIT=96
                        SEED_DRY_RUN_TARGET=1
                        SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                        TARGET_NOTE="Weight-focused apply-search target: @@ is the fuzzed PCC profile; fixed weight is $weight_value; explicit seeds and optional screened CFL entries keep calibration tractable."
                    else
                        SEED_DIRS=()
                        TARGET_NOTE="Weight-validation apply-search target: @@ is the fuzzed PCC profile; fixed invalid weight is $weight_value, so this lane intentionally stops at AttachPCC validation and is not a deep coverage lane."
                    fi
                fi
            else
                REQUIRED_FILES=("$rgb_16_data" "$srgb_profile")
                SEED_FILES=(
                    "$REPO_ROOT/test-profiles/argbCalc.icc"
                    "$REPO_ROOT/test-profiles/Lab_float-D50_2deg.icc"
                    "$REPO_ROOT/test-profiles/Lab_float-D93_2deg-MAT.icc"
                    "$REPO_ROOT/test-profiles/XYZ_float-D50_2deg.icc"
                    "$REPO_ROOT/test-profiles/XYZ_float-D65_2deg-MAT.icc"
                    "$REPO_ROOT/test-profiles/npd-CIccCombinedConnectionConditions-IccPcc_cpp-Line337.icc"
                    "$REPO_ROOT/test-profiles/xml-to-icc-to-xml-fidelity-test-001.icc"
                    "$REPO_ROOT/fuzz/graphics/icc/dbz-CIccCamConverter-HyperbolicInv-IccCAM_cpp-Line214.icc"
                    "$REPO_ROOT/fuzz/graphics/icc/dbz-CIccFormulaCurveSegment-Apply-IccMpeBasic_cpp-Line682.icc"
                    "$REPO_ROOT/fuzz/graphics/icc/dbz-CIccFormulaCurveSegment-Apply-FT6-IccMpeBasic_cpp-Line668.icc"
                )
                if [[ "$target" == applysearch-fast || "$target" == search-fast ]]; then
                    SEED_MAX_BYTES=8192
                    SEED_LIMIT=96
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    AFL_DISABLE_TRIM_TARGET=1
                    AFL_FAST_CAL_TARGET=1
                    TARGET_NOTE="Fast apply-search lane: 8-bit output with linear interpolation, valid ApplySearch-compatible seeds <= 8 KiB, AFL_FAST_CAL=1, AFL_DISABLE_TRIM=1."
                else
                    SEED_MAX_BYTES=262144
                    SEED_LIMIT=32
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    AFL_DISABLE_TRIM_TARGET=1
                    AFL_FAST_CAL_TARGET=1
                    TARGET_NOTE="ApplySearch ICC lane: fuzzes the destination profile with a small screened ICC sample <= 256 KiB and a fixed PCC weight profile, AFL_FAST_CAL=1, AFL_DISABLE_TRIM=1."
                fi
            fi
            ;;
        applytolink|applytolink-v5|applytolink-cube|\
        applytolink-subprofile-single|applytolink-subprofile-repeat|\
        applytolink-cube-rgb-chain)
            BINARY="$BIN_DIR/iccApplyToLink"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_DRY_RUN_TARGET=1
            if [[ "$target" == applytolink-subprofile-single ||
                  "$target" == applytolink-subprofile-repeat ||
                  "$target" == applytolink-cube-rgb-chain ]]; then
                AFL_DIR="$AFL_BASE/afl-$target"
                SEED_FILES=("/home/xss/research/test-profiles/sRGB_v4_ICC_preference.icc")
                SEED_DIRS=()
                REQUIRED_FILES=("${SEED_FILES[@]}")
                SEED_MAX_BYTES=262144
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                AFL_DISABLE_TRIM_TARGET=1
                AFL_MAX_LENGTH=262144
                if [[ "$target" == applytolink-cube-rgb-chain ]]; then
                    TARGET_NOTE="ApplyToLink RGB chain lane: .cube output from fixed sRGB, fuzzed RGB profile, and fixed sRGB, each with intent 0."
                elif [[ "$target" == applytolink-subprofile-repeat ]]; then
                    AFL_TARGET_TIMEOUT=20000
                    SEED_DRY_RUN_TIMEOUT=20
                    TARGET_NOTE="ApplyToLink repeated-profile lane: two @@ arguments resolve to the same testcase path; each uses selector 1002."
                else
                    TARGET_NOTE="ApplyToLink one-profile lane: selector 1002 baseline for the repeated-profile lane."
                fi
            elif [[ "$target" == "applytolink-cube" ]]; then
                AFL_DIR="$AFL_BASE/afl-applytolink-cube"
                TARGET_NOTE="ApplyToLink .cube lane: link_type=1, precision=4, valid input range 0.0..1.0."
            elif [[ "$target" == "applytolink-v5" ]]; then
                AFL_DIR="$AFL_BASE/afl-applytolink-v5"
                SEED_FILES=("$srgb_profile")
                SEED_FILES_SKIP_DRY_RUN_TARGET=1
                REQUIRED_FILES=("$srgb_profile")
                SEED_MAX_BYTES=262144
                SEED_LIMIT=96
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                TARGET_NOTE="ApplyToLink v5 lane: extended input range and linear interpolation exercise the alternate DeviceLink writer path while fuzzing the destination profile."
            else
                REQUIRED_FILES=("$srgb_profile")
                TARGET_NOTE="ApplyToLink DeviceLink lane: 17-point v4 output, source-first tetrahedral interpolation, fuzzed source profile, and fixed sRGB destination profile."
            fi
            ;;
        dump|dump-diag|dump-read)
            BINARY="$BIN_DIR/iccDumpProfile"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=1048576
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            case "$target" in
                dump-diag)
                    TARGET_NOTE="Diagnostic dump lane: exercises --diag size/load tracing and all-tag description without exhaustively formatting CLUT cells."
                    AFL_ARGS=("--diag" "-v" "75" "@@" "ALL")
                    ;;
                dump-read)
                    SEED_MAX_BYTES=8192
                    SEED_LIMIT=96
                    AFL_DISABLE_TRIM_TARGET=1
                    AFL_FAST_CAL_TARGET=1
                    TARGET_NOTE="Eager-read dump lane: exercises --read instead of the default lazy OpenIccProfile path."
                    AFL_ARGS=("--read" "-v" "100" "@@" "ALL")
                    ;;
                *)
                    TARGET_NOTE="Dump lane: validates and describes every tag at the highest verbosity that does not exhaustively format attacker-sized CLUT cells; dump-read retains the focused full-detail lane."
                    AFL_ARGS=("-v" "75" "@@" "ALL")
                    ;;
            esac
            ;;
        fromcube)
            BINARY="$BIN_DIR/iccFromCube"
            DICT="$REPO_ROOT/cfl/icc_fromcube_fuzzer.dict"
            SEED_FILES=(
                "$REPO_ROOT/docs/iccDEV/Tools/test-data/test-identity.cube"
                "$REPO_ROOT/docs/iccDEV/Tools/test-data/test-warmfilm-5x5x5.cube"
                "$REPO_ROOT/fuzz/graphics/cube/control-clean-no-domain-ascii.cube"
                "$REPO_ROOT/fuzz/graphics/cube/ub-tagmpe-size-line1158-shared-curves.cube"
                "$REPO_ROOT/fuzz/graphics/cube/ub-curveset-line3456-distinct-curves.cube"
                "$REPO_ROOT/test-profiles/cube/path-input-range-video-flags-3x3x3.cube"
                "$REPO_ROOT/fuzz/graphics/cube/dbz-matrix-identity.cube"
            )
            SEED_DIRS=(
                "$REPO_ROOT/cfl/corpus-icc_fromcube_fuzzer"
                "$REPO_ROOT/fuzz/graphics/cube"
                "${HOME:-$REPO_ROOT}/cube-lut"
            )
            REQUIRED_FILES=("${SEED_FILES[@]}")
            # Optional local seeds with distinct header and long-comment shapes.
#            SEED_FILES+=(
#                "/mnt/f/larger-cube/issue-3145-3147-domain-order.cube"
#                "/mnt/f/larger-cube/long-comment.cube"
#            )
#            if [[ -f "$REPO_ROOT/cfl/cube.cube" ]]; then
#                SEED_FILES+=("$REPO_ROOT/cfl/cube.cube")
#            fi
#            if [[ -f "$REPO_ROOT/cfl/link.cube" ]]; then
#                SEED_FILES+=("$REPO_ROOT/cfl/link.cube")
#            fi
            SEED_MAX_BYTES=131072
            SEED_LIMIT=256
            SEED_DRY_RUN_TARGET=1
            SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
            AFL_DISABLE_TRIM_TARGET=1
            AFL_FAST_CAL_TARGET=1
            [[ -z "${AFL_INPUT_FORMAT:-}" ]] && AFL_INPUT_FORMAT="text"
            [[ -z "${AFL_MAX_LENGTH:-}" ]] && AFL_MAX_LENGTH=131072
            TARGET_NOTE="FromCube .cube text lane: iccFromCube @@ <output>, checked-in .cube corpora, AFL text mode, fast calibration, and trim disabled. For coverage growth after baseline cycles, build a LAF or CmpLog variant."
            afl_configure_iccfromcube_args
            AFL_TARGET_ARGS_CONFIG="$AFL_ICCFROMCUBE_ARGS_CONFIG"
            ;;
        fromjson|fromjson-noid)
            BINARY="$BIN_DIR/iccFromJson"
            [[ "$target" == "fromjson-noid" ]] && AFL_DIR="$AFL_BASE/afl-fromjson-noid"
            DICT="$REPO_ROOT/cfl/icc_json.dict"
            SEED_DIRS=(
                "$REPO_ROOT/fuzz/graphics/json"
                "$REPO_ROOT/cfl/corpus-icc_fromjson_fuzzer"
                "$REPO_ROOT/docs/Testing/malformed-json"
                "$REPO_ROOT/afl/iccDEV/Testing"
            )
            SEED_MAX_BYTES=262144
            SEED_DRY_RUN_TARGET=1
            SEED_FILE_TYPE_REGEX='^(JSON text data|ASCII text|Unicode text)'
            AFL_INPUT_FORMAT="text"
            AFL_MAX_LENGTH=262144
            if [[ "$target" == "fromjson-noid" ]]; then
                TARGET_NOTE="FromJson no-id lane: exercises profile ID clearing and SaveIccProfile with icNeverWriteID."
                AFL_ARGS=("@@" "${tmp_prefix}.icc" "-noid")
            else
                TARGET_NOTE="FromJson lane: bounded JSON text corpus with crash and hang screening."
                AFL_ARGS=("@@" "${tmp_prefix}.icc")
            fi
            ;;
        fromxml|fromxml-noid|fromxml-includes)
            BINARY="$BIN_DIR/iccFromXml"
            [[ "$target" == "fromxml-noid" ]] && AFL_DIR="$AFL_BASE/afl-fromxml-noid"
            DICT="$REPO_ROOT/cfl/icc_fromxml_fuzzer.dict"
            SEED_DIRS=(
                "$REPO_ROOT/fuzz/xml/icc"
                "$REPO_ROOT/fuzz/xml/icc/minimized"
                "$REPO_ROOT/cfl/corpus-icc_fromxml_fuzzer"
            )
            SEED_MAX_BYTES=262144
            SEED_DRY_RUN_TARGET=1
            AFL_INPUT_FORMAT="text"
            AFL_MAX_LENGTH=262144
            if [[ "$target" == "fromxml-includes" ]]; then
                AFL_DIR="$AFL_BASE/afl-fromxml-includes"
                FROMXML_INCLUDES_NEEDS_SUPPORT=1
                AFL_WORK_DIR="$FROMXML_INCLUDES_SUPPORT_DIR"
                SEED_FILES=()
                SEED_DIRS=()
                while IFS='|' read -r fromxml_kind fromxml_fixture fromxml_detail; do
                    [[ -z "$fromxml_kind" || "$fromxml_kind" == \#* ]] && continue
                    if [[ "$fromxml_kind" == "profile" ]]; then
                        SEED_FILES+=("$FROMXML_INCLUDES_SOURCE_DIR/$fromxml_fixture")
                    fi
                done < "$FROMXML_INCLUDES_MANIFEST"
                SEED_MAX_BYTES=1048577
                SEED_LIMIT=0
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                AFL_MAX_LENGTH=1048576
                TARGET_NOTE="FromXml include lane: 10 checked sub-1-MiB primary XML seeds run from a read-only staged TXT/XML support tree; five oversized profiles remain direct-replay fixtures and calcImport.xml is support-only."
                AFL_ARGS=("@@" "${tmp_prefix}.icc")
            elif [[ "$target" == "fromxml-noid" ]]; then
                TARGET_NOTE="FromXml no-id lane: exercises SaveIccProfile with icNeverWriteID."
                AFL_ARGS=("@@" "${tmp_prefix}.icc" "-noid")
            else
                TARGET_NOTE="FromXml lane: XML text corpus with dictionary/CmpLog-compatible bounded inputs."
                AFL_ARGS=("@@" "${tmp_prefix}.icc")
            fi
            ;;
        heifdump|heifdump-extract)
            BINARY="$BIN_DIR/iccHeifDump"
            DICT="$REPO_ROOT/cfl/icc_heifdump_fuzzer.dict"
            SEED_FILE_TYPE_REGEX='^ISO Media, (HEIF|AVIF) Image'
            SEED_INCLUDE_REGEX='\.([Aa][Vv][Ii][Ff]|[Hh][Ee][Ii][CcFf]|[Hh][Ii][Ff])$'
            SEED_MAX_BYTES=5242880
            SEED_LIMIT=200
            SEED_FIND_MAXDEPTH=3
            SEED_DRY_RUN_TARGET=1
            AFL_DISABLE_TRIM_TARGET=1
            AFL_SKIP_DETERMINISTIC_TARGET=1
            if [[ "${AFL_MAX_LENGTH_EXPLICIT:-0}" -eq 0 ]]; then
                AFL_MAX_LENGTH=5242880
            fi
            SEED_DIRS=(
                "$REPO_ROOT/afl/iccDEV/.github/ci/tooling/heif/img"
                "$REPO_ROOT/fuzz/graphics/heic"
                "$AFL_BASE/support/heif-coverage"
            )
            if [[ "$target" == "heifdump-extract" ]]; then
                BINARY="$REPO_ROOT/afl/heifdump-extract-wrapper.sh"
                AFL_DIR="$AFL_BASE/afl-heifdump-extract"
                AFL_NO_FORKSRV_TARGET=1
                AFL_SKIP_BIN_CHECK_TARGET=1
                AFL_INSTRUMENTED_BINARY="$BIN_DIR/iccHeifDump"
                SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                REQUIRED_FILES=("$BINARY" "$BIN_DIR/iccHeifDump")
                TARGET_NOTE="HEIF extraction lane: successful HEIF seeds reach exclusive raw ICC output creation in a temporary directory; trimming is disabled and deterministic inference is skipped for large ISO BMFF carriers."
                AFL_ARGS=("@@" "$BIN_DIR/iccHeifDump")
            else
                TARGET_NOTE="HEIF carrier lane: valid and malformed HEIF, HEIC, HIF, and AVIF inputs exercise rejection paths, libheif validation, ICC property extraction, and IccProfLib parsing with trimming disabled and deterministic inference skipped."
                AFL_ARGS=("@@")
            fi
            ;;
        jpegdump|jpegdump-inject)
            BINARY="$BIN_DIR/iccJpegDump"
            DICT="$REPO_ROOT/cfl/icc.dict"
            SEED_FILE_TYPE_REGEX='^JPEG image data'
            SEED_INCLUDE_REGEX='\.([Jj][Pp][Ee]?[Gg])$'
            SEED_REQUIRE_JPEG_ICC=1
            SEED_MAX_BYTES=1048576
            SEED_LIMIT=200
            SEED_FIND_MAXDEPTH=3
            AFL_MAX_LENGTH=1048576
            SEED_DIRS=(
                "$REPO_ROOT/fuzz/graphics/jpg"
            )
            if [[ "$target" == "jpegdump-inject" ]]; then
                AFL_DIR="$AFL_BASE/afl-jpegdump-inject"
                REQUIRED_FILES=("$srgb_profile")
                TARGET_NOTE="JPEG injection lane: fuzzed JPEG input with a fixed ICC profile supplied through --write-icc; only .jpg/.jpeg media with embedded ICC profiles are accepted."
                AFL_ARGS=("@@" "--write-icc" "/home/xss/research/test-profiles/sRGB_v4_ICC_preference.icc" "--output" "${tmp_prefix}.jpg")
            else
                TARGET_NOTE="JPEG dump lane: only .jpg/.jpeg media with embedded ICC profiles are accepted; raw ICC profile seeds are rejected."
                AFL_ARGS=("@@" "${tmp_prefix}.icc")
            fi
            ;;
        pawgreport|pawgreport-fast|pawgreport-text)
            BINARY="$BIN_DIR/iccPawgReport"
            [[ "$target" == "pawgreport-fast" ]] && AFL_DIR="$AFL_BASE/afl-pawgreport-fast"
            [[ "$target" == "pawgreport-text" ]] && AFL_DIR="$AFL_BASE/afl-pawgreport-text"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=1048576
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            AFL_DISABLE_TRIM_TARGET=1
            AFL_FAST_CAL_TARGET=1
            AFL_EXPAND_HAVOC_TARGET=1
            AFL_SKIP_DETERMINISTIC_TARGET=1
            if [[ "$target" == "pawgreport-fast" ]]; then
                SEED_MAX_BYTES=8192
                SEED_LIMIT=96
                TARGET_NOTE="Fast PAWG report lane: seeds <= 8 KiB, fast calibration, immediate expanded havoc, deterministic inference skipped, trimming disabled."
            elif [[ "$target" == "pawgreport-text" ]]; then
                TARGET_NOTE="PAWG text report lane: default human-readable report output with the broad ICC corpus and accelerated mutation settings."
            else
                TARGET_NOTE="PAWG report lane: broad ICC corpus up to 1 MiB, fast calibration, immediate expanded havoc, deterministic inference skipped, trimming disabled."
            fi
            if [[ "$target" == "pawgreport-text" ]]; then
                AFL_ARGS=("@@")
            else
                AFL_ARGS=("--json" "@@")
            fi
            ;;
        pngdump|pngdump-inject)
            BINARY="$BIN_DIR/iccPngDump"
            DICT="$REPO_ROOT/cfl/png.dict"
            if [[ "$target" == "pngdump-inject" ]]; then
                AFL_DIR="$AFL_BASE/afl-pngdump-inject"
                SEED_FILE_TYPE_REGEX='^PNG image data'
                SEED_MAX_BYTES=0
                SEED_LIMIT=256
                SEED_DRY_RUN_TARGET=1
                SEED_DIRS=(
                    "$REPO_ROOT/fuzz/graphics/png"
                    "$REPO_ROOT/test-profiles"
                    "$REPO_ROOT/extended-test-profiles"
                )
                REQUIRED_FILES=("$srgb_profile")
                TARGET_NOTE="PNG injection lane: fuzzed PNG input with a fixed ICC profile supplied through --write-icc; seeds are screened for crashes and hangs without a byte-size cap."
                AFL_ARGS=("@@" "--write-icc" "/home/xss/research/test-profiles/sRGB_v4_ICC_preference.icc" "--output" "${tmp_prefix}.png")
            else
                SEED_FILE_TYPE_REGEX='^PNG image data'
                SEED_MAX_BYTES=0
                SEED_LIMIT=256
                SEED_DRY_RUN_TARGET=1
                SEED_DIRS=(
                    "$REPO_ROOT/fuzz/graphics/png"
                    "$REPO_ROOT/test-profiles"
                    "$REPO_ROOT/extended-test-profiles"
                )
                TARGET_NOTE="PNG dump lane: screened PNG corpus exercises metadata and optional ICC extraction without a byte-size cap."
                AFL_ARGS=("@@" "${tmp_prefix}.icc")
            fi
            ;;
        profilevisualize|profilevisualize-fast)
            BINARY="$BIN_DIR/iccProfileVisualize"
            [[ "$target" == "profilevisualize-fast" ]] && AFL_DIR="$AFL_BASE/afl-profilevisualize-fast"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=262144
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            SEED_DRY_RUN_TARGET=1
            SEED_DRY_RUN_ISOLATE_INPUT_TARGET=1
            if [[ "$target" == "profilevisualize-fast" ]]; then
                SEED_MAX_BYTES=8192
                SEED_LIMIT=96
                AFL_DISABLE_TRIM_TARGET=1
                AFL_FAST_CAL_TARGET=1
                TARGET_NOTE="Fast ProfileVisualize lane: seeds <= 8 KiB, AFL_FAST_CAL=1, AFL_DISABLE_TRIM=1."
            else
                SEED_LIMIT=200
                TARGET_NOTE="ProfileVisualize lane: screened ICC corpus capped at 256 KiB to avoid oversized visualization seeds before long runs."
            fi
            AFL_ARGS=("@@")
            ;;
        profileplot|profileplot-graph|profileplot-raster)
            BINARY="$BIN_DIR/iccProfilePlot"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_FILES=("$fixed_plot_profile")
            SEED_MAX_BYTES=262144
            SEED_LIMIT=200
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            SEED_DRY_RUN_TARGET=1
            SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
            SEED_DRY_RUN_TIMEOUT=10
            REQUIRED_FILES=("$fixed_plot_profile")
            case "$target" in
                profileplot)
                    TARGET_NOTE="ProfilePlot list lane: enumerates every visualization descriptor and serializes the descriptor list as JSON."
                    AFL_ARGS=("@@" "list")
                    ;;
                profileplot-graph)
                    TARGET_NOTE="ProfilePlot graph lane: renders chromaticity geometry and serializes graph points, labels, and axis hints as JSON."
                    AFL_ARGS=("@@" "graph" "chroma:xy")
                    ;;
                profileplot-raster)
                    TARGET_NOTE="ProfilePlot raster lane: renders the A2B0 CLUT and writes raw samples to a per-process scratch path."
                    AFL_ARGS=("@@" "raster" "clut:A2B0" "${tmp_prefix}.raw")
                    ;;
            esac
            ;;
        roundtrip|roundtrip-mpe)
            BINARY="$BIN_DIR/iccRoundTrip"
            [[ "$target" == "roundtrip-mpe" ]] && AFL_DIR="$AFL_BASE/afl-roundtrip-mpe"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=8192
            SEED_LIMIT=96
            AFL_DISABLE_TRIM_TARGET=1
            AFL_FAST_CAL_TARGET=1
            if [[ "$target" == "roundtrip-mpe" ]]; then
                TARGET_NOTE="RoundTrip MPE lane: exercises optional rendering_intent/use_mpe args as '@@ 0 1'."
                AFL_ARGS=("@@" "0" "1")
            else
                TARGET_NOTE="RoundTrip lane: capped small seeds keep full load/save calibration tractable."
                AFL_ARGS=("@@")
            fi
            ;;
        specseptotiff|spec|specseptotiff-compress|specseptotiff-desc|specseptotiff-harvest|specseptotiff-sep|specseptotiff-short|specseptotiff-tiles|specseptotiff-bigtiff|specseptotiff-tiff|specseptotiff-split)
            BINARY="$BIN_DIR/iccSpecSepToTiff"
            if [[ "$target" == "spec" ]]; then
                AFL_DIR="$AFL_BASE/afl-spec"
            elif [[ "$target" == specseptotiff-* ]]; then
                AFL_DIR="$AFL_BASE/afl-$target"
            else
                AFL_DIR="$AFL_BASE/afl-specseptotiff"
            fi
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            SEED_MAX_BYTES=65536
            SEED_LIMIT=64
            SEED_DRY_RUN_TARGET=1
            SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
            SEED_DRY_RUN_TIMEOUT=10
            AFL_DISABLE_TRIM_TARGET=1
            AFL_FAST_CAL_TARGET=1
            [[ -z "${AFL_MAX_LENGTH:-}" ]] && AFL_MAX_LENGTH=65536
            REQUIRED_FILES=(
                "$REPO_ROOT/test-profiles/spectral/spec_001.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_002.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_003.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_004.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_005.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_006.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_007.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_008.tif"
                "$REPO_ROOT/test-profiles/spectral/spec_009.tif"
            )
            case "$target" in
                specseptotiff-compress)
                    SEED_FILES=("$REPO_ROOT/test-profiles/sRGB_v4_ICC_preference.icc")
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep compressed-output lane: screened RGB profiles and a conformant bootstrap reach LZW output with three fixed separation TIFFs."
                    AFL_ARGS=("${tmp_prefix}.tif" "1" "0" "/home/xss/research/afl/support/specseptotiff-input/spec_00" "1" "3" "1" "@@")
                    ;;
                specseptotiff-desc)
                    SEED_FILES=("$REPO_ROOT/test-profiles/sRGB_v4_ICC_preference.icc")
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep descending lane: screened RGB profiles and a conformant bootstrap reach reverse iteration with start=3, end=1, increment=-1."
                    AFL_ARGS=("${tmp_prefix}.tif" "0" "0" "/home/xss/research/afl/support/specseptotiff-input/spec_00" "3" "1" "-1" "@@")
                    ;;
                specseptotiff-harvest)
                    SEED_FILES=("$REPO_ROOT/fuzz/graphics/icc/Turquoise-Magenta-Yellow-Violet-Green-Blue-Orange-BlueGreen_output.icc")
                    SEED_MAX_BYTES=2097152
                    if [[ "${AFL_MAX_LENGTH_EXPLICIT:-0}" -eq 0 ]]; then
                        AFL_MAX_LENGTH=2097152
                    fi
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep gray300 lane: a conformant 8CLR bootstrap reaches large-row conversion while screened 8-channel profiles exercise validation."
                    REQUIRED_FILES=(
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_1"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_2"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_3"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_4"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_5"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_6"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_7"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300/spec_8"
                    )
                    AFL_ARGS=("${tmp_prefix}.tif" "0" "0" "/home/xss/research/fuzz/graphics/spectral/specsep-harvest-gray300/spec_" "1" "8" "1" "@@")
                    ;;
                specseptotiff-short)
                    SEED_FILES=("$REPO_ROOT/test-profiles/sRGB_v4_ICC_preference.icc")
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep short-range lane: screened RGB profiles and a conformant bootstrap cover the three-channel ascending range."
                    AFL_ARGS=("${tmp_prefix}.tif" "0" "0" "/home/xss/research/afl/support/specseptotiff-input/spec_00" "1" "3" "1" "@@")
                    ;;
                specseptotiff-sep)
                    SEED_FILES=("$REPO_ROOT/test-profiles/sRGB_v4_ICC_preference.icc")
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep separated-plane lane: screened RGB profiles and a conformant bootstrap reach planar output."
                    AFL_ARGS=("${tmp_prefix}.tif" "0" "1" "/home/xss/research/afl/support/specseptotiff-input/spec_00" "1" "3" "1" "@@")
                    ;;
                specseptotiff-tiles)
                    SEED_FILES=("$REPO_ROOT/test-profiles/sRGB_v4_ICC_preference.icc")
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep tiled-output lane: screened RGB profiles and a conformant bootstrap reach 16x16 tile creation and tile-band writes."
                    AFL_ARGS=("--tiles" "16" "16" "${tmp_prefix}.tif" "0" "0" "/home/xss/research/afl/support/specseptotiff-input/spec_00" "1" "3" "1" "@@")
                    ;;
                specseptotiff-bigtiff)
                    SEED_FILES=("$REPO_ROOT/test-profiles/sRGB_v4_ICC_preference.icc")
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep BigTIFF lane: screened RGB profiles and a conformant bootstrap reach 64-bit output-directory creation."
                    AFL_ARGS=("--bigtiff" "${tmp_prefix}.tif" "0" "0" "/home/xss/research/afl/support/specseptotiff-input/spec_00" "1" "3" "1" "@@")
                    ;;
                specseptotiff-tiff)
                    BINARY="$REPO_ROOT/afl/specsep-tiff-wrapper.sh"
                    DICT="$REPO_ROOT/cfl/icc_tiffdump_fuzzer.dict"
                    TARGET_NOTE="SpecSep TIFF-input lane: wrapper stages @@ as one channel and invokes iccSpecSepToTiff with output, compression=0, planar=0, prefix, start=1, end=1, increment=1."
                    AFL_NO_FORKSRV_TARGET=1
                    AFL_SKIP_BIN_CHECK_TARGET=1
                    SEED_FILE_TYPE_REGEX='^(TIFF image data|Big TIFF image data)'
                    SEED_DIRS=(
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-ci-small"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-qa-2x1"
                        "$REPO_ROOT/fuzz/graphics/spectral/specsep-harvest-gray300"
                        "$REPO_ROOT/fuzz/graphics/spectral/valid"
                        "$REPO_ROOT/fuzz/graphics/spectral/malformed"
                        "$REPO_ROOT/fuzz/graphics/tif"
                        "$REPO_ROOT/test-profiles/spectral"
                        "$REPO_ROOT/test-profiles/tiff-codecs"
                    )
                    SEED_MAX_BYTES=262144
                    SEED_LIMIT=128
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=1
                    AFL_DISABLE_TRIM_TARGET=1
                    REQUIRED_FILES=("$BINARY" "$BIN_DIR/iccSpecSepToTiff")
                    AFL_MAX_LENGTH=262144
                    AFL_ARGS=("@@")
                    ;;
                specseptotiff-split)
                    BINARY="$REPO_ROOT/afl/specsep-tiff-wrapper.sh"
                    DICT="$REPO_ROOT/cfl/icc_specsep_fuzzer.dict"
                    TARGET_NOTE="SpecSep split lane: @@ is passed directly to --split; small valid layout seeds reach the output path."
                    AFL_NO_FORKSRV_TARGET=1
                    AFL_SKIP_BIN_CHECK_TARGET=1
                    AFL_SKIP_DETERMINISTIC_TARGET=1
                    AFL_INSTRUMENTED_BINARY="$BIN_DIR/iccSpecSepToTiff"
                    # An existing campaign's bitmap must retain its map size
                    # when AFL_AUTORESUME loads the saved queue.
                    if [[ "${AFL_MAP_SIZE_EXPLICIT:-1}" -eq 0 &&
                          "${AFL_FRESH:-0}" == 0 &&
                          -f "$AFL_DIR/output/default/fuzz_bitmap" ]]; then
                        AFL_MAP_SIZE_VAL="$(stat -c %s "$AFL_DIR/output/default/fuzz_bitmap")"
                        AFL_MAP_SIZE_EXPLICIT=1
                    fi
                    SEED_FILE_TYPE_REGEX='^(TIFF image data|Big TIFF image data)'
                    SEED_DIRS=()
                    SEED_FILES=(
                        "$AFL_BASE/support/specseptotiff-split/seed-contig.tif"
                        "$AFL_BASE/support/specseptotiff-split/seed-planar.tif"
                        "$AFL_BASE/support/specseptotiff-split/seed-lzw.tif"
                        "$AFL_BASE/support/specseptotiff-split/seed-tiled.tif"
                        "$AFL_BASE/support/specseptotiff-split/seed-bigtiff.tif"
                        "$REPO_ROOT/test-profiles/hbo-specsep-bps14-TiffImg_cpp-Line411.tif"
                    )
                    SEED_MAX_BYTES=262144
                    SEED_DRY_RUN_TARGET=1
                    SEED_DRY_RUN_REQUIRE_ZERO_TARGET=0
                    AFL_DISABLE_TRIM_TARGET=1
                    REQUIRED_FILES=("$BINARY" "$BIN_DIR/iccSpecSepToTiff" "${SEED_FILES[@]}")
                    if [[ "${AFL_MAX_LENGTH_EXPLICIT:-0}" -eq 0 ]]; then
                        AFL_MAX_LENGTH=262144
                    fi
                    AFL_ARGS=("--split" "@@")
                    ;;
                *)
                    SEED_FILES=("$REPO_ROOT/fuzz/graphics/icc/Turquoise-Magenta-Yellow-Violet-Green-Blue-Orange-BlueGreen-PinkViolet_output.icc")
                    SEED_MAX_BYTES=1048576
                    if [[ "${AFL_MAX_LENGTH_EXPLICIT:-0}" -eq 0 ]]; then
                        AFL_MAX_LENGTH=1048576
                    fi
                    REQUIRED_FILES+=("${SEED_FILES[@]}")
                    TARGET_NOTE="SpecSep default lane: a conformant 9CLR bootstrap reaches nine-channel output while screened 9-channel profiles exercise validation."
                    AFL_ARGS=("${tmp_prefix}.tif" "0" "0" "/home/xss/research/afl/support/specseptotiff-input/spec_00" "1" "9" "1" "@@")
                    ;;
            esac
            ;;
        tiffdump|tiff|tiffdump-extract|tiffdump-ifd|tiffdump-list)
            BINARY="$BIN_DIR/iccTiffDump"
            [[ "$target" == "tiff" ]] && AFL_DIR="$AFL_BASE/afl-tiffdump"
            [[ "$target" == tiffdump-* ]] && AFL_DIR="$AFL_BASE/afl-$target"
            DICT="$REPO_ROOT/cfl/icc_tiffdump_fuzzer.dict"
            SEED_FILE_TYPE_REGEX='^(TIFF image data|Big TIFF image data)'
            SEED_DIRS=(
                "$AFL_BASE/afl-tiffdump/input"
                "$REPO_ROOT/fuzz/graphics/tif"
                "$REPO_ROOT/mangled-images"
                "$REPO_ROOT/test-profiles/tiff-codecs"
                "$REPO_ROOT/test-profiles"
            )
            AFL_DISABLE_TRIM_TARGET=1
            AFL_FAST_CAL_TARGET=1
            AFL_EXPAND_HAVOC_TARGET=1
            AFL_SKIP_DETERMINISTIC_TARGET=1
            if [[ "$target" == "tiffdump-extract" ]]; then
                TARGET_NOTE="TIFF ICC extraction lane: supplies argv[2] so embedded profiles are written through WriteEmbeddedIccProfile; structured-image lanes skip low-yield trimming and deterministic stages."
                AFL_ARGS=("@@" "${tmp_prefix}.icc")
            elif [[ "$target" == "tiffdump-ifd" ]]; then
                SEED_FILES=(
                    "$REPO_ROOT/test-profiles/tiff-codecs/seed-tiff-multi-ifd-3pages.tif"
                )
                SEED_DRY_RUN_TARGET=1
                TARGET_NOTE="TIFF explicit-directory lane: selects IFD 1 to exercise bounded directory traversal independently of the default first IFD."
                AFL_ARGS=("--ifd" "1" "@@")
            elif [[ "$target" == "tiffdump-list" ]]; then
                SEED_FILES=(
                    "$REPO_ROOT/test-profiles/tiff-codecs/seed-tiff-multi-ifd-3pages.tif"
                )
                SEED_DIRS=(
                    "$REPO_ROOT/test-profiles/tiff-codecs"
                    "$REPO_ROOT/fuzz/graphics/tif"
                )
                SEED_LIMIT=32
                SEED_MAX_BYTES=1048576
                SEED_DRY_RUN_TARGET=1
                # This lane has demonstrated substantial size reduction while
                # preserving directory-list coverage, unlike the dump lane.
                AFL_DISABLE_TRIM_TARGET=0
                TARGET_NOTE="TIFF directory-list lane: inventories every main-chain IFD from a bounded structural corpus without extracting or decoding pixels."
                AFL_ARGS=("--list-directories" "@@")
            else
                TARGET_NOTE="TIFF dump lane: seed corpus is filtered by file(1) to TIFF/BigTIFF inputs and advances directly to expanded havoc."
                AFL_ARGS=("@@")
            fi
            ;;
        tojson)
            BINARY="$BIN_DIR/iccToJson"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            AFL_ARGS=("@@" "${tmp_prefix}.json")
            ;;
        toxml|toxml-fast)
            BINARY="$BIN_DIR/iccToXml"
            [[ "$target" == "toxml-fast" ]] && AFL_DIR="$AFL_BASE/afl-toxml-fast"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            SEED_MAX_BYTES=8192
            SEED_LIMIT=96
            AFL_DISABLE_TRIM_TARGET=1
            AFL_FAST_CAL_TARGET=1
            if [[ "$target" == "toxml-fast" ]]; then
                TARGET_NOTE="Fast ToXml lane: seeds <= 8 KiB, AFL_FAST_CAL=1, AFL_DISABLE_TRIM=1."
            else
                TARGET_NOTE="ToXml lane: capped small seeds keep XML conversion calibration tractable."
            fi
            AFL_ARGS=("@@" "${tmp_prefix}.xml")
            ;;
        v5dspobs)
            BINARY="$BIN_DIR/iccV5DspObsToV4Dsp"
            DICT="$REPO_ROOT/cfl/icc_profile_binary.dict"
            SEED_FILES=(
                "$REPO_ROOT/test-profiles/LCDDisplay.icc"
                "$REPO_ROOT/test-profiles/Rec2020rgbSpectral.icc"
                "$REPO_ROOT/test-profiles/sRGBDisplaySpectral.icc"
                "$REPO_ROOT/test-profiles/P3DisplaySpectral.icc"
                "$REPO_ROOT/test-profiles/OLEDDisplaySpectral.icc"
                "$REPO_ROOT/test-profiles/MicroLEDSpectral.icc"
                "$REPO_ROOT/test-profiles/WideGamutSpectral.icc"
                "$REPO_ROOT/test-profiles/RGBWProjectorSpectral.icc"
            )
            SEED_DIRS=(
                "$REPO_ROOT/test-profiles"
                "$REPO_ROOT/fuzz/graphics/icc"
                "$REPO_ROOT/extended-test-profiles"
            )
            REQUIRED_FILES=("$fixed_observer" "${SEED_FILES[@]}")
            SEED_MAX_BYTES=524288
            SEED_FILE_TYPE_REGEX='^(color profile|ColorSync color profile|data)'
            TARGET_NOTE="v5 display/observer conversion lane: iccV5DspObsToV4Dsp @@ /home/xss/research/test-profiles/XYZ_float-D65_2deg-Part1.icc <output>; curated v5 display seeds are always copied."
            AFL_ARGS=("@@" "/home/xss/research/test-profiles/XYZ_float-D65_2deg-Part1.icc" "${tmp_prefix}.icc")
            ;;
        *)
            return 1
            ;;
    esac

    case "$target" in
        applynamedcmm-hybrid-pcc|dump|dump-diag|dump-read|pawgreport|pawgreport-fast|pawgreport-text|profilevisualize|profilevisualize-fast|roundtrip|roundtrip-mpe|tojson|toxml|toxml-fast)
            afl_append_ics_seed_dirs icc
            ;;
        applyprofiles-cfg)
            afl_append_ics_seed_dirs json
            ;;
        fromxml|fromxml-noid)
            afl_append_ics_seed_dirs xml
            ;;
        heifdump|heifdump-extract)
            afl_append_heif_external_seed_dirs
            ;;
        pngdump|pngdump-inject)
            afl_append_ics_seed_dirs png
            ;;
        tiffdump|tiff|tiffdump-extract|tiffdump-ifd)
            afl_append_ics_seed_dirs tif
            ;;
    esac

    if [[ "$(basename "$BINARY")" == iccApply* ||
          "$(basename "$BINARY")" == "iccBenchApply" ]]; then
        if ! afl_configure_iccapply_args "$target"; then
            echo "ERROR: Missing apply-tool argv config for target: $target" >&2
            return 1
        fi
        AFL_TARGET_ARGS_CONFIG="$AFL_ICCAPPLY_ARGS_CONFIG"
    fi
}

afl_copy_if_missing() {
    local src="$1"
    local dst="$2"

    if [[ ! -e "$dst" ]]; then
        mkdir -p "$(dirname "$dst")"
        cp -- "$src" "$dst"
    fi
}

afl_fromxml_if_missing() {
    local src="$1"
    local dst="$2"

    if [[ ! -e "$dst" ]]; then
        mkdir -p "$(dirname "$dst")"
        "$BIN_DIR/iccFromXml" "$src" "$dst" >/dev/null
    fi
}

afl_prepare_hybrid_support_files() {
    if [[ "${HYBRID_NEEDS_SUPPORT:-0}" -ne 1 ]]; then
        return 0
    fi

    if [[ ! -d "$HYBRID_SOURCE_DIR" ]]; then
        echo "ERROR: Hybrid source directory not found: $HYBRID_SOURCE_DIR" >&2
        return 1
    fi
    if [[ ! -x "$BIN_DIR/iccFromXml" || ! -x "$BIN_DIR/iccApplyProfiles" || ! -x "$BIN_DIR/iccApplyNamedCmm" ]]; then
        echo "ERROR: Hybrid AFL lanes require iccFromXml, iccApplyProfiles, and iccApplyNamedCmm in $BIN_DIR" >&2
        return 1
    fi

    mkdir -p "$HYBRID_CONFIG_DIR" "$HYBRID_DATA_DIR" "$HYBRID_ICC_DIR" "$HYBRID_RESULTS_DIR"
    if [[ ! -e "$HYBRID_SENTINEL_ICC" ]]; then
        mkdir -p "$(dirname "$HYBRID_SENTINEL_ICC")"
        printf 'not-an-icc\n' > "$HYBRID_SENTINEL_ICC"
    fi
    if [[ ! -e "$HYBRID_SENTINEL_TIFF" ]]; then
        mkdir -p "$(dirname "$HYBRID_SENTINEL_TIFF")"
        printf 'not-a-tiff\n' > "$HYBRID_SENTINEL_TIFF"
    fi
    afl_copy_if_missing "$HYBRID_SOURCE_DIR/Data/cmykGrays.txt" "$HYBRID_CMYK_DATA"
    afl_copy_if_missing "$HYBRID_SOURCE_DIR/Data/smCows380_5_780.tif" "$HYBRID_DATA_DIR/smCows380_5_780.tif"
    if [[ -f "$REPO_ROOT/fuzz/graphics/tif/1x1-rgb8--Rec2020rgbSpectral.tiff" ]]; then
        afl_copy_if_missing \
            "$REPO_ROOT/fuzz/graphics/tif/1x1-rgb8--Rec2020rgbSpectral.tiff" \
            "$HYBRID_SEARCH_TIFF"
    fi

    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/CMYK_Hybrid_Profile.xml" "$HYBRID_CMYK_PROFILE"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/MultSpectralRGB.xml" "$HYBRID_ICC_DIR/MultSpectralRGB.icc"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/Data/Lab_float-D50_2deg.xml" "$HYBRID_LAB_D50"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/Data/Lab_float-D93_2deg-MAT.xml" "$HYBRID_LAB_D93"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/Data/Lab_float-F11_2deg-MAT.xml" "$HYBRID_LAB_F11"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/Data/Lab_float-IllumA_2deg-MAT.xml" "$HYBRID_LAB_ILLUMA"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/Data/Spec380_10_730-D50_2deg.xml" "$HYBRID_SPEC_D50"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/Data/Spec400_10_700-F11_2deg-Abs.xml" "$HYBRID_SPEC_F11"
    afl_fromxml_if_missing "$HYBRID_SOURCE_DIR/Data/Spec400_10_700-IllumA_2deg-Abs.xml" "$HYBRID_SPEC_ILLUMA"

    if [[ ! -e "$HYBRID_MS_TIFF" ]]; then
        "$BIN_DIR/iccApplyProfiles" \
            -exportcfg "$HYBRID_CONFIG_DIR/makeMS_smCows.json" \
            "$HYBRID_DATA_DIR/smCows380_5_780.tif" "$HYBRID_MS_TIFF" \
            2 1 0 1 1 -embedded 3 "$HYBRID_ICC_DIR/MultSpectralRGB.icc" 10003 >/dev/null
    fi
    if [[ ! -e "$HYBRID_CMYK_REF" ]]; then
        "$BIN_DIR/iccApplyNamedCmm" \
            -exportcfganddata "$HYBRID_CONFIG_DIR/cmykGraysRef.json" \
            "$HYBRID_CMYK_DATA" 3 1 "$HYBRID_CMYK_PROFILE" 10003 \
            "$HYBRID_SPEC_D50" 3 > "$HYBRID_CMYK_REF"
    fi
}

afl_fromxml_live_references() {
    local xml_file="$1"

    awk '
        BEGIN { in_comment = 0 }
        {
            line = $0
            output = ""
            while (length(line)) {
                if (in_comment) {
                    end = index(line, "-->")
                    if (!end) {
                        line = ""
                        break
                    }
                    line = substr(line, end + 3)
                    in_comment = 0
                    continue
                }
                start = index(line, "<!--")
                if (!start) {
                    output = output line
                    line = ""
                    break
                }
                output = output substr(line, 1, start - 1)
                line = substr(line, start + 4)
                in_comment = 1
            }
            print output
        }
    ' "$xml_file" | LC_ALL=C grep -o 'Filename="[^"]*"' | sed 's/^Filename="//; s/"$//' || true
}

afl_stage_fromxml_include() {
    local source_dir="$1"
    local relative_path="$2"
    local source_file="$source_dir/$relative_path"
    local destination="$FROMXML_INCLUDES_SUPPORT_DIR/$relative_path"
    local support_real
    local destination_real
    local reference

    if [[ "$relative_path" == /* || "$relative_path" == ".." || "$relative_path" == ../* || "$relative_path" == */../* || "$relative_path" == */.. ]]; then
        echo "ERROR: Unsafe FromXml include path in manifest or fixture: $relative_path" >&2
        return 1
    fi
    support_real="$(realpath -m "$FROMXML_INCLUDES_SUPPORT_DIR")"
    destination_real="$(realpath -m "$destination")"
    if [[ "$destination_real" != "$support_real"/* ]]; then
        echo "ERROR: FromXml include escapes the support tree: $relative_path" >&2
        return 1
    fi
    if [[ ! -f "$source_file" ]]; then
        echo "ERROR: Required FromXml include not found: $source_file" >&2
        return 1
    fi
    if [[ -L "$destination" ]]; then
        echo "ERROR: Refusing symlinked FromXml support destination: $destination" >&2
        return 1
    fi

    if [[ -n "${FROMXML_STAGED_SOURCES[$relative_path]:-}" ]]; then
        if ! cmp -s "$source_file" "$destination"; then
            echo "ERROR: Conflicting FromXml include path: $relative_path" >&2
            echo "       ${FROMXML_STAGED_SOURCES[$relative_path]}" >&2
            echo "       $source_file" >&2
            return 1
        fi
        return 0
    fi

    if [[ -f "$destination" ]] && cmp -s "$source_file" "$destination"; then
        FROMXML_STAGED_SOURCES[$relative_path]="$source_file"
        if [[ "$relative_path" == *.xml ]]; then
            while IFS= read -r reference; do
                afl_stage_fromxml_include "$source_dir" "$reference"
            done < <(afl_fromxml_live_references "$source_file")
        fi
        return 0
    fi

    mkdir -p "$(dirname "$destination")"
    if [[ -e "$destination" ]]; then
        chmod u+w "$destination"
    fi
    cp -- "$source_file" "$destination"
    chmod a-w "$destination"
    FROMXML_STAGED_SOURCES[$relative_path]="$source_file"

    if [[ "$relative_path" == *.xml ]]; then
        while IFS= read -r reference; do
            afl_stage_fromxml_include "$source_dir" "$reference"
        done < <(afl_fromxml_live_references "$source_file")
    fi
}

afl_prepare_fromxml_include_support_files() {
    local kind
    local fixture
    local detail
    local source_dir
    local reference

    if [[ "${FROMXML_INCLUDES_NEEDS_SUPPORT:-0}" -ne 1 ]]; then
        return 0
    fi
    if [[ ! -f "$FROMXML_INCLUDES_MANIFEST" ]]; then
        echo "ERROR: FromXml include manifest not found: $FROMXML_INCLUDES_MANIFEST" >&2
        return 1
    fi
    if [[ ! -d "$FROMXML_INCLUDES_SOURCE_DIR" ]]; then
        echo "ERROR: FromXml include fixture root not found: $FROMXML_INCLUDES_SOURCE_DIR" >&2
        return 1
    fi

    mkdir -p "$FROMXML_INCLUDES_SUPPORT_DIR"
    declare -gA FROMXML_STAGED_SOURCES=()
    while IFS='|' read -r kind fixture detail; do
        [[ -z "$kind" || "$kind" == \#* ]] && continue
        case "$kind" in
            profile|profile-oversize|support-fragment) ;;
            *) echo "ERROR: Unknown FromXml manifest kind: $kind" >&2; return 1 ;;
        esac
        if [[ ! -f "$FROMXML_INCLUDES_SOURCE_DIR/$fixture" ]]; then
            echo "ERROR: FromXml manifest fixture not found: $fixture" >&2
            return 1
        fi
        source_dir="$(dirname "$FROMXML_INCLUDES_SOURCE_DIR/$fixture")"
        while IFS= read -r reference; do
            afl_stage_fromxml_include "$source_dir" "$reference"
        done < <(afl_fromxml_live_references "$FROMXML_INCLUDES_SOURCE_DIR/$fixture")
    done < "$FROMXML_INCLUDES_MANIFEST"
}

afl_prepare_isolated_work_files() {
    local source_file
    local relative_path
    local destination
    local repo_real
    local source_real

    if [[ "${ISOLATED_WORK_NEEDS_SUPPORT:-0}" -ne 1 ]]; then
        return 0
    fi

    repo_real="$(realpath -m "$REPO_ROOT")"
    mkdir -p "$AFL_WORK_DIR"
    for source_file in "${ISOLATED_WORK_FILES[@]}"; do
        if [[ ! -f "$source_file" ]]; then
            echo "ERROR: Required isolated-work fixture not found: $source_file" >&2
            return 1
        fi
        source_real="$(realpath -m "$source_file")"
        if [[ "$source_real" != "$repo_real"/* ]]; then
            echo "ERROR: Isolated-work fixture is outside the repository: $source_file" >&2
            return 1
        fi
        relative_path="${source_real#"$repo_real"/}"
        destination="$AFL_WORK_DIR/$relative_path"
        mkdir -p "$(dirname "$destination")"
        if [[ -L "$destination" ]]; then
            echo "ERROR: Refusing symlinked isolated-work destination: $destination" >&2
            return 1
        fi
        if [[ -e "$destination" ]]; then
            chmod u+w "$destination"
        fi
        cp -- "$source_real" "$destination"
        chmod a-w "$destination"
    done

    source_file="$REPO_ROOT/fuzz/graphics/icc/sbo-CIccCalculatorFunc-Apply-IccMpeCalc_cpp-Line3873.icc"
    if [[ -f "$source_file" ]]; then
        destination="$AFL_WORK_DIR/$(basename "$source_file")"
        if [[ -L "$destination" ]]; then
            echo "ERROR: Refusing symlinked isolated-work destination: $destination" >&2
            return 1
        fi
        if [[ -e "$destination" ]]; then
            chmod u+w "$destination"
        fi
        cp -- "$source_file" "$destination"
        chmod a-w "$destination"
    fi
}

afl_prepare_named_support_files() {
    local source_file
    local destination
    local temporary

    if [[ "${NAMED_SUPPORT_NEEDS:-0}" -ne 1 ]]; then
        return 0
    fi
    if [[ ! -x "$BIN_DIR/iccFromXml" ]]; then
        echo "ERROR: Named-color AFL lanes require iccFromXml in $BIN_DIR" >&2
        return 1
    fi

    mkdir -p "$(dirname "$NAMED_COLOR_PROFILE")"
    for source_file in NamedColor.xml NamedColorV4.xml; do
        if [[ ! -f "$NAMED_SOURCE_DIR/$source_file" ]]; then
            echo "ERROR: Named-color XML fixture not found: $NAMED_SOURCE_DIR/$source_file" >&2
            return 1
        fi
        case "$source_file" in
            NamedColor.xml) destination="$NAMED_COLOR_PROFILE" ;;
            NamedColorV4.xml) destination="$NAMED_COLOR_V4_PROFILE" ;;
        esac
        temporary="${destination}.tmp"
        rm -f -- "$temporary"
        if ! "$BIN_DIR/iccFromXml" "$NAMED_SOURCE_DIR/$source_file" "$temporary" >/dev/null; then
            rm -f -- "$temporary"
            echo "ERROR: Failed to generate named-color fixture: $destination" >&2
            return 1
        fi
        mv -f -- "$temporary" "$destination"
    done
}

afl_prepare_target_support_files() {
    local target="$1"

    afl_prepare_hybrid_support_files || return 1
    afl_prepare_fromxml_include_support_files || return 1
    afl_prepare_named_support_files || return 1
    afl_prepare_isolated_work_files || return 1

    case "$target" in
        specseptotiff|spec|specseptotiff-compress|specseptotiff-desc|specseptotiff-sep|specseptotiff-short|specseptotiff-tiles|specseptotiff-bigtiff)
            mkdir -p /home/xss/research/afl/support/specseptotiff-input
            cp -f /home/xss/research/test-profiles/spectral/spec_001.tif /home/xss/research/afl/support/specseptotiff-input/spec_001
            cp -f /home/xss/research/test-profiles/spectral/spec_002.tif /home/xss/research/afl/support/specseptotiff-input/spec_002
            cp -f /home/xss/research/test-profiles/spectral/spec_003.tif /home/xss/research/afl/support/specseptotiff-input/spec_003
            cp -f /home/xss/research/test-profiles/spectral/spec_004.tif /home/xss/research/afl/support/specseptotiff-input/spec_004
            cp -f /home/xss/research/test-profiles/spectral/spec_005.tif /home/xss/research/afl/support/specseptotiff-input/spec_005
            cp -f /home/xss/research/test-profiles/spectral/spec_006.tif /home/xss/research/afl/support/specseptotiff-input/spec_006
            cp -f /home/xss/research/test-profiles/spectral/spec_007.tif /home/xss/research/afl/support/specseptotiff-input/spec_007
            cp -f /home/xss/research/test-profiles/spectral/spec_008.tif /home/xss/research/afl/support/specseptotiff-input/spec_008
            cp -f /home/xss/research/test-profiles/spectral/spec_009.tif /home/xss/research/afl/support/specseptotiff-input/spec_009
            ;;
        heifdump|heifdump-extract)
            local generator="$REPO_ROOT/.github/scripts/generate-heif-coverage-seeds.py"
            local seed_dir="$AFL_BASE/support/heif-coverage"

            if [[ ! -x "$generator" ]]; then
                echo "ERROR: HEIF coverage seed generator is missing: $generator" >&2
                return 1
            fi
            "$generator" "$seed_dir"
            ;;
        specseptotiff-split)
            local support_dir="$AFL_BASE/support/specseptotiff-split"
            local source_prefix="$REPO_ROOT/test-profiles/spectral/spec_00"
            local staged_prefix="$support_dir/spec_00"
            local n src

            if ! "$BIN_DIR/iccSpecSepToTiff" --split --help >/dev/null 2>&1; then
                echo "ERROR: iccSpecSepToTiff does not support --split; rebuild the requested branch" >&2
                return 1
            fi
            mkdir -p "$support_dir"
            for n in 1 2 3; do
                src="${source_prefix}${n}.tif"
                if [[ ! -f "$src" ]]; then
                    echo "ERROR: Required spectral TIFF not found: $src" >&2
                    return 1
                fi
                cp -- "$src" "${staged_prefix}${n}"
            done
            rm -f -- "$support_dir/seed-contig.tif" "$support_dir/seed-planar.tif" \
                "$support_dir/seed-lzw.tif" "$support_dir/seed-tiled.tif" \
                "$support_dir/seed-bigtiff.tif"
            "$BIN_DIR/iccSpecSepToTiff" "$support_dir/seed-contig.tif" 0 0 "$staged_prefix" 1 3 1 || return 1
            "$BIN_DIR/iccSpecSepToTiff" "$support_dir/seed-planar.tif" 0 1 "$staged_prefix" 1 3 1 || return 1
            "$BIN_DIR/iccSpecSepToTiff" "$support_dir/seed-lzw.tif" 1 0 "$staged_prefix" 1 3 1 || return 1
            "$BIN_DIR/iccSpecSepToTiff" --tiles 16 16 "$support_dir/seed-tiled.tif" 0 0 "$staged_prefix" 1 3 1 || return 1
            "$BIN_DIR/iccSpecSepToTiff" --bigtiff "$support_dir/seed-bigtiff.tif" 0 0 "$staged_prefix" 1 3 1 || return 1
            if ! ICC_SPECSEP_BIN="$BIN_DIR/iccSpecSepToTiff" "$BINARY" --split "$support_dir/seed-contig.tif" >/dev/null; then
                echo "ERROR: Generated multi-sample seed did not split successfully" >&2
                return 1
            fi
            ;;
    esac
}
