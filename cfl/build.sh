#!/bin/bash -eu
#
# CFL Local Build - instrumented LibFuzzer or sanitizer corpus replay
#
# Reuses or clones iccDEV, builds static libraries, then compiles all fuzzers.
#
# Usage:  ./build.sh                         # reuse iccDEV, or clone master if absent
#         ./build.sh clean                   # remove build artifacts and exit
#         ./build.sh clean --with-patches    # clean, then rebuild with patches
#         ./build.sh --sanitizer memory
#         ./build.sh --sanitizer thread
#
# Requirements: clang-22/clang++-22, cmake 3.18+, ninja, git, libxml2-dev,
#               libtiff-dev, zlib, libclang-rt-22-dev

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=cfl/fuzzers.sh
source "$SCRIPT_DIR/fuzzers.sh"
ICCDEV_DIR="${CFL_ICCDEV_DIR:-$SCRIPT_DIR/iccDEV}"
BUILD_DIR="$ICCDEV_DIR/Build"
OUTPUT_DIR="$SCRIPT_DIR/bin"
PROFRAW_DIR="$SCRIPT_DIR/profraw"
PATCH_DIR="$SCRIPT_DIR/patches"
NPROC="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

CC="${CC:-clang-22}"
CXX="${CXX:-clang++-22}"
AR_BIN="${AR:-llvm-ar-22}"
RANLIB_BIN="${RANLIB:-llvm-ranlib-22}"
NM_BIN="${NM:-llvm-nm-22}"
WITH_PATCHES="${CFL_WITH_PATCHES:-0}"
REFRESH_ICCDEV="${CFL_REFRESH_ICCDEV:-0}"
KEEP_ICCDEV="${CFL_KEEP_ICCDEV:-0}"
ICCDEV_REF="${CFL_ICCDEV_REF:-master}"
ICCDEV_REF_EXPLICIT=0
[[ -n "${CFL_ICCDEV_REF:-}" ]] && ICCDEV_REF_EXPLICIT=1
SANITIZER_MODE="${CFL_SANITIZER:-address}"
TARGET_FUZZER=""
DEFAULT_ICCDEV_DIR="$SCRIPT_DIR/iccDEV"
BUILD_AFTER_CLEAN=0
PAWG_FUZZER_SMOOTHNESS_CORNERS=4194304
PAWG_FUZZER_CXXFLAGS=()

# Sanitizer + debug + instrumentation + coverage flags
COMMON_CFLAGS="-g3 -O0 -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror"
COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
SANITIZER_FLAGS=""
FUZZER_FLAGS=""
FUZZER_LINK_FLAGS=""
CMAKE_LINK_FLAGS=""
ENABLE_FUZZING_VALUE="ON"
ENABLE_SHARED_LIBS_VALUE="ON"
MSAN_LIBCXX_PREFIX="$SCRIPT_DIR/third_party/install-msan-libcxx"
MSAN_DEPS_PREFIX="$SCRIPT_DIR/third_party/install-msan-deps"
MSAN_DEPS_SOURCE_DIR="$SCRIPT_DIR/third_party/sources-msan-deps"
MSAN_DEPS_BUILD_DIR="$SCRIPT_DIR/third_party/build-msan-deps"
HEIF_SOURCE_DIR="$SCRIPT_DIR/third_party/sources"
HEIF_BUILD_DIR=""
HEIF_PREFIX=""
MSAN_CXX_FLAGS=""
XML_CFLAGS=""
XML_LIBS=""

configure_sanitizer() {
  COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
  FUZZER_LINK_FLAGS=""
  CMAKE_LINK_FLAGS=""
  ENABLE_FUZZING_VALUE="ON"
  ENABLE_SHARED_LIBS_VALUE="ON"
  case "$SANITIZER_MODE" in
    address)
      OUTPUT_DIR="$SCRIPT_DIR/bin"
      SANITIZER_FLAGS="-fsanitize=address,undefined,integer,float-divide-by-zero,float-cast-overflow -fsanitize=fuzzer-no-link"
      FUZZER_FLAGS="-fsanitize=fuzzer,address,undefined,integer,float-divide-by-zero,float-cast-overflow"
      if [[ -f "$ICCDEV_DIR/.github/ci/ubsan-ignorelist.txt" ]]; then
        SANITIZER_FLAGS+=" -fsanitize-ignorelist=$ICCDEV_DIR/.github/ci/ubsan-ignorelist.txt"
        FUZZER_FLAGS+=" -fsanitize-ignorelist=$ICCDEV_DIR/.github/ci/ubsan-ignorelist.txt"
      fi
      ;;
    thread)
      OUTPUT_DIR="$SCRIPT_DIR/bin-tsan"
      SANITIZER_FLAGS="-fsanitize=thread"
      FUZZER_FLAGS="-fsanitize=thread"
      COVERAGE_FLAGS=""
      ENABLE_FUZZING_VALUE="OFF"
      ;;
    memory)
      OUTPUT_DIR="$SCRIPT_DIR/bin-msan"
      COVERAGE_FLAGS=""
      SANITIZER_FLAGS="-fsanitize=memory -fsanitize-memory-track-origins=2 -fsanitize=fuzzer-no-link -fPIC"
      FUZZER_FLAGS="-fsanitize=fuzzer-no-link,memory -fsanitize-memory-track-origins=2 -fPIE"
      MSAN_CXX_FLAGS="-nostdinc++ -isystem $MSAN_LIBCXX_PREFIX/include/c++/v1"
      FUZZER_LINK_FLAGS="$MSAN_LIBCXX_PREFIX/lib/libclang_rt.fuzzer.a -pie -stdlib=libc++ -L$MSAN_LIBCXX_PREFIX/lib"
      CMAKE_LINK_FLAGS="-stdlib=libc++ -L$MSAN_LIBCXX_PREFIX/lib"
      # The instrumented libc++ runtime is a static non-PIC archive. Linking it
      # into iccDEV shared libraries fails with local-exec TLS relocations; MSan
      # consumers are therefore built against the instrumented static targets.
      ENABLE_SHARED_LIBS_VALUE="OFF"
      ;;
    *)
      echo "[FAIL] ERROR: unsupported sanitizer '$SANITIZER_MODE' (use address, memory, or thread)" >&2
      exit 1
      ;;
  esac
  CFLAGS_LIB="$COMMON_CFLAGS $SANITIZER_FLAGS $COVERAGE_FLAGS"
  CXXFLAGS_FUZZER="$COMMON_CFLAGS $FUZZER_FLAGS $COVERAGE_FLAGS $MSAN_CXX_FLAGS -std=c++17 -frtti"
}

INCLUDE_FLAGS="-I$ICCDEV_DIR/IccProfLib -I$ICCDEV_DIR/IccXML/IccLibXML"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/Tools/CmdLine"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/Tools/CmdLine/IccCommon"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/Tools/CmdLine/IccApplyProfiles"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/Tools/CmdLine/IccSpecSepToTiff"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/Tools/CmdLine/IccHeifDump"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/Tools/CmdLine/IccPawgReport"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/Tools/CmdLine/IccProfilePlot"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/IccConnect/IccLibConnect"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$ICCDEV_DIR/IccJSON/IccLibJSON"
INCLUDE_FLAGS="$INCLUDE_FLAGS -I$BUILD_DIR/IccConnect -I$BUILD_DIR/IccJSON"

# Upstream cmake may set CMAKE_DEBUG_POSTFIX="d" for Debug builds.
LIB_PROF="$BUILD_DIR/IccProfLib/libIccProfLib2-static.a"
LIB_XML="$BUILD_DIR/IccXML/libIccXML2-static.a"
LIB_CONNECT="$BUILD_DIR/IccConnect/libIccConnect2-static.a"
LIB_JSON="$BUILD_DIR/IccJSON/libIccJSON2-static.a"
[ ! -f "$LIB_PROF" ] && LIB_PROF="$BUILD_DIR/IccProfLib/libIccProfLib2-staticd.a"
[ ! -f "$LIB_XML" ] && LIB_XML="$BUILD_DIR/IccXML/libIccXML2-staticd.a"
[ ! -f "$LIB_CONNECT" ] && LIB_CONNECT="$BUILD_DIR/IccConnect/libIccConnect2-staticd.a"
[ ! -f "$LIB_JSON" ] && LIB_JSON="$BUILD_DIR/IccJSON/libIccJSON2-staticd.a"

# Core fuzzers (IccProfLib only), mapped to upstream iccDEV tools.
CORE_FUZZERS=(
  icc_proflib_fuzzer
  icc_v5dspobs_fuzzer
  icc_roundtrip_fuzzer
  icc_dump_fuzzer
  icc_link_fuzzer
  icc_fromcube_fuzzer
)

# IccConnect library fuzzers.
CONNECT_FUZZERS=(
  icc_applynamedcmm_fuzzer
  icc_applysearch_fuzzer
  icc_applysearch_weight_fuzzer
  icc_connect_fuzzer
)

# IccJSON library fuzzers.
JSON_FUZZERS=(
  icc_fromjson_fuzzer
  icc_tojson_fuzzer
)

# XML fuzzers (IccProfLib + IccXML + libxml2)
XML_FUZZERS=(
  icc_fromxml_fuzzer
  icc_toxml_fuzzer
)

# TIFF fuzzers (IccProfLib + TiffImg.o + libtiff)
TIFF_FUZZERS=(
  icc_applyprofiles_fuzzer
  icc_applyprofiles_row_fuzzer
  icc_specsep_fuzzer
  icc_tiffdump_fuzzer
)

# Media/report fuzzers for ICC-bearing image/report tool surfaces.
HEIF_FUZZERS=(
  icc_heifdump_fuzzer
)

JPEG_FUZZERS=(
  icc_jpegdump_fuzzer
)

PNG_FUZZERS=(
  icc_pngdump_fuzzer
)

REPORT_FUZZERS=(
  icc_pawgreport_fuzzer
)

# Data-first profile visualization API fuzzer.
PROFILE_VISUALIZE_FUZZERS=(
  icc_profilevisualize_fuzzer
)

TIFFIMG_SRC="$ICCDEV_DIR/Tools/CmdLine/IccApplyProfiles/TiffImg.cpp"
TIFFIMG_OBJ="$SCRIPT_DIR/.build_tmp/TiffImg.o"
SPECSEP_SPLIT_SRC="$ICCDEV_DIR/Tools/CmdLine/IccSpecSepToTiff/IccSpecSepSplit.cpp"
SPECSEP_STAGING_SRC="$ICCDEV_DIR/Tools/CmdLine/IccSpecSepToTiff/IccSpecSepStaging.cpp"
TIFF_CFLAGS=""
TIFF_LIBS=""
PNG_CFLAGS=""
PNG_LIBS=""
HEIF_CFLAGS=""
HEIF_LIBS=""
ZLIB_LIBS=""
PAWG_SRC="$ICCDEV_DIR/Tools/CmdLine/IccPawgReport/PawgReport.cpp"
PAWG_OBJ="$SCRIPT_DIR/.build_tmp/PawgReport.o"
ICC_VIZ_MODEL_SRC="$ICCDEV_DIR/Tools/CmdLine/IccProfilePlot/IccVizModel.cpp"
ICC_VIZ_MODEL_OBJ="$SCRIPT_DIR/.build_viz_tmp/IccVizModel.o"

banner() {
  echo ""
  echo "========================================"
  echo "  $1"
  echo "========================================"
}

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \?//'
  echo ""
  echo "Options:"
  echo "  clean             remove build artifacts; continue when build options follow"
  echo "  --with-patches    apply local patches from cfl/patches"
  echo "  --target NAME     build only one named fuzzer (for example, icc_specsep_fuzzer)"
  echo "  --branch REF      use the named iccDEV branch or tag (default: master)"
  echo "                    existing checkout must match REF unless refreshed"
  echo "  --ref REF         alias for --branch"
  echo "  --keep-iccdev     preserve current cfl/iccDEV source edits"
  echo "  --sanitizer MODE  address (default), memory, or thread"
  echo "                    memory writes bin-msan/; thread writes bin-tsan/"
  echo "  --refresh-iccdev  fetch the selected iccDEV ref and reset the nested checkout"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    clean)
      CLEAN=1
      shift
      ;;
    --target)
      if [[ $# -lt 2 || "$2" == --* ]]; then
        echo "[FAIL] ERROR: --target requires a fuzzer name" >&2
        exit 1
      fi
      TARGET_FUZZER="$(cfl_normalize_fuzzer "$2")" || {
        echo "[FAIL] ERROR: unknown fuzzer target: $2" >&2
        exit 1
      }
      BUILD_AFTER_CLEAN=1
      shift 2
      ;;
    --with-patches)
      WITH_PATCHES=1
      BUILD_AFTER_CLEAN=1
      shift
      ;;
    --branch|--ref)
      if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
        echo "[FAIL] ERROR: $1 requires an iccDEV branch or tag"
        exit 1
      fi
      ICCDEV_REF="$2"
      ICCDEV_REF_EXPLICIT=1
      BUILD_AFTER_CLEAN=1
      shift 2
      ;;
    --keep-iccdev)
      KEEP_ICCDEV=1
      BUILD_AFTER_CLEAN=1
      shift
      ;;
    --sanitizer)
      if [[ $# -lt 2 || "$2" == --* ]]; then
        echo "[FAIL] ERROR: --sanitizer requires address, memory, or thread"
        exit 1
      fi
      SANITIZER_MODE="$2"
      BUILD_AFTER_CLEAN=1
      shift 2
      ;;
    --refresh-iccdev)
      REFRESH_ICCDEV=1
      BUILD_AFTER_CLEAN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[FAIL] ERROR: unknown argument: $1"
      usage
      exit 1
      ;;
  esac
done

group_selected() {
  [[ -z "$TARGET_FUZZER" ]] && return 0
  local name
  for name in "$@"; do
    [[ "$name" == "$TARGET_FUZZER" ]] && return 0
  done
  return 1
}

case "$SANITIZER_MODE" in
  address|asan) SANITIZER_MODE=address ;;
  memory|msan) SANITIZER_MODE=memory ;;
  thread|tsan) SANITIZER_MODE=thread ;;
  *)
    echo "[FAIL] ERROR: unsupported sanitizer '$SANITIZER_MODE' (use address, memory, or thread)" >&2
    exit 1
    ;;
esac
configure_sanitizer

if [[ "$SANITIZER_MODE" == "memory" ]]; then
  HEIF_BUILD_DIR="$MSAN_DEPS_BUILD_DIR"
  HEIF_PREFIX="$MSAN_DEPS_PREFIX"
  HEIF_SANITIZER_SYMBOL="__msan_"
else
  HEIF_BUILD_DIR="$SCRIPT_DIR/third_party/build-heif-$SANITIZER_MODE"
  HEIF_PREFIX="$SCRIPT_DIR/third_party/install-heif-$SANITIZER_MODE"
  if [[ "$SANITIZER_MODE" == "address" ]]; then
    HEIF_SANITIZER_SYMBOL="__asan_"
  else
    HEIF_SANITIZER_SYMBOL="__tsan_"
  fi
fi
HEIF_EXTRA_C_FLAGS="$COVERAGE_FLAGS"
if [[ "$SANITIZER_MODE" == "address" ]]; then
  HEIF_EXTRA_C_FLAGS+=" -fsanitize=fuzzer-no-link"
fi

if [[ "$SANITIZER_MODE" == "memory" ]]; then
  XML_CFLAGS="-I$MSAN_DEPS_PREFIX/include/libxml2"
  XML_LIBS="$MSAN_DEPS_PREFIX/lib/libxml2.a -lm"
  TIFF_CFLAGS="-I$MSAN_DEPS_PREFIX/include"
  TIFF_LIBS="$MSAN_DEPS_PREFIX/lib/libtiff.a $MSAN_DEPS_PREFIX/lib/libjpeg.a -lm"
  PNG_CFLAGS="-I$MSAN_DEPS_PREFIX/include"
  PNG_LIBS="$MSAN_DEPS_PREFIX/lib/libpng.a"
  ZLIB_LIBS="$MSAN_DEPS_PREFIX/lib/libz.a"
else
  XML_CFLAGS="$(pkg-config --cflags libxml-2.0 2>/dev/null || echo '-I/usr/include/libxml2')"
  XML_LIBS="$(pkg-config --libs libxml-2.0 2>/dev/null || echo '-lxml2')"
  TIFF_CFLAGS="$(pkg-config --cflags libtiff-4 2>/dev/null || true)"
  TIFF_LIBS="$(pkg-config --libs libtiff-4 2>/dev/null || echo '-ltiff')"
  PNG_CFLAGS="$(pkg-config --cflags libpng 2>/dev/null || true)"
  PNG_LIBS="$(pkg-config --libs libpng 2>/dev/null || echo '-lpng')"
  ZLIB_LIBS="$(pkg-config --libs zlib 2>/dev/null || echo '-lz')"
fi
INCLUDE_FLAGS="$INCLUDE_FLAGS $XML_CFLAGS"

if [[ "$REFRESH_ICCDEV" = "1" && "$KEEP_ICCDEV" = "1" ]]; then
  echo "[FAIL] ERROR: --refresh-iccdev and --keep-iccdev are mutually exclusive"
  exit 1
fi

if [[ "$ICCDEV_DIR" != "$DEFAULT_ICCDEV_DIR" && "$REFRESH_ICCDEV" = "1" ]]; then
  echo "[FAIL] ERROR: refusing --refresh-iccdev for external CFL_ICCDEV_DIR" >&2
  exit 1
fi

if [[ -z "$ICCDEV_REF" ]]; then
  echo "[FAIL] ERROR: iccDEV branch/ref must not be empty"
  exit 1
fi

if [[ "$WITH_PATCHES" != "0" && "$WITH_PATCHES" != "1" ]]; then
  echo "[FAIL] ERROR: CFL_WITH_PATCHES must be 0 or 1"
  exit 1
fi

if [[ "$WITH_PATCHES" = "1" ]]; then
  PAWG_FUZZER_CXXFLAGS+=(
    "-O1"
    "-DICCDEV_PAWG_MAX_SMOOTHNESS_INTERPOLATION_CORNERS=${PAWG_FUZZER_SMOOTHNESS_CORNERS}u"
  )
fi

if [ "${CLEAN:-0}" = "1" ]; then
  banner "Cleaning build artifacts"
  rm -rf "${SCRIPT_DIR:?}/bin" "${SCRIPT_DIR:?}/bin-msan" \
    "${SCRIPT_DIR:?}/bin-tsan" "${SCRIPT_DIR:?}/.build_tmp" \
    "${SCRIPT_DIR:?}/.build_viz_tmp"
  if [[ "$ICCDEV_DIR" == "$DEFAULT_ICCDEV_DIR" ]]; then
    rm -rf "$ICCDEV_DIR"
  else
    echo "Preserving external CFL_ICCDEV_DIR: $ICCDEV_DIR"
  fi
  echo "[OK] Clean complete"
  if [[ "$BUILD_AFTER_CLEAN" = "0" ]]; then
    exit 0
  fi
fi

if [[ "$ICCDEV_REF_EXPLICIT" = "1" && "$REFRESH_ICCDEV" != "1" &&
      -e "$ICCDEV_DIR/.git" ]]; then
  requested_ref=""
  for candidate in "refs/heads/$ICCDEV_REF" "refs/tags/$ICCDEV_REF" \
      "refs/remotes/origin/$ICCDEV_REF"; do
    if git -C "$ICCDEV_DIR" show-ref --verify --quiet "$candidate"; then
      requested_ref="$candidate"
      break
    fi
  done
  if [[ -z "$requested_ref" ]]; then
    echo "[FAIL] ERROR: requested iccDEV ref is not available locally: $ICCDEV_REF" >&2
    echo "       Use --refresh-iccdev to fetch it." >&2
    exit 1
  fi
  requested_commit="$(git -C "$ICCDEV_DIR" rev-parse "$requested_ref^{commit}")"
  current_commit="$(git -C "$ICCDEV_DIR" rev-parse HEAD)"
  if [[ "$current_commit" != "$requested_commit" ]]; then
    echo "[FAIL] ERROR: existing iccDEV checkout does not match $ICCDEV_REF" >&2
    echo "       Current: $current_commit" >&2
    echo "       Requested: $requested_commit" >&2
    echo "       Select the local ref first, or use --refresh-iccdev to fetch and reset it." >&2
    exit 1
  fi
fi

for tool in "$CC" "$CXX" cmake pkg-config; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[FAIL] ERROR: $tool not found. Install it and retry."
    exit 1
  fi
done

if [[ "$SANITIZER_MODE" == "memory" ]]; then
  CC="$CC" CXX="$CXX" "$SCRIPT_DIR/third_party/build-msan-libcxx.sh"
  AFL_THIRD_PARTY_SOURCE_DIR="$MSAN_DEPS_SOURCE_DIR" \
  AFL_THIRD_PARTY_BUILD_DIR="$MSAN_DEPS_BUILD_DIR" \
  AFL_THIRD_PARTY_PREFIX="$MSAN_DEPS_PREFIX" \
  AFL_THIRD_PARTY_SANITIZER=memory \
  AFL_THIRD_PARTY_SKIP_LIBCXX=1 \
  AFL_THIRD_PARTY_EXTRA_C_FLAGS="-fsanitize=fuzzer-no-link" \
  AFL_THIRD_PARTY_EXTRA_CXX_FLAGS="$MSAN_CXX_FLAGS -stdlib=libc++" \
  AFL_THIRD_PARTY_EXTRA_LINK_FLAGS="-stdlib=libc++ -L$MSAN_LIBCXX_PREFIX/lib" \
  AFL_THIRD_PARTY_JOBS="$NPROC" \
  CC="$CC" CXX="$CXX" AR="$AR_BIN" RANLIB="$RANLIB_BIN" NM="$NM_BIN" \
    "$SCRIPT_DIR/../afl/third_party/build.sh"
  if [[ ! -f "$MSAN_LIBCXX_PREFIX/lib/libc++.a" ||
        ! -f "$MSAN_LIBCXX_PREFIX/lib/libclang_rt.fuzzer.a" ]]; then
    echo "[FAIL] ERROR: incomplete instrumented MSan C++ runtime: $MSAN_LIBCXX_PREFIX/lib" >&2
    exit 1
  fi
  for archive in libxml2.a libz.a libjpeg.a libpng.a libtiff.a libheif.a; do
    if [[ ! -f "$MSAN_DEPS_PREFIX/lib/$archive" ]] ||
       ! grep -a -q '__msan_' "$MSAN_DEPS_PREFIX/lib/$archive"; then
      echo "[FAIL] ERROR: incomplete instrumented MSan dependency: $MSAN_DEPS_PREFIX/lib/$archive" >&2
      exit 1
    fi
  done
elif group_selected "${HEIF_FUZZERS[@]}"; then
  AFL_THIRD_PARTY_SOURCE_DIR="$HEIF_SOURCE_DIR" \
  AFL_THIRD_PARTY_BUILD_DIR="$HEIF_BUILD_DIR" \
  AFL_THIRD_PARTY_PREFIX="$HEIF_PREFIX" \
  AFL_THIRD_PARTY_SANITIZER="$SANITIZER_MODE" \
  AFL_THIRD_PARTY_SKIP_LIBCXX=1 \
  AFL_THIRD_PARTY_EXTRA_C_FLAGS="$HEIF_EXTRA_C_FLAGS" \
  AFL_THIRD_PARTY_JOBS="$NPROC" \
  CC="$CC" CXX="$CXX" AR="$AR_BIN" RANLIB="$RANLIB_BIN" NM="$NM_BIN" \
    "$SCRIPT_DIR/../afl/third_party/build.sh" --only-libheif
fi

if group_selected "${HEIF_FUZZERS[@]}" &&
   { [[ ! -f "$HEIF_PREFIX/lib/libheif.a" ]] ||
     ! grep -a -q "$HEIF_SANITIZER_SYMBOL" "$HEIF_PREFIX/lib/libheif.a"; }; then
  echo "[FAIL] ERROR: missing instrumented static libheif: $HEIF_PREFIX/lib/libheif.a" >&2
  exit 1
fi
if group_selected "${HEIF_FUZZERS[@]}" &&
   [[ "$SANITIZER_MODE" == "address" ]] &&
   ! grep -a -q '__sanitizer_cov_' "$HEIF_PREFIX/lib/libheif.a"; then
  echo "[FAIL] ERROR: static libheif lacks LibFuzzer coverage instrumentation" >&2
  exit 1
fi
if group_selected "${HEIF_FUZZERS[@]}"; then
  HEIF_CFLAGS="-I$HEIF_PREFIX/include -DLIBHEIF_STATIC_BUILD"
  HEIF_LIBS="$HEIF_PREFIX/lib/libheif.a"
fi

# Verify the selected sanitizer runtime is available.
SANITIZER_TEST=$(mktemp /tmp/cfl_sanitizer_test.XXXXXX.cpp)
trap 'rm -f "$SANITIZER_TEST"' EXIT
echo 'int main(){}' > "$SANITIZER_TEST"
case "$SANITIZER_MODE" in
  address) RUNTIME_FLAGS=("-fsanitize=address,undefined") ;;
  memory) RUNTIME_FLAGS=("-fsanitize=memory") ;;
  thread) RUNTIME_FLAGS=("-fsanitize=thread") ;;
esac
if ! "$CXX" "${RUNTIME_FLAGS[@]}" "$SANITIZER_TEST" -o /dev/null 2>/dev/null; then
  CLANG_VER=$($CXX --version | grep -oP '\d+' | head -1)
  echo "[FAIL] ERROR: Clang sanitizer runtime not found."
  echo ""
  echo "   The $SANITIZER_MODE sanitizer runtime library is required but missing."
  echo "   On Ubuntu/Debian, install it with:"
  echo ""
  echo "     sudo apt install libclang-rt-${CLANG_VER}-dev"
  echo ""
  echo "   This provides the Clang sanitizer and fuzzer runtimes."
  exit 1
fi
rm -f "$SANITIZER_TEST"
trap - EXIT

banner "CFL Fuzzer Build - $SANITIZER_MODE instrumentation"
echo "Compiler:  $($CXX --version | head -1)"
echo "CMake:     $(cmake --version | head -1)"
echo "Cores:     $NPROC"
echo "Output:    $OUTPUT_DIR"
if [[ "$ICCDEV_REF_EXPLICIT" = "1" || "$REFRESH_ICCDEV" = "1" ]]; then
  echo "iccDEV ref: $ICCDEV_REF"
else
  echo "iccDEV ref: existing checkout (master if absent)"
fi
echo "Sanitizer: $SANITIZER_MODE"
echo "Target:    ${TARGET_FUZZER:-all}"
echo ""
echo "Flags:"
echo "  Library:  $CFLAGS_LIB"
echo "  Fuzzer:   $CXXFLAGS_FUZZER"
if [[ "$SANITIZER_MODE" == "memory" ]]; then
  echo "  C++ MSan: $MSAN_CXX_FLAGS"
  echo "  Dependency MSan: $MSAN_DEPS_PREFIX/lib"
fi
echo "  Coverage: $COVERAGE_FLAGS"

banner "Step 1: iccDEV source"
if [[ -e "$ICCDEV_DIR/.git" ]] &&
   git -C "$ICCDEV_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [ "$REFRESH_ICCDEV" = "1" ]; then
    echo "Refreshing existing checkout from origin/$ICCDEV_REF"
    git -C "$ICCDEV_DIR" fetch --depth 1 origin "$ICCDEV_REF"
    git -C "$ICCDEV_DIR" checkout -B "$ICCDEV_REF" FETCH_HEAD
    git -C "$ICCDEV_DIR" reset --hard FETCH_HEAD
    git -C "$ICCDEV_DIR" clean -fd
  else
    echo "Using existing checkout: $(cd "$ICCDEV_DIR" && git rev-parse --short HEAD)"
  fi
else
  if [[ "$ICCDEV_DIR" != "$DEFAULT_ICCDEV_DIR" ]]; then
    echo "[FAIL] ERROR: external CFL_ICCDEV_DIR is not a Git worktree: $ICCDEV_DIR" >&2
    exit 1
  fi
  echo "Cloning iccDEV ref: $ICCDEV_REF"
  rm -rf "$ICCDEV_DIR"
  git clone --branch "$ICCDEV_REF" --depth 1 https://github.com/InternationalColorConsortium/iccDEV.git "$ICCDEV_DIR"
fi
echo "Branch: $(cd "$ICCDEV_DIR" && git rev-parse --abbrev-ref HEAD)"
echo "Commit: $(cd "$ICCDEV_DIR" && git rev-parse --short HEAD)"

if [ "$KEEP_ICCDEV" = "1" ]; then
  echo "Preserving current cfl/iccDEV source edits"
else
  (cd "$ICCDEV_DIR" && git checkout -- . 2>/dev/null)
fi

patch_semantically_applied()
{
  case "$1" in
    023-tiff-elastic-decode-buffer.patch)
      grep -Fq \
        'const unsigned int kDefaultTiffDecodeBufferBytes = std::numeric_limits<unsigned int>::max();' \
        "$ICCDEV_DIR/Tools/CmdLine/IccApplyProfiles/TiffImg.cpp" &&
      grep -Fq 'const uint64_t stripCount = TIFFNumberOfStrips(m_hTif);' \
        "$ICCDEV_DIR/Tools/CmdLine/IccApplyProfiles/TiffImg.cpp" &&
      grep -Fq 'offset > sourceSize || count > sourceSize - offset)' \
        "$ICCDEV_DIR/Tools/CmdLine/IccApplyProfiles/TiffImg.cpp" &&
      grep -Fq 'Zero imposes no policy cap beyond the 32-bit buffer interface. Set' \
        "$ICCDEV_DIR/Tools/CmdLine/IccApplyProfiles/TiffImg.h"
      ;;
    *)
      return 1
      ;;
  esac
}

if [ "$WITH_PATCHES" = "1" ]; then
  skipped_patches=0
  shopt -s nullglob
  cfl_patches=("$PATCH_DIR"/*.patch)
  shopt -u nullglob
  for patch_path in "${cfl_patches[@]}"; do
    patch_name="$(basename "$patch_path")"
    if [ "$KEEP_ICCDEV" != "1" ]; then
      while read -r patch_action patch_word patch_mode patch_created_path; do
        if [[ "$patch_action" == "create" &&
              "$patch_word" == "mode" &&
              -e "$ICCDEV_DIR/$patch_created_path" ]] &&
           ! git -C "$ICCDEV_DIR" cat-file -e \
               "HEAD:$patch_created_path" >/dev/null 2>&1; then
          git -C "$ICCDEV_DIR" reset -q -- "$patch_created_path" 2>/dev/null || true
          rm -f -- "$ICCDEV_DIR/$patch_created_path"
          echo "[OK] Removed stale patch-created path: $patch_created_path"
        fi
      done < <(git -C "$ICCDEV_DIR" apply --summary "$patch_path")
    fi
    if git -C "$ICCDEV_DIR" apply --check "$patch_path" >/dev/null 2>&1; then
      git -C "$ICCDEV_DIR" apply "$patch_path"
      echo "[OK] Applied: $patch_name"
    elif git -C "$ICCDEV_DIR" apply --reverse --check "$patch_path" >/dev/null 2>&1; then
      echo "[OK] Already applied: $patch_name"
    elif patch_semantically_applied "$patch_name"; then
      echo "[OK] Already applied (semantic): $patch_name"
    else
      echo "[WARN] Skipping incompatible patch: $patch_name"
      git -C "$ICCDEV_DIR" apply --check "$patch_path" || true
      skipped_patches=$((skipped_patches + 1))
    fi
  done
  if [ "$skipped_patches" -gt 0 ]; then
    echo "[WARN] Skipped $skipped_patches incompatible optional patch(es)"
  fi
else
  echo "Patch application disabled"
fi

# A refreshed or newly cloned checkout can introduce the UBSAN ignorelist after
# the initial sanitizer setup. Recompute the flags now that the source exists.
configure_sanitizer

banner "Step 2: Build IccProfLib2-static + IccXML2-static"
mkdir -p "$BUILD_DIR"
rm -rf "$BUILD_DIR/CMakeCache.txt" "$BUILD_DIR/CMakeFiles"
cd "$BUILD_DIR"
rm -f IccProfLib/libIccProfLib2-static*.a IccXML/libIccXML2-static*.a \
  IccConnect/libIccConnect2-static*.a IccJSON/libIccJSON2-static*.a

cmake -S "$ICCDEV_DIR/Build/Cmake" -B "$BUILD_DIR" \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS_LIB" \
  -DCMAKE_CXX_FLAGS="$CFLAGS_LIB $MSAN_CXX_FLAGS -std=c++17 -frtti" \
  -DCMAKE_EXE_LINKER_FLAGS="$CMAKE_LINK_FLAGS" \
  -DCMAKE_SHARED_LINKER_FLAGS="$CMAKE_LINK_FLAGS" \
  -DCMAKE_BUILD_TYPE=Debug \
  -DENABLE_TESTS=OFF \
  -DENABLE_STATIC_LIBS=ON \
  -DENABLE_SHARED_LIBS="$ENABLE_SHARED_LIBS_VALUE" \
  -DENABLE_ICCJSON=ON \
  -DENABLE_TOOLS=OFF \
  -DENABLE_FUZZING="$ENABLE_FUZZING_VALUE" \
  -Wno-dev 2>&1 | tail -5

make -j"$NPROC" IccProfLib2-static IccXML2-static IccConnect2-static IccJSON2-static 2>&1 | tail -3

LIB_PROF="$BUILD_DIR/IccProfLib/libIccProfLib2-staticd.a"
LIB_XML="$BUILD_DIR/IccXML/libIccXML2-staticd.a"
LIB_CONNECT="$BUILD_DIR/IccConnect/libIccConnect2-staticd.a"
LIB_JSON="$BUILD_DIR/IccJSON/libIccJSON2-staticd.a"
[ ! -f "$LIB_PROF" ] && LIB_PROF="$BUILD_DIR/IccProfLib/libIccProfLib2-static.a"
[ ! -f "$LIB_XML" ] && LIB_XML="$BUILD_DIR/IccXML/libIccXML2-static.a"
[ ! -f "$LIB_CONNECT" ] && LIB_CONNECT="$BUILD_DIR/IccConnect/libIccConnect2-static.a"
[ ! -f "$LIB_JSON" ] && LIB_JSON="$BUILD_DIR/IccJSON/libIccJSON2-static.a"

echo ""
echo "Libraries:"
ls -lh "$LIB_PROF" "$LIB_XML" "$LIB_CONNECT" "$LIB_JSON"

ASAN_SYM=$(nm "$LIB_PROF" | grep -c '__asan' || true)
UBSAN_SYM=$(nm "$LIB_PROF" | grep -c '__ubsan' || true)
COV_SYM=$(nm "$LIB_PROF" | grep -c '__profc_\|__llvm_prf' || true)
XML_COV_SYM=$(nm "$LIB_XML" | grep -c '__profc_\|__llvm_prf' || true)
CONNECT_COV_SYM=$(nm "$LIB_CONNECT" | grep -c '__profc_\|__llvm_prf' || true)
JSON_COV_SYM=$(nm "$LIB_JSON" | grep -c '__profc_\|__llvm_prf' || true)
echo ""
echo "Instrumentation:"
echo "  ASan symbols:     $ASAN_SYM"
echo "  UBSan symbols:    $UBSAN_SYM"
echo "  Coverage symbols: $COV_SYM"
echo "  IccXML cov:       $XML_COV_SYM"
echo "  IccConnect cov:   $CONNECT_COV_SYM"
echo "  IccJSON cov:      $JSON_COV_SYM"
TSAN_SYM=$(nm "$LIB_PROF" | grep -c '__tsan' || true)
MSAN_SYM=$(nm "$LIB_PROF" | grep -c '__msan' || true)
echo "  TSan symbols:     $TSAN_SYM"
echo "  MSan symbols:     $MSAN_SYM"

if { [[ "$SANITIZER_MODE" == "address" ]] && \
     { [ "$ASAN_SYM" -eq 0 ] || [ "$UBSAN_SYM" -eq 0 ] || \
       [ "$COV_SYM" -eq 0 ] || [ "$XML_COV_SYM" -eq 0 ] || \
       [ "$CONNECT_COV_SYM" -eq 0 ] || [ "$JSON_COV_SYM" -eq 0 ]; }; } || \
   { [[ "$SANITIZER_MODE" == "thread" ]] && [ "$TSAN_SYM" -eq 0 ]; } || \
   { [[ "$SANITIZER_MODE" == "memory" ]] && [ "$MSAN_SYM" -eq 0 ]; }; then
  echo "[FAIL] ERROR: Missing instrumentation - aborting"
  exit 1
fi

banner "Step 4: Build fuzzers"
mkdir -p "$OUTPUT_DIR" "$PROFRAW_DIR"
cd "$SCRIPT_DIR"

BUILD_RESULTS=$(mktemp)

build_fuzzer() {
  local name="$1"
  shift
  local extra_libs=("$@")
  if [[ -n "$TARGET_FUZZER" && "$TARGET_FUZZER" != "$name" ]]; then
    return 0
  fi

  if [ ! -f "$SCRIPT_DIR/${name}.cpp" ]; then
    echo "  SKIP $name (no source)"
    echo "SKIP" >> "$BUILD_RESULTS"
    return
  fi

  local CXXFLAGS_THIS="$COMMON_CFLAGS $FUZZER_FLAGS $COVERAGE_FLAGS $MSAN_CXX_FLAGS -std=c++17 -frtti"
  local extra_sources=()
  local target_defines=()
  case "$name" in
    icc_applyprofiles_fuzzer|icc_applyprofiles_row_fuzzer|icc_tiffdump_fuzzer)
      CXXFLAGS_THIS+=" $TIFF_CFLAGS"
      ;;
    icc_specsep_fuzzer)
      CXXFLAGS_THIS+=" $TIFF_CFLAGS"
      if [[ -f "$SPECSEP_SPLIT_SRC" && -f "$SPECSEP_STAGING_SRC" ]]; then
        extra_sources+=("$SPECSEP_SPLIT_SRC" "$SPECSEP_STAGING_SRC")
        target_defines+=("-DCFL_SPECSEP_HAVE_SPLIT=1")
      elif [[ -n "$TARGET_FUZZER" ||
              "$ICCDEV_REF" == "ci-qa-pr-specsep-improvements" ]]; then
        echo "  [FAIL] $name requires IccSpecSepSplit.cpp and IccSpecSepStaging.cpp on $ICCDEV_REF" >&2
        echo "FAIL" >> "$BUILD_RESULTS"
        return 0
      fi
      ;;
    icc_pngdump_fuzzer)
      CXXFLAGS_THIS+=" $PNG_CFLAGS"
      ;;
    icc_heifdump_fuzzer)
      CXXFLAGS_THIS+=" $HEIF_CFLAGS"
      if [[ -n "$HEIF_LIBS" ]]; then
        target_defines+=("-DCFL_HAVE_LIBHEIF=1")
      fi
      ;;
  esac
  if [[ "$SANITIZER_MODE" == "thread" ]]; then
    extra_sources+=("$SCRIPT_DIR/tsan_corpus_runner.cpp")
    case "$name" in
      icc_applysearch_fuzzer|icc_applysearch_weight_fuzzer)
        target_defines+=("-DCFL_APPLYSEARCH_THREADED=1")
        ;;
    esac
  elif cfl_fuzzer_uses_icc_profile_mutator "$name"; then
    extra_sources+=(
      "$SCRIPT_DIR/icc_profile_custom_mutator.cpp"
      "$SCRIPT_DIR/../afl/mutators/icc_profile_mutator.cpp"
    )
  fi

  # shellcheck disable=SC2086
  if $CXX $CXXFLAGS_THIS $INCLUDE_FLAGS \
    "${target_defines[@]}" \
    "$SCRIPT_DIR/${name}.cpp" \
    "${extra_sources[@]}" \
    -Wl,--whole-archive "$LIB_PROF" -Wl,--no-whole-archive \
    "${extra_libs[@]}" \
    $ZLIB_LIBS \
    $FUZZER_LINK_FLAGS \
    -o "$OUTPUT_DIR/$name" 2>&1; then
    SIZE=$(du -h "$OUTPUT_DIR/$name" | cut -f1)
    echo "  [OK] $name ($SIZE)"
    echo "OK" >> "$BUILD_RESULTS"
  else
    echo "  [FAIL] $name FAILED"
    echo "FAIL" >> "$BUILD_RESULTS"
  fi
}

echo "Core fuzzers - parallel build with $NPROC cores:"
for f in "${CORE_FUZZERS[@]}"; do
  build_fuzzer "$f" &
done
wait

echo ""
echo "IccConnect fuzzers:"
for f in "${CONNECT_FUZZERS[@]}"; do
  build_fuzzer "$f" -Wl,--whole-archive "$LIB_CONNECT" -Wl,--no-whole-archive &
done
wait

echo ""
echo "IccJSON fuzzers:"
for f in "${JSON_FUZZERS[@]}"; do
  build_fuzzer "$f" -Wl,--whole-archive "$LIB_JSON" -Wl,--no-whole-archive &
done
wait

echo ""
echo "XML fuzzers:"
for f in "${XML_FUZZERS[@]}"; do
  # shellcheck disable=SC2086
  build_fuzzer "$f" "$LIB_XML" $XML_LIBS &
done
wait

echo ""
echo "TIFF fuzzers:"
if group_selected "${TIFF_FUZZERS[@]}" && [ -f "$TIFFIMG_SRC" ]; then
  mkdir -p "$(dirname "$TIFFIMG_OBJ")"
  echo "  Compiling TiffImg.o..."
  # shellcheck disable=SC2086
  $CXX $CXXFLAGS_FUZZER $INCLUDE_FLAGS $TIFF_CFLAGS \
    -I"$(dirname "$TIFFIMG_SRC")" \
    -c "$TIFFIMG_SRC" -o "$TIFFIMG_OBJ" 2>&1
  for f in "${TIFF_FUZZERS[@]}"; do
    # shellcheck disable=SC2086
    case "$f" in
      icc_applyprofiles_fuzzer|icc_applyprofiles_row_fuzzer)
        build_fuzzer "$f" "$TIFFIMG_OBJ" -Wl,--whole-archive "$LIB_CONNECT" -Wl,--no-whole-archive $TIFF_LIBS &
        ;;
      *)
        build_fuzzer "$f" "$TIFFIMG_OBJ" $TIFF_LIBS &
        ;;
    esac
  done
  wait
  rm -rf "$SCRIPT_DIR/.build_tmp"
elif group_selected "${TIFF_FUZZERS[@]}"; then
  echo "  SKIP (TiffImg.cpp not found)"
  echo "SKIP" >> "$BUILD_RESULTS"
fi

echo ""
echo "HEIF fuzzers:"
for f in "${HEIF_FUZZERS[@]}"; do
  # shellcheck disable=SC2086
  build_fuzzer "$f" $HEIF_LIBS &
done
wait

if group_selected "${HEIF_FUZZERS[@]}" &&
   [[ -x "$OUTPUT_DIR/icc_heifdump_fuzzer" ]] &&
   ldd "$OUTPUT_DIR/icc_heifdump_fuzzer" 2>/dev/null | grep -q 'libheif'; then
  echo "[FAIL] icc_heifdump_fuzzer dynamically loads an uninstrumented libheif" >&2
  ldd "$OUTPUT_DIR/icc_heifdump_fuzzer" >&2
  echo "FAIL" >> "$BUILD_RESULTS"
elif group_selected "${HEIF_FUZZERS[@]}"; then
  echo "  [OK] icc_heifdump_fuzzer embeds pinned instrumented libheif"
fi

echo ""
echo "JPEG fuzzers:"
for f in "${JPEG_FUZZERS[@]}"; do
  build_fuzzer "$f" &
done
wait

echo ""
echo "PNG fuzzers:"
for f in "${PNG_FUZZERS[@]}"; do
  # shellcheck disable=SC2086
  build_fuzzer "$f" $PNG_LIBS &
done
wait

echo ""
echo "PAWG report fuzzers:"
if group_selected "${REPORT_FUZZERS[@]}" && [ -f "$PAWG_SRC" ]; then
  mkdir -p "$(dirname "$PAWG_OBJ")"
  echo "  Compiling PawgReport.o..."
  if [[ ${#PAWG_FUZZER_CXXFLAGS[@]} -gt 0 ]]; then
    echo "  CFL PAWG object optimization: -O1"
    echo "  CFL smoothness corner budget: $PAWG_FUZZER_SMOOTHNESS_CORNERS"
  fi
  # shellcheck disable=SC2086
  $CXX $CXXFLAGS_FUZZER $INCLUDE_FLAGS "${PAWG_FUZZER_CXXFLAGS[@]}" \
    -c "$PAWG_SRC" -o "$PAWG_OBJ" 2>&1
  for f in "${REPORT_FUZZERS[@]}"; do
    build_fuzzer "$f" "$PAWG_OBJ" &
  done
  wait
elif group_selected "${REPORT_FUZZERS[@]}"; then
  echo "  SKIP (PawgReport.cpp not found)"
  echo "SKIP" >> "$BUILD_RESULTS"
fi

echo ""
echo "Profile visualization fuzzers:"
if group_selected "${PROFILE_VISUALIZE_FUZZERS[@]}" && [ -f "$ICC_VIZ_MODEL_SRC" ]; then
  mkdir -p "$(dirname "$ICC_VIZ_MODEL_OBJ")"
  echo "  Compiling IccVizModel.o..."
  # Compile the public model separately so the harness proves that the header
  # and implementation remain consumable across translation units.
  # shellcheck disable=SC2086
  $CXX $CXXFLAGS_FUZZER $INCLUDE_FLAGS \
    -c "$ICC_VIZ_MODEL_SRC" -o "$ICC_VIZ_MODEL_OBJ" 2>&1
  for f in "${PROFILE_VISUALIZE_FUZZERS[@]}"; do
    build_fuzzer "$f" "$ICC_VIZ_MODEL_OBJ" &
  done
  wait
  rm -rf "$SCRIPT_DIR/.build_viz_tmp"
elif group_selected "${PROFILE_VISUALIZE_FUZZERS[@]}"; then
  echo "  SKIP (IccVizModel.cpp not found)"
  echo "SKIP" >> "$BUILD_RESULTS"
fi

echo ""
echo "JSON config fuzzer:"
CFGCOMMON_DIR="$ICCDEV_DIR/IccConnect/IccLibConnect"
CFG_BUILD_TMP="$SCRIPT_DIR/.build_cfg_tmp"
if group_selected icc_cfg_fuzzer; then
  mkdir -p "$CFG_BUILD_TMP"
fi
if group_selected icc_cfg_fuzzer &&
   [ -f "$CFGCOMMON_DIR/IccCmmConfig.cpp" ] &&
   [ -f "$CFGCOMMON_DIR/IccJsonUtil.cpp" ]; then
  echo "  Compiling IccCmmConfig.o + IccJsonUtil.o..."
  # shellcheck disable=SC2086
  $CXX $CXXFLAGS_FUZZER $INCLUDE_FLAGS \
    -c "$CFGCOMMON_DIR/IccCmmConfig.cpp" -o "$CFG_BUILD_TMP/IccCmmConfig.o" 2>&1
  # shellcheck disable=SC2086
  $CXX $CXXFLAGS_FUZZER $INCLUDE_FLAGS \
    -c "$CFGCOMMON_DIR/IccJsonUtil.cpp" -o "$CFG_BUILD_TMP/IccJsonUtil.o" 2>&1
  build_fuzzer "icc_cfg_fuzzer" "$CFG_BUILD_TMP/IccCmmConfig.o" "$CFG_BUILD_TMP/IccJsonUtil.o"
  rm -rf "$CFG_BUILD_TMP"
elif group_selected icc_cfg_fuzzer; then
  echo "  SKIP (IccCmmConfig.cpp not found)"
  echo "SKIP" >> "$BUILD_RESULTS"
fi

banner "Build Summary"
BUILT=$(grep -c '^OK$' "$BUILD_RESULTS" || true)
FAILED=$(grep -c '^FAIL$' "$BUILD_RESULTS" || true)
SKIPPED=$(grep -c '^SKIP$' "$BUILD_RESULTS" || true)
BUILT=${BUILT:-0}
FAILED=${FAILED:-0}
SKIPPED=${SKIPPED:-0}
rm -f "$BUILD_RESULTS"
TOTAL=$((BUILT + FAILED + SKIPPED))
echo "  Built:   $BUILT / $TOTAL"
echo "  Failed:  $FAILED"
echo "  Skipped: $SKIPPED"
echo ""

if [ "$BUILT" -gt 0 ]; then
  echo "Binaries:"
  if [[ -n "$TARGET_FUZZER" ]]; then
    ls -lh "$OUTPUT_DIR/$TARGET_FUZZER"
  else
    ls -lh "$OUTPUT_DIR"/
  fi
  echo ""
  echo "SHA256 fingerprints:"
  if [[ -n "$TARGET_FUZZER" ]]; then
    sha256sum "$OUTPUT_DIR/$TARGET_FUZZER" 2>/dev/null ||
      shasum -a 256 "$OUTPUT_DIR/$TARGET_FUZZER" 2>/dev/null
  else
    sha256sum "$OUTPUT_DIR"/icc_* 2>/dev/null ||
      shasum -a 256 "$OUTPUT_DIR"/icc_* 2>/dev/null
  fi
  echo ""
  if [[ "$SANITIZER_MODE" == "address" ]]; then
    echo "Profraw: set LLVM_PROFILE_FILE to control output, for example /mnt/fuzz-ssd/profraw/\${fuzzer}_%m_%p.profraw"
    echo "  Merge:  llvm-profdata-22 merge -sparse /mnt/fuzz-ssd/profraw/*.profraw -o merged.profdata"
    echo "  Report: llvm-cov-22 report \$(printf ' -object %s' $OUTPUT_DIR/icc_*) -instr-profile=merged.profdata"
  fi
fi

if [ "$FAILED" -gt 0 ]; then
  echo ""
  echo "[FAIL] fuzzer(s) failed to build"
  exit 1
fi

if [[ "$SANITIZER_MODE" != "thread" ]]; then
  missing_mutators=0
  for fuzzer in "${CFL_ICC_PROFILE_MUTATOR_FUZZERS[@]}"; do
    binary="$OUTPUT_DIR/$fuzzer"
    [[ -x "$binary" ]] || continue
    if ! CFL_NM="$NM_BIN" cfl_binary_has_icc_profile_mutator "$binary"; then
      echo "[FAIL] structured ICC mutator symbol missing: $binary" >&2
      missing_mutators=$((missing_mutators + 1))
    fi
  done
  if [[ "$missing_mutators" -gt 0 ]]; then
    echo "[FAIL] $missing_mutators profile fuzzer(s) were built without LLVMFuzzerCustomMutator" >&2
    exit 1
  fi
  echo "[OK] Structured ICC mutator linked into every profile fuzzer"
fi

if [[ "$SANITIZER_MODE" == "memory" ]]; then
  if ! command -v readelf >/dev/null 2>&1; then
    echo "[FAIL] readelf is required to inspect MSan binary dependencies" >&2
    exit 1
  fi
  shopt -s nullglob
  if [[ -n "$TARGET_FUZZER" ]]; then
    msan_binaries=("$OUTPUT_DIR/$TARGET_FUZZER")
  else
    msan_binaries=("$OUTPUT_DIR"/icc_*_fuzzer)
  fi
  shopt -u nullglob
  if [[ ${#msan_binaries[@]} -eq 0 ]]; then
    echo "[FAIL] No MSan fuzzer binaries found in $OUTPUT_DIR" >&2
    exit 1
  fi
  for binary in "${msan_binaries[@]}"; do
    if [[ ! -x "$binary" ]] || ! dynamic_info="$(readelf -d "$binary" 2>&1)"; then
      echo "[FAIL] Cannot inspect MSan binary dependencies: $binary" >&2
      exit 1
    fi
    if grep -Eq 'Shared library: \[lib(stdc\+\+|c\+\+|heif|xml2|z\.so|png|tiff|jpeg|webp|zstd|lzma|deflate)' <<< "$dynamic_info"; then
      echo "[FAIL] MSan fuzzer loads an uninstrumented shared dependency: $binary" >&2
      printf '%s\n' "$dynamic_info" >&2
      exit 1
    fi
  done
  echo "[OK] MSan fuzzers use instrumented static dependencies"
fi

if [ "$SKIPPED" -gt 0 ]; then
  echo ""
  echo "[FAIL] fuzzer source or dependency missing; skipped targets are not valid for a full CFL build"
  exit 1
fi

if [ "$BUILT" -eq 0 ]; then
  echo ""
  echo "[FAIL] no CFL fuzzers were built"
  exit 1
fi

echo ""
echo "[OK] All $BUILT fuzzers built successfully"
