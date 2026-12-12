#!/usr/bin/env bash
# Shared CFL fuzzer metadata. Source this file from cfl/*.sh scripts.

CFL_FUZZERS=(
  icc_applynamedcmm_fuzzer
  icc_applyprofiles_fuzzer
  icc_applyprofiles_row_fuzzer
  icc_applysearch_fuzzer
  icc_applysearch_weight_fuzzer
  icc_connect_fuzzer
  icc_cfg_fuzzer
  icc_dump_fuzzer
  icc_fromcube_fuzzer
  icc_fromjson_fuzzer
  icc_fromxml_fuzzer
  icc_heifdump_fuzzer
  icc_jpegdump_fuzzer
  icc_link_fuzzer
  icc_pawgreport_fuzzer
  icc_pngdump_fuzzer
  icc_profilevisualize_fuzzer
  icc_proflib_fuzzer
  icc_roundtrip_fuzzer
  icc_specsep_fuzzer
  icc_tiffdump_fuzzer
  icc_tojson_fuzzer
  icc_toxml_fuzzer
  icc_v5dspobs_fuzzer
)

# These harnesses consume one ICC profile, optionally followed by controls.
# Keep the matching CMake target_sources() list aligned with this inventory.
CFL_ICC_PROFILE_MUTATOR_FUZZERS=(
  icc_applynamedcmm_fuzzer
  icc_applyprofiles_fuzzer
  icc_applyprofiles_row_fuzzer
  icc_applysearch_fuzzer
  icc_applysearch_weight_fuzzer
  icc_connect_fuzzer
  icc_dump_fuzzer
  icc_link_fuzzer
  icc_pawgreport_fuzzer
  icc_profilevisualize_fuzzer
  icc_proflib_fuzzer
  icc_roundtrip_fuzzer
  icc_tojson_fuzzer
  icc_toxml_fuzzer
  icc_v5dspobs_fuzzer
)

cfl_list_fuzzers() {
  printf '%s\n' "${CFL_FUZZERS[@]}"
}

cfl_corpus_stats() {
  local corpus_dir="$1"

  find "$corpus_dir" -maxdepth 1 -type f -printf '%s\n' 2>/dev/null |
    awk '
      { files++; bytes += $1; if ($1 > largest) largest = $1 }
      END { printf "%d %.0f %.0f\n", files, bytes, largest }
    '
}

cfl_fuzzer_is_qa_only() {
  case "$1" in
    icc_cfg_fuzzer) return 0 ;;
    *) return 1 ;;
  esac
}

cfl_list_continuous_fuzzers() {
  local fuzzer

  for fuzzer in "${CFL_FUZZERS[@]}"; do
    if ! cfl_fuzzer_is_qa_only "$fuzzer"; then
      printf '%s\n' "$fuzzer"
    fi
  done
}

cfl_list_qa_fuzzers() {
  local fuzzer

  for fuzzer in "${CFL_FUZZERS[@]}"; do
    if cfl_fuzzer_is_qa_only "$fuzzer"; then
      printf '%s\n' "$fuzzer"
    fi
  done
}

cfl_is_fuzzer() {
  local name="$1"
  local fuzzer
  for fuzzer in "${CFL_FUZZERS[@]}"; do
    [[ "$fuzzer" == "$name" ]] && return 0
  done
  return 1
}

cfl_fuzzer_uses_icc_profile_mutator() {
  local name="$1"
  local fuzzer

  for fuzzer in "${CFL_ICC_PROFILE_MUTATOR_FUZZERS[@]}"; do
    [[ "$fuzzer" == "$name" ]] && return 0
  done
  return 1
}

cfl_binary_has_icc_profile_mutator() {
  local binary="$1"
  local nm_bin="${CFL_NM:-}"
  local candidate

  [[ -x "$binary" ]] || return 1
  if [[ -z "$nm_bin" ]]; then
    for candidate in llvm-nm-22 llvm-nm nm; do
      if command -v "$candidate" >/dev/null 2>&1; then
        nm_bin="$candidate"
        break
      fi
    done
  fi
  [[ -n "$nm_bin" ]] || return 1

  "$nm_bin" -g --defined-only "$binary" 2>/dev/null |
    awk '$NF == "LLVMFuzzerCustomMutator" { found = 1 } END { exit !found }'
}

cfl_profile_mutator_state() {
  local fuzzer="$1"
  local sanitizer="$2"
  local binary="$3"

  if [[ "$sanitizer" == "thread" ]]; then
    printf '%s\n' replay
  elif ! cfl_fuzzer_uses_icc_profile_mutator "$fuzzer"; then
    printf '%s\n' native
  elif cfl_binary_has_icc_profile_mutator "$binary"; then
    printf '%s\n' structured
  else
    printf '%s\n' missing
  fi
}

cfl_normalize_fuzzer() {
  local name="$1"
  local candidate

  case "$name" in
    namedcmm|applynamedcmm) name="icc_applynamedcmm_fuzzer" ;;
    profiles|applyprofiles) name="icc_applyprofiles_fuzzer" ;;
    profiles-row|applyprofiles-row|rowprofiles|applyprofilesrow) name="icc_applyprofiles_row_fuzzer" ;;
    search|applysearch) name="icc_applysearch_fuzzer" ;;
    search-weight|applysearch-weight|weightsearch|applysearchweight) name="icc_applysearch_weight_fuzzer" ;;
    connect|iccconnect) name="icc_connect_fuzzer" ;;
    cfg|config) name="icc_cfg_fuzzer" ;;
    dump) name="icc_dump_fuzzer" ;;
    cube|fromcube) name="icc_fromcube_fuzzer" ;;
    json|fromjson) name="icc_fromjson_fuzzer" ;;
    fromxml) name="icc_fromxml_fuzzer" ;;
    heif|heic|avif|heifdump) name="icc_heifdump_fuzzer" ;;
    jpeg|jpegdump) name="icc_jpegdump_fuzzer" ;;
    link) name="icc_link_fuzzer" ;;
    pawg|pawgreport) name="icc_pawgreport_fuzzer" ;;
    png|pngdump) name="icc_pngdump_fuzzer" ;;
    profileplot|profile-plot|plot|profilevisualize|profile-visualize|visualize) name="icc_profilevisualize_fuzzer" ;;
    profile|proflib|iccproflib) name="icc_proflib_fuzzer" ;;
    roundtrip) name="icc_roundtrip_fuzzer" ;;
    specsep) name="icc_specsep_fuzzer" ;;
    tiffdump) name="icc_tiffdump_fuzzer" ;;
    tojson) name="icc_tojson_fuzzer" ;;
    toxml) name="icc_toxml_fuzzer" ;;
    v5|v5dspobs) name="icc_v5dspobs_fuzzer" ;;
  esac

  if cfl_is_fuzzer "$name"; then
    printf '%s\n' "$name"
    return 0
  fi

  candidate="${name%_fuzzer}"
  candidate="${candidate#icc_}"
  candidate="icc_${candidate}_fuzzer"
  if cfl_is_fuzzer "$candidate"; then
    printf '%s\n' "$candidate"
    return 0
  fi

  return 1
}

cfl_resolve_fuzzers() {
  local targets=("$@")
  local target
  local fuzzer

  if [[ ${#targets[@]} -eq 0 ]]; then
    cfl_list_continuous_fuzzers
    return 0
  fi

  for target in "${targets[@]}"; do
    case "$target" in
      all) cfl_list_fuzzers; continue ;;
      continuous|default) cfl_list_continuous_fuzzers; continue ;;
      qa) cfl_list_qa_fuzzers; continue ;;
    esac

    if ! fuzzer="$(cfl_normalize_fuzzer "$target")"; then
      echo "ERROR: Unknown CFL fuzzer '$target'" >&2
      echo "Available fuzzers:" >&2
      cfl_list_fuzzers >&2
      return 1
    fi
    printf '%s\n' "$fuzzer"
  done | awk '!seen[$0]++'
}

cfl_shard_fuzzers() {
  local index="$1"
  local count="$2"
  shift 2
  local ordinal=0
  local fuzzer

  if [[ ! "$index" =~ ^[0-9]+$ || ! "$count" =~ ^[0-9]+$ ||
        "$index" -lt 1 || "$count" -lt 1 || "$index" -gt "$count" ]]; then
    echo "ERROR: shard index must be between 1 and the shard count" >&2
    return 1
  fi

  for fuzzer in "$@"; do
    ordinal=$((ordinal + 1))
    if [[ $(( (ordinal - 1) % count + 1 )) -eq "$index" ]]; then
      printf '%s\n' "$fuzzer"
    fi
  done
}

cfl_corpus_dir() {
  local script_dir="$1"
  local fuzzer="$2"
  local candidate

  case "$fuzzer" in
    icc_connect_fuzzer|icc_fromjson_fuzzer|icc_heifdump_fuzzer|icc_tojson_fuzzer)
      for candidate in \
        "$script_dir/corpus-$fuzzer" \
        "$script_dir/${fuzzer}_seed_corpus"; do
        if [[ -d "$candidate" ]]; then
          printf '%s\n' "$candidate"
          return 0
        fi
      done
      printf '%s\n' "$script_dir/corpus-$fuzzer"
      return 0
      ;;
  esac

  for candidate in \
    "$script_dir/corpus-$fuzzer" \
    "$script_dir/${fuzzer}_seed_corpus" \
    "$script_dir/consolidated-seed"; do
    if [[ -d "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  printf '%s\n' "$script_dir/corpus-$fuzzer"
}

cfl_curated_seed_dir() {
  local script_dir="$1"
  local fuzzer="$2"

  case "$fuzzer" in
    icc_applynamedcmm_fuzzer)
      printf '%s\n' "$script_dir/seeds-applynamedcmm"
      ;;
    icc_cfg_fuzzer)
      printf '%s\n' "$script_dir/seeds-cfg"
      ;;
    *)
      return 1
      ;;
  esac
}

cfl_ics_package_roots() {
  local script_dir="$1"
  local configured_root="${CFL_ICS_ROOT:-${CFL_ICS_POC_ROOT:-}}"
  local candidate

  if [[ -n "$configured_root" ]]; then
    if [[ -d "$configured_root/packages" ]]; then
      printf '%s\n' "$configured_root/packages"
    elif [[ -d "$configured_root" ]]; then
      printf '%s\n' "$configured_root"
    fi
    return 0
  fi

  for candidate in "$script_dir/../ICS-POC" "$script_dir/../ics/packages"; do
    [[ -d "$candidate" ]] && printf '%s\n' "$candidate"
  done
}

cfl_ics_external_seed_dirs() {
  local script_dir="$1"
  local extension="$2"
  local package_root

  while IFS= read -r package_root; do
    find "$package_root" -type f -name "*.$extension" -printf '%h\n' 2>/dev/null
  done < <(cfl_ics_package_roots "$script_dir") | sort -u
}

cfl_applynamedcmm_external_seed_dirs() {
  local package_root

  while IFS= read -r package_root; do
    find "$package_root" -type f -path '*/ICC/*.icc' -printf '%h\n' 2>/dev/null
  done < <(cfl_ics_package_roots "$1") | sort -u
}

cfl_heif_external_seed_dirs() {
  local configured_dirs="${ICCDEV_HEIF_SEED_DIRS:-}"
  local seed_dir
  local seed_dirs=()

  [[ -n "$configured_dirs" ]] || return 0

  IFS=':' read -r -a seed_dirs <<< "$configured_dirs"
  for seed_dir in "${seed_dirs[@]}"; do
    if [[ -n "$seed_dir" && -d "$seed_dir" ]]; then
      printf '%s\n' "$seed_dir"
    elif [[ -n "$seed_dir" ]]; then
      echo "[WARN] HEIF seed directory not found: $seed_dir" >&2
    fi
  done
}

cfl_ics_seed_name() {
  local seed="$1"
  local relative
  local source_name

  case "$seed" in
    */ics/packages/*)
      relative="${seed#*/ics/packages/}"
      source_name="ics"
      ;;
    */ICS-POC/*)
      relative="${seed#*/ICS-POC/}"
      source_name="ics-poc"
      ;;
    *)
      relative="$(basename "$seed")"
      source_name="external"
      ;;
  esac

  printf 'ics-%s-%s-%s\n' "$source_name" "${relative%%/*}" "$(basename "$seed")"
}

cfl_install_curated_seeds() {
  local script_dir="$1"
  local fuzzer="$2"
  local corpus_dir="$3"
  local seed_dir
  local external_seed_dir
  local seed
  local target
  local version_major
  local digest

  case "$fuzzer" in
    icc_connect_fuzzer)
      seed="$script_dir/../test-profiles/sRGB_D65_MAT.icc"
      if [[ -f "$seed" ]]; then
        # A real tagged profile plus control trailers keeps both CMM paths
        # reachable when max_len is derived from a small imported corpus.
        cp "$seed" "$corpus_dir/sRGB_D65_MAT.icc"
        cp "$seed" "$corpus_dir/sRGB_D65_MAT-embedded-threaded.icc"
        printf '\005\002\000\001' >> "$corpus_dir/sRGB_D65_MAT-embedded-threaded.icc"
        cp "$seed" "$corpus_dir/sRGB_D65_MAT-file-named-threaded.icc"
        printf '\006\002\000\001' >> "$corpus_dir/sRGB_D65_MAT-file-named-threaded.icc"
      fi
      ;;
    icc_specsep_fuzzer)
      # Raw TIFF seeds reach native split; SSP3 bundles retain assembly coverage.
      python3 "$script_dir/../.github/scripts/generate-cfl-specsep-seeds.py" \
        "$corpus_dir"
      ;;
    icc_heifdump_fuzzer)
      "$script_dir/../.github/scripts/generate-heif-coverage-seeds.py" "$corpus_dir"
      for seed_dir in \
        "$script_dir/iccDEV/.github/ci/tooling/heif/img" \
        "$script_dir/../fuzz/graphics/heic"; do
        [[ -d "$seed_dir" ]] || continue
        while IFS= read -r -d '' seed; do
          cp "$seed" "$corpus_dir/$(basename "$seed")"
        done < <(find "$seed_dir" -maxdepth 1 -type f \
          \( -iname '*.heic' -o -iname '*.heif' -o -iname '*.hif' -o -iname '*.avif' \) \
          -print0)
      done
      while IFS= read -r external_seed_dir; do
        while IFS= read -r -d '' seed; do
          digest="$(sha256sum "$seed" | awk '{print $1}')"
          target="$corpus_dir/external-heif-$digest"
          [[ -f "$target" ]] || cp "$seed" "$target"
        done < <(find "$external_seed_dir" -maxdepth 3 -type f \
          \( -iname '*.heic' -o -iname '*.heif' -o -iname '*.hif' -o -iname '*.avif' \) \
          -print0)
      done < <(cfl_heif_external_seed_dirs)
      ;;
    icc_applysearch_fuzzer)
      seed="$script_dir/../test-profiles/sRGB_D65_MAT.icc"
      [[ -f "$seed" ]] && cp "$seed" "$corpus_dir/$(basename "$seed")"
      ;;
    icc_applysearch_weight_fuzzer)
      for seed in \
        "$script_dir/../test-profiles/sRgbEncoding.icc" \
        "$script_dir/../test-profiles/sRgbEncodingOverrides.icc" \
        "$script_dir/../test-profiles/issue-809-vendor-flags-cwe681.icc"; do
        [[ -f "$seed" ]] && cp "$seed" "$corpus_dir/$(basename "$seed")"
      done
      ;;
    icc_profilevisualize_fuzzer)
      seed="$script_dir/../test-profiles/sRGB_v4_ICC_preference.icc"
      [[ -f "$seed" ]] && cp "$seed" "$corpus_dir/$(basename "$seed")"
      ;;
    icc_cfg_fuzzer)
      seed="$script_dir/../docs/Testing/json-configs/connect-config-complete.json"
      [[ -f "$seed" ]] && cp "$seed" "$corpus_dir/$(basename "$seed")"
      ;;
  esac

  if seed_dir="$(cfl_curated_seed_dir "$script_dir" "$fuzzer")" &&
     [[ -d "$seed_dir" ]]; then
    while IFS= read -r -d '' seed; do
      target="$corpus_dir/$(basename "$seed")"
      cp "$seed" "$target"
    done < <(find "$seed_dir" -maxdepth 1 -type f -print0)
  fi

  if [[ "$fuzzer" == "icc_applynamedcmm_fuzzer" ]]; then
    while IFS= read -r external_seed_dir; do
      package="$(basename "$(dirname "$external_seed_dir")")"
      while IFS= read -r -d '' seed; do
        version_major="$(od -A n -t x1 -j 8 -N 1 "$seed" 2>/dev/null | tr -d ' \n')"
        [[ "$version_major" == "05" ]] || continue
        target="$corpus_dir/$(cfl_ics_seed_name "$seed")"
        cp "$seed" "$target"
      done < <(find "$external_seed_dir" -maxdepth 1 -type f -name '*.icc' -print0)
    done < <(cfl_applynamedcmm_external_seed_dirs "$script_dir")
  fi

  case "$fuzzer" in
    icc_dump_fuzzer|icc_pawgreport_fuzzer|icc_profilevisualize_fuzzer|icc_proflib_fuzzer|icc_roundtrip_fuzzer|icc_tojson_fuzzer|icc_toxml_fuzzer)
      while IFS= read -r external_seed_dir; do
        while IFS= read -r -d '' seed; do
          cp "$seed" "$corpus_dir/$(cfl_ics_seed_name "$seed")"
        done < <(find "$external_seed_dir" -maxdepth 1 -type f -name '*.icc' -print0)
      done < <(cfl_ics_external_seed_dirs "$script_dir" icc)
      ;;
    icc_cfg_fuzzer)
      while IFS= read -r external_seed_dir; do
        while IFS= read -r -d '' seed; do
          target="$corpus_dir/$(cfl_ics_seed_name "$seed")"
          cp "$seed" "$target"
        done < <(find "$external_seed_dir" -maxdepth 1 -type f -name '*.json' -print0)
      done < <(cfl_ics_external_seed_dirs "$script_dir" json)
      ;;
    icc_fromxml_fuzzer)
      while IFS= read -r external_seed_dir; do
        while IFS= read -r -d '' seed; do
          cp "$seed" "$corpus_dir/$(cfl_ics_seed_name "$seed")"
        done < <(find "$external_seed_dir" -maxdepth 1 -type f -name '*.xml' -print0)
      done < <(cfl_ics_external_seed_dirs "$script_dir" xml)
      ;;
    icc_pngdump_fuzzer)
      while IFS= read -r external_seed_dir; do
        while IFS= read -r -d '' seed; do
          cp "$seed" "$corpus_dir/$(cfl_ics_seed_name "$seed")"
        done < <(find "$external_seed_dir" -maxdepth 1 -type f -name '*.png' -print0)
      done < <(cfl_ics_external_seed_dirs "$script_dir" png)
      ;;
    icc_tiffdump_fuzzer)
      while IFS= read -r external_seed_dir; do
        while IFS= read -r -d '' seed; do
          cp "$seed" "$corpus_dir/$(cfl_ics_seed_name "$seed")"
        done < <(find "$external_seed_dir" -maxdepth 1 -type f -name '*.tif' -print0)
      done < <(cfl_ics_external_seed_dirs "$script_dir" tif)
      ;;
  esac
}

cfl_resolve_dict() {
  local script_dir="$1"
  local fuzzer="$2"
  local candidate
  local mapped=""

  if cfl_fuzzer_uses_icc_profile_mutator "$fuzzer"; then
    mapped="icc_profile_binary.dict"
  else
    case "$fuzzer" in
      icc_cfg_fuzzer) mapped="icc_cfg.dict" ;;
      icc_fromjson_fuzzer) mapped="icc_json.dict" ;;
    esac
  fi

  for candidate in \
    ${mapped:+"$script_dir/$mapped"} \
    "$script_dir/${fuzzer}.dict" \
    "$script_dir/icc_core.dict" \
    "$script_dir/icc.dict"; do
    if [[ -f "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  return 1
}

cfl_option_timeout() {
  cfl_option_value "$1" "$2" timeout 30
}

cfl_option_max_len() {
  cfl_option_value "$1" "$2" max_len 0
}

cfl_effective_max_len() {
  local configured="$1"
  local corpus_dir="$2"
  local largest

  if [[ "$configured" -gt 0 ]]; then
    printf '%s\n' "$configured"
    return 0
  fi

  largest="$(find "$corpus_dir" -maxdepth 1 -type f -printf '%s\n' 2>/dev/null |
    awk '$1 > largest { largest = $1 } END { if (largest) print largest }')"
  printf '%s\n' "${largest:-1048576}"
}

cfl_option_rss_limit() {
  cfl_option_value "$1" "$2" rss_limit_mb 4096
}

cfl_option_value() {
  local script_dir="$1"
  local fuzzer="$2"
  local key="$3"
  local default_value="$4"
  local opt_file="$script_dir/${fuzzer}.options"
  local value

  if [[ -f "$opt_file" ]]; then
    value=$(awk -F= -v key="$key" '
      $1 ~ "^[[:space:]]*" key "[[:space:]]*$" {
        value = $2
        sub(/[[:space:]]*#.*/, "", value)
        gsub(/[^0-9]/, "", value)
        if (value != "" && value != "0") {
          print value
          exit
        }
      }
    ' "$opt_file")
    [[ -n "$value" ]] && printf '%s\n' "$value" && return 0
  fi

  printf '%s\n' "$default_value"
}

cfl_asan_options() {
  local fuzzer="$1"
  local detect_leaks="${2:-1}"
  local options="detect_leaks=$detect_leaks,allocator_may_return_null=1"

  if [[ "$fuzzer" == "icc_link_fuzzer" ]]; then
    options+=",quarantine_size_mb=256"
  fi

  printf '%s\n' "$options"
}

cfl_tool_command() {
  local fuzzer="$1"
  local artifact="${2:-<artifact>}"

  case "$fuzzer" in
    icc_applynamedcmm_fuzzer)
      printf 'iccApplyNamedCmm docs/iccDEV/Tools/test-data/test-data-rgb-8bit.txt 0 0 %s 1\n' "$artifact"
      ;;
    icc_applyprofiles_fuzzer)
      printf 'iccApplyProfiles test-profiles/tiff-codecs/seed-tiff-none-rgb-8x8.tif /tmp/cfl-applyprofiles-out.tif 3 1 1 1 1 %s 40\n' "$artifact"
      ;;
    icc_applyprofiles_row_fuzzer)
      printf 'iccApplyProfiles -threads 0 test-profiles/tiff-codecs/seed-tiff-none-rgb-8x8.tif /tmp/cfl-applyprofiles-row-out.tif 3 1 1 1 1 %s 40\n' "$artifact"
      ;;
    icc_applysearch_fuzzer)
      printf 'iccApplySearch docs/iccDEV/Tools/test-data/test-data-rgb-8bit.txt 0 0 test-profiles/sRGB_D65_MAT.icc 1 %s 1 -INIT 1 test-profiles/sRGB_D65_MAT.icc 1\n' "$artifact"
      ;;
    icc_applysearch_weight_fuzzer)
      printf 'iccApplySearch docs/iccDEV/Tools/test-data/test-data-rgb-8bit.txt 0 0 test-profiles/sRGB_D65_MAT.icc 1 test-profiles/sRGB_D65_MAT.icc 1 -INIT 1 %s 1\n' "$artifact"
      ;;
    icc_connect_fuzzer)
      printf '.github/scripts/unbundle-fuzzer-input.sh connect %s\n' "$artifact"
      ;;
    icc_cfg_fuzzer)
      printf 'iccApplyProfiles -cfg %s\n' "$artifact"
      ;;
    icc_dump_fuzzer)
      printf 'iccDumpProfile -v 100 %s ALL\n' "$artifact"
      ;;
    icc_fromcube_fuzzer)
      printf 'iccFromCube %s /tmp/cfl-fromcube-out.icc\n' "$artifact"
      ;;
    icc_fromjson_fuzzer)
      printf 'iccFromJson %s /tmp/cfl-fromjson-out.icc\n' "$artifact"
      ;;
    icc_fromxml_fuzzer)
      printf 'iccFromXml %s /tmp/cfl-fromxml-out.icc [-noid|-v=SampleIccRELAX.rng]\n' "$artifact"
      ;;
    icc_heifdump_fuzzer)
      printf 'iccHeifDump %s\n' "$artifact"
      ;;
    icc_jpegdump_fuzzer)
      printf 'iccJpegDump %s /tmp/cfl-jpegdump.icc\n' "$artifact"
      ;;
    icc_link_fuzzer)
      printf 'iccApplyToLink /tmp/cfl-link-out.icc 0 2 1 CFL 0.0 1.0 0 0 %s 40 test-profiles/sRGB_D65_MAT.icc 40\n' "$artifact"
      ;;
    icc_pawgreport_fuzzer)
      printf 'iccPawgReport --json %s\n' "$artifact"
      ;;
    icc_pngdump_fuzzer)
      printf 'iccPngDump %s /tmp/cfl-pngdump.icc\n' "$artifact"
      ;;
    icc_profilevisualize_fuzzer)
      printf 'iccProfilePlot %s list\n' "$artifact"
      ;;
    icc_proflib_fuzzer)
      printf '.github/scripts/icc-hostile-input-runner.sh --input %s --workdir "$%s" --detect-leaks 1 -- cfl/bin/icc_proflib_fuzzer -runs=1 @INPUT0@\n' "$artifact" 'PWD'
      ;;
    icc_roundtrip_fuzzer)
      printf 'iccRoundTrip %s 1 0\n' "$artifact"
      ;;
    icc_specsep_fuzzer)
      printf '.github/scripts/unbundle-fuzzer-input.sh specsep %s\n' "$artifact"
      ;;
    icc_tiffdump_fuzzer)
      printf 'iccTiffDump %s /tmp/cfl-tiffdump.icc\n' "$artifact"
      ;;
    icc_tojson_fuzzer)
      printf 'iccToJson %s /tmp/cfl-tojson-out.json\n' "$artifact"
      ;;
    icc_toxml_fuzzer)
      printf 'iccToXml %s /tmp/cfl-toxml-out.xml\n' "$artifact"
      ;;
    icc_v5dspobs_fuzzer)
      printf 'iccV5DspObsToV4Dsp %s test-profiles/XYZ_float-D65_2deg-Part1.icc /tmp/cfl-v5dspobs-out.icc\n' "$artifact"
      ;;
    *)
      printf 'ERROR: no tool command mapping for %s\n' "$fuzzer" >&2
      return 1
      ;;
  esac
}

cfl_pid_is_running() {
  local pid_file="$1"
  local fuzzer="$2"
  local pid
  local cmdline

  [[ -f "$pid_file" ]] || return 1
  pid=$(cat "$pid_file" 2>/dev/null || true)
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1

  cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)
  [[ "$cmdline" == *"$fuzzer"* ]]
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  cfl_list_fuzzers
fi
