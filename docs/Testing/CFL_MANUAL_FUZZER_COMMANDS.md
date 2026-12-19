# CFL Manual Fuzzer Command Runbook

This runbook gives operator commands for manually exercising
each CFL LibFuzzer harness from the repository root. Use it after rebuilding
`cfl/` with the intended baseline:

```bash
cd cfl && ./build.sh
```

The active fuzzer list comes from `cfl/fuzzers.sh`. The commands below exercise
fuzzers; they are not upstream defect reproductions. For a report, run the
equivalent unpatched `iccDEV/Build/Tools/` executable with real input files and
provide its verified, literal one-line command, exit status, and diagnostic.
Do not substitute a fuzzer replay, wrapper, pipe, variable, or generated data
file for the maintainer command.

## Common Presets

Run these once per shell before using the direct `bin/<fuzzer>` commands:

```bash
export CFL_ASAN='detect_leaks=1,leak_check_at_exit=1,allocator_may_return_null=1,halt_on_error=1,abort_on_error=1'
export CFL_NO_LEAK_ASAN='detect_leaks=0,allocator_may_return_null=1,halt_on_error=1,abort_on_error=1'
export CFL_LINK_ASAN="${CFL_ASAN},quarantine_size_mb=256"
export CFL_ARTIFACTS="$PWD/cfl/runs/manual/artifacts/"
export CFL_PROFRAW="$PWD/cfl/runs/manual/profraw"
mkdir -p "$CFL_ARTIFACTS" "$CFL_PROFRAW"
```

Command modes:

| Mode | Purpose | Typical shape |
|------|---------|---------------|
| Smoke | Fast maintainer start check through `fuzz-local.sh` | `cd cfl && ./fuzz-local.sh -t 30 -w 1 <alias>` |
| Explore | Longer coverage-guided run with value profiling | direct fuzzer, dictionary, corpus, 10 minutes |
| Rare | Larger inputs or focused flags to shake out slow branches | representative large corpus plus `-entropic=1`, `-reduce_inputs=0` |
| Harness replay | Recheck a fuzzer finding before deriving a CLI command | direct fuzzer with `-runs=1` or `-minimize_crash=1 <artifact>` |

For ICC and JSON/XML conversion lanes, the checked-in `max_len=0` is resolved
by `fuzz-local.sh` and `start.sh` to the largest corpus-file size. Seed
representative large inputs rather than imposing a repository ceiling; RSS and
per-input timeout limits still bound resource use. For a direct binary command,
replace `-max_len=0` with the largest corpus or artifact size because LibFuzzer
itself may otherwise fall back to 1 MiB.

Use `LLVM_PROFILE_FILE=/dev/null` unless you are collecting coverage. For
coverage runs, set `LLVM_PROFILE_FILE="$CFL_PROFRAW/<fuzzer>_%m_%p.profraw"`.

For parallel direct-binary runs, pass both `-jobs=N` and `-workers=N`.
LibFuzzer does not start its multi-process driver for `-workers=N` alone. The
run has not reached mutation until it prints `INITED`; pulses while it is still
below the reported seed-file count are seed execution. Prefer `start.sh` or
`fuzz-local.sh` for long runs because they pair the parallel flags and print
the seed-corpus inventory up front.

## Per-Fuzzer One-Liners

Replace `<artifact>` with a crash, leak, OOM, timeout, or slow-unit file from
`cfl/runs/*/artifacts/` when running exploit-repro commands.

For every `leak-*` artifact, rebuild the address target and use the hostile
input runner with `--detect-leaks 1`; it also passes LibFuzzer
`-detect_leaks=1`. Diagnose, analyze, report, fix, rebuild, and replay the same
artifact plus a legitimate control. `CFL_NO_LEAK_ASAN` is only for a documented
throughput comparison and is never valid leak-triage or fix-verification
evidence.

### `icc_applynamedcmm_fuzzer`

Input is one raw ICC profile. Do not prepend control bytes or modify the ICC
reserved header bytes to select behavior; the harness applies its fixed
tool-control matrix to every parseable profile. `fuzz-local.sh` installs the
tracked `cfl/seeds-applynamedcmm/` files into the mutable runtime corpus.

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 namedcmm
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applynamedcmm_fuzzer -max_total_time=600 -timeout=120 -rss_limit_mb=6144 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_applynamedcmm_fuzzer.dict cfl/corpus-icc_applynamedcmm_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applynamedcmm_fuzzer -max_total_time=900 -timeout=120 -rss_limit_mb=6144 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_applynamedcmm_fuzzer.dict cfl/corpus-icc_applynamedcmm_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applynamedcmm_fuzzer -runs=1 -timeout=120 -rss_limit_mb=6144 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_applyprofiles_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 profiles
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applyprofiles_fuzzer -max_total_time=600 -timeout=120 -rss_limit_mb=8192 -max_len=5242880 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_applyprofiles_fuzzer.dict cfl/corpus-icc_applyprofiles_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applyprofiles_fuzzer -max_total_time=900 -timeout=120 -rss_limit_mb=8192 -max_len=5242880 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_applyprofiles_fuzzer.dict cfl/corpus-icc_applyprofiles_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applyprofiles_fuzzer -runs=1 -timeout=120 -rss_limit_mb=8192 -max_len=5242880 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_applyprofiles_row_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 profiles-row
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applyprofiles_row_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_applyprofiles_row_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applyprofiles_row_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_applyprofiles_row_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applyprofiles_row_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_applysearch_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 search
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applysearch_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_applysearch_fuzzer.dict cfl/corpus-icc_applysearch_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applysearch_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_applysearch_fuzzer.dict cfl/corpus-icc_applysearch_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applysearch_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_applysearch_weight_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 search-weight
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applysearch_weight_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_applysearch_weight_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applysearch_weight_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_applysearch_weight_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_applysearch_weight_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_connect_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 connect
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_connect_fuzzer -max_total_time=600 -timeout=45 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_cfg.dict cfl/corpus-icc_connect_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_connect_fuzzer -max_total_time=900 -timeout=45 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_cfg.dict cfl/corpus-icc_connect_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_connect_fuzzer -runs=1 -timeout=45 -rss_limit_mb=4096 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_cfg_fuzzer`

Use only `cfl/icc_cfg.dict`; `icc_dump_fuzzer.dict` contains thousands of
binary-profile tokens that waste config mutations. `fuzz-local.sh` installs the
shared complete config plus `cfl/seeds-cfg/` automatically. Before comparing a
large imported corpus with the local baseline, merge both through the checked-in
helper on the native Linux filesystem:

```bash
cfg_merge_root=$(mktemp -d /tmp/cfg-corpus-merge-XXXXXX)
mkdir -p "$cfg_merge_root/corpus-icc_cfg_fuzzer"
rsync -a --ignore-existing cfl/corpus-icc_cfg_fuzzer/ "$cfg_merge_root/corpus-icc_cfg_fuzzer/"
rsync -a --ignore-existing /mnt/f/transit/corpus-icc_cfg_fuzzer/ "$cfg_merge_root/corpus-icc_cfg_fuzzer/"
.github/scripts/corpus-merge.sh --scratch "$cfg_merge_root" icc_cfg_fuzzer
```

For multi-worker coverage, use
`LLVM_PROFILE_FILE="$CFL_PROFRAW/icc_cfg_fuzzer_%m_%p.profraw"`. The process
placeholder is required; `%m` alone makes workers collide. Compare
`IccCmmConfig.cpp` and `IccJsonUtil.cpp` source coverage from the same binary,
not only LibFuzzer's aggregate `cov:` counter.

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 cfg
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_cfg_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_cfg.dict cfl/corpus-icc_cfg_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_cfg_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_cfg.dict cfl/corpus-icc_cfg_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_cfg_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_dump_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 dump
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_dump_fuzzer -max_total_time=600 -timeout=45 -rss_limit_mb=8192 -max_len=15728640 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_dump_fuzzer.dict cfl/corpus-icc_dump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_dump_fuzzer -max_total_time=900 -timeout=45 -rss_limit_mb=8192 -max_len=15728640 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_dump_fuzzer.dict cfl/corpus-icc_dump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_dump_fuzzer -runs=1 -timeout=45 -rss_limit_mb=8192 -max_len=15728640 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_fromcube_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 cube
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromcube_fuzzer -max_total_time=600 -timeout=25 -rss_limit_mb=8192 -max_len=2097152 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_fromcube_fuzzer.dict cfl/corpus-icc_fromcube_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromcube_fuzzer -max_total_time=900 -timeout=25 -rss_limit_mb=8192 -max_len=2097152 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_fromcube_fuzzer.dict cfl/corpus-icc_fromcube_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromcube_fuzzer -runs=1 -timeout=25 -rss_limit_mb=8192 -max_len=2097152 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_fromjson_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 json
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromjson_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=2048 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_json.dict cfl/corpus-icc_fromjson_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromjson_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=2048 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_json.dict cfl/corpus-icc_fromjson_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromjson_fuzzer -runs=1 -timeout=30 -rss_limit_mb=2048 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_fromxml_fuzzer`

The harness exercises the `iccFromXml` default import, `-noid`, and `-v=<schema>`
argv modes for each parseable XML input.

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 fromxml
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromxml_fuzzer -max_total_time=600 -timeout=25 -rss_limit_mb=8192 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_fromxml_fuzzer.dict cfl/corpus-icc_fromxml_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromxml_fuzzer -max_total_time=900 -timeout=25 -rss_limit_mb=8192 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_fromxml_fuzzer.dict cfl/corpus-icc_fromxml_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_fromxml_fuzzer -runs=1 -timeout=25 -rss_limit_mb=8192 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_jpegdump_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 jpeg
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_jpegdump_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_jpegdump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_jpegdump_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_jpegdump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_jpegdump_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_link_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 link
ASAN_OPTIONS="$CFL_LINK_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_link_fuzzer -max_total_time=600 -timeout=45 -rss_limit_mb=8192 -max_len=10485760 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_link_fuzzer.dict cfl/corpus-icc_link_fuzzer/
ASAN_OPTIONS="$CFL_LINK_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_link_fuzzer -max_total_time=900 -timeout=45 -rss_limit_mb=8192 -max_len=10485760 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_link_fuzzer.dict cfl/corpus-icc_link_fuzzer/
ASAN_OPTIONS="$CFL_LINK_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_link_fuzzer -runs=1 -timeout=45 -rss_limit_mb=8192 -max_len=10485760 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_pawgreport_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 pawg
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_pawgreport_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_pawgreport_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_pawgreport_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_pawgreport_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_pawgreport_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_pngdump_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 png
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_pngdump_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_pngdump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_pngdump_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_pngdump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_pngdump_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=5242880 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_profilevisualize_fuzzer`

This harness is the in-memory `IccVizModel` lane for `iccProfilePlot`. The
`profileplot` and `plot` aliases select it; AFL owns CLI and raw-output replay.

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 profileplot
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_profilevisualize_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=1048576 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_profilevisualize_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_profilevisualize_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=1048576 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

Tool-level cross-check:

```bash
ASAN_OPTIONS="$CFL_ASAN" afl/bin/iccProfilePlot <artifact> list
```

### `icc_roundtrip_fuzzer`

```bash
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_roundtrip_fuzzer -runs=1000 -timeout=45 -rss_limit_mb=8192 -max_len=10485760 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_roundtrip_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_roundtrip_fuzzer -max_total_time=600 -timeout=45 -rss_limit_mb=8192 -max_len=10485760 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_roundtrip_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_roundtrip_fuzzer -max_total_time=900 -timeout=45 -rss_limit_mb=8192 -max_len=10485760 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_roundtrip_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_roundtrip_fuzzer -runs=1 -timeout=45 -rss_limit_mb=8192 -max_len=10485760 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

Patched CFL uses a 17-point sampling grid for round-trip and PRMG path coverage.
The unpatched comparison remains buildable and `iccRoundTrip` keeps its full
production default. Investigate the tool directly with:

```bash
iccRoundTrip <artifact> 1 0
```

### `icc_specsep_fuzzer`

SpecSep streams checked rows and adaptive strips without a repository image
size cap. For a finding, derive and verify a direct unpatched
`iccDEV/Build/Tools/IccSpecSepToTiff/iccSpecSepToTiff` command. Embedded ICC
payloads remain 32-bit serialized values.

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 specsep
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_specsep_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_specsep_fuzzer.dict cfl/corpus-icc_specsep_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_specsep_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_specsep_fuzzer.dict cfl/corpus-icc_specsep_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_specsep_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_tiffdump_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 tiffdump
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_tiffdump_fuzzer -max_total_time=600 -timeout=45 -rss_limit_mb=8192 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_tiffdump_fuzzer.dict cfl/corpus-icc_tiffdump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_tiffdump_fuzzer -max_total_time=900 -timeout=45 -rss_limit_mb=8192 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_tiffdump_fuzzer.dict cfl/corpus-icc_tiffdump_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_tiffdump_fuzzer -runs=1 -timeout=45 -rss_limit_mb=8192 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

`iccTiffDump` opens metadata-only and therefore does not reproduce pixel-buffer
allocation defects reached by this harness. For a safe unpatched product-tool
check, cap virtual memory and trace the allocation attempt:

```bash
(ulimit -v 524288; strace -f -e trace=brk,mmap,mmap2 iccApplyProfiles <artifact> /tmp/cfl-tiff-out.tif 0 0 0 0 0 Testing/sRGB_v4_ICC_preference.icc 0)
```

### `icc_tojson_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 tojson
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_tojson_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_tojson_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_tojson_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=4096 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_core.dict cfl/corpus-icc_tojson_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_tojson_fuzzer -runs=1 -timeout=30 -rss_limit_mb=4096 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_toxml_fuzzer`

This harness redirects upstream stdout to `/dev/null` during initialization.
Expected XML serialization diagnostics stay out of fuzzer logs; libFuzzer
progress and sanitizer reports still print on stderr.

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 toxml
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_toxml_fuzzer -max_total_time=600 -timeout=30 -rss_limit_mb=8192 -max_len=0 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_toxml_fuzzer.dict cfl/corpus-icc_toxml_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_toxml_fuzzer -max_total_time=900 -timeout=30 -rss_limit_mb=8192 -max_len=0 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_toxml_fuzzer.dict cfl/corpus-icc_toxml_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_toxml_fuzzer -runs=1 -timeout=30 -rss_limit_mb=8192 -max_len=0 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

### `icc_v5dspobs_fuzzer`

```bash
cd cfl && ./fuzz-local.sh -t 30 -w 1 v5
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_v5dspobs_fuzzer -max_total_time=600 -timeout=45 -rss_limit_mb=8192 -max_len=15728640 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_v5dspobs_fuzzer.dict cfl/corpus-icc_v5dspobs_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_v5dspobs_fuzzer -max_total_time=900 -timeout=45 -rss_limit_mb=8192 -max_len=15728640 -use_value_profile=1 -entropic=1 -reduce_inputs=0 -artifact_prefix="$CFL_ARTIFACTS" -dict=cfl/icc_v5dspobs_fuzzer.dict cfl/corpus-icc_v5dspobs_fuzzer/
ASAN_OPTIONS="$CFL_ASAN" LLVM_PROFILE_FILE=/dev/null cfl/bin/icc_v5dspobs_fuzzer -runs=1 -timeout=45 -rss_limit_mb=8192 -max_len=15728640 -artifact_prefix="$CFL_ARTIFACTS" <artifact>
```

## Manual Findings Template

Use this shape in the next session handoff or a dated report:

```text
Date:
VM/compiler:
Build mode: patched / no-patches / single patch
iccDEV baseline:
Fuzzer:
Mode: smoke / explore / rare / exploit repro
Command:
Corpus/dictionary:
Runtime:
Result: clean / crash / leak / OOM / timeout / UBSan
Artifact path:
Minimized artifact path:
Reproducer command:
Stack top:
Suspected owner: harness / iccDEV library / iccDEV tool / dependency
Next action:
```

## Session Handoff - 2026-07-04

This runbook was added after the WSL-2 GCC 15.2 / clang 21 CFL baseline reset.
The baseline had already built 22/22 fuzzers and completed a 30-second
`./fuzz-local.sh -t 30 -w 1` pass with zero artifacts. Next-session work can
start by selecting a fuzzer from this runbook, running the smoke command, then
switching to the explore or rare command while recording findings in the
template above.
