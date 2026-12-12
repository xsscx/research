# CFL - LibFuzzer Harnesses for iccDEV

Last updated: 2026-12-11

`cfl/` contains the LibFuzzer side of the iccDEV fuzzing workflow: active
harnesses, sanitizer builds, dictionaries, and seed material. The default build
reuses the nested iccDEV checkout, or clones upstream `master` if absent, without
local source patches. `--with-patches` enables the optional CFL patch stack for
explicit comparison runs.

Use `cfl/fuzzers.sh` as the source of truth for the current fuzzer list.

## Fast Path

The default CFL toolchain is `clang-22`/`clang++-22`. Set `CC` and `CXX` only
for an explicit compatibility experiment with another matching Clang runtime.

For a clean client update and patched CFL rebuild:

```bash
cd ~/research && git fetch origin main && git merge --ff-only origin/main && cd cfl && ./build.sh clean --with-patches --branch ci-afl-cfl && test -x "$PWD/bin/icc_pawgreport_fuzzer"
```

Copy and paste the line unchanged on each client. When `clean` is combined with
build options, the script cleans and then rebuilds; do not manually remove
`iccDEV` or `bin`. `clean` removes the nested checkout before cloning the named
branch. Without `clean`, an explicit `--branch` must match the existing local
revision or be combined with `--refresh-iccdev` to fetch and reset it.

```bash
# Build current upstream master.
cd cfl && ./build.sh --refresh-iccdev

# Smoke-test the continuous fuzzers from local corpora.
cd cfl && ./fuzz-local.sh -t 60 -w 1

# Run bounded config-parser QA, or explicitly include every harness.
cd cfl && ./fuzz-local.sh -t 60 -w 1 qa
cd cfl && ./fuzz-local.sh -t 60 -w 1 all

# Build and replay the same corpora under MSan or TSan.
cd cfl && ./build.sh --sanitizer memory
cd cfl && ./fuzz-local.sh -s memory -t 60 -w 1
cd cfl && ./start.sh --sanitizer memory icc_proflib_fuzzer
cd cfl && ./build.sh --sanitizer thread
cd cfl && ./fuzz-local.sh -s thread -t 60 -w 1

# Exercise each build mode against both source baselines.
cd cfl
for sanitizer in address memory thread; do
  ./build.sh --sanitizer "$sanitizer"
  ./build.sh --sanitizer "$sanitizer" --with-patches
done

# Run longer fuzzing on mounted storage.
cd cfl && ./fuzz-local.sh -t 14400 -w 4 -r /mnt/g/fuzz-ssd
```

Useful status commands:

```bash
cd cfl && ./status.sh
cd cfl && ./status.sh --detail
cd cfl && ./status.sh --json | jq .
```

For one background campaign, run `cd ~/research/cfl && ./start.sh connect`,
replacing `connect` with one alias or full fuzzer name from `./start.sh --help`.
The launcher supplies the per-fuzzer corpus, dictionary, limits, temporary
directory, and `runs/<fuzzer>/current.log`. Pass `--time SECONDS` only for a
bounded run. If `--runs-dir DIR` is set, read the log under
`DIR/<fuzzer>/current.log`.

## Fuzzers

The active harness set is defined in `cfl/fuzzers.sh`:

```bash
cd cfl && ./fuzzers.sh
```

Current harness areas:

| Area | Harness |
|------|---------|
| Named color CMM | `icc_applynamedcmm_fuzzer` |
| Multi-profile transforms | `icc_applyprofiles_fuzzer` |
| Multi-profile row transforms | `icc_applyprofiles_row_fuzzer` |
| Search optimization | `icc_applysearch_fuzzer` |
| Search weight validation | `icc_applysearch_weight_fuzzer` |
| IccConnect CMM factory | `icc_connect_fuzzer` |
| JSON config parsing | `icc_cfg_fuzzer` |
| Profile dump/validate/describe | `icc_dump_fuzzer` |
| CUBE import | `icc_fromcube_fuzzer` |
| JSON profile import | `icc_fromjson_fuzzer` |
| XML import | `icc_fromxml_fuzzer` |
| HEIF/HEIC/AVIF ICC extraction | `icc_heifdump_fuzzer` |
| JPEG ICC extraction | `icc_jpegdump_fuzzer` |
| Profile linking | `icc_link_fuzzer` |
| PAWG report generation | `icc_pawgreport_fuzzer` |
| PNG ICC extraction | `icc_pngdump_fuzzer` |
| ProfilePlot data model | `icc_profilevisualize_fuzzer` (`profileplot`, `plot`) |
| Unrestricted IccProfLib API | `icc_proflib_fuzzer` |
| Read/write round trip | `icc_roundtrip_fuzzer` |
| Spectral separation | `icc_specsep_fuzzer` |
| TIFF ICC extraction | `icc_tiffdump_fuzzer` |
| JSON profile export | `icc_tojson_fuzzer` |
| XML export | `icc_toxml_fuzzer` |
| v5 display observer conversion | `icc_v5dspobs_fuzzer` |

`icc_specsep_fuzzer` feeds ordinary classic TIFF and BigTIFF files to the
native `splitTiffBands()` engine when its source is present, then retains
the one-separation assembly path. Multi-channel assembly and profile-bearing
inputs use the `SSP3` length-delimited bundle documented in the harness
source. Successful multichannel assembly is fed back to `splitTiffBands()`;
the existing `SSP3` seeds therefore exercise split on LZW, separate-plane,
tiled, and BigTIFF output. `fuzz-local.sh` installs deterministic raw-TIFF and
`SSP3` seeds, including a 212-byte three-sample TIFF that reaches successful
native split.
The seeds cover one, three, and eight assembly channels; stripped and tiled
input; 8-, 16-, and 32-bit integer and float samples; MinIsBlack and
MinIsWhite; valid RGB profile embedding; compression; separate planes; tiled
output; and BigTIFF output. Legacy V2 equal-chunk artifacts remain replayable.
Assembly uses checked per-row buffers and streamed output; it has no fixed
row-size or total-image byte ceiling. Stripped output uses libtiff's adaptive
multi-row strip size so a narrow, tall image does not allocate one strip-table
entry per row. Classic TIFF and embedded ICC data remain available through
their 32-bit serialized limit, while BigTIFF is limited by the platform file
offset. The hostile-input runner uses that platform limit for TIFF input and
output; its memory and time containment remain independent of file-format
validity.
Use `.github/scripts/unbundle-fuzzer-input.sh specsep ARTIFACT` to extract
split and assembly CLI candidates. Build just this target against the branch
and run a short local fuzz session:

```bash
./build.sh --refresh-iccdev --branch ci-qa-pr-specsep-improvements --target icc_specsep_fuzzer
./fuzz-local.sh --time 60 --workers 1 specsep
```

This refreshes the nested iccDEV checkout to the selected branch.

`icc_applynamedcmm_fuzzer` accepts one raw ICC profile with no control prefix,
suffix, or reserved-byte selector. For each parseable profile it runs a bounded
matrix of the NamedCmm transform, intent, interpolation, hint, environment,
encoding, direction, named-color, and same-profile-chain paths. The tracked
profiles in `cfl/seeds-applynamedcmm/` are copied into the runtime
`cfl/corpus-icc_applynamedcmm_fuzzer/` directory by `fuzz-local.sh`; the tracked
seed directory is never used as mutable runtime storage. Validate the contract
with `.github/scripts/validate-cfl-applynamedcmm.sh --replay` after building.
When the separate `ICS-POC/` checkout is present, the runner also copies pure
V5 ICC files from each package `ICC/` directory with collision-safe names. This
adds V5.0.2, V5.1, and V5.1.1 coverage without copying generated package output
into the tracked CFL seed directory. Set `CFL_ICS_POC_ROOT` when the checkout
is elsewhere.

An independent PCC needs a second profile and is intentionally outside this
single-file contract. JSON parsing/export and calculator-debug output are owned
by `icc_cfg_fuzzer` and tool QA respectively.

`icc_connect_fuzzer` also accepts an ordinary raw ICC profile. It reads the
encoded profile size and treats four bytes after that payload as optional
controls; it never removes the final four bytes from a raw seed. The config
fuzzer accepts ordinary JSON with no selector prefix and round-trips all public
top-level and nested `CIccCfg*` objects. It explicitly covers reset and
non-reset parsing and independently exercises up to 16 nested array elements,
so a malformed early item does not hide later profile, PCC-weight, or color-data
shapes. `cfl/seeds-cfg/` contains the small durable library-coverage inputs that
`fuzz-local.sh` copies into the ignored runtime corpus. Both AFL and CFL use
`cfl/icc_cfg.dict`; do not substitute a profile or dump dictionary. The
`docs/Testing/json-configs/connect-config-complete.json` is the shared
schema-shaped seed. Validate these contracts with
`.github/scripts/validate-afl-cfl-config-alignment.sh`.

Address and memory builds automatically link the shared structure-aware ICC
mutator into the profile harnesses listed by
`CFL_ICC_PROFILE_MUTATOR_FUZZERS` in `cfl/fuzzers.sh`. The mutator rebuilds
headers, tag tables, offsets, padding, and declared sizes while preserving any
optional control trailer after the declared profile. One quarter of LibFuzzer
custom-mutation calls use `LLVMFuzzerMutate`, so native byte-level mutation
continues to complement the structured operations. JSON, XML, Cube, and media
carrier harnesses do not link the profile mutator. TSan remains deterministic
corpus replay and therefore does not link a mutation engine. The same target
inventory selects `cfl/icc_profile_binary.dict` at runtime.
`build.sh` verifies `LLVMFuzzerCustomMutator` in every eligible output, and
`start.sh` and `fuzz-local.sh` refuse a stale binary that lacks it. `status.sh`
reports `structured`, `native`, `replay`, or `missing` for each target. During
an active structured run, LibFuzzer prints `Custom` stages; sustained output
with only native stages is evidence that the remote binary predates the linked
mutator and should be rebuilt.

`icc_cfg_fuzzer` is retained as bounded parser and field/value QA, but the
default `start.sh` and `fuzz-local.sh` schedules exclude it from continuous
campaigns. Select `qa`, `all`, or `icc_cfg_fuzzer` explicitly when config
coverage is the goal. This harness parses, serializes, and reparses `CIccCfg*`
objects; it does not execute the configured file transforms. In contrast,
`icc_fromjson_fuzzer` remains continuous because its JSON describes an ICC
profile and exercises profile import, validation, and save paths.

A fleet review must therefore include a separate bounded config run; a healthy
set of continuous profile, XML, or JSON-import campaigns does not cover the
public `CIccCfg*` JSON library. Inventory live process command lines before
using the optional shard helpers, because a documented shard layout does not
mean a manually operated fleet has adopted it.

For a plateau, record the fuzzer binary hash and counter count, merge the
runtime corpus before comparing runs, and use source coverage for
`IccCmmConfig.cpp` and `IccJsonUtil.cpp`. The aggregate `cov:` number contains
nlohmann/json template code and changes when the compiler or upstream checkout
changes. It also does not prove that mutation began: if the log never reaches
`INITED`, seed replay consumed the bounded run. Merge that target before adding
workers or assigning shards. Multi-worker coverage files require both module
and process
placeholders, for example
`LLVM_PROFILE_FILE="$CFL_PROFRAW/icc_cfg_fuzzer_%m_%p.profraw"`; `%m` alone lets
workers overwrite the same file.

A sanitizer, undefined-behavior, assertion, or stable semantic failure reached
by `icc_cfg_fuzzer -runs=1 ARTIFACT` is direct evidence for a library-owned
defect. A command-line reproduction is useful corroboration when a tool calls
the same API, but it is not required to establish a defect in a public
`CIccCfg*` library path. Promote only the minimized JSON input and its exact
fuzzer replay command; keep bulk corpora and profile data local.

The local inventory already has separately attributable multi-profile,
XML/JSON serializer, V5 display-observer, and image/carrier targets. Strengthen
those targets before adding overlapping harnesses, and keep image/carrier MSan
findings behind fully instrumented dependency boundaries.

Address-sanitizer builds consume iccDEV's standard-library-only UBSAN
ignorelist. This keeps known libstdc++ integer idioms out of fuzzer findings
without suppressing project-owned code; it also prevents repeated diagnostics
from turning the weighted ApplySearch seed replay into a false timeout.

Sanitizer modes are separate builds. `address` writes `cfl/bin/` and uses the
normal LibFuzzer engine. `memory` writes `cfl/bin-msan/`, enables MSan origin
tracking, and also uses LibFuzzer. `thread` writes `cfl/bin-tsan/` and uses the
bounded corpus runner because it is intended for deterministic concurrent
replay rather than mutation. The runners keep state in `cfl/runs/`,
`cfl/runs-msan/`, and `cfl/runs-tsan/` respectively. Use matching
`--sanitizer` values with `start.sh`, `status.sh`, and `stop.sh`, or `-s` with
`fuzz-local.sh`. Omitting the selector chooses the default address build in
`cfl/bin/`; it does not fall back to `cfl/bin-msan/`.

`icc_heifdump_fuzzer` statically links the same pinned, codec-disabled libheif
release in address, memory, and thread builds. libheif receives the selected
sanitizer instrumentation and LibFuzzer coverage in mutating builds, so parser
edges participate directly in corpus retention. Every non-empty carrier is
validated through libheif's in-memory reader independently of whether the
tool-owned ICC property reader accepts it. The runner also generates
three deterministic property-limit carriers and accepts optional external
HEIF, HEIC, HIF, and AVIF seeds through the same colon-separated variable as
AFL. External seed discovery has no repository byte cap, and `max_len = 0`
makes the runners derive their mutation ceiling from the largest supplied
carrier. The native property reader still rejects carriers larger than 256 MiB
as an allocation-safety boundary. External carriers are copied into the ignored
runtime corpus under content-derived names; they are not added to Git:

```bash
ICCDEV_HEIF_SEED_DIRS=/mnt/f/lynx ./fuzz-local.sh -t 60 -w 1 heif
```

The MSan build statically links pinned, instrumented LLVM libc++, zlib,
libjpeg-turbo, libpng, libtiff, libxml2, and libheif. The dependencies use the shared
pins in `afl/third_party/versions.sh`; XML iconv and module support and optional
TIFF codecs outside that dependency set stay disabled. This complete boundary
is required because a system library allocation can otherwise appear to be an
input-driven uninitialized read at the next intercepted libc call. The memory
build rejects every fuzzer that dynamically loads one of these dependencies,
then replays the preserved FromXml boundary artifact plus both apply-profiles
`TIFFClose()` artifacts from issue #2701 and the U2 run. Run the same gate
directly with `cfl/test-msan-dependencies.sh`.
The instrumented libc++ runtime is a static non-PIC archive, so the MSan CMake
configuration intentionally disables iccDEV shared libraries and links CMake
regression executables to the instrumented static targets. This avoids invalid
local-exec TLS relocations without mixing an uninstrumented C++ runtime into
the process.
The MSan lane uses LibFuzzer sanitizer-coverage counters but not Clang
source-profile instrumentation, whose runtime is not MSan-instrumented.

The NamedCmm, Connect, config, TIFF image, and JSON/XML conversion harnesses do
not impose a fixed input-size ceiling. Their `.options` use `max_len = 0`, so
the CFL runners derive and pass the largest supplied corpus-file size without a
repository ceiling; add representative large profiles when testing those
lanes. Keep RSS and per-input timeouts as the resource controls. This matters
for conversion lanes: a 3.8 MiB ICC QA input has been observed to serialize to
more than 85 MiB of JSON.

The Connect launcher installs one real tagged ICC profile and two copies with
four-byte controls for embedded and file-backed CMM paths. This keeps those
paths reachable when an imported corpus contains only tiny profiles. With
`--install-seeds 0`, provide representative tagged profiles including one with
four trailing control bytes before starting; `--max-len 0` otherwise fixes the
mutation ceiling at the largest existing input.

`icc_fromxml_fuzzer` now follows the `iccFromXml` CLI envelope for the default
import path, `-noid`, and `-v=<schema>` validation path on each parseable XML
input. The CFL build also verifies `IccXML` coverage instrumentation so XML
import coverage cannot silently disappear from an uninstrumented library build.

`icc_toxml_fuzzer` suppresses upstream stdout during fuzzing. This keeps
expected XML serialization diagnostics such as non-XML tag notices from
dominating logs while preserving libFuzzer progress and sanitizer reports on
stderr.

`icc_profilevisualize_fuzzer` targets the public, data-first `IccVizModel` API
from `Tools/CmdLine/IccProfilePlot`. The build compiles `IccVizModel.cpp`
separately and links the harness through `IccVizModel.hpp`; it does not include
the CLI implementation or depend on the private, file-writing `processLuts()`
function. Use the issue #1975 compatibility baseline locally with:

```bash
cd cfl
./build.sh --branch ci-qa-issue-1975 --refresh-iccdev
ASAN_OPTIONS=detect_leaks=1,leak_check_at_exit=1,halt_on_error=1,abort_on_error=1 \
  ./bin/icc_profilevisualize_fuzzer -runs=1 corpus/
```

This is the CFL half of the ProfilePlot A/B split: it renders every descriptor
returned by `Enumerate()` in memory. The AFL `profileplot`,
`profileplot-graph`, and `profileplot-raster` lanes own real CLI JSON and raw
file output. `./fuzz-local.sh -t 60 -w 1 profileplot` selects this harness.
With optional patch `013`, the harness passes those cached descriptors directly
to the render API instead of repeating enumeration for each item. Its
compile-time fallback retains the string-ID path for unpatched comparison
builds, so both modes keep the same full-descriptor coverage.
The runner installs `test-profiles/sRGB_v4_ICC_preference.icc` into the mutable
runtime corpus and keeps a 1 MiB input limit so that multichannel production
profiles as well as the fixture's graph and CLUT descriptors remain reachable.

`icc_roundtrip_fuzzer` uses a 17-point device grid for both round-trip phases in
patched mode. Optional patch `015` provides the bounded PRMG overload; its
compile-time fallback keeps the harness buildable against unpatched iccDEV.
This is a campaign-throughput setting: `iccRoundTrip` and existing library
callers retain the historical 101-point PRMG grid.

`icc_tiffdump_fuzzer` also exercises pixel-backed `CTiffImg::Open()`, unlike the
metadata-only `iccTiffDump` CLI. Optional patch `023` removes the arbitrary
256 MiB decode-buffer default, validates encoded strip extents before decoded
allocation, and retains checked representability plus an explicit API or
environment containment budget. Use `iccApplyProfiles` for a product-tool
replay of a strip-allocation finding; `iccTiffDump` alone cannot reach that
allocation.

`icc_proflib_fuzzer` is the direct library lane. It passes the complete input
buffer to IccProfLib without a minimum profile size or command-line semantic
gates, selects among lazy, sub-profile, eager, and validating memory readers,
then exercises every discovered tag, profile validation, PCC accessors, copy
construction, and serialization. The `profile`, `proflib`, and `iccproflib`
aliases select it in the CFL scripts.

## Upstream Baseline

The default build is the unpatched upstream `master` comparison baseline.
`--with-patches` applies the optional local stack inventoried in
`cfl/patches/README.md` to the isolated `cfl/iccDEV` checkout. Record the patch
mode with any finding or comparison result. After refreshing the nested
checkout, remove stale build output before judging build or sanitizer failures:

```bash
rm -rf cfl/iccDEV/Build cfl/build cfl/bin
cd cfl && ./build.sh --refresh-iccdev
```

## What Belongs In Git

Track reusable inputs and source needed to reproduce runs on another VM:

| Track | Examples |
|-------|----------|
| Harness and build source | `cfl/*.cpp`, `cfl/*.h`, `cfl/*.sh`, `CMakeLists.txt`, `Dockerfile` |
| Optional patch stack | `cfl/patches/*.patch`, `cfl/patches/README.md` |
| Dictionaries | Canonical shared dictionaries under `cfl/*.dict` |
| Minimal seed fixtures | `cfl/corpus/`, `cfl/seeds-*`, small named fixtures |
| Promoted repro artifacts | Files moved to `test-profiles/`, `fuzz/`, or `docs/pocs/` with evidence |

Do not commit raw runtime bulk by default:

| Keep Local | Why |
|------------|-----|
| `cfl/bin/`, `cfl/build/`, `cfl/iccDEV/` | Rebuilt locally |
| `cfl/runs/`, `cfl/findings/` | Runtime state and transient findings |
| `cfl/corpus-*` bulk output | Can be hundreds of thousands of files |
| `*.profraw`, `*.profdata`, `*.log` | Large and machine-specific |

When a runtime artifact becomes a durable regression fixture, promote it out of
the runtime directory, give it a descriptive name, add a short PoC note, and
commit that curated file.

## Runtime Workflows

### Local Smoke Or Fuzz Run

```bash
cd cfl
./fuzz-local.sh -t 60           # continuous smoke test
./fuzz-local.sh -t 60 qa        # bounded JSON configuration QA
./fuzz-local.sh -t 60 all       # every harness
./fuzz-local.sh -t 120 dump     # target alias accepted by helper scripts
./fuzz-local.sh -s memory -t 60 dump
./start.sh dump --sanitizer thread --time 60 --foreground
./status.sh dump --sanitizer thread --detail
```

ThreadSanitizer builds use a deterministic corpus replayer rather than
LibFuzzer mutation. The replay log is written below `cfl/runs-tsan/`, starts
with the corpus and duration, reports progress every 10 seconds, and ends with
`stat::number_of_executed_units`. A ThreadSanitizer finding is written to the
same log and stops the run. The launcher allows one target timeout beyond the
requested duration so a slow final input cannot leave a background replay
running indefinitely. Use `applyprofiles` for the general image pipeline or
`applyprofiles-row` to force the batched row-apply path corresponding to the
tool's `-threads` mode. Both harnesses mutate stripped or tiled source and
destination TIFF layouts, including classic TIFF and BigTIFF. Their matching
5 MiB input ceilings leave enough room for full ICC profiles and pixel data;
the row harness must not inherit its mutation ceiling from the smallest seed.

Both `start.sh` and `fuzz-local.sh` execute each harness from runtime state below
`cfl/runs/`, with `FUZZ_TMPDIR` pointing at that fuzzer's work directory.
Corpora remain under `cfl/corpus-*`, findings use the configured artifact
directory, and generated tool files must not appear in the repository root.
For manual multi-worker commands, keep `FUZZ_TMPDIR` on the native Linux
filesystem, such as `/tmp/cfl-pawg`, even when corpora, coverage profiles, and
`-artifact_prefix` use a shared `/mnt/*` collection path. File-backed harnesses
perform seek-heavy work on their temporary inputs, and crossing the Windows
filesystem boundary can turn filesystem latency into misleading slow units.
Each worker uses unique temporary filenames; do not replace them with a shared
fixed path.

LibFuzzer enables its multi-process driver only when both `-jobs=N` and
`-workers=N` are positive. A raw command with only `-workers=16` still runs one
fuzzing process. Prefer the launchers, which always emit the paired flags and
print the resolved job, worker, and seed-corpus counts before launch. In a raw
log, the parent driver also prints `Running N workers`; its absence means the
multi-process driver did not start.

Seed execution is a separate startup phase. `files found` and `seed corpus`
are followed by execution of every seed before LibFuzzer prints `INITED` and
begins mutation. If a run is stopped with fewer executed units than seed files
and no `INITED` line, it did not fuzz yet. A large union corpus can therefore
spend hours parsing inputs while reporting `new_units_added: 0`; merge it into
the target-specific corpus before a long campaign.

For the VM fleet, publish each stopped node into the same content-addressed hub
and merge only one target at a time on the Ubuntu-26.04 coordinator:

```bash
cd ~/research
./.github/scripts/fuzz-fleet-corpus.sh publish --engine cfl \
  --node U2 --hub /mnt/f/iccdev-fuzz-fleet pawg

work=$(mktemp -d)
./.github/scripts/fuzz-fleet-corpus.sh stage --engine cfl \
  --hub /mnt/f/iccdev-fuzz-fleet --out "$work/cfl" pawg
./.github/scripts/corpus-merge.sh --scratch "$work/cfl" pawg
./.github/scripts/fuzz-fleet-corpus.sh publish --engine cfl \
  --node optimized-20261205 --hub /mnt/f/iccdev-fuzz-fleet \
  --input-dir "$work/cfl/corpus-icc_pawgreport_fuzzer" pawg
```

Stage that optimized node on each worker and use its
`corpus-icc_pawgreport_fuzzer` directory with `--corpus-dir`. Do not publish
artifacts as seeds. Use `./cfl/start.sh continuous --shard I/7 ...` or the same
option with `fuzz-local.sh` (`U2=1` through `U8=7`) to avoid duplicate target
assignments. CFL already enables `-use_value_profile=1`; the higher-signal
change is minimizing the startup corpus and redistributing unique coverage,
not adding more mutation flags.

The launchers expose the full campaign envelope, so an AddressSanitizer A/B
run does not need a hand-maintained raw LibFuzzer command. These two examples
match the PAWG and row settings used for long remote runs while retaining safe
per-process coverage filenames:

```bash
cd cfl
./start.sh pawg --time 30000 --timeout 300 --rss 4096 \
  --max-len 5242880 --jobs 16 --workers 16 \
  --detect-leaks 1 --install-seeds 0 --reload 1 \
  --use-counters 1 --use-value-profile 1 \
  --dictionary icc_recommended.dict --corpus-dir "$PWD/uniq" \
  --artifact-prefix /mnt/f/artifacts/pawg- \
  --profraw-dir /mnt/f/artifacts/profraw --tmp-dir /tmp/cfl-pawg

./start.sh applyprofiles-row --time 30000 --timeout 300 --rss 4096 \
  --max-len 1048576 --jobs 16 --workers 16 \
  --detect-leaks 1 --install-seeds 0 --reload 1 \
  --use-counters 1 --use-value-profile 1 \
  --dictionary icc_dump_fuzzer.dict --corpus-dir "$PWD/uniq" \
  --artifact-prefix /mnt/f/artifacts/row- \
  --profraw-dir /mnt/f/artifacts/profraw --tmp-dir /tmp/cfl-row
```

Use the same options with `fuzz-local.sh` for a sequential foreground test.
The default dictionary for every structured profile target is
`icc_profile_binary.dict`; the explicit dictionary options above exist for an
exact historical A/B arm. `--detect-leaks` sets both LibFuzzer and the default
ASan environment consistently and defaults to `1`. Use `--detect-leaks 0` only
for a documented throughput comparison, never for a `leak-*` replay. Every
leak finding must be diagnosed, analyzed, reported, fixed, rebuilt, and
verified with leak detection still enabled. Use `--sanitizer-options` only when reproducing
an intentionally different historical environment. `--install-seeds 0` keeps
an existing comparison corpus exact; the default `1` installs the repository's
curated target seeds before launch. A template such as
`LLVM_PROFILE_FILE=/mnt/f/artifacts/profraw/%m.profraw` is unsafe with 16 jobs:
module names repeat across processes. The scripts use `%m_%p` and reject an
exact multi-process `--profile-file` that omits `%p`.

Preserve the originating target when collecting LibFuzzer artifacts. Prefer a
target-specific directory or prefix, for example
`-artifact_prefix=/mnt/f/artifacts/roundtrip-`, which produces a name such as
`roundtrip-oom-<sha1>`. A later `cp oom* /mnt/f/artifacts/` retains only the
content hash, so target attribution then depends on the source log or a narrow,
recorded copy-time window. Do not infer a target from the bytes alone.

An artifact directory is an output collection, not a shared input corpus. Do
not append `/mnt/f/artifacts/` as a second corpus argument: it mixes PAWG,
NamedCMM, image, XML, and typed artifacts into an unrelated harness and makes
startup and slow-unit reports misleading. Use the target corpus alone, or the
runner that derives `max_len` from its largest real input:

```bash
cd cfl
./fuzz-local.sh -t 30000 -w 16 applynamedcmm
```

The NamedCMM harness runs its full transform matrix. In the patched comparison
build (`./build.sh --with-patches --branch ci-afl-cfl --refresh-iccdev`), patch
020 bounds sampled-curve setup using its sample count and calculator cost.
Patch 019 rejects the PAWG header-only CLUT empty payload before allocation.
Patch 021 gives only the patched CFL PAWG object a 4,194,304-corner Q3 ceiling,
so 13-channel n-D LUT profiles do not become sanitizer-and-coverage slow units;
standalone and AFL PAWG builds retain the upstream 8,388,608-corner ceiling.

For maintainer one-liners covering every active fuzzer, including smoke,
explore, rare-path, and sanitizer reproduction modes, use
`docs/Testing/CFL_MANUAL_FUZZER_COMMANDS.md`.

### Mounted Storage Run

```bash
# Prepare /mnt/g/fuzz-ssd with bin/, dict/, logs/, profraw/, and corpus-* dirs.
cd cfl && ./fuzz-local.sh -r /mnt/g/fuzz-ssd -w 8 -t 3600
../.github/scripts/corpus-merge.sh --scratch /mnt/g/fuzz-ssd
rsync -a /mnt/g/fuzz-ssd/corpus-* ./
```

### Coverage

```bash
.github/scripts/merge-profdata.sh /mnt/g/fuzz-ssd/profraw
.github/scripts/generate-coverage-report.sh \
  /mnt/g/fuzz-ssd/merged.profdata /mnt/g/fuzz-ssd/coverage-report
```

Set `LLVM_PROFILE_FILE=/dev/null` for fuzzing runs where coverage files are not
needed.

## Triage Rules

- Replay one artifact under a TSan CFL build with `./cfl/triage.sh --sanitizer
  thread --seconds 10 FUZZER ARTIFACT`. This is a deterministic harness
  reproduction, not independent confirmation, so the script refuses `--mark`.
- Replay one CFL artifact and require confirmation from an independently built,
  unpatched iccDEV tool with `./cfl/triage.sh --sanitizer memory
  applynamedcmm /path/to/artifact`. Add `--mark` only after confirmation is
  wanted under `cfl/marked/`; the generated `.cmd` invokes the command-line
  tool, never the LibFuzzer harness. The generated `.docker.cmd` uses the
  published upstream image. Build the independent MSan tools with
  `./afl/build-iccdev-msan.sh`.
- Reproduce the named-CMM finding entirely inside the published container with
  `./cfl/reproduce-applynamedcmm-msan-docker.sh /path/to/profile.icc`. The
  wrapper uses the [published iccDEV package](https://github.com/InternationalColorConsortium/iccDEV/pkgs/container/iccdev/1290825757?tag=latest)
  and pins image digest
  `sha256:0504c43e0204e36aa36377fceee1de9c5f49468d578202c388525c75d42da079`
  (iccDEV `da7e075`), disables networking, mounts the input read-only, relaxes
  seccomp only for MSan shadow mapping, builds the unpatched command-line tool,
  verifies the expected signature and tool `EXIT=134`, then returns 86 to mark
  a confirmed MSan reproduction.
- A finding is actionable only after reproducing against the intended baseline.
- Bundled LibFuzzer inputs are canonical CFL artifacts. Treat unbundled ICC,
  TIFF, XML, or control files as derived triage views only.
- Do not promote ICC-like CFL artifacts by `acsp` magic alone. Compound inputs
  often contain a prefix-valid ICC blob plus control bytes or another payload.
- Do not create an upstream/bisect report unless iccDEV command-line tooling has
  a one-line reproducer for a maintainer-actionable crash or finding.
- Rebuild address-sanitizer targets and replay every `leak-*` artifact through
  `.github/scripts/icc-hostile-input-runner.sh --detect-leaks 1`. A clean run
  with leak detection disabled is inconclusive; fix and verify the ownership
  defect rather than suppressing it.
- Record the exact build mode, patch set, input path, command line, and
  sanitizer summary before promoting a fixture.
- Keep one-off counts and dated outcomes in reports, not in this README.

## Related Docs

| Doc | Use |
|-----|-----|
| `cfl/patches/README.md` | Optional local patch inventory |
| `docs/Testing/CFL_MANUAL_FUZZER_COMMANDS.md` | Per-fuzzer maintainer one-liners |
| `docs/afl/index.md` | AFL++ tool-level fuzzing |
| `docs/Testing/FUZZ_CFL_INVENTORY.md` | Fuzzing asset and tracking policy |
| `.github/instructions/cfl.instructions.md` | Agent maintenance rules for this path |
