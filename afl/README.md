# AFL++ Tool Fuzzing

`afl/` runs AFL++ against real iccDEV command-line tools. It complements `cfl/`,
which fuzzes library-level harnesses with LibFuzzer.

For a defect report, run an unpatched `iccDEV/Build/Tools/` executable with the
saved artifact and report the verified, literal one-line command, exit status,
and raw diagnostic. AFL scripts and generated `.cmd` files are campaign
utilities, not maintainer reproductions.

Use `afl/targets.sh` as the source of truth for available targets and seed
policy. The editable argv source for every `iccApply*` target and
`iccBenchApply` is
`afl/iccapply-args.conf`. Do not hand-maintain target counts in this README.

## Editing apply-tool argv

Edit the matching array in `afl/iccapply-args.conf`. Keep every CLI argument as
a separate quoted element and keep exactly one `"@@"` element for the fuzzed
input. The config covers `iccBenchApply`, `iccApplyNamedCmm`, `iccApplyProfiles`,
`iccApplySearch`, and `iccApplyToLink` lanes; `afl/targets.sh` continues to own
their binaries, fixtures, seed filters, limits, and timeouts.

Check the config and resolved command before restarting a campaign:

```bash
bash -n afl/iccapply-args.conf afl/targets.sh afl/start.sh
.github/scripts/validate-afl-target-configs.sh
./afl/start.sh applyprofiles --show-argv
./afl/stop.sh applyprofiles
./afl/start.sh applyprofiles
```

All AFL helpers source the same config, so start, seed dry runs, triage, maps,
coverage, and minimization use the updated argv. A running fuzzer does not
reload the file: stop and restart it. The ordinary restart resumes its existing
queue. Use `--fresh` only when the new argv changes what `@@` represents, the
input format, or otherwise makes the existing corpus incompatible.

After changing an `iccApplyNamedCmm` target shape or seed policy, run the
binary-independent contract check:

```bash
.github/scripts/validate-afl-applynamedcmm-targets.sh
```

The NamedCmm lanes and their intended CLI coverage are documented in
`docs/afl/index.md`.
The hybrid PCC lane filters its corpus to V5 ICC files, always stages a known
D50 PCC seed, and discovers package `ICC/` directories from `ICS-POC/` when
that separate checkout is available. Override its location with
`AFL_ICS_POC_ROOT=/path/to/ICS-POC`.

## Quick Start

```bash
./afl/build-afl-runtime.sh
./afl/build.sh
./afl/build-mutator.sh
./afl/build.sh --sanitizer memory
./afl/start.sh --list
./afl/start.sh dump
./afl/start.sh dump --mutator icc
./afl/start.sh --sanitizer memory dump
./afl/start.sh --sanitizer thread --time 60 applyprofiles-row
./afl/status.sh dump --detail
./afl/report.sh all --no-coverage
./afl/triage.sh dump
./afl/stop.sh dump
```

`./afl/start.sh` takes one target per call; list names with `--list` and
assign each campaign once across the fleet. It stages seeds automatically for
an empty input corpus. For an ICC profile target, `--mode mopt --mutator icc`
combines exploration, MOpt, and the structured profile mutator.

The AFL tool build requires `pkg-config` and the libheif development package.
An existing `afl/iccDEV` checkout is intentionally kept local; if it predates
the registered HEIF, tiled TIFF, or TIFF-directory CLI contracts, refresh it
explicitly with `./afl/build.sh --refresh-iccdev`. The build now fails if any
registered target binary is omitted instead of reporting a partial deployment
as successful.

Normal `build.sh` runs also compile the ICC profile custom mutator. Use
`build-mutator.sh` when only the shared object needs to be refreshed.

The pinned static libtiff build retains its JPEG codec for compressed TIFF
coverage, so AFL resolves `JPEG::JPEG` before importing libtiff. This transitive
dependency is separate from `iccJpegDump`: that tool parses JPEG markers
directly and no longer finds or links libjpeg.

`build.sh` links iccDEV libraries statically by default. This keeps AFL
instrumentation and post-campaign LLVM coverage/profiling in the same binary
image, avoiding split executable/shared-library coverage maps. Use
`./afl/build.sh --shared` only when intentionally comparing shared-library
behavior.

The default AFL build enables AddressSanitizer, UndefinedBehaviorSanitizer,
IntegerSanitizer, float-divide-by-zero, and float-cast-overflow. Separate
`memory` and `thread` builds enable MSan and TSan. The MSan build compiles and
statically links a pinned, instrumented LLVM libc++; an uninstrumented system
C++ library does not satisfy MSan's dependency contract. Sanitizer findings
are fatal, and `build.sh` verifies the deployed `iccDumpProfile` contains the
expected runtime handler before reporting success. Runtime options shared by
fuzzing, mapping, minimization, seed validation, and triage live in
`afl/sanitizer-env.sh`.

For an `iccApplyToLink` finding, derive the exact profile sequence and intent
from `afl/targets.sh`, then reproduce with the unpatched
`iccDEV/Build/Tools/IccApplyToLink/iccApplyToLink` executable. Keep the raw
diagnostic and tool exit alongside the literal command.

Build the isolated AFL iccDEV checkout with comparison-guided variants when a
campaign plateaus on parser-heavy paths:

```bash
./afl/build.sh --cmplog-pair --clean --with-patches --branch ci-afl-cfl
./afl/start.sh dump --mode cmplog --mopt
```

`--cmplog` defaults to `afl/iccDEV/Build-AFL-CMPLOG` and
`afl/bin-cmplog`, so `./afl/build.sh --cmplog --clean` is sufficient on
standard checkouts that already have `afl/bin/`. Fresh clients should use
`--cmplog-pair`; it builds both `afl/bin/` and `afl/bin-cmplog/` and ignores
stale `AFL_BUILD_DIR` and `AFL_BIN_DIR` exports. The explicit `--build-dir` and
`--bin-dir` options take precedence for a single `--cmplog` build, but are
intentionally rejected with the paired build because one path cannot safely
hold both variants.

For a clean client update, paired AFL/CmpLog rebuild, and PAWG launch:

```bash
cd ~/research && git fetch origin main && git merge --ff-only origin/main && cd afl && ./build-afl-runtime.sh && hash -r && ./build.sh --with-patches --branch ci-afl-cfl --refresh-iccdev --cmplog-pair --clean && test -x "$PWD/bin/iccPawgReport" && test -x "$PWD/bin-cmplog/iccPawgReport" && test -r "$PWD/mutators/build/icc_profile_mutator.so" && exec ./start.sh pawgreport --fresh --mode cmplog --mopt --mutator icc
```

Copy and paste the line unchanged on each client. Do not manually remove
`iccDEV`, `bin`, or `bin-cmplog`; the paired clean build manages them and the
wrapper and output checks prevent launch with an incomplete build. The runtime
installer must run before `build.sh`. If a build already failed for missing
wrappers, install the runtime and rerun the build; running only `start.sh`
cannot create the missing CmpLog binary.

`--mode cmplog` selects the CmpLog campaign preset. `--cmplog-auto` only asks
an otherwise selected mode to attach a matching comparison binary; it does not
replace the paired build or select the CmpLog preset.

```bash
AFL_BUILD_DIR=$PWD/afl/iccDEV/Build-AFL-LAF AFL_BIN_DIR=$PWD/afl/bin-laf ./afl/build.sh --laf --clean
AFL_BIN_DIR=$PWD/afl/bin-laf ./afl/start.sh dump
```

For `iccFromCube`, low bitmap density is expected against the full statically
linked iccDEV edge map, but keyword and number-heavy parsing benefits from
comparison-aware variants. Keep the baseline output tree separate from these
experiments:

```bash
AFL_BUILD_DIR=$PWD/afl/iccDEV/Build-AFL-LAF AFL_BIN_DIR=$PWD/afl/bin-laf ./afl/build.sh --laf --clean
AFL_BIN_DIR=$PWD/afl/bin-laf AFL_BASE=$PWD/afl/laf ./afl/start.sh fromcube --fresh --reseed
```

```bash
./afl/build.sh --cmplog --clean \
  --build-dir "$PWD/afl/iccDEV/Build-AFL-CMPLOG" \
  --bin-dir "$PWD/afl/bin-cmplog"
AFL_BASE=$PWD/afl/cmplog ./afl/start.sh fromcube --fresh --reseed --cmplog-binary $PWD/afl/bin-cmplog/iccFromCube
```

`build.sh` uses the system `clang`/`clang++` and compatible AFL++ wrappers.
`build-afl-runtime.sh` checks out the AFL++ revision set by its `AFL_COMMIT`,
configures a 64 MiB default large-input safety bound, and installs the matching
runtime and compiler wrappers. Set `AFL_MAX_FILE_BYTES` when still larger images are required;
image seed discovery itself has no repository byte cap.
Local `include/config.h` changes are replayed onto that revision before
building; `AFL_MAX_FILE_BYTES` still controls `MAX_FILE`. `start.sh` prints the
resolved runtime path and version. It uses `afl-fuzz` from `PATH` unless
`AFL_FUZZ_BIN` explicitly selects another installation. Restart existing
campaigns to use an updated runtime; running processes keep the old executable.
Override `AFL_CLANG_FAST` or `AFL_CLANG_FASTXX` only when pointing at a
different compatible wrapper install with an adequate testcase safety bound.

## Review-Driven Improvements

The campaign review in `~/afl-review.md` identifies these practical next steps:

| Area | Current repo support | Recommended use |
|------|----------------------|-----------------|
| CmpLog | `./afl/build.sh --cmplog` and `AFL_CMPLOG_BINARY=... ./afl/start.sh ...` | Use on comparison-heavy ICC parsers after a baseline corpus exists. |
| Compare splitting | `./afl/build.sh --laf` | Run as a separate campaign variant, not over the baseline output tree. |
| Context/path variants | `./afl/build.sh --ctx` and `./afl/build.sh --ngram N` | Use for A/B coverage experiments with separate build and bin dirs. |
| Corpus minimization | `./afl/minimize.sh` | Run on mature queues with low favored ratios or plateauing cycles. |
| Slow target lanes | `*-fast` targets in `afl/targets.sh` | Prefer small-seed fast lanes for expensive report/visualization tools. |
| Hangs | `./afl/triage.sh <target>` | Replay saved hangs with the configured upstream argv and timeout. |
| Coverage mapping | `./afl/map.sh` | Compare queue, crash, hang, or input coverage before promoting artifacts. |
| Source coverage | AFLplusplus `cov-analysis` | Build a dedicated coverage binary and annotate AFL queues with LLVM source coverage. |
| Static reachability | AFLplusplus `fuzz-reachability` | Cross-reference cov-analysis with reachable-but-unreached functions. |
| ICC custom mutator | `./afl/build-mutator.sh` and `./afl/start.sh TARGET --mutator icc` | Use on raw ICC targets; keep native AFL++ mutations enabled for production campaigns. |
| Dashboard | AFL++ StatsD + Prometheus + Grafana | Export long-run trends without parsing `fuzzer_stats` manually. |

Persistent mode remains future work because it requires upstream tool changes.
The checked-in ICC custom mutator is compiled as a shared object and rebuilds
profile structure after mutation; see [mutators/README.md](mutators/README.md).

Address-sanitizer `triage.sh` selects the canonical upstream tool by default.
Memory and thread modes retain their dedicated sanitizer binaries. A plain hang
is actionable only after two consecutive direct replays time out;
`AFL_TRIAGE_HANG_REPEATS` can raise or lower that count. Use
`AFL_TRIAGE_CANONICAL_BUILD=0` only for a deliberate second replay against the
local AFL binary.

The broad `dump` and `dump-diag` lanes use `-v 75`: every tag is still parsed
and described, but the legacy `>75` CLUT-cell expansion is not entered. The
focused `dump-read` lane keeps `-v 100` and an 8 KiB seed ceiling so exhaustive
cell-formatting coverage remains available at bounded cost.

Current mode-specific lanes cover the newer CLI surfaces that are otherwise
fixed before mutation: `fromjson-noid`, `tiffdump-ifd`, `tiffdump-list`,
`specseptotiff-tiles`, and `specseptotiff-bigtiff`. `heifdump-extract` uses a
temporary-directory wrapper because the tool exclusively creates filenames
derived from fuzzed item/property identifiers; isolating each execution avoids
stale files turning later testcases into early output-collision failures.

`specseptotiff-split` exercises the inverse CLI: the wrapper passes each fuzzed
TIFF directly to `iccSpecSepToTiff --split` and removes its private band output
directory after the run. Corpus preparation uses the iccDEV assembly CLI and
three tracked single-channel TIFFs to create small contiguous, planar, LZW,
tiled, and BigTIFF three-band seeds. A tracked malformed TIFF is also seeded so
graceful rejection remains in the corpus. This slow filesystem-backed lane skips
deterministic dictionary insertion; its focused dictionary remains available to
havoc mutations. No separate `fuzz/` checkout is required.

From `~/research/afl`, refresh the selected branch and build before starting
the split lane:

```bash
./build.sh --with-patches --branch ci-qa-pr-specsep-improvements --refresh-iccdev --clean --require-specsep-split
./start.sh specseptotiff-split --run-time 60
```

`--refresh-iccdev` force-resets the isolated `afl/iccDEV` checkout before the
tracked AFL patches are reapplied. Repeated fleet rebuilds do not require
deleting `iccDEV` or `bin` by hand; `--clean` supplies the clean build tree.

A normal start prepares split seeds when the input corpus is empty. Use
`--seed-only` only when preparing seeds without launching AFL.

For an existing campaign, prepare the new seeds and import them into AFL's
saved queue before resuming. `--reseed` alone only updates `input/`, while a
resumed AFL instance uses `-i-` and reads its saved queue.

```bash
./start.sh specseptotiff-split --seed-only --reseed
afl-addseeds -o ./afl-specseptotiff-split/output ./support/specseptotiff-split/seed-lzw.tif ./support/specseptotiff-split/seed-tiled.tif ./support/specseptotiff-split/seed-bigtiff.tif
./start.sh specseptotiff-split
```

An existing campaign keeps its saved AFL map size; a new campaign sizes the
map from the instrumented child binary.
Map density is occupied bitmap slots divided by map size, not source coverage.
Compare edge counts, new finds, and valid layout reachability instead.

The seed-only command generates `support/specseptotiff-split/seed-contig.tif`.
For a direct CLI check, choose a new output directory:

```bash
./bin/iccSpecSepToTiff --split ./support/specseptotiff-split/seed-contig.tif ./support/specseptotiff-split/manual-bands
```

## FromXml Include Lane

`fromxml-includes` complements the standalone `fromxml` and `fromxml-noid`
lanes. It stages the external TXT/XML dependencies from the checked
`afl/fromxml-includes.manifest`, keeps those support files read-only, and fuzzes
the 10 standalone primary XML profiles below AFL++'s 1 MiB testcase ceiling
from the staged working directory. The validator also directly replays the five
oversized standalone profiles without truncation. The manifest records
`Calc/calcImport.xml` as a transitive support fragment. XML comments are removed
before dependency attributes are collected, so commented examples are not
staged as live includes.

Validate and stage the lane before a campaign:

```bash
.github/scripts/validate-afl-fromxml-includes.sh
./afl/start.sh fromxml-includes --seed-only --fresh
./afl/start.sh fromxml-includes --fresh
```

Replay include-lane queues and findings through `afl/triage.sh`, `afl/map.sh`,
or `afl/minimize.sh`. These helpers restore the staged working directory.
Running `iccFromXml` directly from the repository root is not equivalent:
relative `Filename` dependencies will be missing. AFL state belongs under
`afl/afl-<target>/output/<instance>/`; a single campaign uses `default`, while
parallel campaigns use `main` and `secondary_N`.

The JSON `-cfg` lanes use isolated work trees under `afl/work/<target>/root`.
Config-controlled relative output filenames must never be created in the
repository root. The work trees are disposable runtime state; AFL queues and
findings remain under the normal target output directory.

These lanes remain useful for bounded field/value and config-parser QA, but
they are not substitutes for profile, image, or transform-input campaigns.
Their fixed config may select real transforms during seed screening, while the
mutated `@@` document predominantly measures configuration parsing and early
validation. For that reason, the default `run-all.sh` schedule omits them;
select `qa`, `all`, or an individual config target when that surface is the
intended test.

## Dashboard and Coverage

AFL++, `cov-analysis`, and `fuzz-reachability` can be installed outside the repo
under `~/work/copilot/tools/`. Source `~/work/copilot/tools/env.sh` to prefer
that local toolchain over system packages.

AFL++ can emit StatsD metrics for Grafana dashboards. Start the local
Prometheus/StatsD/Grafana stack from `afl/dashboard/`, then export StatsD knobs
when launching fuzzers:

```bash
cd afl/dashboard && docker compose up -d
AFL_STATSD=1 AFL_STATSD_TAGS_FLAVOR=dogstatsd ./afl/start.sh dump --parallel 4
```

The dashboard stack exposes Prometheus on port 9090, Grafana on port 3000, and
the StatsD exporter on UDP 8125 / TCP 9102. Keep remote terminal/control off;
this dashboard is local infrastructure for fuzzer telemetry only.

For source coverage, use the script-managed static coverage workflow. It builds
a separate static LLVM coverage binary, optionally generates `fuzz-reachability`
output with a static gllvm build, and annotates the AFL queue report with
`cov-analysis --reachability`:

```bash
source ~/work/copilot/tools/env.sh
./afl/coverage.sh dump --jobs 2
```

`coverage.sh` auto-selects the newest installed Clang coverage compiler,
preferring Clang 22. Override with `AFL_COVERAGE_CC=/path/to/clang-N` and
`AFL_COVERAGE_CXX=/path/to/clang++-N` when reproducing older reports. Keep the
static reachability analyzer on the same LLVM major as source coverage; rebuild
the local tool with:

```bash
LLVM_MAJOR=21 bash "$HOME/work/copilot/tools/fuzz-reachability/scripts/setup.sh"
reachability check-toolchain
```

`coverage.sh` writes HTML, text, JSON, profdata, reachability JSON, static
reachability lists, and target-sensitive runtime function lists under a
timestamped `afl/reports/generated/afl-coverage-*` directory by default. Use
`--no-reachability` when only raw LLVM source coverage is needed.

Static reachability files are named for what they contain:

- `statically_reachable-<tool>.txt`
- `statically_unreachable-<tool>.txt`

Runtime coverage-derived lists are target-specific:

- `covered-<target>.txt`
- `not_covered_but_statically_reachable-<target>.txt`
- `covered_but_statically_unreachable-<target>.txt`

The static lists are whole-tool graph outputs and can be identical across
argument variants that share the same binary. The runtime lists come from each
target's `coverage.json` and reflect the actual AFL queue replay for that
variant.

## JPEG Seed Policy

The `jpegdump` and `jpegdump-inject` compatibility lanes fuzz JPEG media only.
They seed up to 200 files from `fuzz/graphics/jpg`, and `afl/start.sh` rejects
raw `.icc` files and JPEGs without an embedded ICC profile by checking
`exiftool -b -ICC_Profile`. Use ICC-profile corpora only for ICC-profile targets
such as `dump`, `toxml`, `pawgreport`, or `applyprofiles`.

Validate the contract after seed changes:

```bash
.github/scripts/validate-afl-jpeg-seeds.sh
```

Durable run summaries live in `afl/reports/`. Generated coverage HTML, JSON,
profdata, AFL queues, and minimized corpora live under
`afl/reports/generated/` by default and are ignored by git. There is no
`afl/report/` directory; `afl/report.sh` is the generator script.

After fresh campaigns have run, generate all-target stats, maps, triage,
coverage, reachability, and profiling references with:

```bash
source ~/work/copilot/tools/env.sh
./afl/report.sh all --jobs 2 --target-timeout 3600
```

`report.sh` writes `status.json`, `targets.tsv`, `index.md`, per-target
`afl-showmap` files, triage logs, `cov-analysis` output, static reachability
lists, runtime function lists, reachability JSON, and `coverage.profdata`
paths. Targets without a fresh AFL queue are marked `not_started`. If one
coverage/reachability target exceeds `--target-timeout`, the report logs a
warning and continues with later targets instead of blocking the whole index.

Open the AFL-specific static report viewer from the `afl/` tree:

```bash
./afl/report-ui.sh
```

The viewer uses browser `fetch()`, so open it through the local HTTP URL printed
by `afl/report-ui.sh`; opening `afl/dashboard/report-viewer/index.html`
directly as a `file://` URL will not load report files. The scripts maintain
`afl/reports/generated/latest` as an ignored symlink to the most recent report.

Pass an explicit generated report directory when needed:

```bash
./afl/report-ui.sh afl/reports/generated/afl-report-YYYYMMDDTHHMMSSZ
```

Pass an external report root when reviewing session artifacts from
`~/work/copilot`; the launcher mounts it below
`afl/reports/generated/external-*` for local viewing:

```bash
./afl/report-ui.sh /home/h02332/work/copilot/afl-report-stats-validation-20260702T0940
```

The checked-in UI lives at `afl/dashboard/report-viewer/`. The launcher serves
only the local `afl/` directory, so generated Markdown, JSON, TSV, coverage
HTML, and external-report symlinks are browsed from the same AFL-specific root.

To run every AFL target from a fresh state and then generate that report:

```bash
source ~/work/copilot/tools/env.sh
./afl/run-all.sh all --seconds 300 --jobs 2 --report-target-timeout 3600
```

With no selector, `run-all.sh` runs the continuous target set. The
`applynamedcmm-cfg`, `applyprofiles-cfg`, `applyprofiles-search`, and
`applysearch-cfg` lanes are bounded configuration QA: they mutate JSON control
documents and are available through `./afl/run-all.sh qa ...` or explicit
target names, but they are excluded from the default continuous campaign.
`fromjson` and `fromjson-noid` remain continuous because their JSON input is an
ICC profile representation and reaches profile construction, validation, and
serialization rather than only configuration parsing. Use the explicit `all`
selector when both groups are required.

When `afl-health` reports a coverage plateau, first build the matching CmpLog
binaries. Then use the coverage-boost preset only for the plateaued target. The
preset archives the prior generation, stages a fresh content-deduplicated seed
sample, enables CmpLog with `AFL_CMPLOG_ONLY_NEW=1`, and starts MOpt. A stopped
target that was still gaining coverage should be resumed without this preset.

```bash
./afl/build.sh --cmplog-pair --clean --with-patches --branch ci-afl-cfl
./afl/run-all.sh pawgreport --coverage-boost --seconds 21600 --parallel 4 --no-coverage
```

Use `--no-coverage` for a faster stats/maps/triage pass, or `--dry-run` to audit
the target list before launching campaigns.

For a separate distance-guided A/B lane, build the main target with AFL++
value-profile hooks. This does not overwrite `afl/bin/` or `afl/bin-cmplog/`:

```bash
./afl/build.sh --value-profile --clean --keep-iccdev
AFL_BASE="$PWD/afl/value-profile" ./afl/start.sh pawgreport-fast \
  --fresh --mode value-profile
```

`value-profile` uses the isolated `afl/bin-value-profile/` build, rare-edge
power scheduling, and `-r -1` so distance guidance activates only after a
minimized queue is starved. Use `--value-profile-after 0` for a bounded A/B
that measures guidance from startup. Do not use starvation activation on an
oversized queue with pending entries: it may never activate. The launcher
refuses `-r` with a binary that lacks the value-profile build marker.

### VM fleet corpus exchange

Stop the matching engine before publishing. From each VM, publish an immutable
content-addressed snapshot with the distro identity, not a cloned hostname:

```bash
cd ~/research
./.github/scripts/fuzz-fleet-corpus.sh publish --engine afl \
  --node U2 --hub /mnt/f/iccdev-fuzz-fleet pawgreport
```

On the Ubuntu-26.04 coordinator, stage one target from the latest snapshot of
each node, minimize the union, and publish the optimized generation:

```bash
work=$(mktemp -d)
./.github/scripts/fuzz-fleet-corpus.sh stage --engine afl \
  --hub /mnt/f/iccdev-fuzz-fleet --out "$work/staged" pawgreport
./afl/minimize.sh pawgreport --source-dir "$work/staged/pawgreport" \
  --out "$work/pawgreport-cmin"
./.github/scripts/fuzz-fleet-corpus.sh publish --engine afl \
  --node optimized-20261205 --hub /mnt/f/iccdev-fuzz-fleet \
  --input-dir "$work/pawgreport-cmin" pawgreport
```

Peers can stage only `--node optimized-20261205` and pass its target directory
to `start.sh --input-dir`. Snapshots include queues/corpora only; crash, hang,
timeout, and other finding directories are deliberately excluded. Assign the
seven fuzzing VMs disjoint target sets with `./afl/run-all.sh continuous
--shard I/7 ...` (`U2=1` through `U8=7`) instead of running the same full list
on every VM.

## Campaign Recipes

Use isolated output directories for each instrumentation strategy:

```bash
./afl/start.sh dump --mode explore
./afl/start.sh dump --mode exploit
./afl/start.sh dump --mode rare
./afl/start.sh dump --mode fast
./afl/start.sh dump --mode mopt
```

The named modes set both AFL++ mutation strategy (`-P`) and power schedule
(`-p`) where appropriate. `mopt` emits the AFL++ 5.x bare `-L` flag. For a
comparison-guided parser campaign, build `afl/bin-cmplog/` first and run:

```bash
./afl/start.sh fromxml --mode cmplog
```

`cmplog` selects explore mutation, the rare-edge schedule, `-l 2AT`, splicing,
and the matching binary from `afl/bin-cmplog/`. For a synchronized eight-worker
campaign with varied explore/exploit strategies and explore, fast, exploit,
rare, coe, lin, quad, and seek power schedules, use:

```bash
./afl/start.sh dump --mode diverse
```

The default `applysearch` lane fuzzes the destination ICC profile in the normal
`iccApplySearch data enc interpolation src intent @@ intent -INIT init` shape.
It uses a small screened ICC sample capped at 256 KiB with fast calibration and
trim disabled; after seed-filter changes, restart it fresh to avoid resuming
stale queues:

```bash
./afl/start.sh applysearch --fresh --reseed
```

```bash
./afl/minimize.sh dump --queue
AFL_CMIN_BIN=afl-cmin.bash AFL_CMIN_EXTRA_ARGS="-T all" ./afl/minimize.sh dump --queue
./afl/minimize.sh dump --queue --tmin --tmin-limit 25
```

```bash
./afl/map.sh dump --queue --out "$HOME/work/copilot/afl-dump-showmap.txt"
```

For slow or nearly converged targets, prefer a fresh lane over repeatedly
resuming a stale queue:

```bash
./afl/start.sh applysearch-cfg --fresh --reseed --mode rare --mopt
./afl/start.sh pawgreport-fast --fresh --map-size 131072
./afl/start.sh applysearch-fast --fresh --reseed
./afl/start.sh applysearch-hybrid-pcc --fresh --reseed
```

All three PawgReport lanes disable AFL testcase trimming because malformed report
inputs can amplify a one-byte trim mutation into a multi-second report. They
use fast calibration, enter expanded havoc immediately, and skip enhanced
deterministic inference so broad seed sets reach mutation work promptly. The
standard `pawgreport` lane accepts the broad corpus up to 1 MiB;
`pawgreport-fast` limits seeds to 8 KiB, and `pawgreport-text` exercises the
default human-readable report emitter that the JSON lane cannot reach. All
three use the noise-free curated ICC master dictionary.

For `iccProfilePlot`, keep the CLI surfaces separate and validate the shared
fixture before starting:

```bash
.github/scripts/validate-afl-profileplot-targets.sh --replay
./afl/start.sh profileplot --fresh
./afl/start.sh profileplot-graph --fresh
./afl/start.sh profileplot-raster --fresh
```

The list lane emits descriptor JSON, the graph lane fixes `chroma:xy`, and the
raster lane fixes `clut:A2B0` while writing samples beneath the process scratch
prefix.

The legacy `profilevisualize` lanes invoke a CLI that writes derived TIFFs
beside its input. Their seed dry runs therefore use disposable input copies.
Never screen those lanes against tracked source paths without that isolation.

## Artifact Policy

Track reusable orchestration assets such as `afl/*.sh`, `afl/targets.sh`, and
the canonical shared dictionaries under `cfl/*.dict`. `start.sh` copies the
selected dictionary into the target directory at launch; those per-lane copies
are generated runtime state. Keep runtime output local:

- `afl/bin/`
- `afl/iccDEV/`
- `afl/afl-*/*.dict`
- `afl/afl-*/input/`
- `afl/afl-*/output*/`
- `afl/afl-*/cmin*/`

Promote only durable crash, hang, timeout, or minimized queue evidence to
`test-profiles/`, `fuzz/`, or `docs/pocs/` with an exact one-line replay command.

## References

- User workflow: `docs/afl/index.md`
- Target definitions: `afl/targets.sh`
- Build variants: `afl/build.sh`
- Queue runner: `afl/start.sh`
- Status and triage: `afl/status.sh`, `afl/triage.sh`
- Coverage and minimization: `afl/map.sh`, `afl/minimize.sh`
- Source coverage/reachability: `afl/coverage.sh`
- Startup-root reachability audits: `afl/startup-roots.sh`
- Runtime staging and replay review: `docs/afl/runtime-staging-and-replay.md`
- Dashboard: `afl/dashboard/`
- Upstream tools: AFLplusplus AFL++, `cov-analysis`, and `fuzz-reachability`
