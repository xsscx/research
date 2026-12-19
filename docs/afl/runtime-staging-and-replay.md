# AFL and CFL Runtime Staging Review

This note records the durable contracts verified after the
`afl-repro-include-txt-files.txt` investigation.

## FromXml include reproduction

The reported `iccFromXml` inputs reference files such as
`cyan-SmoothScaleXYZ.txt` relative to the process working directory. Replaying
from the repository root or from `iccDEV/Testing` fails before reaching the
same parser path. Replaying from the fixture directory succeeds and exposes the
UBSAN finding in `IccMpeCalc.cpp`.

The `fromxml-includes` target already stages all live `Filename` dependencies,
including transitive XML imports, below `afl/support/fromxml-includes`. AFL runs
from that directory, mutates only the primary XML input, and writes normal AFL
state to `afl/afl-fromxml-includes/output/default`. Sidecar TXT/XML files are
support state, not queue or crash artifacts.

For a finding, run the unpatched `iccDEV/Build/Tools/IccFromXml/iccFromXml`
executable directly from the staged support directory with the saved XML
input. Record the literal command, exit status, and raw sanitizer output.

## Output layout and isolation

A single AFL instance owns `output/default/queue`. Parallel campaigns own
`output/main/queue` and `output/secondary_N/queue`. `input/` is the staged seed
corpus; it is not the live queue.

The config-driven `applynamedcmm-cfg`, `applyprofiles-cfg`, and
`applysearch-cfg` targets accept destination filenames from mutated JSON.
They run below `afl/work/<target>/root`, where required source profiles and
media are copied read-only. This prevents ordinary mutated relative output
names from being created in the repository root. AFL queues and findings stay
in each target's `output/<instance>` tree.

## Hybrid PCC startup

`applyprofiles-hybrid-pcc` previously screened hundreds of unrelated ICC files
with a slow full TIFF transform before starting AFL. The compatible seed is
`MultSpectralRGB.icc`; it is now the only seed. The target uses process-specific
TIFF and JSON output paths and a 15-second dry-run/AFL timeout.

## CFL runtime

`cfl/start.sh` already uses one work directory per fuzzer. `cfl/fuzz-local.sh`
now follows the same rule. Corpora remain in `cfl/corpus-*`, artifacts remain
under the configured `cfl/runs` tree, and temporary tool files use the matching
per-fuzzer work directory.

## Low map-density review

Map density is coverage of every instrumented edge in the linked CLI, not a
target-specific pass threshold. The two reported lanes were reaching their
intended paths:

- `applyprofiles-hybrid-embedded` had one complete 2.1 MiB, 600 by 420 TIFF
  seed, a 15-second timeout, 99.97 percent stability, 148 queue entries, no
  timeouts, and continuing discoveries. Its 2.77 percent bitmap coverage is
  consistent with the deliberately narrow embedded/PCC CLI shape and slow full
  image transform. A later fresh run showed the practical startup defect: 83 of
  its first 93 seconds were calibration, followed by enhanced deterministic
  `inference` at `0.00/sec`. The lane now uses fast calibration, skips that
  inference stage, and enables expanded havoc immediately while retaining the
  full-size seed. A focused 30-second post-change run recorded `-z`,
  `AFL_FAST_CAL=1`, `AFL_EXPAND_HAVOC_NOW=1`, and `havoc_expansion=1`, and added
  four queue entries without a timeout. Structurally valid full-image executions
  still take about 5.5 seconds, so low throughput is expected for this lane.
- `profileplot-raster` passed the replay validator for `clut:A2B0`, held 399
  queue entries, ran at about 93 executions per second with 100 percent
  stability, had no timeouts, and was still finding inputs. Its 3.72 percent
  bitmap coverage is likewise a narrow raster-mode slice of `iccProfilePlot`.
- `applynamedcmm` passed its four-lane target-contract validator. The retained
  run had 1,162 queue entries, about 135 executions per second, 100 percent
  stability, no timeouts, and 836 pending inputs. Its authoritative
  `fuzzer_stats` snapshot reported 8.57 percent bitmap coverage after the
  earlier UI observation of 4.61 percent, showing active coverage growth rather
  than a stalled target.

Do not treat either percentage alone as a hung or misconfigured fuzzer. A
failed target replay, zero executions, unstable coverage, persistent timeouts,
or no usable CLUT/embedded fixture would be configuration evidence; none was
present in this review.
