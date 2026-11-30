# CFL PAWG and Proflib delayed-timer QA - 2026-11-30

## Decision

The PAWG slow-unit marker is not a deterministic 2,276-second input. After a
clean rebuild, the exact bytes replayed in 2.405 seconds of target time and
2.44 seconds of wall time on this host. The independent WSL replay took 3.575
seconds. Both exited zero without a sanitizer diagnostic.

The originating PAWG command did not start 16 workers. LibFuzzer enters its
multi-process driver only when both `-jobs` and `-workers` are positive. The
command supplied only `-workers=16`, so one process spent the full 9,378-second
session executing a 21,948-file, 4,713,977,198-byte seed corpus. It was stopped
at unit 21,132 before `INITED`; mutation had not started.

The Proflib timeout is also inflated by delayed host timer delivery, but its
input has a real bounded throughput cost. Before the fix it replayed in 19.83
seconds and about 414 MiB RSS because harness mode 3 materialized full
descriptions for three 2.77 MiB CLUT tags. The harness now uses IccProfLib's
streaming `Describe` API with per-tag byte and item budgets. After the final
clean rebuild, the same artifact replays in 2.539 seconds of target time and
2.58 seconds of wall time at 237,784 KiB RSS.

The AFL audit found the analogous cost in broad `iccDumpProfile -v 100 ... ALL`
lanes. Verbosity 75 completes the supplied Proflib artifact in 0.39 seconds at
64,572 KiB RSS, versus 25.24 seconds and 428,208 KiB at verbosity 100. The
broad `dump` and `dump-diag` lanes now use 75; the focused 8 KiB `dump-read`
lane retains full verbosity. No iccDEV production patch is justified.

## Review state

- Research checkout: `6aad6079aacd58e255745e6e42538edb86979c13`
- Local CFL iccDEV base: `27b00ef148da5517f450a741ef29a31602b7f543`
- Local AFL iccDEV base: `27b00ef148da5517f450a741ef29a31602b7f543`
- Local reference iccDEV: `866b35302f8b40d08c15023f770730d3f32df981`
- CFL was reset and rebuilt from `ci-afl-cfl` with the optional patch stack.
- The remote shell reported branch `main`, but its exact research and nested
  iccDEV revisions were not captured. Its PAWG binary reported 168,815 inline
  counters.

## PAWG artifact

Path:
`/mnt/f/artifacts/pawg-slow-unit-4e75c30a45b4739e0bb90e4400df77a5727e6901`

| Property | Value |
|---|---|
| SHA-1 | `4e75c30a45b4739e0bb90e4400df77a5727e6901` |
| SHA-256 | `72e6e2888aa391fc26f2bd58c27aa27b56173a1ce6e806297c56fd54a6cd538e` |
| File bytes | 952,945 |
| Header-declared bytes | 952,936 |
| Trailer | 9 bytes |
| Profile | ICC v5 RGB color-space profile with 31-channel reflectance spectral PCS |
| Largest tag | `A2B3`, 951,176 bytes, calculator MPE with curve, matrix, and tint-array sub-elements |

The current reference `iccPawgReport --json` completed in 0.52 seconds and
exited 1 because the mutated profile failed to parse and received ordinary
PAWG FAIL states. Exit 1 is not a crash. The patched CFL build parses farther
and exercises more report work, accounting for its roughly three-second replay.

### PAWG replay evidence

| Runtime | Result |
|---|---|
| Remote ASan/coverage CFL | 3.575 seconds, exit 0 |
| Clean local ASan/UBSan/coverage CFL | 2.405 seconds target, 2.44 seconds wall, 63,144 KiB max RSS, exit 0 |
| Local MSan CFL | 5.146 seconds, 75,276 KiB max RSS, exit 0 |
| Current reference `iccPawgReport --json` | 0.52 seconds, exit 1, parse failure report |

No replay emitted ASan, UBSan, MSan, OOM, signal, or timeout evidence.

## Originating PAWG campaign

- Start: 2026-11-30 14:25:56 UTC
- Stop: 2026-11-30 17:02:14 UTC
- Wall time: 9,378 seconds
- Seed files: 21,948
- Seed bytes: 4,713,977,198
- Largest seed: 6,254,588 bytes
- Executed units at stop: 21,132
- `INITED`: absent
- New units added: 0
- Final average: 3 executions per second
- Final peak RSS: 1,131 MiB

The early pulses fell from 341 executions per second at unit 1,024 to 85 at
unit 16,384 as LibFuzzer's size-ordered startup reached larger files. The final
unit count remained below the seed-file count, proving the run was still in
startup execution. `new_units_added: 0` is expected there and is not a mutation
coverage result.

The raw coverage template also used `%m` without `%p`. That was harmless only
because the missing `-jobs` flag left one process. It would make multiple
processes merge into the same mounted profile file if the parallel flags were
corrected without also correcting the template.

## Proflib artifact

Path:
`cfl/runs/icc_proflib_fuzzer/artifacts/timeout-959025d83b0f434608377ade9361a69f324bb0d9`

| Property | Value |
|---|---|
| SHA-1 | `959025d83b0f434608377ade9361a69f324bb0d9` |
| SHA-256 | `56692c09ab1edc049863d604650d7118851874fc6fcc7d41cd028364800a83eb` |
| File bytes | 8,483,870 |
| Header-declared bytes | 8,483,868 |
| Trailer | 2 bytes; last byte `0xff` selects harness mode 3 |
| Profile | ICC v4.2 CMY output profile, XYZ PCS, 13 tag records |
| Expensive data | Three 2,772,403-byte AToB CLUT tags |

The campaign alarm fired after 2,285 seconds even though `-timeout=45`. The
captured stack was in `icColorValue` and `CIccCLUT::Iterate` while formatting a
normal CLUT description. Isolated replay completed in 19.765 seconds, with
423,648 KiB max RSS and exit zero. This confirms real description overhead but
not a 2,285-second deterministic timeout. The alarm timing, together with the
PAWG marker from the same host interval, is evidence of a suspended or severely
delayed VM/WSL timer.

After the bounded streaming change, the final rebuilt
ASan/UBSan/integer/coverage harness completed the exact input in 2.539 seconds
(2.58 seconds process wall time), used 237,784 KiB max RSS, and exited zero
without sanitizer output. This is an 87.0 percent wall-time reduction and a
43.9 percent max-RSS reduction against the same local host and artifact.

## Corrections

1. `icc_proflib_fuzzer` mode 3 now covers `IDescribeSink` and
   `DescribeOptions`, caps CLUT cells and curve points at 4,096 per tag, and
   stops after 1 MiB of described bytes per tag.
2. The launchers now print and record seed-file count, total bytes, largest
   input, resolved jobs, and resolved workers before execution.
3. CFL documentation, instructions, corpus-management skill, PAWG skill,
   prompts, and maintainer agent guidance now state that jobs and workers must
   be paired and that `INITED` separates seed execution from mutation.
4. Guidance now requires isolated replay before treating a timeout far above
   its configured value as deterministic input cost.
5. AFL broad dump lanes stop at verbosity 75, preserving full tag parsing while
   avoiding exhaustive CLUT-cell text generation; `dump-read` retains full
   detail on its focused small corpus.
6. AFL launch diagnostics report active seed count, total bytes, and largest
   input. Address triage selects the canonical binary by default, and plain
   hangs require two consecutive timeouts.

## Artifact disposition

Neither runtime artifact is copied into the tracked corpus. The PAWG file is a
non-deterministic slow marker, and the Proflib file is an 8.48 MiB campaign
artifact whose behavior is fully identified by hashes and a stable local path.
Tracking either as a regression fixture would conflict with the current
code-only direction and add bulk without a sanitizer or production defect.

## Validation

- `bash -n cfl/fuzzers.sh cfl/start.sh cfl/fuzz-local.sh`: exit 0
- `./build.sh --keep-iccdev`: 24 of 24 fuzzers built, 0 failed, 0 skipped
- Rebuilt PAWG exact replay: 2.405 seconds target time, 2.44 seconds wall,
  63,144 KiB max RSS, exit 0
- Rebuilt Proflib exact replay: 2.539 seconds target time, 2.58 seconds wall,
  237,784 KiB max RSS, exit 0
- AFL dump argv: `dump` and `dump-diag` resolve to verbosity 75;
  `dump-read` resolves to verbosity 100
- Direct AFL dump replay: 0.39 seconds, 64,572 KiB max RSS, exit 255 soft fail
- Canonical AFL triage: `SOFT_FAIL`, 0 timeouts, 0 crashes, exit 0
- AFL external-input diagnostics: 1 file, 8,483,870 total/largest bytes
- All changed files: ASCII text

The final build used the clean-reset `ci-afl-cfl` source with its already
applied optional patch stack; no patch was reapplied during the final rebuild.
