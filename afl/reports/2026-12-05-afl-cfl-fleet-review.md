# AFL/CFL VM Fleet Review — 2026-12-05

## Verdict

The limiting factor is corpus coordination, not a missing generic mutation
flag. The VM campaigns accumulated useful but isolated coverage, while every
reviewed AFL `fuzzer_stats` reported `corpus_imported: 0`. Several large AFL
and CFL corpora were still replaying seeds instead of mutating, so adding more
argv variants or workers would mostly add startup cost and duplicate work.

No injection fault was confirmed in this review. AFL saved hangs/timeouts, but
the reviewed campaigns reported zero crashes; slow inputs remain triage
candidates, not injection findings.

## Evidence

- Ubuntu-26.04 and U2-U8 were on
  `3f98416af3d1178f4739ddea33323912aefd843b`; scoped tracked state under
  `afl/` and `cfl/` was clean before this change.
- All eight WSL distros initially identified themselves as `W5`. This made
  hostname-derived provenance ambiguous. Persistent runtime/static hostnames
  are now `Ubuntu-26-04` and `U2` through `U8`; each original configuration is
  backed up as `/etc/wsl.conf.codex-20261205`.
- U2-U8 already have distinct `/etc/machine-id` values; they were not changed.
  The observed `user@1000.service` `Device or resource busy` warning matches
  the upstream WSL multi-distro/systemd defect tracked in
  [microsoft/WSL#13848](https://github.com/microsoft/WSL/issues/13848), not a
  cloned machine-ID fault. The fuzz runners do not depend on a systemd user
  manager. No invasive UID or systemd workaround was applied.
- The supplied PAWG minimization log found 67,006 tuples across 1,075 files and
  retained 725. It replayed 1,073 inputs successfully and timed out on two.
  This 32.6% reduction is direct evidence that union corpora should be
  minimized before redistribution.
- Representative PAWG queues ranged from 542 inputs / 21,986 edges (U8) to
  1,775 / 23,370 (U4). U7 had 1,075 / 22,572. The separate U3 text lane held
  6,547 inputs / 28,237 edges and 512 saved hangs. These lanes contain
  complementary data but also substantial repeated target work.
- U2 `applytolink` held about 147,155 corpus entries with only 62 discoveries
  and about 147,000 pending entries. It was dominated by seed replay.
- U2 CFL corpora included roughly 91,889 `proflib` files (4.33 GB), 27,353
  `applyprofiles-row` files (4.40 GB), 24,189 `applysearch` files (1.22 GB),
  and 19,194 `applyprofiles` files (3.79 GB). LibFuzzer executes every seed
  before mutation, so unmerged unions suppress useful fuzzing time.

## Changes

1. `.github/scripts/fuzz-fleet-corpus.sh` now publishes immutable SHA-256
   objects plus per-engine, per-node manifests. Staging selects only the newest
   manifest per node and uses content hashes as filenames, which deduplicates
   identical inputs without losing target or node provenance.
2. Findings are not corpus inputs: AFL crashes/hangs and CFL artifacts are
   excluded from publication. They remain target-attributed triage evidence.
3. `afl/minimize.sh --source-dir DIR` accepts a staged fleet union. The
   resulting `afl-cmin` corpus can be republished with fleet
   `publish --input-dir DIR TARGET`.
4. AFL and CFL launchers accept stable `--shard I/N` selection. Use `U2=1`
   through `U8=7`; Ubuntu-26.04 remains the consolidation and test node.
5. AFL has a separate `--value-profile` build and `value-profile` campaign.
   It defaults to starvation activation (`-r -1`) and refuses non-instrumented
   binaries. Startup activation remains available explicitly for a bounded
   A/B. CFL already used LibFuzzer value profiling, so its configuration was
   not given another redundant mutation option.

## Ubuntu-26.04 A/B result

The isolated value-profile build succeeded and AFL++ confirmed runtime-shared
memory value profiling. A 30-second `pawgreport-fast` comparison used the same
98 inputs, explore strategy, rare schedule, timeout, dictionary, and AFL++
5.04a runtime:

| Metric | Baseline | Value profile, `-r 0` |
| --- | ---: | ---: |
| Executions | 4,592 | 2,639 |
| Edges | 14,836 / 146,975 | 14,699 / 146,975 |
| Corpus finds | 348 | 289 |
| Value-profile finds | n/a | 115 |
| Crashes / hangs | 0 / 0 | 0 / 0 |

Value profiling did not improve edge coverage in this bounded test and reduced
throughput by about 42.5%. It is therefore not a fleet default. Keep at most
one experimental shard, activate it after starvation on the minimized corpus,
and retain it only if a longer controlled run improves source coverage or
finds a reproducible fault.

## Local validation

- The value-profile build deployed 22 static tools, passed sanitizer checks,
  and passed all 70 AFL target contracts. AFL++ confirmed runtime-shared-memory
  value profiling; a second smoke run confirmed the production preset emits
  starved mode (`-r -1`). A standard non-VP binary was correctly rejected.
- Fleet publish/stage tests covered content deduplication, latest-snapshot
  selection, node filtering, optimized-corpus republishing, AFL/CFL layouts,
  inventory, and complete non-overlapping seven-way sharding.
- A real five-input PAWG staged corpus passed `afl-cmin` with 18,098 tuples,
  five retained files, zero crashes, and zero timeouts.
- A real five-input CFL PAWG corpus passed LibFuzzer `-merge=1` with five
  retained files and no merge failures.
- ShellCheck, Bash syntax checks, the 70-target AFL validator,
  ApplyNamedCmm/ProfilePlot target checks, AFL/CFL config alignment, an AFL
  sharded dry run, and `git diff --check` passed on Ubuntu-26.04.

## Operating plan

1. Stop the relevant engine and publish each VM snapshot with an explicit node
   ID. Hostnames are now unique, but explicit IDs keep the manifest contract
   stable and auditable.
2. On Ubuntu-26.04, stage one target at a time from all nodes. Run `afl-cmin`
   for AFL or LibFuzzer `-merge=1` through `corpus-merge.sh` for CFL.
3. Publish the minimized target as an `optimized-DATE` node, then stage only
   that generation on U2-U8.
4. Assign disjoint target shards to U2-U8. If further evaluation is warranted,
   reserve at most one bounded PAWG-fast shard for value profiling; retain
   baseline argv so changes are attributable to instrumentation rather than
   simultaneous CLI changes.
5. Compare edges, source coverage, queue growth after startup, and confirmed
   crashes. Do not count saved hangs, queue size, or worker count as coverage
   gains.

## Dependency decision

No package update was needed for this change. Ubuntu-26.04 already has
ShellCheck, CMake, Ninja, rsync, SHA-256 tooling, Clang/LLVM, the pinned AFL++
runtime, and both fuzzing toolchains. The repository already pins libheif
1.23.7. Moving the AFL build from LLVM 22 to LLVM 23 during this coordination
change would confound the coverage A/B and force a fleet-wide instrumented
dependency rebuild, so it is intentionally deferred.
