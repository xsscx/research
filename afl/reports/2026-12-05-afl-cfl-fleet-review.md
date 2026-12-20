# AFL/CFL Fleet Review — updated 2026-12-12

## Verdict

Corpus coordination is the main coverage and performance constraint. Several
large AFL and CFL queues spend bounded runs replaying seeds instead of mutating.
Adding workers, VMs, argv variants, or target shards before merging those
corpora increases duplicate startup work.

Manual target assignments remain valid. Seven-way sharding is supported but is
an optional transition after corpus exchange, minimization, and comparison.
Saved hangs and timeouts are triage inputs, not confirmed faults.

## Corrections and improvements

- Fleet publication uses immutable SHA-256 objects and per-node manifests,
  stages only the newest snapshot, and keeps findings out of seed corpora.
- AFL and CFL accept stable target sharding; AFL can minimize a staged union and
  CFL can merge one with LibFuzzer `-merge=1`.
- AFL value profiling remains opt-in and activates after starvation by default.
- Repeated AFL refreshes now select the requested iccDEV branch before tracked
  patches are reapplied.
- Named-color target validation builds its binary fixtures from the resolved
  iccDEV Testing directory.
- Legacy ProfileVisualize screening uses disposable copies so generated TIFFs
  do not dirty the source checkout.
- The ApplyNamedCmm harness reduces untrusted rendering-intent arithmetic before
  addition, eliminating its historical UBSan overflow.
- Config fuzzing is explicitly treated as bounded QA rather than a continuous
  campaign.

## Measured results

- A 68,353-input NamedCmm corpus did not reach `INITED` in 180 seconds. Merge
  retained 4,292 inputs, removed 93%, and the repeat run reached `INITED`,
  executed 16,393 units, added 442 units, and found no sanitizer fault.
- A bounded config run executed 35,473 units, reached `cov: 12027`, added 191
  units, and found no sanitizer fault.
- A same-corpus 30-second PAWG A/B produced 14,836 edges / 4,592 executions for
  baseline and 14,699 / 2,639 with startup value profiling. Value profiling is
  therefore not a fleet default.
- Sequential one-worker PAWG and ApplyProfiles-row readiness sweeps confirmed
  that large corpora still dominate startup. No new sanitizer finding occurred.
- The historical proflib leak artifact did not reproduce in one or 100 replays.
  Existing SpecSep leak/OOM inputs remain previously triaged evidence.

## Build and validation

- The fleet was refreshed from the same iccDEV SpecSep branch revision.
- The pinned AFL++ runtime built with LLVM and GCC wrappers; each target build
  deployed 22 AFL tools and passed 72 target contracts.
- CFL built all 24 harnesses with sanitizer, coverage, and structured-mutator
  instrumentation.
- Shell syntax, ShellCheck, target-specific contracts, AFL/CFL configuration
  alignment, corpus publish/stage tests, and the pre-push gate passed.
- The non-sanitized Valgrind Debug build passed all 16 registry targets.
- FuzzTest passed all eight unit/property checks.

## Operating policy

1. Preserve queues and findings when refreshing builds.
2. For a large corpus, snapshot, union, merge/minimize, validate, and only then
   redistribute it.
3. Keep the strongest measured corpus assigned until a controlled comparison
   justifies moving it.
4. Compare identical revisions and instrumentation plus seed size, `INITED`,
   coverage, throughput, queue growth, and reproducible faults.
5. Use one active build or bounded fuzzer per physical host during comparisons.

Maintained commands are in [AFL/CFL Fleet Operations](../../docs/afl/fleet-operations.md).

## Dependency decision

The fleet keeps distro Clang/LLVM 22, CMake, Ninja, ShellCheck, and Valgrind
instead of mixing untracked system builds. The repository pins reviewed AFL++
and FuzzTest revisions; advance them through the repository builders. Valgrind
3.26.0 remains the distro baseline even though upstream 3.28.0 is newer. The
repository continues to pin libheif 1.23.7.
