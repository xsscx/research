---
name: corpus-management
description: >
  Manage fuzzing corpora, campaign inputs, coverage artifacts, and findings.
allowed-tools:
  - bash
  - read
  - write
  - grep
  - glob
---

# Corpus Management

Use the current target definitions and existing helpers; notes here record
prior practice and are not a fixed campaign recipe.

## Keep Inputs and Results Distinct

- Tracked seeds are sources. Copy them into a runtime corpus; never fuzz or
  prune a tracked seed directory in place.
- Keep media, ICC profiles, JSON/XML, and bundled inputs in their matching
  target lanes. Check `afl/targets.sh` and `cfl/fuzzers.sh` for current paths.
- Preserve crash, OOM, and timeout artifacts before changing or cleaning
  campaign storage. Keep the replay command, target revision, exit status, and
  relevant logs with the finding.
- Do not delete corpora or runtime output based on a glob alone. Resolve and
  inspect the exact path first.

## Run and Merge

For CFL, `cd cfl && ./fuzz-local.sh` installs runtime seeds before launch.
Use target-specific corpora. A campaign is active after `INITED`; before then,
time is spent loading and executing seeds. For LibFuzzer parallel mode, set
both `-jobs` and `-workers`.

Use `.github/scripts/corpus-merge.sh` for merges. Write results to a separate
directory, compare corpus contents and coverage, then adopt only the reviewed
result. Do not replace a source corpus with an incomplete or failed merge.

For AFL, use `afl/start.sh` and the target's configured seed policy. The ICC
mutator is only for raw ICC `@@` inputs; keep native AFL++ mutations enabled
for normal campaigns. JPEG and ProfilePlot lane requirements are in
`.github/instructions/afl.instructions.md`.

## Coverage and Fleet Work

After rebuilding, collect fresh coverage with the matching instrumented
binaries; old `.profraw` files are not valid for a different build. Keep
coverage output outside tracked source and remove only specifically inspected
temporary files.

For fleet changes, consult `docs/afl/fleet-operations.md` and first inspect
the node, revision, target, command, corpus, and recent findings. Preserve
productive allocations unless measurements support a change.

Fuzzing research is code-first: do not add tests, synthetic fixtures, or new
validation frameworks to this repository. Validate implementation changes
with existing fuzzers and preserved real artifacts.
