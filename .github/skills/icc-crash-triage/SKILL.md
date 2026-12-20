---
name: icc-crash-triage
description: Reproduce fuzzer findings with unpatched iccDEV command-line tools and report the exact evidence.
allowed-tools:
  - bash
  - read
  - grep
  - glob
---

# ICC Crash Triage

## Goal

Start from the saved fuzzer artifact and diagnostic. The deliverable is a
verified, literal, one-line command invoking an unpatched executable under
`iccDEV/Build/Tools/` with existing input files. The tool must reach the same
sanitizer finding or signal path as the fuzzer. A fuzzer replay alone is a lead,
not an upstream command-line reproduction.

## Reproduce

1. Record the artifact path and hash, the iccDEV revision, build sanitizer
   settings, and the fuzzer's first relevant source frames.
2. Read the harness and target configuration. Match its input color space,
   profile sequence, transform direction, rendering intent, and supporting
   files. A one-profile call can miss a same-profile chain defect.
3. Select an existing iccDEV command-line tool that exercises that path. Run
   the exact command you intend to give the maintainer, then record its exit
   status and raw stdout/stderr. A clean exit, parse error, or unrelated
   sanitizer frame is not confirmation.
4. Report the command on one copy-paste line with the executable and every
   input path written out. Do not use variables, pipes, generated data files,
   fuzzer commands, replay scripts, or placeholder arguments as the PoC.
5. If no matching direct command exists, report the gap explicitly. Do not
   label the finding a command-line reproduction.

For bundled inputs, separate the durable tool inputs first and show their
paths in the final command. An unbundler's suggested command is only a lead;
verify the literal iccDEV command yourself. Preserve the required working
directory when the tool uses relative support files.

For leak findings, keep leak detection enabled and retain the allocation and
lost-ownership stacks. For OOM findings, record the requested allocation and
distinguish a sanitizer report from a command-line soft failure. Classify
`iccDEV/`, `cfl/iccDEV/`, and `afl/iccDEV/` library frames as upstream;
fuzzer harness and `colorbleed_tools/` frames are research code.

## Report

Include the unpatched iccDEV revision and tool build mode, the literal CLI
command, exit status, raw sanitizer diagnostic, matching source frames, and
the input file hash. Keep the original artifact available. Do not add tests,
regression scripts, CTest entries, synthetic fixtures, or a new replay wrapper
to this research repository.
