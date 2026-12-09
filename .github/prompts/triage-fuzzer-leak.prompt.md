---
mode: agent
description: Diagnose, fix, and verify one CFL LibFuzzer leak artifact.
---

# Triage CFL Leak Artifact

Inputs:

- Fuzzer: `${input:fuzzer}`
- Artifact: `${input:artifact}`
- Upstream branch: `${input:branch:master}`

Use the `icc-crash-triage` skill. Treat the artifact and all output as hostile.
Do not execute it directly on the host.

1. Record the artifact size and SHA-256, the exact upstream commit, the fuzzer
   binary hash, and the build mode.
2. Use a fresh upstream checkout. Rebuild the named address-sanitizer target
   against the requested branch with leak detection enabled.
3. Replay through `.github/scripts/icc-hostile-input-runner.sh` with
   `--detect-leaks 1`, `-runs=1`, and the preserved artifact. Do not accept a
   leak-off replay as evidence.
4. Classify direct, indirect, and reachable allocations. Record leaked bytes
   and objects, the allocation stack, the path that lost ownership, CWE-401,
   and upstream versus research ownership.
5. Fix the real ownership or cleanup defect. Do not suppress LSAN and do not
   add a test-only harness, synthetic fixture, or new validation framework.
6. Rebuild, replay the same artifact leak-on, and replay a legitimate
   non-leaking control through the same contained path.
7. Report the diagnosis, code change, exact commands, exit statuses, and
   sanitizer evidence. A result is complete only when the leak is fixed and
   both leak-on verification runs are clean.
