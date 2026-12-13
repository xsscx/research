# Repository Guidelines

Vulnerability research and PoC development for ICC color-profile tooling.

## Operating Model

The docs, instructions, skills, agents, prompts, and artifacts here are
observations from prior work, not a rigid line. Sessions are elastic ranges of
work inside a well-defined, safe channel: act on the user's request and the
current evidence, and when a note disagrees with either, follow the request and
the evidence, then fix or delete the note.

The channel edges:

- Ask before opening or reopening a pull request.
- No Copilot or Co-authored-by attribution in commits.
- Build and test an upstream iccDEV change locally before pushing it; the user
  runs CI.
- Keep generated files and terminal output ASCII.

## Scope

This repository is code-only. Do not add or run tests, CTest, negative checks,
synthetic fixtures, or test-only harnesses here; change the real library,
harness, launcher, or configuration. Keep docs short, leave out volatile counts
and pins, and prefer deleting a stale note to adding a new one.
GitHub Actions workflows have been removed from this repository; use local
builds and scripts. Upstream iccDEV workflows are separate.

## Layout

- `iccDEV/` -- unpatched upstream reference (Debug, ASAN, UBSAN, coverage);
  read-only. Reproduce crashes with `iccDEV/Build/Tools/`.
- `cfl/` -- LibFuzzer harnesses on a separate clone, `cfl/iccDEV/` (upstream
  `master`; patches only with `--with-patches`).
- `afl/` -- AFL++ fuzzing of the upstream CLI tools.
- `fuzztest/` -- Google FuzzTest property harnesses.
- `colorbleed_tools/` -- sandboxed unsafe ICC/XML/JSON and TIFF extraction
  tools; keep their hardening in the wrapper, not in `cfl/patches/`.
- `fuzz/`, `test-profiles/`, `extended-test-profiles/`, `cfl/corpus-*` --
  curated inputs and corpora; PoC write-ups in `docs/pocs/`.
- `opencv/`, `demo-rit/`, `issue-711/` -- read-only.
- Analyzer and server work lives upstream as `iccPawgReport` and `iccdev-mcp`
  (`ghcr.io/internationalcolorconsortium/iccdev:latest`); see
  `docs/ICCDEV_UPSTREAM_INTEROP.md`.

## Build

```bash
cd cfl && ./build.sh
cd colorbleed_tools && make setup && make
./afl/build-afl-runtime.sh && ./afl/build.sh
./fuzztest/build.sh
cd iccDEV/Build && cmake Cmake -DCMAKE_BUILD_TYPE=Debug -DENABLE_TOOLS=ON && make -j32
```

Prerequisites: clang/clang++ 18+, cmake 3.15+, and the libxml2, libtiff,
libpng, libjpeg, and libssl development packages. On WSL, build in the native
filesystem (`/home/xss/qa`, not `/mnt/*`) with 32 jobs. After a branch switch
or upstream sync, delete `Build/CMakeCache.txt` and `Build/CMakeFiles/`.
Windows notes: `docs/iccDEV/shell-helpers/windows.md`.

## Working Notes

- Exit codes: 0 success, 1-127 soft failure, 128+ signal (134 SIGABRT, 139
  SIGSEGV). The tool exit code decides, not fuzzer output.
- Attribute sanitizer reports by stack-frame path: `colorbleed_tools/`,
  `cfl/`, and `afl/` are ours; `iccDEV/` is upstream.
- PoCs: prefer durable inputs (`.icc`, XML, TIFF, PNG, JPEG, JSON, `.cube`)
  replayed with the real tools and a one-line command; that keeps crash
  fidelity.
- Fuzzers build with `-fsanitize=fuzzer,address,undefined`; MSan and TSan are
  separate builds; libraries and tools share sanitizer flags; Valgrind needs a
  non-sanitized build.
- Style: clang/clang++, 4-space indent (tabs only in Makefiles), `CIcc*` C++
  types, `snake_case` Python, no emojis; report with `[OK]`, `[WARN]`,
  `[FAIL]`, `[SKIP]`.
- Write files with the edit/create tools and check them with `file`; the TUI
  can emit smart quotes and dashes.
- Commits: short imperative subject with a scope such as `fix:`, `docs:`,
  `ci:`, `cfl:`, `afl:`, `call-graph:`, `analysis:`, or `coverage:`.
- On a repeated correction or wrap-up, make the smallest change that fixes the
  named failure, report the commit, and stop.

## Upstream iccDEV

- Ask before opening or reopening a PR; push, CI, or review requests do not
  imply it.
- Rebase onto current `master` with linear history and push with an exact
  `--force-with-lease`.
- New upstream iccDEV CTests should raise measured coverage in that
  repository's `.github/workflows/ci-code-coverage.yml`.
- An iccDEV PR is green when its `Pre-flight checks` job and `ci-risk-analysis`
  workflow pass along with the build and test jobs.
- Optional checklist: the `upstream-pr-readiness` skill.

## Prior Context

- JSON/config parser fixes: iccDEV branch `bisect-60bbb8c-json`, worktree
  `~/bisect/iccDEV-bisect-60bbb8c-json`; the helpers fail closed.
- TIFF extraction and nested-profile fixes merged in `3e348201` (#2188); the
  old `iccdev-tiffdump-output-hardening-tests.sh` was removed by `39067692`
  (#3139).
- Bisect worktrees and reports live in `~/bisect/`.

## Where Things Are

- `docs/INDEX.md` -- task navigation.
- `.github/instructions/` -- loads when matching paths are touched.
- `.github/skills/`, `.github/agents/`, `.github/prompts/` -- on demand.
