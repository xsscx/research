# Documentation Start Here

Use this file when you know the task and need the shortest path to the right
material. Keep volatile counts, pins, one-off results, and raw logs out of hub
docs. Everything here records observations from prior work: a reference for
working inside a safe channel, not a rigid line (see `../AGENTS.md`).

## Common Tasks

| Task | Start Here |
|------|------------|
| Build or run repo tools | `../README.md`, `iccDEV/shell-helpers/README.md`, `iccDEV/Tools/README.md` |
| Run AFL++ tool fuzzing or automate isolated CmpLog builds | `afl/index.md`, `../afl/README.md` |
| Run the AFL/CFL ICC structure-aware custom mutator | `afl/index.md#icc-structure-aware-mutation`, `../afl/mutators/README.md`, `../cfl/README.md` |
| Run bounded iccApplyProfiles sanitizer or Valgrind QA | `afl/iccapplyprofiles-qa.md`, `../.github/skills/icc-tool-qa/SKILL.md` |
| Run CFL LibFuzzer harnesses | `../cfl/README.md`, `Testing/CFL_MANUAL_FUZZER_COMMANDS.md` |
| Review a plateaued CFL config fuzzer | `../.github/skills/cfl-config-fuzzing/SKILL.md`, `../.github/prompts/cfl-config-fuzzing.prompt.md` |
| Run Google FuzzTest properties or minimize native corpora | `../fuzztest/README.md` |
| Run local Memcheck, Helgrind, DRD, Massif, or Callgrind analysis | `../valgrind/README.md` |
| Review fuzzing assets and A/B tracking policy | `Testing/FUZZ_CFL_INVENTORY.md` |
| Investigate a bug or security issue | `pocs/`, `analysis/`, `cve/iccDEV-CVE-Report.md` |
| File an upstream issue | `../.github/prompts/upstream-issue-filing.prompt.md` |
| Reproduce or bisect an iccDEV bug | `../.github/prompts/iccdev-bisect-reproduction.prompt.md` |
| Prepare an upstream PR | `governance/UPSTREAM_PR_READINESS.md`, `../.github/skills/upstream-pr-readiness/SKILL.md` |
| Study prior upstream PR history | `governance/incidents/` |
| Run or review tests | `Testing/README.md` |
| Apply the code-first fuzzing and artifact-validation policy | `Testing/README.md#fuzzing-development-policy` |
| Study ICC binary structure | `icc-format/ICC-Binary-Format-Reference.md` |
| Review call graph notes | `callgraph/CALLGRAPH_EXAMINATION_INDEX.md` |
| Review TIFF-specific analysis | `tiffimg/START_HERE.md` |
| Review issue 2385 local TIFF fixture findings | `analysis/iccdev-issue-2385-local-tiff-audit.md` |
| Dump TIFF structure and preserve an embedded ICC | `../colorbleed_tools/Readme.md`, `../.github/prompts/tiff-icc-colorbleed.prompt.md` |
| Extract ICC profiles from gzip, PNG, TIFF, JPEG, HEIF, HEIC, or AVIF carriers | `../.github/skills/icc-security-analysis/SKILL.md`, `../.github/prompts/triage-cve-poc.prompt.md` |
| Set up Apple Silicon host flow | `LOCAL_MACOS_ARM64_ONBOARDING.md` |
| Configure or troubleshoot MCP servers (`.mcp.json`) | `MCP_SERVER_SETUP.md` |
| Configure or validate Codex Security and Daybreak Blue | `Testing/CODEX_SECURITY_DAYBREAK.md` |
| Validate upstream PAWG, MCP, container, or maintainer tools | `ICCDEV_UPSTREAM_INTEROP.md`, `../.github/skills/iccdev-pawg-mcp/SKILL.md` |

## Security Research

| Area | Path |
|------|------|
| CVE and GHSA inventory | `cve/iccDEV-CVE-Report.md` |
| PoC reproductions and techniques | `pocs/` |
| Runtime analyzer findings | `analysis/` |
| Run current upstream maintainer scans | `ICCDEV_UPSTREAM_INTEROP.md`, then `iccDEV/docs/maintainer-qa-scans.md` in the current upstream checkout |
| ICC conformance and parser-risk overlays | `iccDEV/specifications/html/` |
| ICC specimen posters and generated images | `iccDEV/specifications/png/` |

## Notes

- Prefer authored entry docs over raw logs and saved results.
- Open upstream PRs only on the user's explicit request; a branch push or CI
  request is not that request.
- Treat `Testing/results/`, coverage output, and fuzzer runtime directories as
  evidence, not onboarding material.
- When exact inventory matters, inspect the filesystem or source scripts in the
  current checkout.
