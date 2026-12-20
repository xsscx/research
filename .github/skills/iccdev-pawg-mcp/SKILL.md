---
name: iccdev-pawg-mcp
description: >
  Validate current upstream iccDEV PAWG reporting, MCP and REST runtime
  capabilities, the unified GHCR image, and maintainer QA tools. Use for
  interoperability, release evidence, or migration from retired analyzer and
  standalone MCP paths.
allowed-tools:
  - bash
  - read
  - grep
  - glob
---

# iccDEV PAWG and MCP Validation

Use `docs/ICCDEV_UPSTREAM_INTEROP.md` as the research-repo entry point and the
current upstream checkout as the interface source of truth.

## Workflow

Select only the steps relevant to the request. A CFL PAWG artifact review does
not require container, MCP, or REST validation unless those surfaces are also
in scope.

1. Record the research and upstream revisions plus both worktree states. Do not
   overwrite a dirty checkout or force-update it.
2. Read the current upstream `Tools/CmdLine/IccPawgReport/Readme.md`,
   `iccdev-mcp/README.md`, and `docs/maintainer-qa-scans.md` before selecting
   commands.
3. Pull `ghcr.io/internationalcolorconsortium/iccdev:latest` and record its
   `RepoDigest`.
4. Run `iccPawgReport` in text and JSON modes on a current `Testing/` profile.
5. Perform a real MCP initialize handshake, send the initialized notification,
   request `tools/list`, and call `health_check`. Keep stdio open until each
   requested response arrives.
6. When REST is in scope, validate `/api/health` and `/api/tools`, then stop and
   remove the test container.
7. For maintainer work, run the smallest relevant current upstream QA scan.
   Use broad registry scans only when the request requires them.
8. Report the discovered capabilities, unavailable optional features, exact
   revisions/digests, exit codes, and sanitizer or signal evidence.

## CFL PAWG artifact review

1. Record the artifact SHA-1, SHA-256, byte length, declared ICC length, and
   originating CFL and iccDEV revisions.
2. Replay the exact bytes directly with `icc_pawgreport_fuzzer -runs=1`, an
   outer wall bound, and `LLVM_PROFILE_FILE=/dev/null` unless profiling is the
   purpose of the run.
3. Distinguish seed ingestion from mutation. `files found` through `INITED` is
   startup execution; a stopped run below the seed count did not fuzz yet.
4. LibFuzzer needs both `-jobs=N` and `-workers=N` for multi-process mode.
   Record the parent `Running N workers` line rather than trusting a lone flag.
5. Treat a slow-unit or timeout value far above the configured timeout as host
   timer evidence until isolated replay confirms input cost. Report the replay
   time and sanitizer result separately from the campaign marker.
6. Preserve a runtime artifact only when its behavior is deterministic and the
   repository tracking policy justifies the size; otherwise record hashes and
   the stable external path in the analysis report.

## Invariants

- `iccPawgReport` and `iccdev-mcp` are the active upstream surfaces. Treat
  `iccanalyzer-lite`, its V2 parity files, and the old standalone MCP package as
  historical unless archaeology is explicitly requested.
- The published MCP runtime comes from the unified `iccdev` image and starts
  with `iccdev-mcp-entrypoint mcp`.
- Never hardcode a healthy MCP tool total. Compare runtime discovery with the
  capabilities advertised by that exact image or build.
- PAWG report states are not crash classifications. Exit 128+, a sanitizer
  diagnostic, or equivalent signal evidence is required for a crash claim.
- Do not copy credentials into a VM or container. Public image pulls and
  read-only profile mounts do not require repository credentials.
