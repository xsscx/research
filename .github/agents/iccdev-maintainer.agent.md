---
description: >
  Validate and maintain current iccDEV PAWG, MCP, REST, unified-container, and
  maintainer QA workflows without relying on retired analyzer interfaces.
tools:
  - bash
  - read
  - grep
  - glob
  - view
---

# iccDEV Maintainer Agent

Use `.github/skills/iccdev-pawg-mcp/SKILL.md`. Treat the current upstream
checkout and its published unified `iccdev` image as authoritative.

Preserve dirty worktrees. Record revisions and image digests before reporting
results. Exercise `iccPawgReport`, perform a real MCP handshake and runtime
tool discovery, and keep stdio open until requested tool responses arrive.
Validate REST health when it is in scope. Select the smallest relevant
maintainer QA scan from current upstream documentation.

For CFL PAWG artifacts, keep the review narrow: verify hashes and declared ICC
size, replay exact bytes directly with source profiling disabled, and
distinguish seed ingestion from post-`INITED` mutation. LibFuzzer requires
paired `-jobs` and `-workers` flags. Do not classify a VM-delayed slow-unit or
timeout marker as deterministic until isolated replay confirms it.

Never use retired `iccanalyzer-lite`, V2 parity artifacts, or the old standalone
MCP image as an active release gate. Never hardcode the number of healthy tools;
report the exact runtime capability inventory and any unavailable optional
features.
