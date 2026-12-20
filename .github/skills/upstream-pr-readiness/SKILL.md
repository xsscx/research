---
name: upstream-pr-readiness
description: >
  Short checklist for preparing, pushing, or opening an upstream iccDEV pull
  request. Use when the user asks whether a branch is ready for a PR.
---

# Upstream PR Readiness

Notes from prior work; adapt them to the change at hand. Background:
`docs/governance/UPSTREAM_PR_READINESS.md`.

1. Authorization: open or reopen a PR only when the user explicitly asks.
   Pushing, CI, and review requests do not count.
2. Rebase on current base in a clean worktree:

   ```bash
   git fetch origin master BRANCH
   git rebase origin/master
   test -z "$(git rev-list --merges origin/master..HEAD)"
   git range-diff origin/master origin/BRANCH HEAD
   git diff --check origin/master..HEAD
   ```

3. Read the full `origin/master...HEAD` diff. Check the PR description, the
   platform counterparts, and the producer-consumer pairs.
4. Build and run the CTest selection that covers the change:

   ```bash
   cmake -S Build/Cmake -B /tmp/iccdev-pr -DCMAKE_BUILD_TYPE=Debug -DENABLE_TOOLS=ON
   cmake --build /tmp/iccdev-pr -j32
   cmake --build /tmp/iccdev-pr --target build-test-binaries -j32
   ctest --test-dir /tmp/iccdev-pr -R '<selection>' --output-on-failure
   ```

5. For workflow or Dockerfile edits, run
   `.github/scripts/preflight-safety-checks.sh --require-tools`.
6. Clean the worktree, then push the reviewed commit with an exact
   `--force-with-lease`.
7. After a review, read the threads and the summaries (including suppressed
   comments) and fix everything in one pass. If a second review finds a new
   blocker, stop and ask the user.

Report the result as `readiness: PASS` or `readiness: FAIL` with a one-line
reason.
