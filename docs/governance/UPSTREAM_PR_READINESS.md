# Upstream PR Readiness

Observations from prior iccDEV PR work. They describe what tended to keep a
PR to one review and one fix pass. Use judgment; this is a channel, not a
rigid checklist.

## Authorization

- Open or reopen a PR only when the user explicitly says so. Pushing a
  branch, triggering CI, drafting a description, or requesting review is not
  that authorization.
- If a workflow needs an open PR, say so and ask.

## Before Pushing a PR Branch

- Rebase on current `master` in a clean worktree. Keep history linear and
  read `git range-diff` for the rewrite.
- Read the complete `origin/master...HEAD` diff, not only the newest commit.
  Check that the PR description matches it.
- Look for counterparts: other platforms (Linux, macOS, Windows), other
  entry points, and producer-consumer pairs (generator, output, baseline,
  CTest dependency).
- Build the normal targets plus `build-test-binaries`, then run the CTest
  selection that covers what changed. Run the full suite when the change is
  broad.
- For workflow or Dockerfile edits, run
  `.github/scripts/preflight-safety-checks.sh --require-tools` in the iccDEV
  checkout first.
- Push the commit that was reviewed. If anything changed after the review,
  look at the change again before pushing. Use an exact
  `--force-with-lease`.
- Remove generated artifacts from the worktree.

## Reviews

- Read both review threads and review summaries. Suppressed comments may
  appear only in a summary.
- Fix all confirmed findings in one coherent pass rather than one push per
  comment.
- If a second review finds a new blocker, stop, tell the user how many
  review cycles have run, and wait for direction.

## History

`incidents/` records the PRs that shaped these notes. It is history, not
policy.
