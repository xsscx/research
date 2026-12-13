---
applyTo: ".github/workflows/**"
---

# GitHub Actions Workflow Notes

Observations from prior workflow fixes, based on
[xsscx/governance/actions](https://github.com/xsscx/governance/tree/main/actions).
They mark the safe channel for workflow edits, not a rigid checklist; the
existing workflows show the patterns in context.

## Bash Steps

Run bash as `bash --noprofile --norc {0}` (job `defaults.run.shell` works) with
`BASH_ENV: /dev/null` in the step or job `env:`; `defaults.run.env` does not
exist. Start each `run:` block with:

```bash
set -euo pipefail
git config --global credential.helper ""
unset GITHUB_TOKEN || true
```

## Expressions

Pass `matrix.*`, `github.event.inputs.*`, `github.head_ref`, PR titles, issue
bodies, and other user-controlled values through `env:` and read them as shell
variables; do not interpolate them into `run:`. An empty expression (a dollar
sign and two braces with nothing inside) breaks parsing even inside a comment
in `run:`.

## Summaries and Output

Pass writes to `GITHUB_STEP_SUMMARY`, artifact names, and user-visible output
through `.github/scripts/sanitize-sed.sh`, sourced in the same step with an
inline fallback:

```bash
SANITIZER="$GITHUB_WORKSPACE/.github/scripts/sanitize-sed.sh"
if [[ -f "$SANITIZER" ]]; then
  # shellcheck disable=SC1090
  source "$SANITIZER"
else
  escape_html() {
    local s="$1"
    s="${s//&/&amp;}" ; s="${s//</&lt;}" ; s="${s//>/&gt;}"
    s="${s//\"/&quot;}" ; s="${s//\'/&#39;}"
    printf '%s' "$s"
  }
  sanitize_line() { escape_html "$1"; }
fi
```

- `sanitize_line` prints no newline; follow it with `echo ""` or use
  `sanitize_print`.
- Sanitize multiline output one line at a time with
  `while IFS= read -r line`.
- When capturing with `tee`, check every `PIPESTATUS` value.

## Pipes Under pipefail

`echo "$var" | grep -q pattern` can fail with SIGPIPE once grep exits early.
Use `grep -q pattern <<< "$var"`, `grep -q pattern file`, or
`[[ $var =~ pattern ]]`.

## Permissions

Declare a least-privilege `permissions:` block; without one a job inherits the
repository default token permissions, which can include write access.

## PowerShell Steps

Use `shell: pwsh -NoProfile -NoLogo -NonInteractive -Command {0}` with
`POWERSHELL_TELEMETRY_OPTOUT: 1` and `POWERSHELL_UPDATECHECK: Off`, and start
with:

```powershell
$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'
git config --global credential.helper ""
if (Test-Path env:GITHUB_TOKEN) { Remove-Item env:GITHUB_TOKEN }
. .github/scripts/sanitize.ps1
```

`sanitize.ps1` provides `Escape-Html`, `Sanitize-Line`, `Sanitize-Print`,
`Sanitize-Ref`, `Sanitize-Filename`, and `Safe-EchoForSummary`, matching the
bash helpers.

## References

- `.github/scripts/sanitize-sed.sh`, `.github/scripts/sanitize.ps1`
- iccDEV `.github/workflows/ci-pr-action.yml` (bash) and `ci-pr-win.yml`
  (PowerShell) as worked examples
