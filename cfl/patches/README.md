# CFL Optional Patch Stack

The default CFL build uses unpatched upstream `master`. For explicit comparison
runs, `--with-patches` applies every `.patch` file present in this directory to
the isolated `cfl/iccDEV` checkout. The repository-tracked inventory is:

- `001-spectral-clut-apply-context.patch`: allocates spectral CLUT apply
  scratch from the initialized apply table, avoiding poisoned copy-state sizes
  in NamedCMM profile copies.
- `002-embedded-subprofile-attach-leak.patch`: preserves caller ownership of
  parent IO on embedded-profile attach failures and releases wrappers when
  nested header parsing fails. It fixes the 40-byte direct leak reproduced by
  `plib-leak-a22fb4752aef0e04765c292fc31a7c6f8a2b6855` in
  `CIccProfile::ConnectSubProfile()`.
- `003-pawg-calculator-cost-estimate.patch`: adds a selector-width-aware,
  saturating iccMAX calculator cost estimate and uses it for PAWG S10.
- `004-pawg-calculator-quality-budget.patch`: bounds PAWG Q1 Cartesian grids
  to 100,000 samples and rejects Q1 or Q3 before repeated calculator evaluation
  would exceed the quality-metric work budget.
- `005-pawg-report-detail-bounds.patch`: makes shared tag-region validation
  linear and bounds repeated private/compression detail examples while retaining
  exact counts. The linear layout check also covers `icc_proflib_fuzzer` slow
  unit `f9cdb738397ae9c4664ba62ed6969b7573ed772c`.
- `008-profile-tag-count-bound.patch`: rejects binary profiles with more than
  1,000 tag-directory entries before attacker-controlled counts can multiply
  profile parsing, validation, and shared-tag association work.
- `009-bpc-pcs-space-guard.patch`: rejects black-point compensation for a
  non-XYZ/Lab PCS before a profile transform can write more than three channels
  through BPC's three-float black-point buffer.
- `010-roundtrip-calculator-work-budget.patch`: combines the round-trip sample
  count with selector-width-aware calculator cost before evaluating the grid.
  The temporary 100,000,000-unit ceiling rejects serialized vector widths that
  made the 17-point sanitizer grid take tens of seconds while retaining the
  checked calculator-profile controls. It is not final upstream policy.
- `013-profilevisualize-descriptor-render.patch`: adds descriptor-based graph
  and raster render overloads so callers that already enumerated a profile do
  not repeat descriptor discovery and CLUT probes for every output; existing
  string-ID calls remain compatible.
- `015-prmg-fuzzer-granularity.patch`: preserves the production PRMG 101-point
  grid while exposing a source-compatible bounded-grid overload so patched CFL
  can cover the same paths without a million samples per valid input.
- `017-composite-tag-directory-bounds.patch`: rejects nonempty tag-array and
  tag-struct children that overlap their enclosing serialized directory before
  nested parsing can multiply validation, description, or serialization work.
  It also aligns the tag-array reader's fixed-header size with the 16 bytes
  emitted by the writer.
- `019-tag-clut-empty-payload-bound.patch`: rejects a header-only serialized
  tag CLUT before its zero-byte payload selects the unbounded programmatic
  allocation mode. This is the PAWG OOM path preserved as
  `pawg-oom-09cf5db9e1345d7194ad05c4961c297bc15c5299`; replay that artifact
  through `icc_pawgreport_fuzzer -runs=1` to verify the comparison patch.
- `020-sampled-calculator-work-budget.patch`: bounds sampled-calculator curve
  setup by the product of its serialized sample count and selector-width-aware
  calculator estimate. This keeps the supplied NamedCMM slow units from
  spending minutes inside `CIccSampledCalculatorCurve::Begin()`.
- `021-pawg-fuzzer-smoothness-budget.patch`: makes the PAWG n-D LUT
  smoothness work ceiling compile-time configurable. Patched CFL builds select
  a 4,194,304-corner ceiling, retaining 12-channel Q3 coverage while rejecting
  the 13-channel sanitizer-and-coverage slow-unit family before repeated CMM
  evaluation. The patched build also compiles only `PawgReport.cpp` at `-O1`
  so its bounded byte scans and quality-sampling loops do not become `-O0`
  slow units; sanitizer and coverage instrumentation remain enabled. Standalone,
  unpatched CFL, and AFL PAWG builds retain their existing optimization and the
  upstream 8,388,608-corner default.
- `022-spectral-clut-empty-payload-bound.patch`: rejects a header-only
  serialized spectral CLUT before its zero-byte payload selects
  `CIccCLUT::Init()`'s unbounded programmatic mode. The minimal hunk remains
  compatible with branches that also reject a zero `dataSize` later in the
  reader. This restores the residual boundary from retired patch 016 where it
  is absent. The preserved comparison artifact is
  `toxml-oom-c847deaf1694f0038bde75b999380f8a7a76371d`.
- `023-tiff-elastic-decode-buffer.patch`: removes the arbitrary 256 MiB default
  for strip and tile-band decode buffers, and rejects missing or out-of-file
  encoded strip extents before decoded allocation. The existing checked 32-bit
  buffer interface remains the per-allocation representability boundary, while
  an API argument or `ICCDEV_TIFF_MAX_DECODE_MIB` can still select a smaller
  replay or deployment budget.

The build accepts a patch that is already present in the selected upstream
branch and reports it as `Already applied`. Any other patch conflict is fatal.
Patch 023 also has a narrow semantic compatibility check for branches that
contain the same uncapped default and encoded-strip extent guard alongside
newer depth-tile changes that prevent an exact reverse-apply check.
Patches 003 and 010 are byte-identical to their `afl/patches/` counterparts and
must remain synchronized for comparison cycles.
Patch `001` is already present on current upstream `master`. It remains in the
stack so older comparison refs receive the same fix and current refs exercise
the `Already applied` compatibility path. Patches `006` and `007` were removed
from the active stack after upstream incorporated their fixes. Patch `014` was
retired after its TIFF strip decode-buffer guard and regression coverage merged
upstream in `305d2d5f` (#2952).

## Campaign and upstream scope

The optional stack changes the isolated iccDEV source used by CFL; it is not a
harness-only mode. Classify each result before proposing the same change to
upstream maintainers:

- A slowdown that is material only under `-O0`, sanitizers, and coverage is a
  campaign-throughput finding. Keep its work bound local unless a clean Release
  build also shows unacceptable cost.
- PAWG sample and calculator budgets (`003`, `004`) change whether a
  quality check runs. An upstream proposal therefore needs an agreed reporting
  policy and accuracy threshold, not just a faster fuzz replay.
- The tag-count bound (`008`) changes the core reader and can reject profiles
  that the specification can encode. Audit real corpus tag counts and document
  compatibility before proposing that limit upstream.
- Memory-ownership, initialization, bounds-safety, or overflow fixes such as
  `001`, `002`, `009`, `017`, `019`, `022`, and `023` are
  product correctness or security candidates when independently reproduced
  outside the fuzzer or through the affected public API. Treat their upstream
  status separately from campaign throughput.
- The descriptor-render overload in `013` is an additive API and tooling
  efficiency candidate. Compare the unpatched and patched Release tool as well
  as the instrumented harness before assigning severity to a slow unit.
- The PRMG overload in `015` is campaign-throughput support. Production callers
  retain the historical 101-point default; only patched CFL selects 17 points.

Record the unpatched Release control, patched sanitizer replay, patch inventory,
and any compatibility analysis in a dated report. Do not describe an
instrumentation-only slow unit as a production denial of service.

The 2026-10-31 multi-VM slow-unit A/B is recorded in
[`docs/analysis/cfl-slow-unit-qa-20261031.md`](../../docs/analysis/cfl-slow-unit-qa-20261031.md).
The October 31 OOM replay, allocation-bound fixes, and sanitizer build matrix
are recorded in
[`docs/analysis/cfl-oom-artifact-qa-20261031.md`](../../docs/analysis/cfl-oom-artifact-qa-20261031.md).
The follow-up ProfileVisualize, TIFF strip-allocation, and round-trip findings
are recorded in
[`docs/analysis/cfl-profilevisualize-slow-unit-qa-20261031.md`](../../docs/analysis/cfl-profilevisualize-slow-unit-qa-20261031.md),
[`docs/analysis/cfl-tiff-strip-oom-qa-20261031.md`](../../docs/analysis/cfl-tiff-strip-oom-qa-20261031.md),
and
[`docs/analysis/cfl-roundtrip-slow-unit-qa-20261031.md`](../../docs/analysis/cfl-roundtrip-slow-unit-qa-20261031.md).
The November 12 selector-width follow-up and patch 010 budget correction are
recorded in
[`docs/analysis/cfl-roundtrip-calculator-budget-qa-20261112.md`](../../docs/analysis/cfl-roundtrip-calculator-budget-qa-20261112.md).
The November 11 ToXML spectral-CLUT allocation finding and patch 016 validation
are recorded in
[`docs/analysis/cfl-toxml-spectral-clut-oom-qa-20261111.md`](../../docs/analysis/cfl-toxml-spectral-clut-oom-qa-20261111.md).
The November 12 composite-tag directory-overlap expansion finding and patch 017
validation are recorded in
[`docs/analysis/cfl-toxml-composite-directory-qa-20261112.md`](../../docs/analysis/cfl-toxml-composite-directory-qa-20261112.md).
The November 12 NamedCMM hybrid-chain MSan reproduction and patch 018
validation are recorded in
[`docs/analysis/afl-namedcmm-hybrid-chain-msan-qa-20261112.md`](../../docs/analysis/afl-namedcmm-hybrid-chain-msan-qa-20261112.md).
The November 12 PAWG 13-channel Q3 slow-unit review and no-patch disposition
are recorded in
[`docs/analysis/cfl-pawgreport-13-channel-slow-unit-qa-20261112.md`](../../docs/analysis/cfl-pawgreport-13-channel-slow-unit-qa-20261112.md).

Build the LibFuzzer harnesses against patched upstream `master`:

```bash
./cfl/build.sh --with-patches --refresh-iccdev
```

Record `--with-patches` and the applied patch names with findings produced by
this mode. Omitting the option preserves the unpatched comparison baseline.
