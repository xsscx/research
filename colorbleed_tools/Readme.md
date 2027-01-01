# Hoyt's ColorBleed Tooling

Last Updated: 2026-11-17 UTC by David Hoyt

ICC Color Profile research tools to load & store unsafe file representations.

## Tools

| Binary | Description |
|--------|-------------|
| `iccToXml_unsafe` | ICC Profile -> XML (unsafe load) |
| `iccFromXml_unsafe` | XML -> ICC Profile blob; explicit lossless diagnostic restoration |
| `iccToJson_unsafe` | ICC Profile -> IccJSON, with diagnostic JSON fallback for malformed binary blobs (`-sort` remains disabled) |
| `iccFromJson_unsafe` | JSON -> ICC Profile blob; explicit lossless diagnostic restoration |
| `iccTiffDump_unsafe` | Sandboxed TIFF dump and byte-exact embedded ICC extraction |
| `iccJpegDump_unsafe` | Sandboxed JPEG APP2 inspection and byte-exact embedded ICC extraction |
| `iccDumpAll` | Enhanced ICC profile dump with full v5/iccMAX MPE element detail |
| `iccDiagnosticLoad` | Deep diagnostic ICC profile loader with IO tracing (build from source) |

### XML conversion diagnostics

`iccToXml_unsafe` and `iccFromXml_unsafe` accept `--diagnostics` after the
output path. It writes bounded structure, stage, elapsed time, CPU, page fault,
and resident memory details to stderr. The last `stage=...-enter` line locates
the operation in progress if a child crashes or times out. `stack_mapping_kb`
is the virtual stack mapping size, not measured stack use.
`icc_realloc_accepted_bytes` is cumulative allocation demand through the
iccDEV allocator override, not current heap occupancy.

```
./iccToXml_unsafe input.icc output.xml --diagnostics
./iccFromXml_unsafe input.xml output.icc --diagnostics
./iccToXml_unsafe input.icc --inspect-only
./iccFromXml_unsafe input.xml --inspect-only
```

Inspection reads the raw ICC header or streams the XML structure without
entering iccDEV conversion or evaluating Calculator elements. The XML view
reports element counts, depth, the first Calculator line, and malformed
spectral range attributes. It does not establish semantic profile validity.
No output file is created in inspection mode.

### iccDumpAll

Enhanced replacement for upstream `iccDumpProfile`. Core behavior is function-identical
to the upstream tool with layered enhancements for security research:

- MPE element type signatures shown per PROCESS_ELEMENT
- v5 profile summary section (spectral, BRDF, MCS tags)
- Element chain I/O channel flow visualization
- Late-binding spectral element identification
- `--diag` mode: file stat, sanitizer config, tag load tracking
- `--read` mode: ReadIccProfile (eager) vs OpenIccProfile (lazy)

```
Usage: iccDumpAll {--diag} {--read} {-v} {int} profile {tagId/"ALL"}
```

### iccDiagnosticLoad

Deep diagnostic loader that traces every IO operation during profile loading.
Designed for CFL patch PoC development and A/B testing.

```
Usage: iccDiagnosticLoad [options] <profile.icc>

Options:
  --raw      Raw binary analysis + hex dump (no library)
  --compare  A/B: OpenIccProfile vs ReadIccProfile vs ValidateIccProfile
  --trace    Full IO position trace for each tag load
  --dump     Library-based tag dump (like iccDumpProfile)
  --all      Enable all modes
```

Note: `iccDiagnosticLoad` is not included in the default `make` targets.
Build manually: `make iccDiagnosticLoad` or compile directly against iccDEV.

### iccTiffDump_unsafe

Reads the bounded main-IFD and nested-SubIFD graph with libtiff, logs the TIFF
and ICC phases, and exercises the vanilla iccDEV profile parser under the
ColorBleed resource sandbox. Main IFDs are inventoried first, followed by
breadth-first SubIFDs. When an output path is supplied, the first main-chain
profile, or the first reachable SubIFD profile when no main-chain profile
exists, is written to a sibling temporary file and atomically published before
iccDEV parsing. Validation and parser failures do not suppress the complete
forensic artifact. Existing output files are refused. `--extract-all` instead
stages one byte-exact artifact for every visited ICC field and publishes the
complete set as one new directory before parsing the selected field. A graph,
staging, resource, or publication failure publishes none of the set.

```
Usage:
  iccTiffDump_unsafe [options] input.tif [embedded.icc]
  iccTiffDump_unsafe [options] --extract-all output-dir input.tif
  iccTiffDump_unsafe [options] --extract-all=output-dir input.tif
  iccTiffDump_unsafe --help | --version
```

The positional `embedded.icc` mode is unchanged and is mutually exclusive with
`--extract-all output-dir`. The output directory must not already exist.
One or more trailing `/` characters are accepted on the extraction directory
argument. Batch invocations must select a new output directory for each input;
an existing directory is rejected rather than merged or replaced.
Artifacts use deterministic names containing traversal ordinal, directory kind,
directory offset, and the complete field SHA-256. Repeated profile bytes remain
separate files so directory provenance is not lost.

Options may appear before or after positional paths. `--` ends option parsing
for a dash-prefixed positional path. Use `--extract-all=-output-dir` for a
dash-prefixed extraction directory. Exactly one of `--verbose`, `--summary`,
and `--evidence-json` may be supplied. `--qa-flags` requires
`--evidence-json`.
Repeated modes and flags, unknown options, missing option values, missing input,
and excess positional arguments return exit 64 with a specific diagnostic on
stderr. `--help` and `--version` must be used alone and write to stdout.

The default `--verbose` mode retains the native `iccTiffDump` report shape for
each visited directory: the `Tiff Image Dump` banner, filename and directory,
libtiff metadata caveat, container/layout/codec, geometry, sample model,
resolution, compression, and `Profile:` result. ColorBleed adds directory kind,
IFD offset, depth and parentage, SubIFD references, escaped description text,
and byte-level ICC length and SHA-256 evidence. It then emits the bounded ICC
tag dump. `--summary` prints one compact result line. `--evidence-json`
reserves stdout for one `colorbleed-tiff-evidence/v1` object and sends
diagnostic text to stderr. Add `--qa-flags` to JSON mode to record that no
image pixels were decoded, whether the complete bounded directory graph was
inspected, and whether traversal limits or cyclic references were observed.
Automation must use the JSON mode instead of scraping presentation text.
The verbose sandbox box labels non-crash exits 1-127 as soft failures. When an
escaped input path does not fit in the box, the complete path follows it on a
separate stderr line.

Evidence records main/SubIFD provenance and parentage, offsets, dimensions,
pixel counts, stripped/tiled geometry, block counts, sample and codec fields,
resolution, SubIFD references, and every ICC field's byte length and SHA-256.
It also records graph completeness, the selected directory, extraction
completion, ICC open and recursive-tag-load states, validation status, libtiff
warning/error counts, and the final sandbox result. Cyclic and duplicate
references are counted and never followed twice.

The additive `inputIdentity` object opens the resolved regular TIFF once and
hashes that descriptor completely with SHA-256 before libtiff traversal.
Libtiff parses the same open descriptor, and the final stability check uses
`fstat` on it rather than reopening the pathname. Evidence reports status,
completion, digest, bytes hashed, expected size, device and inode, agreement
with the preflight size, and whether device, inode, size, modification time,
and change time remained stable through TIFF and ICC processing. `complete`
proves a full stable read; consumers that need to bind parser evidence to that
snapshot must also require `stableThroughProcessing=true`. Open, stat, digest,
and read failures, non-regular inputs, and changes during hashing are explicit
statuses and do not reinterpret embedded-field hashes or suppress otherwise
recoverable extraction. Inputs above the default 8 GiB identity ceiling report
`size-limit-exceeded` and continue without hashing; operators may lower that
ceiling with `COLORBLEED_MAX_INPUT_HASH_BYTES`.

The additive `extractionSet` object reports whether all-field extraction was
requested, its output directory, staging and publication state, observed,
staged, and published artifact and byte counts, the aggregate byte ceiling,
duplicate-digest count, and every artifact's directory provenance, offset,
length, digest, deterministic filename, duplicate relationship, and state.
`duplicateOf` refers to the first earlier artifact with the same complete-field
SHA-256; duplicate artifacts are not deduplicated on disk. Publication uses a
Linux no-replace directory rename, so consumers observe either the complete set
or no new directory. Existing destinations are never merged or replaced.

The TIFF field and the ICC header declaration are reported separately. ICC.1
and ICC.2 define bytes 0 to 3 as a big-endian profile size that is the exact
size of the header, tag table, tag data, and final tag padding. The ICC TIFF
embedding note defines tag 34675 as one UNDEFINED field whose count is the
complete embedded profile size and directs a TIFF reader to extract that field
intact. ColorBleed therefore never truncates extraction to the ICC header value.

The legacy JSON fields `bytes` and `sha256` remain aliases for
`carrierBytes` and `carrierSha256`. Additive evidence reports the raw
`headerDeclaredProfileBytes`, safely bounded `declaredProfileBytes`,
`trailingBytes`, hashes for both regions, and `lengthStatus`. A usable declared
length from 132 bytes through the carrier-field length defines the split. The
132-byte minimum is the 128-byte header plus the required four-byte tag count.
A short size word, zero value, value below the 128-byte header, value that omits
the tag count, or value beyond the carrier is explicitly labeled; for these
malformed states the safe analysis span remains the complete field and the
trailing span is zero. This preserves a total byte partition without treating
an invalid header value as a trusted slice boundary. `lengthStatus` describes
only the relationship between these lengths, not overall ICC conformance.
`carrierBytesMultipleOf4`, `headerDeclaredProfileBytesMultipleOf4`, and
`declaredProfileBytesMultipleOf4` expose ICC.1 size-alignment evidence without
silently changing any length. `hashesComputed` is false and the hashes are null
when an operator ceiling intentionally prevents field processing.

The byte relationship can be read as this map:

```text
TIFF tag 34675: complete carrier field (always extracted intact)
+-- [0, usable ICC header size): header-declared profile
`-- [usable ICC header size, TIFF field count): trailing carrier data
```

If the header size is unusable, the complete carrier is the safe analysis span
and no trailing split is inferred.

| `lengthStatus` | Meaning |
| --- | --- |
| `exact` | Usable ICC size equals the TIFF field count |
| `trailing-carrier-data` | Usable ICC size is smaller than the TIFF field count |
| `short-header` | The field has fewer than four bytes for the size word |
| `zero-declared-length` | The ICC size word is zero |
| `declared-length-below-header` | The ICC size cannot contain its 128-byte header |
| `declared-length-missing-tag-count` | The ICC size contains the header but not the required tag count |
| `declared-length-exceeds-carrier` | The ICC size extends beyond the TIFF field count |

When at least 128 bytes are available, `profileHeader` reports the raw and
display forms of the profile signature, version, profile class, data colour
space, and PCS. At 132 bytes it also reports the raw tag count, the overflow-safe
tag-table span, and whether that span fits the carrier and the usable declared
profile. Display labels come from the linked iccDEV `CIccInfo`; raw unsigned
values and escaped four-byte signatures remain authoritative.

After iccDEV opens the selected field, `tagDirectory` reports up to 256 parsed
entries with raw and escaped tag signatures, iccDEV display names, offsets,
sizes, overflow-safe end offsets, four-byte offset alignment, tag-table
placement, carrier and declared-profile containment, load state, and loaded tag
type signatures. It also reports the parsed/reported counts, header-count
agreement, duplicate signatures observed within the bounded report, and report
truncation. `iccDevName` and `iccDevTypeName` describe implementation mappings;
they do not claim ICC registry allocation or specification membership. Those
are deliberately distinct evidence dimensions, as documented by the registry
and specification inventory in
[iccDEV issue 3065](https://github.com/InternationalColorConsortium/iccDEV/issues/3065).
The AFL/CFL mutation registry owns allocation-range selection; ColorBleed
retains raw signatures so that an external registry snapshot can classify them
without changing forensic bytes.

Independently of parser success, `tagDataLayout` reads the selected field's raw
tag table and reports up to 256 entries. `analysisStatus` is `complete` only
when every declared entry was examined, `bounded` when the 256-entry limit was
reached, and `unavailable` when the declared profile or tag table cannot safely
define the analysis span. `reason` distinguishes no selected ICC, an operator
field ceiling, an unusable declared length, a missing tag count, a tag table
outside the declared profile, and the report limit. `proofComplete` means the
complete table and every claimed padding span were readable; it does not mean
that the layout conforms or that iccDEV validation succeeded.

The layout report sorts unique offset-and-size ranges without changing the raw
entry order. It records exact shared-range references, duplicate signatures,
partial-overlap pairs, padded sequence breaks and gaps, range containment,
padding bytes checked, non-zero pad bytes, and the final padded end. Exact
offset-and-size sharing is kept distinct from partial overlap. Per-entry facts
retain raw signatures, offsets, sizes, ends, alignment, containment, duplicate
and sharing state, and observed partial overlap. Summary properties are JSON
null when a bounded or unavailable observation cannot prove the absence of an
anomaly. Observed duplicates, partial overlaps, and out-of-bounds ends remain
visible even in a bounded report, but unexamined entries cannot be used to make
a complete negative claim.

These fields are read-only evidence for ICC.1:2022 and ICC.2:2023 clauses 7.1,
7.3, and 7.4: the first tag data follows the table, unique ranges form a padded
contiguous sequence, pad bytes are zero, exact range sharing is allowed,
partial overlaps and duplicate signatures are not, and the final padded range
ends at the declared profile boundary. They do not duplicate the tag registry
or replace the linked iccDEV validator's final status.

The top-level `telemetry` object reports the TIFF file size, aggregate ICC field
bytes, fields and bytes hashed, selected bytes staged and published, phase
timings in monotonic microseconds, child CPU time, and peak resident set size.
It also reports extraction-set bytes staged and published. The set counters are
zero when `--extract-all` was not requested.
`inputHash` measures the independent complete-input pass. `tiffTraversal` is
inclusive of field analysis and selected-field staging;
`totalChild` is inclusive of traversal, publication, parsing, tag loading, and
validation. Linux reports `maxResidentSetKb` in KiB. These measurements aid
debugging and comparative QA; they are not stable benchmark guarantees.

The TIFF reader disables libtiff's whole-file memory mapping. Libtiff still
owns Classic TIFF and BigTIFF parsing, byte order, field layout, and directory
traversal, while large out-of-line ICC fields no longer coexist with a mapped
copy of the complete carrier. The selected field remains staged and hashed in
full; this is a memory-use optimization, not a different extraction boundary.

With `--qa-flags`, selected-field flags additionally record complete staging,
raw declared-size agreement, whether the declared size is structurally usable,
trailing carrier data, hash completion, ICC header signature validity, and
tag-table containment. A missing or too-short structure
is represented by JSON null where a conformance claim cannot be made.
`geometryReported` is true only after at least one TIFF directory was read.
`tiff.iccFieldLimitExceeded` reports whether any visited ICC field exceeded the
configured operator ceiling; the selected field's state remains available as
`icc.tooLarge`, and every directory retains its own `icc.tooLarge` value.

Normative and supporting sources are checked in as
`../docs/iccDEV/specifications/ICC.1-2022-05.pdf` and
`../docs/iccDEV/specifications/ICC.2-2023.pdf`, with TIFF embedding guidance in
`../docs/iccDEV/specifications/ICC-Technote-ProfileEmbedding.pdf`.

Limits are 8 GiB virtual memory outside ASan, 120 CPU seconds, 120 wall seconds,
4 GiB per output file, 8 GiB for one extraction set, 8 GiB for complete-input
identity hashing, 256 unique TIFF directories, 16 nested SubIFD levels, and 20
libtiff warning/error messages of each kind. The TIFF ICC field uses its
natural 32-bit byte-count range by default. Tests or operators may set a lower
field ceiling with
`COLORBLEED_MAX_ICC_BYTES` and a lower all-field aggregate ceiling with
`COLORBLEED_MAX_EXTRACT_ALL_BYTES`. `COLORBLEED_MAX_INPUT_HASH_BYTES` may lower
the input-identity ceiling. Invalid values and values above the built-in
ceilings are ignored. If any visited ICC field exceeds its ceiling, the
bounded graph is still reported but no artifact is published. If the extraction set
exceeds its aggregate ceiling, exit 7 reports the fully observed graph and
rolls back the private staging directory. The selected ICC is staged to a file
while the graph is traversed and is parsed through
iccDEV's file-backed reader, avoiding a second profile-sized in-memory copy.
Extraction stages beside the destination; report-only runs use `TMPDIR` or
`/tmp` when `TMPDIR` is unset.

Complete-input hashing uses a 1 MiB streaming buffer inside the same CPU, wall,
and virtual-memory sandbox. The descriptor remains open for libtiff parsing
and the final `fstat` stability check. Hash failure is additive evidence rather
than a new tool exit; libtiff retains authority over whether the TIFF itself
can be opened. Non-regular inputs are not consumed by the identity pass.

#### TIFF exit and evidence contract

| Exit | Meaning | Artifact contract |
|---:|---|---|
| 0 | Clean completion, including inspection of a TIFF with no ICC when no extraction was requested | Extracted ICC is complete when `icc.extracted` is true |
| 2 | libtiff could not open the resolved input | No output |
| 3 | Positional or all-field extraction requested but no embedded ICC exists | No output |
| 4 | Embedded bytes were preserved but iccDEV rejected the ICC header | Complete output when requested |
| 5 | Embedded bytes were preserved but recursive tag loading failed or hit its bound | Complete output when requested |
| 6 | Embedded bytes were preserved but validation was noncompliant or critical | Complete output when requested |
| 7 | Atomic file/set extraction could not be staged or published, including an existing destination or set byte ceiling | Existing destination remains unchanged; no partial set is published |
| 8 | TIFF graph traversal failed or reached a directory/depth bound | No newly published output |
| 9 | Any visited embedded ICC field exceeds an operator-supplied byte ceiling | No output |
| 64 | Invalid command or output path | No output |
| 66 | Input path could not be resolved | No output |
| 70 | Shared evidence allocation failed | No output |
| 86 | Strict sanitizer finding | Treat as a finding even though it is below 128 |
| 99 | C++ exception caught by the sandbox | Soft wrapper failure; inspect stderr |
| 124 | External `timeout` command expired | Harness timeout, not a tool exit |
| 128+ | Signal-derived sandbox status | Crash or resource-limit termination |

Always interpret the JSON `sandbox` object before the generic numeric ranges.
In particular, exit 86 is a sanitizer finding, while exits 4-6 are forensic
soft failures with intentionally retained bytes.

### iccJpegDump_unsafe

Extracts the full ICC payload from JPEG `ICC_PROFILE` APP2 markers, writes it
atomically, and exercises the vanilla iccDEV parser under the ColorBleed
resource sandbox. Strict mode requires the ICC chunk sequence and count fields
to be valid. The default forensic mode falls back to physical APP2 marker order
when metadata is malformed, preserving recoverable bytes for investigation.
Existing output files are refused.

```
Usage: iccJpegDump_unsafe [--forensic|--strict] input.jpg output.icc
```

Exit 0 means strict extraction and ICC inspection completed. Exit 10 means a
complete artifact was recovered in forensic physical-marker order after strict
chunk metadata validation failed. Exits 4-6 retain the complete extracted
artifact but report ICC header, recursive tag-load, or validation failure.
Exit 8 is strict chunk metadata rejection, exit 3 means no ICC APP2 marker was
found, and exit 7 means the artifact could not be atomically published.

## Use Cases
- Fuzzing

## Workflow

- Create Images with https://github.com/xsscx/xnuimagetools
- Fuzz Images with https://github.com/xsscx/xnuimagefuzzer
- Create ICC Profiles with these ColorBleed Tools
- Join the ICC Profile & Image
- Interact with:
   - iMessage
   - Outlook
   - Phone
   - Desktops
   - TVs

## Requirements

### Ubuntu/Debian
```
sudo apt install -y build-essential cmake clang clang-tools \
  libxml2-dev libtiff-dev libssl-dev zlib1g-dev liblzma-dev pkg-config git jq python3
```

## Build

### Current Development Direction

This research repository is code-only. Leave the existing QA and regression
scripts, generators, fixtures, baselines, and historical results unchanged.
Do not add, modify, or run regression tests unless the maintainer explicitly
reverses this direction. The QA material below is retained for provenance, not
as the current development workflow.

### Quick Start
```
cd colorbleed_tools
make setup       # clone vanilla iccDEV, build static libs
make             # build the unsafe tools
```

### Unsafe JSON Round Trip
```
./iccToJson_unsafe ../test-profiles/sRGB_D65_MAT.icc /tmp/profile.json
./iccFromJson_unsafe /tmp/profile.json /tmp/profile-json.icc
./iccTiffDump_unsafe --evidence-json --qa-flags \
  test-data/1x1-rgb8--sRGB_v4_ICC_preference.tiff /tmp/embedded.icc
./iccJpegDump_unsafe --forensic input.jpg /tmp/embedded-jpeg.icc
```

When `CIccProfile::Read()` rejects a binary blob, `iccToXml_unsafe` and
`iccToJson_unsafe` both preserve bounded raw header, tag-table, preview, and
anomaly analysis in their requested representation and exit 6. Diagnostic JSON
uses the top-level key `IccProfileDiagnostic`, never `IccProfile`; it is not a
semantic IccJSON profile. Diagnostics up to 32 MiB also contain a
`colorbleed-binary-envelope/v1` base64 payload with total, declared-profile,
and trailing-data lengths and SHA-256 values. Restore the original bytes only
with the explicit modes:

```
./iccFromXml_unsafe diagnostic.xml restored.icc --restore-diagnostic
./iccFromJson_unsafe diagnostic.json restored.icc --restore-diagnostic
```

Restoration runs in the sandbox, verifies all three lengths and hashes, and
atomically publishes the exact original blob. This measures representation
fidelity; because it bypasses semantic profile parsing, it does not claim the
malformed profile is valid or measure parser recovery. Critical pre-flight
findings take the same diagnostic path without invoking the iccDEV profile
parser. Larger inputs retain bounded structural diagnostics but record a
non-restorable envelope with its omission reason.

TIFF extraction happens before ICC parsing and validation. With upstream
iccDEV `3e348201` or later, a deeply nested profile can be preserved exactly and
then return exit 5 when bounded recursive tag loading stops. That is a soft
parser failure with a forensic artifact, not a crash by itself.

Do not use `-sort` with `iccToJson_unsafe` during ColorBleed QA. The wrapper
rejects it with exit code 64 until that path is sanitizer-clean.

### Existing QA Assets (Historical; Leave Unchanged)

The following commands document the existing suites. Do not run or extend them
under the current code-only direction.

```
./qa-roundtrip-colorbleed.sh
./test-icctiffdump-unsafe.sh
./test-iccjpegdump-unsafe.sh
COLORBLEED_STRICT_SANITIZERS=1 ./iccFromXml_unsafe input.xml /tmp/out.icc
../.github/scripts/colorbleed-crosscheck.sh
```

The focused TIFF suite generates temporary positive and negative fixtures and
checks release, debug, and sanitizer evidence, extraction, escaping, recursion,
multiple-directory, destination, and size-limit behavior. Its generated format
matrix covers Classic TIFF and BigTIFF in both byte orders, and its nested
SubIFD chain proves the configured 16-level depth bound without publishing a
partial artifact. The repository-level cross-check runs release, debug, and
sanitizer tools,
records XML/JSON return deltas, validates returned profiles, verifies TIFF
extraction, and writes all generated artifacts and metrics under `/tmp`.
The historical 2026-08-17 measured baseline is recorded in
[`QA-REPORT-2026-08-17.md`](QA-REPORT-2026-08-17.md).

The focused JPEG suite generates valid, malformed-sequence, and no-profile
containers. It verifies byte-exact strict extraction, physical-order forensic
recovery, strict rejection without an artifact, and sanitizer-clean execution.

`qa-roundtrip-colorbleed.sh` runs ICC -> XML -> ICC -> XML, ICC -> JSON -> ICC
-> XML, then `iccDumpAll` and `iccDiagnosticLoad` on the synthesized blob. It
also dumps a checked-in TIFF, extracts its ICC profile, and verifies byte
identity against the source profile fixture. It fails on sanitizer reports,
sandbox crashes, abnormal exits, wall-time findings, or extraction drift.

### Sanitizer Signal

Sanitizer builds use `sanitizer-ignorelist.txt` at compile time and
`silence.txt` at runtime to suppress known-benign libstdc++ template noise
such as `bits/basic_string.tcc`, `bits/stl_bvector.h`, and
`bits/stl_uninitialized.h`. Do not add iccDEV parser findings to those files
unless the exact operation is proven well-defined and intentional.

By default, sanitizer builds recover so a single run can expose multiple parser
signals. Set `COLORBLEED_STRICT_SANITIZERS=1` when a reproducer or CI gate should
exit immediately with code 86 and report `*** SANITIZER FINDING ***`.

For ad hoc sanitizer reproductions, pass the runtime suppression file:

```
UBSAN_OPTIONS=print_stacktrace=1:suppressions=$PWD/silence.txt \
  bin/sanitizer/iccFromJson_unsafe input.json /tmp/out.icc
```

### Individual Targets
```
make setup       # clone iccDEV + build libraries (one-time)
make             # build unsafe ICC representation, TIFF, and JPEG tools
make test        # historical existing test target; do not run currently
make clean       # remove binaries and test files
make distclean   # remove everything including iccDEV clone
make help        # show all targets
```

### Build

```
git clone https://github.com/xsscx/research.git
cd research
cd colorbleed_tools
git clone https://github.com/InternationalColorConsortium/iccDEV.git
cd iccDEV && cd Build && cmake Cmake && make -j32
cd ../../ && make distclean && make setup && make -j32 all
...
[OK] All unsafe tools built
```

## References
- https://srd.cx/cve-2022-26730/
- https://srd.cx/cve-2023-32443/
- https://srd.cx/cve-2024-38427/
