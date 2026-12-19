---
mode: agent
description: Triage LibFuzzer OOM findings against iccDEV fuzzers
---

# Triage Fuzzer OOM

Analyze LibFuzzer out-of-memory findings. Identify unbounded allocation
vectors and guide patch creation.

## Workflow

1. **Analyze OOM file** -- `file`, `xxd | head -20`, check the ICC header
   (0-128), XML/JSON structure, or image-container directory. OOM files are
   often <1MB while declaring decoded data or element counts above 1GB.

2. **Parse stack trace** -- Key fields: `Live Heap Allocations`, top allocation
   sites with byte counts. Common iccDEV OOM patterns:
   - `CIccLocalizedUnicode` copy ctor -- unbounded mluc strings
   - `new icFloatNumber[nSize]` -- exponential CLUT grid allocation
   - serialized CLUT with zero remaining bytes -- `CIccCLUT::Init()` treats a
     zero size limit as unbounded programmatic construction; audit every
     serialized caller and pass its real payload byte count
   - `calloc(nCount, ...)` -- unbounded element counts from XML
   - `std::list::_M_create_node` -- unbounded list growth
   - `CTiffImg::Open` / `TIFFStripSize` -- compressed bytes declare a huge
     decoded strip or tile buffer

3. **Create the code patch** -- Next number:
   `ls cfl/patches/0*.patch | tail -1`. Apply all prior patches first. Patch
   the real allocation path only. Do not add a regression source, CTest target,
   synthetic fixture, test-only harness, or upstream test content to the
   research patch stack.
   For TIFF paths, do not repair an OOM by imposing a fixed pixel, row, strip,
   tile, or file-size ceiling. Validate format arithmetic, size allocations
   from bytes that are actually present, and stream work in bounded strips or
   tiles. Classic TIFF and ICC payloads remain usable through their 32-bit
   serialized limit; BigTIFF remains usable through the platform file-offset
   limit.

4. **Verify** -- identify the equivalent unpatched iccDEV command-line tool
   and run it with the preserved input. Confirm the allocation behavior, then
   provide the literal one-line command with existing file paths, elapsed time,
   exit status, and raw diagnostic. A fuzzer-only OOM is not a verified CLI
   reproduction.

5. **Cross-check product tooling** -- identify whether the CLI uses the same
   allocation path. A soft CLI parse failure does not clear an allocation
   defect when Linux overcommit accepted the request before a later short read.
   Metadata-only tools may not reach a pixel-decoding allocation even when they
   accept the same file.

## Allocation Cap Guidelines

| Element type            | Cap   | Rationale              |
|-------------------------|-------|------------------------|
| Tags per profile        | 1,000 | Compatibility ceiling |
| Strings per tag         | 100   | Real profiles have <10 |
| Text content per string | 64KB  | Largest real mluc ~4KB |
| CLUT grid per dimension | 255   | 8-bit field maximum; total data stays payload-bound |
| TIFF image/file         | No repository cap | Validate format bounds and stream; resource containment is configured per replay |

Embedded ICC payloads remain 32-bit serialized values. Resource limits used
during investigation are replay settings, not parser acceptance limits.

## Usage

```
Triage the OOM finding at: <oom_file_path>
Fuzzer: <fuzzer_name>
Output: <oom_output>
```
