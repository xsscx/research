---
mode: agent
description: Analyze LLVM coverage gaps and create targeted seeds to increase CFL fuzzer coverage
---

# Improve Fuzzer Code Coverage

Analyze LLVM coverage reports and create targeted seed ICC profiles and
dictionary entries to increase code coverage for the CFL LibFuzzer harnesses.

Keep the work code-first. Do not add regression sources, CTest targets,
synthetic fixtures, test-only harnesses, or new validation frameworks. Improve
the existing harness, seeds, dictionary, or runner and measure it with the real
fuzzer and corpus.

## Prerequisites
- Fuzzers built: `cfl/fuzzers.sh | wc -l` should match `ls cfl/bin/icc_*_fuzzer | wc -l`
- Coverage data exists: profraw files in `/mnt/g/fuzz-ssd/profraw/` or another scratch `profraw/` directory
- LLVM tools: `llvm-profdata-22`, `llvm-cov-22`
- ASAN-instrumented upstream tools: `iccDEV/Build-ASAN/Tools/` (see below)

## Workflow

If the request is a repeated correction or wrap-up, do not regenerate coverage
or sweep corpora. Make the specific correction, run the narrow validation that
proves it, and commit/push if requested.

Before changing AFL JPEG lanes, preserve their seed contract: `jpegdump` and
`jpegdump-inject` take only up to 200 `.jpg`/`.jpeg` seeds from
`fuzz/graphics/jpg` that have extractable embedded ICC profiles. Do not seed
those targets with raw `.icc` files.

For a raw ICC AFL target, compare the checked-in custom mutator against the
same initial corpus, target binary, runtime, and worker count in a separate
`AFL_BASE`. Keep native AFL++ mutations enabled in the production arm. Judge
the experiment by new edges per hour and source coverage, and do not use the
ICC mutator on media, text, configuration, or bundled-input lanes.

CFL address and memory profile harnesses link the same structured mutator
automatically. Use `CFL_ICC_PROFILE_MUTATOR_FUZZERS` as the target inventory,
confirm LibFuzzer reports the custom callback at startup, and keep
`icc_profile_binary.dict` selected. Do not extend it to JSON, XML, Cube, media,
or deterministic TSan replay targets.

Before changing ProfilePlot coverage, preserve the A/B split: CFL renders all
enumerated in-memory descriptors, while AFL covers the real CLI's `list`,
`graph chroma:xy`, and `raster clut:A2B0 OUT.raw` modes. Validate the shared
fixture and raw writer with
`.github/scripts/validate-afl-profileplot-targets.sh --replay`.

### 1. Generate Coverage Report
```bash
# Merge all profraw files
llvm-profdata-22 merge -sparse /mnt/g/fuzz-ssd/profraw/*.profraw -o /mnt/g/fuzz-ssd/merged.profdata

# Summary report
OBJS=$(printf ' -object %s' cfl/bin/icc_*_fuzzer)
llvm-cov-22 report $OBJS -instr-profile=/mnt/g/fuzz-ssd/merged.profdata

# HTML report
llvm-cov-22 show $OBJS -instr-profile=/mnt/g/fuzz-ssd/merged.profdata \
  --format=html --output-dir=/mnt/g/fuzz-ssd/coverage-report/html
```

### 2. Identify Coverage Gaps
Rank source files by uncovered lines:
```bash
llvm-cov-22 report $OBJS -instr-profile=/mnt/g/fuzz-ssd/merged.profdata 2>/dev/null | \
  awk 'NR>2 && $0 !~ /TOTAL|---/' | sort -t'%' -k1 -n | head -20
```

For a specific file, find uncovered functions:
```bash
llvm-cov-22 show $OBJS -instr-profile=/mnt/g/fuzz-ssd/merged.profdata --format=text 2>/dev/null | \
  awk '/TargetFile\.cpp:$/{found=1;next} found && /^[^ ].*\.cpp:$/{found=0} found && /\|      0\|/' | head -30
```

### 3. Create Seed Profiles
Two approaches:

**A. Harvest from test-profiles/** -- Find profiles with tag types not already in seed corpora:
```python
# Compare tag types in test-profiles/ vs existing seed corpus
# Copy missing profiles with doOpenPath bit set: data[-2] |= 0x08
```

**B. Patch existing valid profiles** -- For specific tag types:
```python
# Start with a valid profile (e.g., sample.icc, sRgbEncodingOverrides.icc)
# Add tag: increment tag_count, insert 12-byte entry in tag table, shift offsets, append tag data
# Tag data format: type_sig(4) + reserved(4) + type-specific payload
# MUST pad to 4-byte boundaries
# Set doOpenPath: data[-2] |= 0x08 (uses non-validating Read() path)
```

**Critical**: Minimal hand-crafted ICC profiles FAIL `ValidateIccProfile()` -- always patch existing valid profiles.

### 4. Add Dictionary Entries
Add tokens for uncovered code paths to fuzzer `.dict` files:
```
# Format: token_name="value" or token_name="\xHH\xHH\xHH\xHH"
tag_type="mft1"
tag_sig="\x41\x32\x42\x30"
```

Target dicts: `cfl/icc_deep_dump_fuzzer.dict`, `cfl/icc_profile_fuzzer.dict`, `cfl/icc_dump_fuzzer.dict`

### 5. Smoke Test
Run fuzzers for 60s each with new seeds and dicts:
```bash
for fuzzer in deep_dump profile dump; do
  BIN="/mnt/g/fuzz-ssd/bin/icc_${fuzzer}_fuzzer"
  CORPUS="/mnt/g/fuzz-ssd/corpus-icc_${fuzzer}_fuzzer"
  ASAN_OPTIONS=detect_leaks=0 \
  LLVM_PROFILE_FILE="/mnt/g/fuzz-ssd/profraw/icc_${fuzzer}_fuzzer_%m_%p.profraw" \
    "$BIN" -max_total_time=60 -detect_leaks=0 -timeout=30 -rss_limit_mb=4096 \
    -use_value_profile=1 -max_len=0 \
    -dict="cfl/icc_${fuzzer}_fuzzer.dict" \
    "$CORPUS/" > /tmp/fuzz_${fuzzer}.log 2>&1 &
done
wait
```

### 6. Measure and Commit
```bash
# Re-merge and compare
llvm-profdata-22 merge -sparse /mnt/g/fuzz-ssd/profraw/*.profraw -o /mnt/g/fuzz-ssd/merged.profdata
llvm-cov-22 report $OBJS -instr-profile=/mnt/g/fuzz-ssd/merged.profdata

# Commit seeds and dicts (need -f for gitignored dirs)
git add -f cfl/icc_*_seed_corpus/*.icc
git add cfl/icc_*.dict
git add -f coverage-report/
git commit -m "coverage: <description of improvements>"
```

## Fuzzer-Coverage Mapping
| Fuzzer | Key source files covered |
|--------|--------------------------|
| deep_dump, profile, dump | IccTagBasic, IccProfile, IccMpeBasic, IccTagLut |
| apply, applyprofiles, link | IccCmm, IccApplyBPC, IccPcc |
| toxml, fromxml | IccTagXml, IccProfileXml, IccXmlLib |
| specsep, tiffdump | TiffImg |
| calculator | IccMpeCalc |
| io | IccIO |
| spectral, v5dspobs | IccMpeSpectral |
| profilevisualize/profileplot | IccVizModel, curve/chromaticity/CLUT rendering |

## Profile Class Coverage Audit

**ALWAYS** verify all 7 ICC classes are seeded before extended fuzzing. Printer
profiles are the most LUT-dense class and exercise critical parser paths:

| Class | Example Seeds | Key Code Paths |
|-------|---------------|----------------|
| `mntr` (Display) | sRGB, Display P3 | Matrix+TRC, para curves, chad |
| `prtr` (Printer) | Tek350Monaco2, SC_paper_eci | AToB/BToA LUT pairs, gamt, CMYK |
| `scnr` (Scanner) | -- | Input transforms, calibration |
| `link` (DeviceLink) | -- | Direct device-to-device transforms |
| `spac` (ColorSpace) | -- | Non-device color spaces |
| `abst` (Abstract) | -- | Abstract transforms |
| `nmcl` (NamedColor) | -- | Named color lookup |

### Printer Profile Anatomy (Tek350Monaco2 -- 405KB)
- **7 LUT tags** = 77% of profile is dense numerical data
- AToB0/1/2: 17^3 = 4,913 CLUT entries each (mft1 type, 16KB)
- BToA0/1/2: 33^3 = 35,937 CLUT entries each (mft1 type, 109KB)
- gamt: 3->1 channel reduction (33^3 grid, 37KB)
- Monaco CMM (`mnco`), v2.0, RGB->Lab PCS

## Coverage Baseline (March 2026, extended run)
| Metric | Value |
|--------|-------|
| Lines | 61.15% |
| Branches | 58.47% |
| Functions | 63.23% |
| Instantiations | 62.99% |

## Upstream Tool vs Fuzzer Fidelity

Build upstream tools with ASAN+Coverage for comparison:
```bash
cd iccDEV && mkdir -p Build-ASAN && cd Build-ASAN
cmake ../Build/Cmake -DCMAKE_C_COMPILER=clang-22 -DCMAKE_CXX_COMPILER=clang++-22 \
  -DCMAKE_BUILD_TYPE=Debug -DENABLE_SANITIZERS=ON -DENABLE_COVERAGE=ON
make -j32
```

Run tool against corpus, then compare:
```bash
# Collect upstream tool coverage
for f in test-profiles/*.icc fuzz/graphics/icc/*.icc; do
  LLVM_PROFILE_FILE=/tmp/tool-cov/dump_%m.profraw \
  LD_LIBRARY_PATH=iccDEV/Build-ASAN/IccProfLib:iccDEV/Build-ASAN/IccXML \
    timeout 5 iccDEV/Build-ASAN/Tools/IccDumpProfile/iccDumpProfile "$f" >/dev/null 2>&1
done

# Collect fuzzer coverage
LLVM_PROFILE_FILE=/tmp/tool-cov/fuzz_%m.profraw ASAN_OPTIONS=detect_leaks=0 \
  cfl/bin/icc_dump_fuzzer -runs=0 cfl/corpus-icc_dump_fuzzer/

# Compare function-level fidelity
llvm-cov-22 export <tool_binary> -instr-profile=<tool.profdata> -format=lcov | \
  grep 'FNDA:[1-9]' | sed 's/FNDA:[0-9]*,//' | sort > tool-funcs.txt
llvm-cov-22 export <fuzzer_binary> -instr-profile=<fuzzer.profdata> -format=lcov | \
  grep 'FNDA:[1-9]' | sed 's/FNDA:[0-9]*,//' | sort > fuzzer-funcs.txt
comm -23 tool-funcs.txt fuzzer-funcs.txt  # Functions in tool but not fuzzer
```

**Measured fidelity** (March 2026):

| Tool / Fuzzer | Functions | Lines | Fidelity |
|---------------|-----------|-------|----------|
| iccFromCube (upstream) | 3.62% | 3.96% | -- |
| icc_fromcube_fuzzer | 3.75% | 4.07% | **100%** (only `main` missing) |
| iccDumpProfile (upstream) | 1.56% | 1.88% | -- |
| icc_dump_fuzzer | 29.99% | 27.65% | **>100%** (custom icRealloc) |
| iccToXml (upstream) | 13.47% | 20.30% | -- |
| iccRoundTrip (upstream) | 22.58% | 28.65% | -- |

## Corpus State (March 2026, post-SSD migration)
| Fuzzer | Files | Priority |
|--------|-------|----------|
| tiffdump | 47,158 | -- |
| applynamedcmm | 32,214 | -- |
| specsep | 30,764 | -- |
| applyprofiles | 28,582 | -- |
| fromxml | 27,648 | -- |
| v5dspobs | 24,882 | -- |
| toxml | 23,848 | -- |
| apply | 21,303 | -- |
| deep_dump | 19,209 | -- |
| calculator | 18,038 | -- |
| profile | 14,416 | -- |
| dump | 14,173 | -- |
| multitag | 12,333 | -- |
| roundtrip | 7,269 | SLOW (Read->Write->Read per input) |
| link | 1,859 | NEEDS quarantine_size_mb=256 |
| io | 1,103 | SMALL -- needs more seeds |
| spectral | 1,009 | SMALL -- needs more seeds |
| fromcube | 381 | OPTIMIZED (was 1,993/199MB -> 381/2.2MB, +77% exec/s) |

## Top Coverage Gaps (by missed lines)
| File | Missed | Coverage | Priority | Target Fuzzers |
|------|--------|----------|----------|----------------|
| IccCmm.cpp | 4,063 | 36.6% | CRITICAL | apply, applyprofiles, link (needs profile PAIRS) |
| IccTagBasic.cpp | 2,327 | 60.8% | HIGH | deep_dump, profile, dump |
| IccTagXml.cpp | 2,185 | 46.5% | HIGH | toxml, fromxml |
| IccMpeSpectral.cpp | 828 | 31.8% | HIGH | spectral, v5dspobs |
| IccPcc.cpp | 359 | 16.5% | HIGH | spectral, v5dspobs (needs differing viewing conditions) |
| IccSparseMatrix.cpp | 314 | 26.8% | HIGH | deep_dump, profile (needs sparse matrix tags) |
| IccCmmSearch.cpp | 275 | 0.0% | LOW | NONE -- no fuzzer exercises this API |
| IccEval.cpp | 95 | 0.0% | LOW | NONE -- needs new fuzzer |

### Key Insight: IccCmm.cpp
IccCmm.cpp has the most missed lines but requires profile PAIRS (not single profiles) to
trigger the CMM pipeline (AddXform->Begin->Apply). Seed corpora need matched pairs:
- sRGB + CMYK (3DLut/4DLut paths)
- Lab + Lab with different whitepoints (PCS step chain)
- v5 MPE profile pairs (CIccXformMpe)
- NamedColor + device profile (CIccNamedColorCmm)

### CMM Fuzzer Input Formats (CRITICAL for seed creation)
| Fuzzer | Format | Min Size |
|--------|--------|----------|
| `icc_link_fuzzer` | profile1 + profile2 + 4 ctrl bytes | 258 |
| `icc_applyprofiles_fuzzer` | 75% profile + 25% control [intent, interp, unused, flags] | 176 (132-byte profile plus control) |
| `icc_applynamedcmm_fuzzer` | one raw ICC profile; fixed internal control matrix | 132 |
| `icc_apply_fuzzer` | entire input is one ICC profile | 130 |

**Link fuzzer ctrl byte bits (size-3)**: 0x01=firstTransform, 0x02=noD2Bx, 0x04=BPC, 0x08=luminance,
0x10=subProfile, bits5-7=lutType(0-7). **ctrl2 byte (size-4)**: 0x01=saveLink, 0x02=envVars, bits2-3=gridSize.

**ApplyNamedCmm**: Keep seeds as pure ICC files. Do not add a control prefix,
suffix, or reserved-byte selector; the harness applies a bounded matrix of the
tool-reachable controls to each parseable profile.

**Large ICC and conversion inputs**: In the aligned NamedCmm, Connect, config,
and JSON/XML conversion lanes, do not enforce a fixed harness-side size
ceiling. Use repository `max_len=0`; the CFL runners derive the explicit limit
from the largest corpus file. Seed representative large files. JSON
serialization can amplify a multi-megabyte ICC input into tens of megabytes,
so retain RSS and timeout limits as the resource controls.

**For detailed per-fuzzer documentation** (input formats, coverage gaps, dead code, seed strategies,
tool fidelity, dict syntax), see `fuzzer-optimization.prompt.md`.

### UBSAN Fix Patterns for migrated PAWG code
When extracting 4-byte ICC signatures into `char[5]`:
- ALWAYS use `static_cast<char>()` -- values >127 trigger UBSAN implicit-conversion
- Prefer `SignatureToFourCC()` helper which handles cast + trailing space trim
- For `tOffset + tSize` additions, use `(uint64_t)` widening to prevent unsigned overflow

The original analyzer files are retired. Apply these patterns only to their
current upstream `iccPawgReport` or IccProfLib equivalents and verify against
the current source rather than historical file names or fixed counts.

## CodeQL Status (March 2026)
| Metric | Value |
|--------|-------|
| Total alerts | 4 |
| In retired analyzer code | Historical only |
| In iccDEV upstream | 4 (assignment-does-not-return-this) |
| Fixed this session | 19 (constant-comparison, complex-condition, path-injection) |

## See Also
- [fuzzer-optimization.prompt.md](fuzzer-optimization.prompt.md) -- Coverage improvement strategies
- [corpus-management.prompt.md](corpus-management.prompt.md) -- Corpus storage operations
- [fuzz-corpus-analysis.prompt.md](fuzz-corpus-analysis.prompt.md) -- Corpus inventory and audit
- [triage-fuzzer-crash.prompt.md](triage-fuzzer-crash.prompt.md) -- Fuzzer crash triage
