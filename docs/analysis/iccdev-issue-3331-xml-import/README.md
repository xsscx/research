# Issue #3331: XML import and specification review

Research handoff for maintainer and ICC Technical Secretary review.
Sources: [issue #3331](https://github.com/InternationalColorConsortium/iccDEV/issues/3331)
and [issue #1810](https://github.com/InternationalColorConsortium/iccDEV/issues/1810).

## Observed results

The real ColorBleed XML tools were rebuilt against the current
`ci-qa-pr-issue-3331` dependency, commit `81ee7f1586351372d0e71734b53aee877ea4939e`.
Their reported IccProfLib/IccLibXML version is `2.4.2.6+81ee7f1`.
Each source was imported into its own fresh ICC file.

| Source XML | Original input | Corrected input |
|---|---|---|
| CRPC6-V5-Part1 | Exit 0; unregistered CMM warning | Exit 0; validation OK |
| CRPC6-V5-Part2 | Exit 0; CMM warning; wrapper detects nonzero reserved words | Exit 0; validation OK |
| Lab_float-D65_2deg-Part1 | Exit 0; CMM and luminance warnings | Exit 0; luminance warning |
| XYZ_float-D65_2deg-Part1 | Exit 0; CMM and luminance warnings | Exit 0; luminance warning |
| sRGB_D65_MAT | Exit 1; segmented-curve bounds rejected; no ICC created | Exit 0; luminance warnings |

Corrected imports used `COLORBLEED_STRICT_SANITIZERS=1`; their captured output
contains no sanitizer reports. Lab/XYZ retain informational messages about
identity transforms. Native iccDEV and ColorBleed XML exports of the imported
original Lab/XYZ profiles were byte-identical.

[Original-input output](original-import.log), [corrected-input output](corrected-import.log),
[original XML hashes](sources.sha256), and the complete
[source correction patch](source-corrections.patch) accompany this report.
Corrected XML and generated ICCs are local at
`/home/xss/research/iccDEV/Testing/issue-3331/corrected/`.
The patch applies to copies of the original XML basenames; originals were retained.
Generated ICCs are not committed. Sources use `CreationDateTime=Now/now`, so
repeated imports can produce different timestamps and profile IDs.

## Specification assessment

Reviewed the public [ICC.2:2019](https://archive.color.org/specification/ICC.2-2019.pdf)
and [ICC.2:2023](https://archive.color.org/specification/ICC.2-2023.pdf) editions
against the [local specification collection](../../iccDEV/specifications/README.md).
References below use printed page numbers. The local 2023 PDF includes a ballot
cover; physical PDF page numbers differ. These requirements agree across editions.

| Finding and source correction | ICC.2:2019 | ICC.2:2023 |
|---|---|---|
| A populated preferred-CMM field must match the registry. Replace CMM-field `RICC` with registered `RIMX`. | 7.2.5, p.18 | 7.2.5, p.19 |
| Spectral observer/illuminant reserved words must be zero. Replace Part 2's two `52685` values. | 10.2.21, Table 69, pp.92-93 | 10.2.22, Table 69, pp.97-98 |
| Segmented curves have infinite outer bounds and N-1 shared breakpoints. Correct the sRGB outer bounds and inconsistent adjoining limits. | 11.2.2.3, Table 109, pp.115-116 | 11.2.2.4, Table 109, pp.126-127 |
| Spectral illuminant/surround XYZ are unnormalized, with Y in cd/m2. Retain existing values pending author confirmation. | 10.2.21, Table 69, pp.92-93 | 10.2.22, Table 69, pp.97-98 |

The [CMM registry](https://registry.color.org/cmm-signatures/) identifies
`RIMX` as RefIccMAX. Historical `ProfileCreator=RICC` was retained: creator
is a separate field whose recommendation concerns the manufacturer registry
(7.2.19, 2019 p.23 / 2023 p.25). Its intended identity needs review.

Removing the extra period in `IlluminantSPD start` corrects the legacy XML
spelling addressed by the QA branch. This is an XML reader/writer compatibility
issue, distinct from the binary wavelength encoding requirements.

## Decisions for specification review

- The corrected sRGB forward breakpoint retains `0.0405`, following the
  [upstream historical example](https://github.com/InternationalColorConsortium/iccDEV/blob/81ee7f1586351372d0e71734b53aee877ea4939e/Testing/Display/sRGB_D65_MAT.xml).
  ICC's [sRGB reference](https://registry.color.org/rgb-registry/files/sRGB.pdf)
  gives `0.04045`. Confirm whether preserving historical behavior or matching
  the standard encoding is intended. Successful import establishes neither
  exact IEC sRGB conformance nor equality to an independently checked original binary.
- `Y=1` can mean 1 cd/m2; its presence alone does not prove accidental
  normalization. Confirm the intended illuminant and surround luminances.
  The A.1.10 fallback for unavailable luminance does not justify overwriting
  existing values.
- Library validation OK and process exit 0 are implementation observations,
  not a complete specification or ICS conformance determination.

## Tooling corrections included

The wrapper reports build identity, limited preflight coverage, saved path/size,
successful parser notices, and separate library/wrapper validation results.
Its added spectral reserved-word check preserves source values and reports the
upstream validation gap. Warning-bearing saves are identified as such.
A process exit is no longer labeled clean profile validation.

Diagnostic XML escapes arbitrary signature bytes and comment hyphens. Recognized
XML passed to the binary exporter receives import guidance independent of filename
extension. Diagnostic envelopes retain exact-byte restoration; they are not
semantic profile XML. No upstream library source changes are part of this handoff.
