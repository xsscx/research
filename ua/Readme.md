# UA image and ICC harness

From the repository root:

```bash
python3 ua/generate-manifest.py
python3 -m http.server 8080 --bind 127.0.0.1
```

Open <http://127.0.0.1:8080/ua/ua-image-icc-fuzzer.html>.
Choose Type and Path, select a mode, then press its Start button. Start resets the run's
results; Stop cancels pending work. Begin with a small selection and low memory
settings. Workers = 0 disables the ICC structural scan; delay = 0 is supported.

| Mode | Operation |
|---|---|
| Image/ICC | Image decode and Canvas readback; bounded JavaScript ICC scan and optional ImageBitmap probe. XML/CUBE inputs are skipped. |
| CSS Profile | Checks browser support first. Unavailable features produce an explicit unsupported result with no per-profile cases run. Rule acceptance does not confirm profile application. |
| Memory Stress | Runs ICC work alongside retained buffers at the configured MiB per memory worker. This is not measured process RSS. |
| CSS Filter | Applies random CSS filters/transforms; Canvas readback occurs before CSS compositing. |

The status bar explains empty selections, unsupported features, and run outcomes.
Use Summary for results and JSON/CSV for observations. JSON preserves ordered
inputs, run settings, state, and submitted/unstarted work counts. Exports are
ASCII: JSON uses Unicode escapes; CSV uses `\uXXXX` and doubles backslashes.
Reloading reports the last operation if the previous run did not finish normally.

Malformed inputs and caught exceptions are observations, not confirmed browser
vulnerabilities. The JavaScript scan does not establish native ICC coverage or
specification conformance. Unsupported browser features are reported; native
ImageBitmap work cannot be cancelled, so late returned bitmaps are closed.

Regenerate the manifest after corpus changes. `--full` includes the configured
CFL/AFL corpora; `--stats` prints inventory without writing it. `--root` and
`--output` override the default repository and manifest paths.
