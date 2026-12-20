# AFL/CFL Fleet Operations

This is the public command reference for manual WSL fleet work. It preserves
corpora and findings. Target sharding is optional.

## Refresh and rebuild

Stop engines that use the binaries, fast-forward the research checkout, and
let each builder refresh its isolated iccDEV source. Do not delete `iccDEV`,
`bin`, corpora, runs, or artifacts by hand.

```bash
cd ~/research
./afl/stop.sh all --force
./cfl/stop.sh all --force
git pull --ff-only origin main

./afl/build.sh --with-patches \
  --branch ci-qa-pr-specsep-improvements \
  --refresh-iccdev --clean --require-specsep-split
./afl/start.sh specseptotiff-split --seed-only

./cfl/build.sh --branch ci-qa-pr-specsep-improvements --refresh-iccdev
```

Rebuild the pinned AFL++ runtime only when its revision changes or the builder
reports a version mismatch:

```bash
cd ~/research
./afl/build-afl-runtime.sh
```

Where `sudo` is interactive, use a user prefix and persist it once:

```bash
PREFIX="$HOME/.local" ./afl/build-afl-runtime.sh
grep -qxF 'export PATH="$HOME/.local/bin:$PATH"' ~/.profile || \
  printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> ~/.profile
export PATH="$HOME/.local/bin:$PATH"
```

Refresh relevant packages without an unrelated full-system upgrade:

```bash
sudo apt-get update
sudo apt-get install --only-upgrade \
  git cmake ninja-build shellcheck valgrind \
  clang-22 llvm-22-dev llvm-22-tools lld-22 libclang-rt-22-dev
```

## Start and compare

Resume an existing queue without `--fresh`:

```bash
cd ~/research/afl && ./start.sh TARGET --mode explore --mopt --mutator icc
cd ~/research/cfl && ./start.sh FUZZER
tail -f ~/research/cfl/runs/FUZZER/current.log
```

Use `--fresh` only when intentionally archiving AFL state and `--reseed` only
for a deliberate seed refresh. Do not start every documented target at once;
manual assignment remains valid. Compare revision, loaded counter count, seed
size, `INITED`, coverage, executions, and sanitizer output.

LibFuzzer executes every seed before mutation. If a bounded run does not reach
`INITED`, merge the corpus before adding workers, new VMs, or target shards.
Publish findings separately from corpus inputs.

## WSL capacity

WSL memory and CPU limits are shared by all distributions on a Windows host.
More distributions do not add capacity. Keep worker count and per-worker RSS
within the Linux-visible RAM budget.
Size `%UserProfile%\.wslconfig` accordingly, preserve existing networking
settings, then apply it once with `wsl.exe --shutdown`.

```bash
awk '/MemTotal|SwapTotal/ {print}' /proc/meminfo
```

Run one build or bounded fuzzer at a time per physical host when comparing
machines.

## Focused QA

Config fuzzing is QA-only and is not part of the continuous CFL schedule:

```bash
cd ~/research/cfl
./start.sh cfg --time 60 --workers 1 --foreground
```

Sample PAWG and row readiness sequentially without starting persistent runs:

```bash
cd ~/research/cfl
./start.sh pawg --time 45 --workers 1 --foreground
./start.sh profiles-row --time 45 --workers 1 --foreground
```

Keep Valgrind and FuzzTest separate from sanitizer fuzzing binaries:

```bash
cd ~/research
./valgrind/build.sh --clean
./valgrind/run.sh --tool memcheck fromcube
./fuzztest/rebuild.sh --mode unit --refresh-fuzztest --refresh-iccdev
./fuzztest/test.sh --mode unit
```

Valgrind requires its non-sanitized Debug build. Never wrap AFL/CFL sanitizer
binaries with Valgrind.
