---
layout: default
title: Testing
---

# Testing

The test requirements for pull requests are in
[CONTRIBUTING.md](https://github.com/amandykovxd/anticheat/blob/main/CONTRIBUTING.md#test-policy).
This page lists what the suite contains and how to run parts of it. Build
instructions are in [Building](building.md).

## Test inventory

Windows builds register 91 independent CTest cases: 38 portable algorithms,
44 Windows collector/core behaviors, 3 CLI contracts, and the transport,
manifest-signing, log-verifier, watchdog, and engine-integration suites.
macOS builds register 51 cases: 38 portable cases, 3 CLI contracts, one live
self-scan, one suspicious-region integration test, one log-rotation
integration test, the end-to-end demo, and the transport, manifest-signing,
log-verifier, watchdog, and engine-integration suites.
Linux builds register 50 cases: 38 portable cases, 3 Linux collector
contracts, one suspicious-mapping test, one process-audit test, the end-to-end
demo, and the transport, manifest-signing, log-verifier, watchdog, and
engine-integration suites.

The transport CTest entry contains
82 protocol, attestation, manifest-ledger, correlation, persistence,
file-identity, tamper, authentication, rotation, and backpressure
tests. The watchdog entry contains 14 process identity, restart, terminal-state,
and failure-recovery tests. The log-verifier entry contains 7 malformed-record
and chain-digest tests for `tools/verify_log.py`. The engine-integration entry
checks the flags and routes used in `integrations/` and
`docs/indie-quickstart.md` against `src/main.c`, the tools and the receiver,
runs the example game backend against a live receiver, and builds the
Unreal, Godot and Unity packages from a stand-in collector to check that each
puts the collector where its engine code looks for it.

The Windows CI matrix rejects a configuration that does not expose exactly 91
independent CTest entries.

## Running a subset

List the registered cases without executing them:

```powershell
ctest --preset windows-x64-release -N
```

Run one subsystem by label or one exact case by name:

```powershell
ctest --preset windows-x64-release -L portable
ctest --preset windows-x64-release -R "^core\.least_privilege_process_access$"
```

The available labels include `portable`, `core`, `cli`, `windows`, `macos`,
`linux`, `transport`, `manifest`, `operations`, `integration`, and
`integrations`. The end-to-end demo has the label `demo`, so `ctest -L demo`
runs it.

## Sanitizers

The portable core and the Linux collector are built and tested in CI with
AddressSanitizer and UndefinedBehaviorSanitizer. Portable-core changes must
pass with both on a supported Clang or GCC environment.

## Fuzzing

`fuzz/` holds libFuzzer targets for the portable parsers that read hostile
input: `fuzz_json_escape` (JSON escaping and UTF-8 repair),
`fuzz_range_index` (module range index and PE integrity mask, checked against
a brute-force model), `fuzz_pe` (PE parsing, section materialization,
relocation and import masking), `fuzz_manifest_envelope` (signed
`ac-manifest-v2` parsing; the harness signs each input with a test key so
the body parser is reached, and also parses it as a lone entry line to check
the `size=`/`path=` grammar and its canonical re-rendering) and
`fuzz_ed25519` (signature verification). Each asserts invariants beyond
memory safety and aborts when one fails.

ClusterFuzzLite runs them on every pull request that touches `src/`, `fuzz/`
or `.clusterfuzzlite/` for five minutes (`cflite-pr`, AddressSanitizer), and
weekly for an hour per sanitizer (`cflite-batch`, AddressSanitizer and
UndefinedBehaviorSanitizer). A crash input is attached to the failed run.

Build them locally with LLVM Clang (Linux, or Homebrew `llvm` on macOS):

```sh
cmake -S . -B build-fuzz -DAC_BUILD_FUZZERS=ON -DCMAKE_C_COMPILER=clang
cmake --build build-fuzz --target fuzzers
./build-fuzz/fuzz/fuzz_pe -max_total_time=60 fuzz/corpus/fuzz_pe
ctest --test-dir build-fuzz -L fuzz    # replay every seed corpus
```

`AC_BUILD_FUZZERS` is `OFF` by default and adds the `fuzz.*` CTest entries
only when enabled. Apple clang and GCC have no libFuzzer, so with them the
targets link `fuzz/standalone_main.c` instead: it replays the files and
directories it is given and then `-runs=N` random mutations of them under
AddressSanitizer and UndefinedBehaviorSanitizer, without coverage guidance.
Pass a crash file to either build to reproduce it. When a harness finds a
bug, add the minimized input to `fuzz/corpus/<target>/` with the fix.
