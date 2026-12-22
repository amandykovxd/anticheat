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

Windows builds register 113 independent CTest cases: 50 portable algorithms,
the PE fixture reproducibility check, 52 Windows collector/core behaviors,
3 CLI contracts, the attested-manifest end-to-end test, and the transport,
manifest-signing, log-verifier, watchdog, and engine-integration suites.
macOS builds register 64 cases: 50 portable cases, the PE fixture check,
3 CLI contracts, one live
self-scan, one suspicious-region integration test, one log-rotation
integration test, the end-to-end demo, and the transport, manifest-signing,
log-verifier, watchdog, and engine-integration suites.
Linux builds register 63 cases: 50 portable cases, the PE fixture check, 3 Linux collector
contracts, one suspicious-mapping test, one process-audit test, the end-to-end
demo, and the transport, manifest-signing, log-verifier, watchdog, and
engine-integration suites.

`windows.attested_manifest` runs the built collector with a server challenge
and a signed, an outdated, an unsigned, a rejected, and no manifest, ships each
complete log to the reference receiver, its first record ahead of the others,
and checks the attested identity and the receiver's answer.

The transport CTest entry contains
117 protocol, attestation, manifest-ledger, correlation, persistence,
file-identity, tamper, authentication, rotation, and backpressure
tests. The watchdog entry contains 14 process identity, restart, terminal-state,
and failure-recovery tests. The log-verifier entry contains 7 malformed-record
and chain-digest tests for `tools/verify_log.py`. The engine-integration entry
checks the flags and routes used in `integrations/` and
`docs/indie-quickstart.md` against `src/main.c`, the tools and the receiver,
runs the example game backend against a live receiver, and builds the
Unreal, Godot and Unity packages from a stand-in collector to check that each
puts the collector where its engine code looks for it.

The Windows CI matrix rejects a configuration that does not expose exactly 113
independent CTest entries. A core case that needs something the host does not
have exits with code 77 and CTest reports it as skipped rather than passed:
`core.manifest_publisher_catalog` needs a Windows system DLL without an
embedded signature, which it checks as catalog-signed by Microsoft; it fails
if such DLLs exist but none verifies through a catalog.

The PE compatibility fixtures (MSVC x64 and x86, MinGW-w64, and a hostile
image) are not checked in. The build runs
`tests/fixtures/pe/generate_pe_fixtures.py --out-dir` (CMake target
`ac_pe_fixtures`, which needs Python 3) to write them to
`<build>/tests/fixtures/pe/`, where the portable tests read them; that
directory is also the `fuzz_pe` seed corpus. The RVAs and offsets the tests
use are checked in as `tests/fixtures/pe/pe_fixtures.h`. After editing the
generator, rewrite it with `python3 tests/fixtures/pe/generate_pe_fixtures.py`;
`portable.pe_fixtures_reproducible` runs it with `--check`.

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

## End-to-end demo

```sh
python3 tools/demo.py --collector build/anticheat
```

[`tools/demo.py`](https://github.com/amandykovxd/anticheat/blob/main/tools/demo.py)
generates random endpoint and operator tokens, starts
`tools/reference_receiver.py` on `127.0.0.1` over plaintext HTTP
(`--allow-insecure-http`, for this local demonstration only; deployments use
TLS), starts the harmless suspicious fixture (an anonymous executable mapping
that is never executed), scans it with the collector for three seconds,
delivers the log with `tools/telemetry_shipper.py --once`, checks the chain
with `tools/verify_log.py`, and confirms that the receiver's chain anchor
matches the local log head. All child processes and temporary files are
removed on exit; `--keep` retains the log, spool, and receiver database. On
Linux the finding is `linux_suspicious_executable_mapping`. The demo is also a
CTest case with the label `demo`. Output from a macOS run:

```text
==> starting reference receiver with fresh endpoint and operator tokens
==> starting harmless suspicious fixture (anonymous executable mapping, never executed)
==> scanning fixture pid 9781 for 3 s
==> shipping the log to the receiver
==> verifying the hash chain offline

Summary
  events logged      10 (medium=3, info=7)
  suspicious finding medium executable_region_anomaly pid=9781 address=0x00000001031cc000 anonymous=True (3 scan(s))
  shipped            10 records in 1 batch(es), pending=0
  receiver session   5da966d84b1ac0fd66003514bb11b743 state=active last_event_seq=10 heartbeat_seq=1
  anchor             chain_head 8610d643d79178a0... matches local log
  operator route     endpoint token refused (403); operator token sees 0 correlation decision(s)
  integrity: OK
  completed in 3.4 s
```

## Sanitizers

The portable core and the Linux collector are built and tested in CI with
AddressSanitizer and UndefinedBehaviorSanitizer. Portable-core changes must
pass with both on a supported Clang or GCC environment.

## Fuzzing

`fuzz/` holds libFuzzer targets for the portable parsers that read hostile
input: `fuzz_json_escape` (JSON escaping and UTF-8 repair),
`fuzz_range_index` (module range index and PE integrity mask, checked against
a brute-force model), `fuzz_pe` (PE parsing, section materialization,
relocation and import masking, load configuration, TLS and exception
directories, loader-slot masking, range reconstruction and the hot-patch
matcher), `fuzz_manifest_envelope` (signed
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
./build-fuzz/fuzz/fuzz_pe -max_total_time=60 build-fuzz/tests/fixtures/pe
ctest --test-dir build-fuzz -L fuzz    # replay every seed corpus
```

`AC_BUILD_FUZZERS` is `OFF` by default and adds the `fuzz.*` CTest entries
only when enabled. Apple clang and GCC have no libFuzzer, so with them the
targets link `fuzz/standalone_main.c` instead: it replays the files and
directories it is given and then `-runs=N` random mutations of them under
AddressSanitizer and UndefinedBehaviorSanitizer, without coverage guidance.
Pass a crash file to either build to reproduce it. When a harness finds a
bug, add the minimized input to `fuzz/corpus/<target>/` with the fix. A
`fuzz_pe` input that is a PE image would be a checked-in binary; add it as a
builder in `generate_pe_fixtures.py` instead, whose images are the `fuzz_pe`
seeds.
