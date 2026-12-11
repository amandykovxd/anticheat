# Anticheat Telemetry

[![build-and-test](https://github.com/amandykovxd/anticheat/actions/workflows/windows-build.yml/badge.svg?branch=main&event=push)](https://github.com/amandykovxd/anticheat/actions/workflows/windows-build.yml)
[![CodeQL](https://github.com/amandykovxd/anticheat/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/amandykovxd/anticheat/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/amandykovxd/anticheat/badge)](https://scorecard.dev/viewer/?uri=github.com/amandykovxd/anticheat)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17747/badge)](https://www.bestpractices.dev/projects/17747)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4.svg)](#supported-configurations)
[![Language: C11](https://img.shields.io/badge/language-C11-555555.svg)](CMakeLists.txt)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <img alt="Data flow: AcTelemetry.sys kernel callbacks, read over the versioned IOCTL ABI by the anticheat.exe collector, which writes a hash-chained JSONL log; telemetry_shipper.py delivers it to reference_receiver.py for anchoring, attestation and audit-only correlation; verify_log.py checks the log offline and session_watchdog.py supervises the endpoint processes" src="docs/assets/architecture.svg">
</picture>

![Terminal recording: tools/demo.py runs collector, shipper, receiver and verifier on macOS, then a one-field edit to the log fails verification](docs/assets/demo.gif)

The recording is real output of [`tools/demo.py`](tools/demo.py) on macOS,
followed by an edit to one logged finding that `tools/verify_log.py` rejects;
[`docs/demo.tape`](docs/demo.tape) reproduces it with
[VHS](https://github.com/charmbracelet/vhs).

Anticheat Telemetry is a Windows process-integrity sensor with reduced-scope
macOS and Linux collectors, composed of:

- `AcTelemetry.sys`: optional x64 kernel telemetry driver;
- `anticheat.exe`: user-mode collector and process-memory scanner;
- `tools/telemetry_shipper.py`: bounded asynchronous delivery sidecar;
- `tools/reference_receiver.py`: authenticated remote anchor receiver;
- `tools/correlation_rules.py`: versioned audit-only server correlation;
- `anticheat_watchdog_service.exe`: least-privilege Windows service host;
- `tools/session_watchdog.py`: collector and shipper liveness supervisor;
- `tools/verify_log.py`: JSONL integrity-chain verifier;
- a versioned IOCTL protocol in `include/ac_driver_protocol.h`.

The kernel driver records process, image, thread, and foreign process-handle
notifications for one registered process ID and records subsequent system-mode
image loads while that session is active. The user-mode collector inventories modules, maps
executable memory, classifies regions not backed by loader-visible modules,
correlates system-security posture, known kernel-device indicators, and
external overlay behavior, applies event de-duplication, and writes a
tamper-evident JSONL stream.

The components produce telemetry only. They do not terminate processes,
modify target memory, block image loads, or issue enforcement decisions.

Why this project: it is an MIT-licensed, telemetry-only integrity sensor whose
output is a verifiable hash-chained log for integrator-owned correlation, and
whose evasion limits are documented in
[`docs/adversarial-analysis.md`](docs/adversarial-analysis.md).

## Try it in 5 minutes

No Windows machine is required. On macOS or Linux with a C11 compiler,
CMake 3.24+, and Python 3, build the collector and run the end-to-end demo:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
python3 tools/demo.py --collector build/anticheat
```

[`tools/demo.py`](tools/demo.py) generates random endpoint and operator
tokens, starts `tools/reference_receiver.py` on `127.0.0.1` over plaintext
HTTP (`--allow-insecure-http`, for this local demonstration only; deployments
use TLS), starts the harmless suspicious fixture (an anonymous executable
mapping that is never executed), scans it with the collector for three
seconds, delivers the log with `tools/telemetry_shipper.py --once`, checks the
chain with `tools/verify_log.py`, and confirms that the receiver's chain anchor
matches the local log head. All child processes and temporary files are
removed on exit; `--keep` retains the log, spool, and receiver database.
Output from a macOS run:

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

On Linux the finding is `linux_suspicious_executable_mapping`. The demo is
also registered as a CTest case (label `demo`), so `ctest -L demo` runs it.

## Integrate with your game

**Start here:** [From zero to verified telemetry in your game in ~15
minutes](docs/indie-quickstart.md) walks an Unreal, Unity or Godot project
from the signed release package to a session your backend reports as
`verified`, and ends with a production checklist. Releases from v0.6.0
attach ready-to-drop-in packages with the x64 collector inside:
`anticheat-unreal-plugin.zip`, `anticheat-unity-package.tgz` (and `.zip`) and
`anticheat-godot-addon.zip`.

[`integrations/`](integrations/) explains the integration model in one page
(launcher or in-game sidecar, what runs where, and why every decision is made
on your servers) and has small, MIT-licensed examples, not a production SDK:

- [`integrations/backend`](integrations/backend/): your game server reserves a
  telemetry session with the receiver and hands it to the client (Python,
  stdlib only; tested in CI against the real receiver);
- [Unity](integrations/unity/) (UPM package),
  [Godot 4](integrations/godot/) (addon) and
  [Unreal Engine 5](integrations/unreal/) (runtime plugin): start
  `anticheat.exe` as a sidecar for the running Windows game with that session
  and report its status to the game.

## System architecture

```text
Windows kernel
  PsSetCreateProcessNotifyRoutineEx
  PsSetLoadImageNotifyRoutine
  PsSetCreateThreadNotifyRoutine
  ObRegisterCallbacks (telemetry only)
               |
               v
  AcTelemetry.sys bounded event queue
               |
       versioned buffered IOCTL
               |
               v
anticheat.exe
  kernel event collector
  module inventory
  executable-memory classification
  de-duplication and resource budgets
               |
               v
tamper-evident JSONL
               |
               v
telemetry_shipper.py bounded SQLite spool
               |
       authenticated TLS batches
               v
reference_receiver.py remote anchors
               |
               v
integrator-owned correlation and policy
               ^
               |
session_watchdog.py process identity, restart budget, terminal state
```

The driver and collector use the shared ABI defined in
[`include/ac_driver_protocol.h`](include/ac_driver_protocol.h). The driver
device is exclusive and accessible only to `SYSTEM`. Protocol v4 binds target
registration to a cryptographically random collector session identifier and
uses session-scoped queue counters and sequence numbers. The fixed 584-byte
event record also carries thread and foreign-handle observations.

## Supported configurations

| Component | Architecture | Build requirement |
| --- | --- | --- |
| Kernel driver | x64 | Visual Studio 2022; WDK 26100 is restored from the pinned NuGet package |
| User-mode collector | x64, Win32 | Visual Studio 2022 and CMake 3.24+ |
| macOS user-mode collector | Apple Silicon, Intel | Xcode Command Line Tools and CMake 3.24+ |
| Linux procfs collector | x64, ARM64 | C11 compiler, procfs, and CMake 3.24+ |
| Portable core tests | Linux, macOS, Windows | C11 compiler and CMake |
| Transport, receiver, and watchdog supervisor | Linux, macOS, Windows | Python 3.10+ |
| Native watchdog service host | x64, Win32 | Visual Studio 2022 and CMake 3.24+ |
| Log verifier | Platform-independent | Python 3.10+ |

Use the x64 collector for x64 targets. A Win32 collector cannot enumerate all
modules of an x64 process.

## Build the user-mode collector

The checked-in presets provide reproducible Visual Studio 2022 x64 and Win32
build trees. Run the matching configure, Release build, and test presets from
the repository root:

```powershell
cmake --preset windows-x64
cmake --build --preset windows-x64-release
ctest --preset windows-x64-release
```

For a Win32 collector:

```powershell
cmake --preset windows-win32
cmake --build --preset windows-win32-release
ctest --preset windows-win32-release
```

Preset outputs are isolated by architecture:

```text
out\build\windows-x64\Release\anticheat.exe
out\build\windows-win32\Release\anticheat.exe
```

Direct CMake invocation remains supported for custom build directories and
integrator automation:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The executable is generated at:

```text
build\Release\anticheat.exe
```

The CI matrix builds and tests x64 and Win32 collectors, the x64 WDK driver,
and Release macOS and Linux collectors. The portable core and Linux collector
are additionally tested with AddressSanitizer and UndefinedBehaviorSanitizer.

### Automated test inventory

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
`integrations`. The Windows CI matrix rejects a configuration that does not
expose exactly 90 independent CTest entries.

## Build and run on macOS

The macOS target is a user-mode `libproc` collector. It records process
identity and executable-region metadata without requesting a Mach task port,
reading process memory, or modifying the target.

```bash
cmake --preset macos
cmake --build --preset macos-release
ctest --preset macos-release
cmake --install out/build/macos --prefix out/install/macos
./out/install/macos/bin/anticheat --pid 1234 --once --log anticheat-events.jsonl
```

Target selection by process name is also supported:

```bash
./out/install/macos/bin/anticheat --process game --interval-ms 5000
```

The macOS and Linux collectors bound the log like the Windows collector.
`--max-log-bytes <n>` (alias `--log-max-bytes`) rotates the active file once it
reaches `n` bytes, default `33554432`, `0` disables rotation; at most 1 GiB.
`--log-generations <n>` keeps `events.jsonl.1` through `events.jsonl.<n>`,
default `5`, `0..64`; `0` truncates the active file instead. The sequence and
hash chain continue across generations, and each new segment starts with a
`log_segment_opened` record whose `reason` is `size_limit`. Verify oldest
first:

```bash
python3 tools/verify_log.py events.jsonl.2 events.jsonl.1 events.jsonl
```

A record whose details do not fit is written as a placeholder with
`"details":{"dropped":true,"reason":"details_too_large"}` so the sequence has
no gap. `agent_stopped` reports `log_write_failures` and `log_truncated_lines`.
When the active file cannot be moved aside, for example because a reader holds
it open on Windows without delete sharing, every collector keeps appending to
it instead of truncating it and retries after another `max_bytes`; the Windows
collector also records `log_rotation_failed` and reports
`log_rotation_failures` in `agent_stopped`.

For an LLDB build with debug symbols:

```bash
cmake --preset macos-debug
cmake --build --preset macos-debug
ctest --preset macos-debug
./out/build/macos-debug/anticheat --self --once
```

The checked-in VS Code launch profile uses the official `lldb-dap` extension
and starts a self-scan with valid arguments. Select
`macOS: collector self-scan (LLDB DAP)` in Run and Debug. Do not configure
Apple `lldb` as a `cppdbg` MI executable: current Apple LLDB does not implement
the removed `--interpreter=mi` interface.

### Reproduce suspicious executable-region telemetry

The repository includes a harmless macOS fixture that allocates one anonymous
`R-X` page, keeps it mapped, and never transfers execution to it. Run the
fixture in the first terminal:

```bash
python3 tools/macos_suspicious_fixture.py --mode rx --duration 300
```

Copy the reported `pid`, then scan that process from a second terminal:

```bash
./out/build/macos-debug/anticheat \
  --pid <fixture-pid> \
  --once \
  --quiet \
  --log suspicious-events.jsonl
python3 tools/verify_log.py suspicious-events.jsonl
jq -c 'select(.event == "executable_region_anomaly" or .event == "scan_completed")' \
  suspicious-events.jsonl
```

Expected telemetry includes a medium-severity `executable_region_anomaly`
with `anonymous:true`, followed by a complete scan summary with
`anonymous_executable` and `emitted` greater than zero. The fixture is also
executed by CTest as `macos.suspicious_executable_region`.

![macOS anonymous executable-region detection log](docs/assets/macos-suspicious-detection.svg)

macOS does not use the Windows WDK driver or its IOCTL transport. System
Integrity Protection, process ownership, and platform privacy controls may
limit metadata visibility for unrelated processes. See
[docs/macos-integration.md](docs/macos-integration.md).

## Build and run on Linux

The Linux target combines procfs inventory with an optional Linux Audit input.
It inventories executable mappings, `TracerPid`, foreign file descriptors
referring to `/proc/<target>/mem`, and processes holding `/dev/uinput`.
Audit records tagged `anticheat_process_vm` identify successful and attempted
`process_vm_readv` or `process_vm_writev` calls whose first argument is the
protected PID.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
./build/anticheat --pid 1234 --once --log anticheat-events.jsonl
```

`--max-log-bytes` and `--log-generations` rotate the log as described in the
macOS section above.

Install the audit rules and require the source in production:

```bash
sudo ./tools/install_linux_audit_rules.sh
sudo ./build/anticheat --pid 1234 \
  --audit-log /var/log/audit/audit.log \
  --require-kernel-audit \
  --log /var/log/anticheat/events.jsonl
```

The collector exits with code `6` when `--require-kernel-audit` is set and the
stream cannot be opened. Without the flag it emits
`linux_kernel_audit_unavailable`; the backend must treat that record as a
coverage gap. Audit records remain local-kernel evidence and are not reliable
against a kernel attacker able to alter audit itself.

The collector starts reading at the end of the audit log, so records written
before it started are not reported. A record is parsed only once its newline
has arrived. When the log is renamed and recreated, the old file is read to
its end before the new one is read from its first byte; when it is truncated
in place (copytruncate), reading restarts at offset 0. Files are identified by
`(st_dev, st_ino)`. Both cases emit `linux_kernel_audit_rotated`, because
records can still be missed if the log rotates more than once between two
scans or if a copytruncate copy is taken after the last scan.

## Build the kernel driver

Install Visual Studio 2022 with Desktop C++ support. `driver\packages.config`
pins the WDK and SDK packages at `10.0.26100.6584`; `driver\Directory.Build.props`
imports them, so a restored package set — not a locally installed kit — supplies
the build inputs used by CI. The build fails with an explicit error when the
packages are missing.

From a Developer Command Prompt:

```powershell
nuget restore driver\packages.config -PackagesDirectory driver\packages
msbuild driver\AcTelemetry.vcxproj `
  /p:Configuration=Release `
  /p:Platform=x64
```

Expected output:

```text
driver\x64\Release\AcTelemetry.sys
driver\x64\Release\AcTelemetry.pdb
```

The CI artifact is explicitly named `AcTelemetry-unsigned-x64`; it is a build
input, not a deployable production package. CI validates the staged INF with
the x64 `InfVerif.exe` supplied by the pinned SDK package using `/w /v`. The
artifact contains `AcTelemetry.sys`, `AcTelemetry.inf`, PDB symbols,
`InfVerif.txt`, and `SHA256SUMS`; the checksum file covers every other retained
file. Development systems must use a test-signed package and an isolated test
configuration. Production deployment requires a signed catalog and a driver
package accepted by the applicable Microsoft signing process.

The manual `driver-submission` workflow runs only on a protected self-hosted
runner labelled `driver-signing`. It restores the WDK, builds the release
driver, runs Inf2Cat, signs the binary, catalog, and Partner Center submission
CAB with an EV certificate held in the runner certificate store, and retains
hash evidence. The resulting CAB is not deployable: submit it to Partner
Center, then validate the returned Microsoft-signed package with:

```powershell
.\tools\windows\Test-MicrosoftSignedDriver.ps1 `
  -PackageDirectory C:\release\partner-center-return `
  -EvidencePath C:\release\microsoft-signature-evidence.json
```

`driver-verifier` exposes separate `Enable`, post-reboot `Query`, and `Reset`
phases on a disposable self-hosted driver test VM. `hlk-qualification` runs an
integrator-supplied PDEF through `HlkExecutionEngine.exe` on an HLK Controller
and uploads the `.hlkx` package and digest evidence. These workflows require
protected environments and cannot run on GitHub-hosted workers.

Microsoft references:

- [Download and install the WDK](https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk)
- [Restore the WDK from NuGet](https://learn.microsoft.com/windows-hardware/drivers/install-the-wdk-using-nuget)
- [Build a driver with MSBuild](https://learn.microsoft.com/windows-hardware/drivers/develop/building-a-driver)
- [Driver package components](https://learn.microsoft.com/windows-hardware/drivers/install/components-of-a-driver-package)
- [Test-signing driver packages](https://learn.microsoft.com/windows-hardware/drivers/install/test-signing-driver-packages)
- [Attestation sign Windows drivers](https://learn.microsoft.com/windows-hardware/drivers/dashboard/code-signing-attestation)
- [Driver Verifier](https://learn.microsoft.com/windows-hardware/drivers/devtest/driver-verifier)
- [Windows Hardware Lab Kit](https://learn.microsoft.com/windows-hardware/test/hlk/)
- [HLK Automation Tool](https://learn.microsoft.com/windows-hardware/test/hlk/user/hlk-automation-tool)

## Development installation

The repository includes `driver/AcTelemetry.inf` for package preparation.
During local driver development, an elevated terminal can register a
test-signed binary directly:

```powershell
sc.exe create AcTelemetry `
  type= kernel `
  start= demand `
  binPath= "C:\absolute\path\AcTelemetry.sys"

sc.exe start AcTelemetry
```

Remove the development service:

```powershell
sc.exe stop AcTelemetry
sc.exe delete AcTelemetry
```

Do not load unsigned or test-signed kernel code on production endpoints.
Validate the driver with Driver Verifier and WinDbg on a disposable test
system before deployment.

## Collector operation

User-mode telemetry only:

```powershell
.\build\Release\anticheat.exe `
  --process game.exe `
  --interval-ms 5000 `
  --log anticheat-events.jsonl
```

User-mode telemetry plus optional kernel events:

```powershell
.\build\Release\anticheat.exe `
  --pid 1234 `
  --kernel `
  --interval-ms 5000 `
  --log anticheat-events.jsonl
```

Require an operational kernel driver:

```powershell
.\build\Release\anticheat.exe `
  --pid 1234 `
  --require-kernel `
  --log anticheat-events.jsonl
```

Require runtime Secure Boot, kernel Code Integrity, enforced HVCI, and reject
test-signing or kernel-debug modes:

```powershell
.\build\Release\anticheat.exe `
  --pid 1234 `
  --require-kernel `
  --require-secure-kernel `
  --log anticheat-events.jsonl
```

`--kernel` continues with user-mode collection when the driver is unavailable.
`--require-kernel` exits with a nonzero status if the device cannot be opened,
the protocol version is incompatible, target registration fails, or event
reads fail.

The driver device ACL requires the collector to run as `SYSTEM` when kernel
telemetry is enabled. User-mode-only collection does not require administrative
privileges when the target process ACL permits read access.

## Integration sequence

Generate a deployment manifest containing exact module and driver file names
and SHA-256 values. Production deployments sign it offline as
`ac-manifest-v2`:

```bash
python3 tools/manifest_tool.py keygen \
  --private-key release-2026.key --public-key release-2026.pub
python3 tools/manifest_tool.py sign \
  --private-key release-2026.key \
  --entries entries.txt \
  --application game \
  --build-id <64-hex-build-id> \
  --sequence 42 \
  --not-after <unix-seconds> \
  --output manifest.txt
```

`entries.txt` uses the line-oriented entry syntax; the signed document adds
an identity header and an Ed25519 trailer:

```text
ac-manifest-v2
application game
build-id <64-hex-build-id>
sequence 42
not-before 1791417600
not-after 1794096000
module <64-hex-sha256> game.exe
module <64-hex-sha256> client.dll
driver <64-hex-sha256> AcTelemetry.sys
signature ed25519 <16-hex-key-id> <128-hex-signature>
```

An entry may also pin the exact file size and the file's location, so an
authentic file loaded from another directory or a same-named file of another
size is reported:

```text
module <64-hex-sha256> game.exe size=1048576 path=game.exe
module <64-hex-sha256> client.dll size=4096 path=bin/x64/client.dll
```

The entry grammar is

```text
entry  = kind SP sha256 SP name [SP "size=" size] [SP "path=" path] LF
kind   = "module" / "driver"
sha256 = 64 lowercase hex digits
size   = canonical decimal, 0 to 2^63-1 (no sign, no leading zero)
path   = segment *("/" segment), at most 259 bytes; the last segment equals name
name, segment = 1 to 259 bytes of UTF-8 without bytes 0x00-0x20 or 0x7f,
         "/", "\" or ":"; a segment is not "." or ".."
```

- Both attributes are optional, appear at most once, and in this order. Any
  other token after the name, including an unknown attribute, makes the
  manifest `malformed` (fail closed). Attribute names are lowercase.
- `path=` is relative to the application directory: the directory that
  contains the target's main executable. `/` is the only separator. Absolute,
  drive-relative, UNC, and `..` paths cannot be written. The collector
  compares the full loaded path with `<application directory>\<path>`
  case-insensitively, as Windows does; the manifest bytes are signed as
  written. A driver entry with `path=` therefore requires the driver to be
  loaded from inside the application directory; omit `path=` for system
  drivers.
- One entry per kind and file name (case-insensitive) remains the rule.
- A manifest without attributes is unchanged byte for byte, and a collector
  built before this format accepts only such manifests.
- `tools/manifest_tool.py` and `src/manifest_envelope.c` accept and produce
  identical bytes; `tests/fixtures/manifest_entry_cases.txt` is run through
  both.

`manifest_tool.py sign --root <application-dir>` adds `path=` to every entry
whose file name occurs exactly once under that directory, after checking the
file's SHA-256; add `--with-size` for `size=`. Entries not found are listed as
`unresolved` in the command output and signed unconstrained; an ambiguous
name, a stale digest, or a value that contradicts one already in the entries
file is an `entry_resolution` error. The entries file may carry the same
attributes directly.

The collector verifies the signature before interpreting the body, then
enforces the validity window and the `--manifest-min-sequence` rollback floor.
Rotate keys by supplying the outgoing and incoming public keys with repeated
`--manifest-public-key` options until every published manifest is signed by
the new key. Keep signing keys on an offline release host; distribute only
public keys and the current minimum sequence through the authenticated
launcher/control-plane channel. `--manifest-sha256` may additionally pin the
exact signed file.

The unsigned `ac-manifest-v1` format remains accepted only with
`--manifest-sha256` and without public keys. Do not read the expected hash
from a file stored beside the manifest; that would allow an endpoint attacker
to replace both values.

1. Build, qualify, submit, and verify the Microsoft-signed driver package.
2. Install and start the `AcTelemetry` driver service during product setup.
3. Start the protected application and retain its PID and process handle.
4. Request a receiver challenge and start the collector with `--pid`,
   `--require-kernel`, `--require-secure-kernel`, `--require-manifest`,
   `--manifest`, `--manifest-public-key`, `--manifest-min-sequence`,
   `--attestation-challenge`,
   `--attestation-nonce`, `--attestation-session`, and
   `--require-attestation`.
5. Start `tools/telemetry_shipper.py` against the JSONL path and an
   authenticated HTTPS receiver.
6. Confirm server session registration, batch acknowledgements, and heartbeat
   cadence.
7. Validate retained local segments with `tools/verify_log.py`.
8. Enforce schema compatibility using `details.schema` from
   `log_segment_opened` and `agent_started`.
9. Correlate signals on the server. Do not treat a single client event as an
   enforcement decision.
10. Monitor expected heartbeat, `scan_completed` cadence, and kernel
    queue-overflow events.
11. Stop the shipper and collector before unloading or upgrading the driver.

The complete transport deployment, TLS, spool, protocol, and failure-handling
contract is defined in
[docs/transport-integration.md](docs/transport-integration.md).

For launchers that must capture the earliest possible post-launch image loads,
create the application suspended, obtain its PID, start the collector with
`--require-kernel`, wait for `kernel_driver_connected`, then resume the
application. Image mappings performed before target registration are not
replayed by the driver; the user-mode module inventory covers the current
state at the next scan.

## CLI contract

| Option | Description |
| --- | --- |
| `--process <name>` | Resolve a target by executable name. |
| `--pid <id>` | Select an explicit target PID. Preferred for integration. |
| `--wait-timeout-ms <n>` | Stop waiting for a named process after `n` milliseconds. |
| `--interval-ms <n>` | Compatibility option that sets randomized bounds to approximately ±20 percent of `n`. |
| `--interval-min-ms <n>` | Minimum randomized scan delay, `1000..3600000`. |
| `--interval-max-ms <n>` | Maximum randomized scan delay, `1000..3600000`. |
| `--once` | Run one user-mode scan and exit. |
| `--allow-root <dir>` | Add an expected module root. Repeatable. |
| `--kernel` | Consume driver events when the driver is available. |
| `--require-kernel` | Require driver connectivity and protocol compatibility. |
| `--require-secure-kernel` | Fail unless runtime Secure Boot, Code Integrity, and HVCI enforcement are active and test/debug modes are disabled. |
| `--scan-budget-ms <n>` | Emit an event when a scan exceeds the configured duration. |
| `--repeat-interval-ms <n>` | Re-emit a de-duplicated finding after `n` milliseconds. |
| `--no-module-hashes` | Disable SHA-256 calculation for modules outside allowed roots. |
| `--no-region-probe` | Disable content probing of suspicious executable regions. |
| `--watch-pointer <module+rva>` | Validate a game-specific function-pointer slot against loader-visible module ranges. Repeatable. |
| `--watch-vtable <module+rva:entries>` | Resolve an object pointer stored at the module RVA and validate its VMT storage and entries. Repeatable. |
| `--manifest <path>` | Load the module and driver authorization manifest. |
| `--manifest-sha256 <hex>` | Pin the manifest to a SHA-256 value supplied by the control plane. Required for `ac-manifest-v1`; optional with public keys. |
| `--manifest-public-key <hex>` | Trust an Ed25519 public key for `ac-manifest-v2`. Repeatable up to 8 keys for rotation. |
| `--manifest-min-sequence <n>` | Reject a signed manifest whose sequence is below `n`. Requires a public key. |
| `--require-manifest` | Exit when the trusted manifest is absent or invalid. |
| `--attestation-challenge <hex>` | Set the 16-byte server challenge identifier. |
| `--attestation-nonce <hex>` | Set the 32-byte server nonce. |
| `--attestation-session <hex>` | Bind the response to the challenge-reserved 16-byte server session. |
| `--require-attestation` | Fail if the nonce-bound collector self-measurement is absent or inconsistent. |
| `--print-attestation-digest` | Print release file and normalized mapped-image digests, then exit. |
| `--log <path>` | Set the JSONL output path. |
| `--max-log-bytes <n>` | Rotate the active log after `n` bytes. `0` disables rotation. The macOS and Linux collectors also accept `--log-max-bytes`. |
| `--log-generations <n>` | Set the number of retained rotated segments. |
| `--quiet` | Disable JSONL mirroring to standard output. |
| `--version` | Print collector, event-schema, and driver-protocol versions, then exit. |
| `--help` | Print the command-line contract, then exit. |

`--version` is a standalone metadata command. It does not select a target,
open the driver device, or create a log. Operational options cannot be combined
with it; a conflicting invocation exits with code `2`.

The output is a stable, line-oriented contract:

```text
collector_version=0.6.0
event_schema_version=5
driver_protocol_version=4
```

Integrators must parse the keys rather than depend on a fixed numeric value.
The collector version follows the project release, while schema and protocol
versions change only with their corresponding compatibility contracts.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Completed successfully. |
| `2` | Invalid command-line arguments. |
| `3` | Log initialization failed. |
| `4` | Target process was not found or identity validation failed. |
| `5` | Required process or driver access was denied. |
| `6` | Internal or required-kernel runtime failure. |

## Kernel protocol

The driver exposes `\\.\AcTelemetry` and supports:

| IOCTL | Direction | Purpose |
| --- | --- | --- |
| `IOCTL_AC_GET_VERSION` | Driver to client | Return protocol and structure versions. |
| `IOCTL_AC_SET_TARGET` | Client to driver | Register or clear one target PID for the current random session ID. |
| `IOCTL_AC_READ_EVENTS` | Driver to client | Return up to 32 queued fixed-size events. |
| `IOCTL_AC_GET_STATS` | Driver to client | Return queue depth, dropped-event count, and callback state. |

All IOCTLs use `METHOD_BUFFERED`. Structures use fixed-width fields and an
explicit 8-byte packing contract. The user-mode client validates protocol
version, structure size, and returned byte count before consuming data.

See [docs/driver-integration.md](docs/driver-integration.md) for the complete
ABI and lifecycle contract.

## Event output

The collector writes UTF-8 JSON Lines. Each line contains:

- monotonically increasing collector sequence number;
- UTC timestamp;
- severity and stable event identifier;
- target PID;
- event-specific `details`;
- SHA-256 integrity-chain value.

Kernel-originated records contain the driver's independent sequence number and
100-nanosecond system timestamp. Relevant event identifiers are:

- `kernel_driver_connected`;
- `kernel_target_changed`;
- `kernel_process_created`;
- `kernel_process_exited`;
- `kernel_image_loaded`;
- `kernel_system_image_loaded`;
- `kernel_process_handle_requested`;
- `kernel_thread_created`;
- `kernel_thread_exited`;
- `kernel_thread_start_unlinked`;
- `kernel_thread_start_unavailable`;
- `kernel_thread_start_tid_reused`;
- `kernel_thread_scan_correlation`;
- `kernel_event_queue_saturated`;
- `kernel_event_queue_overflow`;
- `kernel_event_sequence_gap`;
- `kernel_callback_health_degraded`;
- `kernel_user_module_mismatch`;
- `kernel_user_scan_correlation`;
- `kernel_event_read_failed`;
- `kernel_attack_surface_posture`;
- `loaded_kernel_driver_observed`;
- `kernel_driver_manifest_violation`;
- `module_manifest_violation`;
- `target_wndproc_outside_loader_modules`;
- `dispatch_pointer_outside_loader_modules`;
- `vtable_storage_outside_loader_modules`;
- `vtable_entry_outside_loader_modules`;
- `known_threat_indicator_observed`;
- `external_overlay_candidate`;
- `threat_sensor_scan_completed`.

The complete schema is defined in
[docs/event-schema.md](docs/event-schema.md).

Verify log segments from oldest to newest:

```powershell
python tools\verify_log.py `
  anticheat-events.jsonl.2 `
  anticheat-events.jsonl.1 `
  anticheat-events.jsonl
```

## Operational constraints

- The driver queue contains 512 events and overwrites the oldest event when
  full. Every overwrite increments the session-scoped `events_dropped` counter.
  Any increase is a high-severity loss-of-evidence event.
- A read returns at most 32 events. The collector drains at most 32 batches per
  pass before and after each scan and every 250 milliseconds while waiting.
- Only one device handle is allowed at a time.
- A new authenticated session starts with an empty queue and sequence 1. Target
  changes inside that session preserve queued evidence. A different session ID
  cannot replace or clear an active registration.
- Target registration is PID-based. The collector separately validates target
  image path and process creation time.
- The driver reports image loads for the active PID, system-mode images loaded
  after session registration, direct child-process creation, and target exit.
  It clears the active PID after recording exit.
- The handle callback records dangerous process access requested by foreign
  processes. It does not alter `DesiredAccess`, close handles, or block the
  operation.
- Thread callbacks record lifecycle IDs. The collector queries the Win32 start
  address and correlates it with the next loader-visible module snapshot.
- Kernel callbacks report image mappings; they do not inspect or modify image
  contents.
- The driver does not enumerate image mappings that occurred before target
  registration.
- The user-mode scanner provides a non-authoritative current module and
  executable-memory view. Every completion record identifies Win32 API as an
  untrusted source. Kernel image-load observations are correlated with the next
  user-mode module snapshot and mismatches are emitted separately.
- Driver unload unregisters callbacks before deleting the device object.
- The current driver is a development WDM implementation. Production release
  requires Driver Verifier, HLK/signing validation, upgrade testing, crash-dump
  analysis, and explicit OS-version support policy.

## Repository structure

```text
include/
  ac_driver_protocol.h    shared kernel/user ABI
driver/
  AcTelemetry.vcxproj     WDK x64 driver project
  AcTelemetry.inf         driver package metadata
  packages.config         pinned WDK and SDK package versions
  Directory.Build.props   imports the restored WDK and SDK packages
  src/driver.c            callbacks, device, IOCTLs, bounded queue
src/
  main.c                  Windows collector entry point and CLI
  macos_main.c            macOS libproc collector entry point
  linux_main.c            Linux procfs, ptrace, mapping, and uinput sensor
  watchdog_service.c      anticheat_watchdog_service.exe SCM host
  kernel_client.c         user-mode driver client
  process.c               target discovery and identity validation
  scanner.c               module and memory telemetry
  threat_sensor.c         posture, kernel-device, process, and overlay signals
  manifest.c              pinned or signed module and driver authorization manifest
  manifest.h              manifest parser and match contract
  manifest_envelope.c     portable ac-manifest-v2 signature, validity, and rollback checks
  ed25519.c               SHA-512 and Ed25519 signature verification
  attestation.c           nonce-bound collector self-measurement
  schedule.c              randomized scan-interval scheduling
  integrity.c             PE section, import and export validation
  log.c                   JSONL output, rotation, integrity chain
  dedup.c                 bounded finding de-duplication
  pe.c                    bounds-checked PE parser and loader normalisation
  ranges.c                executable range index
  sha256.c                SHA-256 implementation
  text.c                  JSON escaping and fingerprints
tests/
  test_core.c                     Windows integration and ABI tests
  test_portable.c                 portable unit tests
  test_transport.py               remote anchoring and spool tests
  test_manifest_tool.py           manifest signing format and CLI tests
  fixtures/manifest_entry_cases.txt  entry grammar cases shared by C and Python
  test_watchdog.py                watchdog identity, restart, and terminal-state tests
  test_verify_log.py              log-chain verifier robustness tests
  test_linux_suspicious_fixture.py Linux suspicious-mapping integration test
  test_linux_audit_fixture.py     Linux process_vm_readv/writev audit test
  test_macos_suspicious_fixture.py macOS anonymous executable-region test
tools/
  telemetry_shipper.py            bounded asynchronous delivery sidecar
  session_watchdog.py             process identity and liveness supervisor
  reference_receiver.py           authenticated anchor receiver
  correlation_rules.py            versioned audit-only server correlation
  transport_common.py             shared protocol and chain validation
  request_attestation_challenge.py one-time attestation challenge request
  manifest_tool.py                offline manifest key, sign, and verify tool
  verify_log.py                   log-chain verifier
  install_linux_audit_rules.sh    Linux Audit rule installer
  macos_suspicious_fixture.py     macOS anonymous R-X region fixture
  linux_suspicious_fixture.py     Linux suspicious-mapping fixture
  windows/
    Install-WatchdogService.ps1     register the watchdog SCM service
    Update-WatchdogService.ps1      update an installed watchdog service
    Uninstall-WatchdogService.ps1   remove the watchdog service
    Invoke-DriverVerifier.ps1       Driver Verifier enable/query/reset phases
    Invoke-HlkQualification.ps1     HLK PDEF execution and evidence upload
    New-DriverSubmission.ps1        sign and package the Partner Center CAB
    Test-MicrosoftSignedDriver.ps1  validate a Microsoft-signed return package
```

## Additional documentation

- [Driver integration](docs/driver-integration.md)
- [Transport integration](docs/transport-integration.md)
- [Watchdog service integration](docs/watchdog-integration.md)
- [Correlation service integration](docs/correlation-integration.md)
- [Event schema](docs/event-schema.md)
- [Adversarial analysis](docs/adversarial-analysis.md)
- [DragonBurn defensive analysis](docs/dragonburn-threat-analysis.md)
- [Public CS2 cheat defensive analysis](docs/public-cs2-cheat-analysis.md)
- [Security model](SECURITY.md)
- [Technical roadmap](ROADMAP.md)
- [Engineering project contract](docs/project-board.md)
- [Technical support](SUPPORT.md)
- [Wiki source](docs/wiki/Home.md)

Project coordination:

- [Engineering project](https://github.com/users/amandykovxd/projects/1)
- [Issues](https://github.com/amandykovxd/anticheat/issues)
- [Discussions](https://github.com/amandykovxd/anticheat/discussions)
- [Security](https://github.com/amandykovxd/anticheat/security)

## Contributing

External contributors can fork the repository, push a focused feature branch,
and open a pull request. Repository collaborators can push feature branches
directly to this repository. All changes enter `main` through owner-reviewed
pull requests with required x64, Win32, and sanitizer checks.

Start with:

- [Contribution requirements](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [`good first issue` tasks](https://github.com/amandykovxd/anticheat/labels/good%20first%20issue)
- [`help wanted` tasks](https://github.com/amandykovxd/anticheat/labels/help%20wanted)
- [Integration and design discussions](https://github.com/amandykovxd/anticheat/discussions)

Thanks to everyone who has contributed:

[![Contributors](https://contrib.rocks/image?repo=amandykovxd/anticheat)](https://github.com/amandykovxd/anticheat/graphs/contributors)

## License

MIT. See [LICENSE](LICENSE).
