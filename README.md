# Anticheat Telemetry

[![build-and-test](https://github.com/amandykovxd/anticheat/actions/workflows/windows-build.yml/badge.svg?branch=main&event=push)](https://github.com/amandykovxd/anticheat/actions/workflows/windows-build.yml)
[![CodeQL](https://github.com/amandykovxd/anticheat/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/amandykovxd/anticheat/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/amandykovxd/anticheat/badge)](https://scorecard.dev/viewer/?uri=github.com/amandykovxd/anticheat)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17747/badge)](https://www.bestpractices.dev/projects/17747)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4.svg)](#supported-platforms)
[![Language: C11](https://img.shields.io/badge/language-C11-555555.svg)](CMakeLists.txt)

Anticheat Telemetry is an MIT-licensed process-integrity sensor for Windows,
with reduced-scope macOS and Linux collectors. It watches one game process and
writes a hash-chained JSONL log that can be verified offline and shipped to a
server you run. It produces telemetry only: it does not terminate processes,
modify memory, or make enforcement decisions; its evasion limits are documented
in [`docs/adversarial-analysis.md`](docs/adversarial-analysis.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <img alt="Data flow: AcTelemetry.sys kernel callbacks, read over the versioned IOCTL ABI by the anticheat.exe collector, which writes a hash-chained JSONL log; telemetry_shipper.py delivers it to reference_receiver.py for anchoring, attestation and audit-only correlation; verify_log.py checks the log offline and session_watchdog.py supervises the endpoint processes" src="docs/assets/architecture.svg">
</picture>

![Terminal recording: tools/demo.py runs collector, shipper, receiver and verifier on macOS, then a one-field edit to the log fails verification](docs/assets/demo.gif)

Real output of [`tools/demo.py`](tools/demo.py) on macOS, then a one-field edit
that `tools/verify_log.py` rejects ([`docs/demo.tape`](docs/demo.tape) re-records it).

## Try it in 5 minutes

No Windows needed: on macOS or Linux with a C11 compiler, CMake 3.24+ and
Python 3, run receiver, harmless fixture, collector, shipper and verifier locally:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
python3 tools/demo.py --collector build/anticheat
```

## Integrate with your game

**Start here:** [verified telemetry in your game in ~15 minutes](docs/indie-quickstart.md)
takes an Unreal, Unity or Godot project from the release packages to a session
your backend reports as `verified`; [`integrations/`](integrations/) has the
engine examples and an example game backend.

## Features

- Collector: module inventory, executable-memory classification, posture checks.
- Optional Windows x64 kernel driver: process, image, thread, handle events.
- Hash-chained JSONL log with rotation, offline verifier, signed manifests.
- TLS shipper, anchoring receiver with attestation and correlation, watchdog.

## Build

Windows (Visual Studio 2022, x64; use `windows-win32` for Win32):

```powershell
cmake --preset windows-x64
cmake --build --preset windows-x64-release
ctest --preset windows-x64-release
```

macOS:

```bash
cmake --preset macos
cmake --build --preset macos-release
```

Linux:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build
```

The kernel driver build is in [docs/building.md](docs/building.md#kernel-driver).

## Run the collector

User-mode telemetry only:

```powershell
.\build\Release\anticheat.exe --process game.exe --interval-ms 5000 --log anticheat-events.jsonl
```

User-mode telemetry plus optional kernel events:

```powershell
.\build\Release\anticheat.exe --pid 1234 --kernel --interval-ms 5000 --log anticheat-events.jsonl
```

Require an operational kernel driver (run as `SYSTEM`):

```powershell
.\build\Release\anticheat.exe --pid 1234 --require-kernel --log anticheat-events.jsonl
```

Also require Secure Boot, Code Integrity and HVCI, without test-signing or debug:

```powershell
.\build\Release\anticheat.exe --pid 1234 --require-kernel --require-secure-kernel --log anticheat-events.jsonl
```

All options and exit codes: [docs/cli.md](docs/cli.md).

## Verify a log or a release

Check a log's hash chain offline, oldest segment first:

```bash
python3 tools/verify_log.py anticheat-events.jsonl.1 anticheat-events.jsonl
```

## Ship the log to a receiver

Start the reference receiver with TLS:

```bash
AC_RECEIVER_TOKEN=<endpoint-secret> AC_RECEIVER_OPERATOR_TOKEN=<operator-secret> \
  python3 tools/reference_receiver.py --listen 0.0.0.0 --port 8443 \
  --database anchors.sqlite3 --cert server-chain.pem --key server-key.pem
```

Ship the collector's log to it:

```bash
AC_RECEIVER_TOKEN=<endpoint-secret> python3 tools/telemetry_shipper.py \
  --log anticheat-events.jsonl --endpoint https://telemetry.example.internal:8443 \
  --ca-file receiver-ca.pem
```

Client certificates, attestation and spool limits:
[docs/transport-integration.md](docs/transport-integration.md).

Check a release package's Sigstore signature and checksums:

```bash
cosign verify-blob --bundle anticheat-x64.zip.sigstore.json \
  --certificate-identity-regexp '^https://github.com/amandykovxd/anticheat/.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com anticheat-x64.zip
sha256sum --check SHA256SUMS
```

SLSA provenance: [docs/verifying-releases.md](docs/verifying-releases.md).

## Supported platforms

| Component | Platforms |
| --- | --- |
| Collector | Windows x64 and Win32, macOS (Apple Silicon, Intel), Linux x64 and ARM64 |
| Kernel driver | Windows x64 |
| Shipper, receiver, watchdog, log verifier | Python 3.10+ on Linux, macOS, Windows |

## Documentation

- Start: [indie quickstart](docs/indie-quickstart.md), [integrations](integrations/),
  [building](docs/building.md)
- Reference: [CLI](docs/cli.md), [event schema](docs/event-schema.md),
  [manifest](docs/manifest.md), [operations](docs/operations.md),
  [driver](docs/driver-integration.md), [transport](docs/transport-integration.md),
  [watchdog](docs/watchdog-integration.md), [correlation](docs/correlation-integration.md),
  [macOS](docs/macos-integration.md), [Linux](docs/linux-integration.md)
- Security: [security model](docs/security-model.md), [verifying releases](docs/verifying-releases.md),
  [adversarial analysis](docs/adversarial-analysis.md), [DragonBurn](docs/dragonburn-threat-analysis.md),
  [public CS2 cheats](docs/public-cs2-cheat-analysis.md)
- Project: [testing](docs/testing.md), [layout](docs/repository-layout.md), [roadmap](ROADMAP.md),
  [changelog](CHANGELOG.md), [support](SUPPORT.md), [project contract](docs/project-board.md),
  [wiki](docs/wiki/Home.md), [discussions](https://github.com/amandykovxd/anticheat/discussions)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), then pick a
[`good first issue`](https://github.com/amandykovxd/anticheat/labels/good%20first%20issue)
or [`help wanted`](https://github.com/amandykovxd/anticheat/labels/help%20wanted)
task. Thanks to everyone who has contributed, including outside contributors
[@kartikbhai23](https://github.com/kartikbhai23) ([#80](https://github.com/amandykovxd/anticheat/pull/80), Docker Compose receiver) and
[@Bloemenstraat](https://github.com/Bloemenstraat) ([#88](https://github.com/amandykovxd/anticheat/pull/88), `.editorconfig`):

[![Contributors](https://contrib.rocks/image?repo=amandykovxd/anticheat)](https://github.com/amandykovxd/anticheat/graphs/contributors)

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
MIT licensed; see [LICENSE](LICENSE).
