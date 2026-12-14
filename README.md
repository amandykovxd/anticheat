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

## Add it to your game

Each release ships a ready-to-drop package with the collector inside. Pick your
engine, then follow the [15-minute quickstart](docs/indie-quickstart.md) to a
session your backend reports as `verified`.

| Engine | Release asset | Install |
| --- | --- | --- |
| Unreal Engine 5 | `anticheat-unreal-plugin.zip` | Extract into `<Project>/Plugins/` |
| Unity | `anticheat-unity-package.tgz` | *Package Manager › Add package from tarball* |
| Godot 4 | `anticheat-godot-addon.zip` | Extract into the project, enable the plugin |

Engine sources and an example game backend live in [`integrations/`](integrations/).

## What's inside

| Component | What it does |
| --- | --- |
| Collector | Module inventory, executable-memory scanning, PE section and control-table validation, system posture |
| Kernel driver *(optional, Windows x64)* | Process, image-load, thread and handle-access callbacks |
| Log | Hash-chained JSONL with rotation, offline verifier, Ed25519-signed manifests |
| Transport | TLS shipper, anchoring receiver with attestation and audit-only correlation, watchdog |

## Quick start

**1. Build** (macOS or Linux; Windows presets are in [docs/building.md](docs/building.md))

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

**2. Run the whole pipeline locally:** receiver, harmless fixture, collector, shipper and verifier

```bash
python3 tools/demo.py --collector build/anticheat
```

**3. Watch a real process** (Windows)

```powershell
.\build\Release\anticheat.exe --process game.exe --interval-ms 5000 --log anticheat-events.jsonl
```

| Flags | Effect |
| --- | --- |
| `--pid 1234 --kernel` | target by PID and add kernel events when the driver is available |
| `--require-kernel` | a hard failure without an operational driver (run as `SYSTEM`) |
| `--require-kernel --require-secure-kernel` | also Secure Boot, Code Integrity and HVCI, no test-signing or debug |

All options and exit codes: [docs/cli.md](docs/cli.md).

**4. Verify the log**, oldest segment first

```bash
python3 tools/verify_log.py anticheat-events.jsonl.1 anticheat-events.jsonl
```

<details>
<summary><b>Ship logs to your server</b></summary>

```bash
# receiver
AC_RECEIVER_TOKEN=<endpoint-secret> AC_RECEIVER_OPERATOR_TOKEN=<operator-secret> \
  python3 tools/reference_receiver.py --listen 0.0.0.0 --port 8443 \
  --database anchors.sqlite3 --cert server-chain.pem --key server-key.pem

# shipper, next to the collector
AC_RECEIVER_TOKEN=<endpoint-secret> python3 tools/telemetry_shipper.py \
  --log anticheat-events.jsonl --endpoint https://telemetry.example.internal:8443 \
  --ca-file receiver-ca.pem
```

Client certificates, attestation and spool limits: [docs/transport-integration.md](docs/transport-integration.md).
</details>

<details>
<summary><b>Verify a release</b></summary>

```bash
cosign verify-blob --bundle anticheat-x64.zip.sigstore.json \
  --certificate-identity-regexp '^https://github.com/amandykovxd/anticheat/.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com anticheat-x64.zip
sha256sum --check SHA256SUMS
```

SLSA provenance: [docs/verifying-releases.md](docs/verifying-releases.md).
</details>

## Supported platforms

| Component | Platforms |
| --- | --- |
| Collector | Windows x64 and Win32, macOS (Apple Silicon, Intel), Linux x64 and ARM64 |
| Kernel driver | Windows x64 |
| Shipper, receiver, watchdog, log verifier | Python 3.10+ on Linux, macOS, Windows |

## Documentation

| | |
| --- | --- |
| **Guides** | [Indie quickstart](docs/indie-quickstart.md) · [Building](docs/building.md) · [Operations](docs/operations.md) · [macOS](docs/macos-integration.md) · [Linux](docs/linux-integration.md) |
| **Reference** | [CLI](docs/cli.md) · [Event schema](docs/event-schema.md) · [Manifest](docs/manifest.md) · [Driver](docs/driver-integration.md) · [Transport](docs/transport-integration.md) · [Watchdog](docs/watchdog-integration.md) · [Correlation](docs/correlation-integration.md) |
| **Security** | [Security model](docs/security-model.md) · [Verifying releases](docs/verifying-releases.md) · [Adversarial analysis](docs/adversarial-analysis.md) · [DragonBurn](docs/dragonburn-threat-analysis.md) · [Public CS2 cheats](docs/public-cs2-cheat-analysis.md) |
| **Project** | [Testing](docs/testing.md) · [Layout](docs/repository-layout.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Support](SUPPORT.md) · [Project contract](docs/project-board.md) · [Wiki](docs/wiki/Home.md) · [Discussions](https://github.com/amandykovxd/anticheat/discussions) |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), then pick a
[`good first issue`](https://github.com/amandykovxd/anticheat/labels/good%20first%20issue)
or [`help wanted`](https://github.com/amandykovxd/anticheat/labels/help%20wanted)
task. Thanks to everyone who has contributed, including outside contributors
[@kartikbhai23](https://github.com/kartikbhai23) ([#80](https://github.com/amandykovxd/anticheat/pull/80), Docker Compose receiver) and
[@Bloemenstraat](https://github.com/Bloemenstraat) ([#88](https://github.com/amandykovxd/anticheat/pull/88), `.editorconfig`):

<p>
  <a href="https://github.com/amandykovxd"><img src="https://github.com/amandykovxd.png?size=120" width="60" height="60" alt="@amandykovxd" title="@amandykovxd"></a>
  <a href="https://github.com/kartikbhai23"><img src="https://github.com/kartikbhai23.png?size=120" width="60" height="60" alt="@kartikbhai23" title="@kartikbhai23"></a>
  <a href="https://github.com/Bloemenstraat"><img src="https://github.com/Bloemenstraat.png?size=120" width="60" height="60" alt="@Bloemenstraat" title="@Bloemenstraat"></a>
</p>

[All contributors](https://github.com/amandykovxd/anticheat/graphs/contributors)

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
MIT licensed; see [LICENSE](LICENSE).
