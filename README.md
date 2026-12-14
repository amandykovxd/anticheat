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

The recording is real output of [`tools/demo.py`](tools/demo.py) on macOS,
followed by an edit to one logged finding that `tools/verify_log.py` rejects;
[`docs/demo.tape`](docs/demo.tape) reproduces it with
[VHS](https://github.com/charmbracelet/vhs).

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

On Linux the finding is `linux_suspicious_executable_mapping`.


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

## Features

- **Collector** (`anticheat`): module inventory, executable-memory
  classification, system-security posture, known kernel-device indicators,
  and external overlay checks for one target process.
- **Kernel driver** (`AcTelemetry.sys`, optional, Windows x64): process, image,
  thread, and foreign process-handle notifications over a versioned IOCTL ABI.
- **Tamper-evident log**: hash-chained JSONL with rotation and an offline
  verifier (`tools/verify_log.py`); signed manifests pin module and driver
  hashes (`tools/manifest_tool.py`).
- **Delivery and supervision**: a bounded TLS shipper, a reference receiver
  that anchors the chain, checks collector attestation and runs audit-only
  correlation, and a watchdog that supervises the collector and shipper.

## Supported platforms

| Component | Platforms |
| --- | --- |
| Collector | Windows x64 and Win32, macOS (Apple Silicon, Intel), Linux x64 and ARM64 |
| Kernel driver | Windows x64 |
| Shipper, receiver, watchdog, log verifier | Python 3.10+ on Linux, macOS, Windows |

Use the x64 collector for x64 targets. Build requirements are in
[docs/building.md](docs/building.md).

## Documentation

Getting started:

- [Indie quickstart](docs/indie-quickstart.md): verified telemetry in your game
  in about 15 minutes
- [Integration examples](integrations/): Unity, Godot, Unreal, example backend
- [Building](docs/building.md): Windows, macOS, Linux, and the kernel driver

Reference:

- [Collector CLI](docs/cli.md): options, `--version`, exit codes
- [Event schema](docs/event-schema.md)
- [Deployment manifest](docs/manifest.md)
- [Operations](docs/operations.md): production integration sequence, log
  rotation, operational limits
- [Driver integration](docs/driver-integration.md): IOCTL ABI and lifecycle
- [Transport integration](docs/transport-integration.md)
- [Watchdog service integration](docs/watchdog-integration.md)
- [Correlation service integration](docs/correlation-integration.md)
- [macOS integration](docs/macos-integration.md) and
  [Linux integration](docs/linux-integration.md)

Security:

- [Security model](docs/security-model.md)
- [Verifying releases](docs/verifying-releases.md)
- [Adversarial analysis](docs/adversarial-analysis.md)
- [DragonBurn defensive analysis](docs/dragonburn-threat-analysis.md)
- [Public CS2 cheat defensive analysis](docs/public-cs2-cheat-analysis.md)

Project:

- [Testing](docs/testing.md), [repository layout](docs/repository-layout.md),
  [roadmap](ROADMAP.md), [changelog](CHANGELOG.md), [support](SUPPORT.md)
- [Engineering project contract](docs/project-board.md),
  [engineering project](https://github.com/users/amandykovxd/projects/1),
  [discussions](https://github.com/amandykovxd/anticheat/discussions),
  [wiki source](docs/wiki/Home.md)

## Contributing

Fork the repository, push a focused branch, and open a pull request; changes
enter `main` through owner-reviewed pull requests with required CI checks.
Read [CONTRIBUTING.md](CONTRIBUTING.md) first, then pick a
[`good first issue`](https://github.com/amandykovxd/anticheat/labels/good%20first%20issue)
or [`help wanted`](https://github.com/amandykovxd/anticheat/labels/help%20wanted)
task.

Thanks to everyone who has contributed:

[![Contributors](https://contrib.rocks/image?repo=amandykovxd/anticheat)](https://github.com/amandykovxd/anticheat/graphs/contributors)

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
