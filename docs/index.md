---
layout: default
title: Anticheat Telemetry
---

# Anticheat Telemetry

Anticheat Telemetry is a Windows Ring 0/3 process-integrity sensor consisting
of an optional x64 WDM telemetry driver, an x64/Win32 user-mode collector, a
versioned buffered IOCTL ABI, and tamper-evident JSONL output.

The implementation records telemetry only. It does not patch memory, hide
objects, block image loads, terminate processes, or implement account
enforcement.

## Getting started

- [Indie quickstart: verified telemetry in your game in ~15 minutes](indie-quickstart.html)
- [Game engine integration examples (Unity, Godot, Unreal, backend)](https://github.com/amandykovxd/anticheat/tree/main/integrations)
- [Building on Windows, macOS, and Linux, and the kernel driver](building.html)

## Reference

- [Collector CLI](cli.html)
- [Event schema](event-schema.html)
- [Deployment manifest](manifest.html)
- [Operations: integration sequence, log rotation, operational limits](operations.html)
- [Driver ABI and lifecycle](driver-integration.html)
- [Authenticated transport and remote anchoring](transport-integration.html)
- [Watchdog service integration](watchdog-integration.html)
- [Audit-only correlation service](correlation-integration.html)
- [macOS integration](macos-integration.html)
- [Linux integration](linux-integration.html)

## Security

- [Security model](security-model.html)
- [Verifying releases](verifying-releases.html)
- [Adversarial analysis](adversarial-analysis.html)
- [DragonBurn defensive analysis](dragonburn-threat-analysis.html)
- [Public CS2 cheat defensive analysis](public-cs2-cheat-analysis.html)
- [Security policy and vulnerability reporting](https://github.com/amandykovxd/anticheat/blob/main/SECURITY.md)

## Project

- [Testing](testing.html)
- [Repository layout](repository-layout.html)
- [Engineering project contract](project-board.html)
- [Contributing](https://github.com/amandykovxd/anticheat/blob/main/CONTRIBUTING.md)

## Wiki

- [System architecture](wiki/Architecture.html)
- [Integrator sequence](wiki/Integration.html)
- [Kernel driver development](wiki/Kernel-Driver-Development.html)
- [Event pipeline](wiki/Event-Pipeline.html)
- [Security operations](wiki/Security-Operations.html)
- [Contribution workflow](wiki/Contribution-Workflow.html)

## Posts

- [All posts](blog.html)
- [Three vulnerabilities in the reference receiver, fixed in v0.5.0](posts/2026-12-08-three-receiver-vulnerabilities.html)

## Engineering coordination

- [GitHub repository](https://github.com/amandykovxd/anticheat)
- [Engineering project](https://github.com/users/amandykovxd/projects/1)
- [Roadmap](https://github.com/amandykovxd/anticheat/blob/main/ROADMAP.md)
- [Open issues](https://github.com/amandykovxd/anticheat/issues)
- [Technical discussions](https://github.com/amandykovxd/anticheat/discussions)
- [Private vulnerability reporting](https://github.com/amandykovxd/anticheat/security/advisories/new)

## Build status

[Windows driver/x64/Win32, macOS, Linux, and sanitizer CI](https://github.com/amandykovxd/anticheat/actions/workflows/windows-build.yml)
and
[CodeQL C/C++ analysis](https://github.com/amandykovxd/anticheat/actions/workflows/codeql.yml)
run on changes to the protected `main` branch and on pull requests.
