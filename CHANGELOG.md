# Changelog

Notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Entries link to the pull request
that made the change.

## [Unreleased]

### Added

- Ed25519-signed application manifests (`ac-manifest-v2`): an identity header
  (application, build ID, monotonic sequence, validity window), offline key
  rotation with up to eight trusted keys, a minimum-sequence rollback floor,
  `trusted_manifest_loaded` / `trusted_manifest_rejected` events with stable
  reasons, and `tools/manifest_tool.py` for keygen, sign, verify and key-id
  ([#25](https://github.com/amandykovxd/anticheat/pull/25)).
- Receiver-side manifest sequence ledger. The reference receiver rejects a
  manifest older than the one it has already accepted for an application, and
  a build ID that conflicts with a known sequence
  ([#27](https://github.com/amandykovxd/anticheat/pull/27)).
- Regression tests for 128-bit Windows file IDs and migration of the old
  spool cursor format
  ([#26](https://github.com/amandykovxd/anticheat/pull/26)).
- `operations.verify_log` CTest suite for `tools/verify_log.py`
  ([#28](https://github.com/amandykovxd/anticheat/pull/28)).

### Fixed

- `tools/verify_log.py` reports malformed records instead of stopping with an
  exception: non-object JSON, a `null` `details` object, non-string `event` or
  `severity` values, and boolean `seq` values. Chain digests must be exactly 64
  lowercase hexadecimal characters
  ([#28](https://github.com/amandykovxd/anticheat/pull/28)).
- The executable range index rejects ranges that wrap past the top of the
  address space. Before, it clamped them, so a wrapping query could be
  reported as contained ([#28](https://github.com/amandykovxd/anticheat/pull/28)).
- The Linux collector bounds the `/proc/<pid>/maps` path offset returned by
  `sscanf` before using it ([#28](https://github.com/amandykovxd/anticheat/pull/28)).
- The module scan order stays a true permutation on Win32 builds with more
  than 65,536 modules. Before, an overflow made a scan pass skip some modules
  and visit others twice
  ([#29](https://github.com/amandykovxd/anticheat/pull/29)).
- The shipper stores Windows file identities exactly, including 128-bit ReFS
  file IDs ([#25](https://github.com/amandykovxd/anticheat/pull/25)).

## [0.4.0] - 2026-08-04

First tagged release: the Windows kernel telemetry driver, user-mode
collectors for Windows, macOS and Linux, and the delivery, supervision and
verification tooling around them. See the
[release notes](https://github.com/amandykovxd/anticheat/releases/tag/v0.4.0).

[Unreleased]: https://github.com/amandykovxd/anticheat/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/amandykovxd/anticheat/releases/tag/v0.4.0
