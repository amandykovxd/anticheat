# Changelog

Notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Entries link to the pull request
that made the change.

## [Unreleased]

## [0.7.0] - 2026-12-22

### Changed

- **No binary files in the repository.** The PE images the portable tests
  and the `fuzz_pe` seed corpus use are no longer checked in:
  `tests/fixtures/pe/generate_pe_fixtures.py --out-dir` writes them into the
  build tree (CMake target `ac_pe_fixtures`, and
  `.clusterfuzzlite/build.sh` for ClusterFuzzLite). The generator now also
  reproduces the older `pe64_imports_relocs_exports.bin` seed, so test and
  fuzz coverage is unchanged. `portable.pe_fixtures_reproducible` checks
  the committed `pe_fixtures.h` against the generator. This clears the
  OpenSSF Scorecard Binary-Artifacts finding
  ([#93](https://github.com/amandykovxd/anticheat/pull/93)).
- A `rerun-unassigned` workflow re-runs, at most twice, a CI run whose only
  unsuccessful jobs were cancelled before getting a runner, so intermittent
  hosted macOS capacity no longer leaves `main` red. Jobs that failed while
  running are never re-run
  ([#86](https://github.com/amandykovxd/anticheat/pull/86)).
- **The kernel driver gets static analysis.** CodeQL now also builds
  `driver/AcTelemetry.vcxproj`, so `driver/src/driver.c` is in its results,
  and the job fails if the driver source is missing from the CodeQL
  database. The `windows x64 kernel driver` job builds with Code Analysis
  for Drivers (PREfast with the WDK `DriverMustFixRules` rule set) and fails
  on any finding
  ([#82](https://github.com/amandykovxd/anticheat/pull/82)).

### Added

- **The attestation response names the loaded manifest** (part of
  [#21](https://github.com/amandykovxd/anticheat/issues/21)). The Windows
  collector's answer to a server challenge now also covers the format,
  sequence, build ID and SHA-256 of the deployment manifest it loaded, or
  that it loaded none. `collector_attestation_observed` gains
  `response_version` (`3`), `manifest_format`, `manifest_sequence`,
  `manifest_build_id` and `manifest_sha256`, and now comes after the manifest
  events. `reference_receiver.py --expected-manifest` rejects a collector that
  attests no signed manifest, an older one, one for another build, or a
  version 2 response, which does not cover the manifest. Without that option,
  version 2 responses from collectors up to 0.6.0 are still accepted. Upgrade
  the receiver before the collectors: an older receiver rejects version 3.
  New Windows tests change one byte of the mapped image and run the built
  collector against the receiver
  ([#102](https://github.com/amandykovxd/anticheat/pull/102)).
- A post on six public CS2 cheats, what traces they leave and which
  collector events cover them, on the project site
  ([#100](https://github.com/amandykovxd/anticheat/pull/100)).
- **Catalog-signed modules match publisher entries** (part of
  [#44](https://github.com/amandykovxd/anticheat/issues/44)). A module
  without an embedded Authenticode signature, as most Windows system DLLs
  are, is now looked up in the system catalog database by its SHA-256
  Authenticode hash, and the first catalog that lists it is verified with
  `WinVerifyTrust` under the same rules as an embedded signature: no
  network or revocation lookups, the file identity re-checked, the result
  cached by it. The catalog's signer is matched like an embedded one, so
  `publisher subject:Microsoft%20Windows kernel32.dll` authorizes that DLL
  instead of reporting it as `manifest_publisher_unsigned`. Publisher
  events gain `signature_source` (`embedded`, `catalog` or `null`). A
  lookup that fails is reported as `manifest_signature_unverified`
  (`medium`) and never authorizes a module; catalogs that list only SHA-1
  hashes are not used. The new `core.manifest_publisher_catalog` test
  checks a catalog-signed system DLL on the Windows runners and is skipped
  where there is none
  ([#99](https://github.com/amandykovxd/anticheat/pull/99)).
- **Publisher entries in `ac-manifest-v2`** (part of
  [#44](https://github.com/amandykovxd/anticheat/issues/44)). A
  `publisher sha256:<certificate-sha256> <pattern>` or
  `publisher subject:<name> <pattern>` line accepts any module whose file
  name matches the pattern (`*`, `?`) and whose embedded Authenticode
  signature verifies and names that signer, so a vendor-signed module update
  needs no new manifest. The Windows collector checks the signature with
  `WinVerifyTrust` in user mode, without network or revocation lookups,
  caches the result by file identity, and reports
  `manifest_publisher_mismatch`, `manifest_publisher_unsigned`,
  `manifest_signature_invalid` (`high`) or `manifest_signature_unverified`
  (`medium`) with `signer_sha256`, `signer_subject` and
  `authenticode_status`. A `module` entry for the same file still wins.
  `tools/manifest_tool.py` signs the new lines and the shared entry-grammar
  fixture covers them in C and Python. Manifests without publisher entries
  are unchanged
  ([#98](https://github.com/amandykovxd/anticheat/pull/98)).
- **Module integrity covers control-flow tables, guard pointers and hot
  patches** (closes [#13](https://github.com/amandykovxd/anticheat/issues/13)).
  The collector now also compares, after relocation, the exception
  directory, SafeSEH handlers, CFG function, IAT-entry and long-jump tables,
  EH continuation table and TLS callback array of every module with the
  file, and reports a difference as `module_control_table_modified`
  (`high`) with the table, entry index and exact RVA. The security cookie,
  TLS index and CFG/XFG guard function pointers that the loader writes are
  excluded from byte comparison; the function pointers must instead hold
  their on-disk value or point into a loaded module, or
  `guard_function_pointer_hook` (`high`) is reported. A change matching the
  documented hot-patch contract (`E9 rel32` in 5 bytes of padding, `EB F9`
  at the entry) that jumps into a loaded module is reported as
  `module_hotpatch_observed` (`low`) instead of `module_section_modified`;
  elsewhere it stays a section finding with
  `pattern:"hotpatch_outside_loaded_modules"`. Malformed load configuration,
  TLS or exception directories, and table entries that do not point into
  code, are reported once per module as `module_control_table_anomaly`
  (`medium`). `module_identity_observed` gains `load_config`,
  `tls_directory`, `exception_directory`, `control_tables`, `guard_flags`,
  `dynamic_value_relocations` and `hotpatch_table`, and `scan_completed`
  gains `integrity_hotpatches`, `integrity_guard_slots_checked` and
  `integrity_guard_hooks`. All reads stay within the existing integrity byte
  and baseline budgets
  ([#91](https://github.com/amandykovxd/anticheat/pull/91)).
- `tests/fixtures/pe/generate_pe_fixtures.py` generates PE compatibility
  fixtures for MSVC x64 (`/guard:cf`, EH continuation, TLS), MSVC x86
  (`/SAFESEH`, `/hotpatch`), MinGW-w64 TLS callbacks and a hostile image; the
  new `portable.pe_fixtures_reproducible` test checks the committed bytes
  against the generator. Nine new portable tests, including a loader
  simulation, and three new Windows tests cover the parser, the hot-patch
  contract and the collector, and `fuzz_pe` now fuzzes the new parsing code
  ([#91](https://github.com/amandykovxd/anticheat/pull/91)).
- `tools/docker/compose.yml` runs the reference receiver in a container for
  local evaluation next to a game backend: a digest-pinned, non-root image,
  tokens from `.env`, port bound to loopback, a health check, and a
  Dependabot entry for the base image. Thanks to
  [@kartikbhai23](https://github.com/kartikbhai23), the project's first
  outside contributor
  ([#80](https://github.com/amandykovxd/anticheat/pull/80)).
- `.editorconfig` records the existing formatting rules (UTF-8, LF, final
  newline, spaces with 4-wide indentation for C, Python and CMake and 2 for
  YAML and JSON, tabs for Godot scripts and the Unreal plugin) and leaves
  `.meta` files and byte-exact test fixtures untouched. Thanks to
  [@Bloemenstraat](https://github.com/Bloemenstraat), the project's second
  outside contributor
  ([#88](https://github.com/amandykovxd/anticheat/pull/88)).
- **Signed manifest entries can pin file size and location.** An
  `ac-manifest-v2` entry takes optional `size=<bytes>` and
  `path=<path relative to the application directory>` attributes. The
  collector checks the size from file metadata before hashing and reports
  `manifest_size_mismatch` (`high`) without reading the file, and reports an
  authentic file loaded from another directory as `manifest_path_mismatch`
  (`medium`), in `module_manifest_violation` and
  `kernel_driver_manifest_violation`. Unknown attributes make the manifest
  `malformed`; manifests without attributes are unchanged.
  `manifest_tool.py sign` gains `--root` and `--with-size` to fill the
  attributes from a release directory
  ([#83](https://github.com/amandykovxd/anticheat/pull/83)).

### Fixed

- **The shipper waits for the collector's first attestation answer.** If it
  read a new session before the Windows collector had logged that answer, it
  registered the session without the server session reserved for it. The
  receiver refuses this for a trusted collector with 409
  `attestation_session_required`, so the shipper stopped with exit code 4, and
  did so again on every later start. It now holds the session back until the
  log has the answer or `collector_attestation_unavailable`, for at most 10
  seconds. This affects 0.4.0 to 0.6.0: update the shipper; collectors and
  receivers need no change. A session that is already stuck is then delivered
  if its challenge is still valid. Otherwise start with a new log and a new
  spool
  ([#106](https://github.com/amandykovxd/anticheat/pull/106)).
- **An attested session no longer stops after its first scan.** The collector
  answers its server challenge again after every scan. The reference receiver
  rejected each later answer with 409 `collector_attestation_replayed`, and the
  shipper then stopped with exit code 4. The receiver now verifies a repeated
  answer in full and accepts it in the same session if it names the same
  manifest as the first one. This affects 0.4.0 to 0.6.0: update the receiver;
  collectors and shippers need no change. An endpoint that has already stopped
  also needs a new log and a new spool, because the rejected batch blocks the
  old spool. A repeated answer proves nothing about freshness, because the
  nonce is the same
  ([#104](https://github.com/amandykovxd/anticheat/pull/104)).
- **A reused thread ID no longer produces a false
  `kernel_thread_start_unlinked`.** The collector resolves a thread's start
  address when it drains the driver queue, which can be a poll interval after
  the thread was created. It now uses the address only when the opened thread
  belongs to the target and was created within one second of the driver's
  timestamp; otherwise it reports `kernel_thread_start_tid_reused` (`info`).
  A thread that exited before the query is reported as
  `kernel_thread_start_unavailable` at `info` with `reason`
  `thread_exited_before_query`, instead of `low` with
  `thread_start_outside_loader_modules`; a thread that cannot be opened
  (`thread_query_access_denied`, `thread_query_failed`) stays `low`.
  `kernel_thread_scan_correlation` adds `starts_outside_loader_modules`,
  `threads_exited_before_query` and `thread_ids_reused`. The driver and the
  IOCTL protocol are unchanged
  ([#81](https://github.com/amandykovxd/anticheat/pull/81)).

## [0.6.0] - 2026-12-09

### Changed

- **The Linux and macOS collectors rotate their log at 32 MiB by default**,
  like Windows. Before, the log grew without limit. Use `--max-log-bytes 0` to
  turn rotation off ([#58](https://github.com/amandykovxd/anticheat/pull/58)).
- The reference receiver returns 411 for a request without `Content-Length`
  (before: 413) and 400 for a negative one. Shippers always send the header
  ([#57](https://github.com/amandykovxd/anticheat/pull/57)).
- All GitHub Actions are pinned to commit SHAs, and every job has a timeout
  ([#54](https://github.com/amandykovxd/anticheat/pull/54)).
- Pushes to `main` are no longer cancelled by a later push, so the
  build-and-test badge reflects the last finished run, and the README badges
  track `main` only ([#59](https://github.com/amandykovxd/anticheat/pull/59)).
- CONTRIBUTING.md states the test policy and SECURITY.md the disclosure
  timeline: acknowledgement within 7 days, a fix and advisory within 60
  ([#61](https://github.com/amandykovxd/anticheat/pull/61)).

### Added

- A write-up of the three receiver vulnerabilities fixed in v0.5.0, on the
  project site
  ([#70](https://github.com/amandykovxd/anticheat/pull/70)).
- **Drop-in engine packages and an indie quickstart.** Releases now also
  attach `anticheat-unreal-plugin.zip`, `anticheat-godot-addon.zip`,
  `anticheat-unity-package.zip` and `anticheat-unity-package.tgz` (UPM
  tarball), built by `tools/package_engine_integrations.py` from the examples
  and the x64 collector of the same tag, and covered by `SHA256SUMS`, the
  SLSA provenance and a Sigstore bundle each. Each carries the collector, its
  `attestation-digest.txt` and the shipper where the example code looks by
  default: Unreal finds it through `IPluginManager` and stages it with
  `RuntimeDependencies`; Godot resolves it next to the exported executable
  and an export plugin copies it there; Unity copies it into the player's
  `StreamingAssets` after a Windows x64 build. Windows builds write
  `attestation-digest.txt` into `anticheat-x64.zip` and `anticheat-Win32.zip`,
  and every Windows x64 CI build runs the packager as a smoke check.
  [`docs/indie-quickstart.md`](docs/indie-quickstart.md) goes from the signed
  download to a `verified` session on one PC, with a production checklist;
  `tests/test_integrations.py` checks its flags, routes and asset names, the
  package layouts, and the Unity package's git-URL validity. The engine code
  is still not compiled in CI
  ([#74](https://github.com/amandykovxd/anticheat/pull/74)).
- **Game engine integration examples** in `integrations/`: a one-page
  integration model with a sequence diagram, a reference game backend that
  reserves a session with the receiver (`POST /v1/attestations/challenges`,
  endpoint token) and reads its state and decisions (operator token), and
  Unity, Godot 4 and Unreal Engine 5 examples that start `anticheat.exe` as a
  sidecar for the running Windows game. They are examples, not a production
  SDK. `tests/test_integrations.py` (CTest `integrations.engine_examples`)
  checks every flag and route they use against `src/main.c`, the tools and the
  receiver, and runs the backend against a live receiver
  ([#72](https://github.com/amandykovxd/anticheat/pull/72)).
- **Signed releases with build provenance.** The new `release` workflow builds
  the packages from a `v*` tag and attaches `SHA256SUMS`, a Sigstore bundle
  per file and SLSA provenance (`multiple.intoto.jsonl`); new releases start
  as drafts. `sign-existing-release` adds Sigstore bundles (no provenance) to
  releases published before it. SECURITY.md explains how to verify both
  ([#60](https://github.com/amandykovxd/anticheat/pull/60)).
- Fuzzing with ClusterFuzzLite: libFuzzer targets in `fuzz/` for JSON
  escaping, the module range index and PE integrity mask, the PE parser, the
  signed manifest parser and Ed25519 verification, each checking invariants
  beyond memory safety. Pull requests are fuzzed for five minutes and `main`
  weekly; `-DAC_BUILD_FUZZERS=ON` builds the targets locally
  ([#62](https://github.com/amandykovxd/anticheat/pull/62)).
- `tools/demo.py` runs the whole pipeline (fixture, collector, shipper,
  receiver, verifier) on macOS or Linux in about five minutes. CTest runs it
  as `*.demo_end_to_end` ([#55](https://github.com/amandykovxd/anticheat/pull/55)).
- `--max-log-bytes` (alias `--log-max-bytes`) and `--log-generations` for the
  Linux and macOS collectors, with the Windows defaults (32 MiB, 5
  generations). Rotation keeps the sequence and hash chain, so
  `tools/telemetry_shipper.py` and `tools/verify_log.py` follow it as on
  Windows ([#58](https://github.com/amandykovxd/anticheat/pull/58)).
- OpenSSF Scorecard workflow, a WDK cache for the kernel-driver build, and
  Dependabot updates for NuGet
  ([#54](https://github.com/amandykovxd/anticheat/pull/54)).

### Fixed

- The reference receiver answers 409 `session_reservation_invalid` when a
  second registration claims an attestation-reserved session ID before the
  first one is attested. Before, the duplicate hit the database's primary key
  and returned 503 `storage_unavailable`, so a shipper retried it forever
  ([#73](https://github.com/amandykovxd/anticheat/pull/73)).
- **The Windows collector no longer truncates the active log when rotation
  cannot rename it.** A reader that opened the log without
  `FILE_SHARE_DELETE`, such as `tools/telemetry_shipper.py`, made the rename
  fail, and the reopen in `"wb"` mode erased up to `max_bytes` of records that
  were not yet shipped. The collector now keeps appending, records a
  `log_rotation_failed` event, counts it in `agent_stopped`
  (`log_rotation_failures`) and tries again after another `max_bytes`. A log
  that could not be reopened is retried on the next record, and each record
  lost meanwhile counts in `log_write_failures`
  ([#68](https://github.com/amandykovxd/anticheat/pull/68)).
- **A crashed or terminated collector no longer locks the kernel driver.**
  The driver binds a session to the handle that registered it and releases it
  when that handle is closed (`IRP_MJ_CLEANUP`). Before, the session stayed
  registered and every new collector got `STATUS_ACCESS_DENIED` until the
  driver was unloaded. The next session's `TARGET_CHANGED` event carries the
  new `PREVIOUS_SESSION_ABANDONED` flag, which the collector reports as
  `kernel_previous_session_abandoned` (high). Another handle can no longer
  change or clear a session it did not register
  ([#71](https://github.com/amandykovxd/anticheat/pull/71)).
- The driver rejects a target that has already exited with
  `STATUS_PROCESS_IS_TERMINATING`, keeps a reference to the target's
  `EPROCESS` while it is registered, and matches the target by that object
  instead of its PID. A target that exits during registration now always
  produces an exit event, and a reused PID can no longer inherit the
  registration. `kernel_target_registration_failed` reports `target_exited`,
  `session_conflict` or `target_not_found` as its `reason`
  ([#71](https://github.com/amandykovxd/anticheat/pull/71)).
- The Linux audit sensor starts at the end of `--audit-log` instead of
  replaying its history, which could report old `process_vm_writev` records
  against a reused PID. It reads the old file to its end before following a
  rename-and-recreate rotation, restarts at offset 0 after a copytruncate,
  identifies files by `(st_dev, st_ino)`, and parses a record only once its
  newline has arrived. Each rotation emits `linux_kernel_audit_rotated`
  ([#69](https://github.com/amandykovxd/anticheat/pull/69)).
- The shipper follows rotated generations in order and checks the identity of
  the file it actually opened, so a rotation between two reads no longer skips
  or repeats a segment ([#56](https://github.com/amandykovxd/anticheat/pull/56)).
- The Linux and macOS collectors no longer drop an oversized record after
  taking its sequence number. They write a `details_too_large` placeholder,
  count `log_truncated_lines` and `log_write_failures`, and report both in
  `agent_stopped`, like the Windows collector
  ([#58](https://github.com/amandykovxd/anticheat/pull/58)).
- The reference receiver answers every failed request: storage errors return
  503 `storage_unavailable` with `Retry-After`, unexpected errors return 500,
  and `NaN`/`Infinity` in a body return 400. A database error during session
  expiry is logged and retried instead of stopping the server. The receiver no
  longer resolves its host name at bind time, which could stall startup
  ([#55](https://github.com/amandykovxd/anticheat/pull/55),
  [#57](https://github.com/amandykovxd/anticheat/pull/57)).
- The session watchdog starts even when the receiver rejects a queued terminal
  notice. It retries with backoff and treats a terminal-state conflict as
  resolved ([#53](https://github.com/amandykovxd/anticheat/pull/53)).

## [0.5.0] - 2026-12-08

### Security

- The reference receiver completes TLS handshakes in each connection's worker
  thread under a timeout. Before, the handshake ran inside `accept()`, so one
  client that never sent a ClientHello stopped the receiver from accepting
  connections and from expiring missed heartbeats
  ([GHSA-q5wq-8xxv-hqpv](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-q5wq-8xxv-hqpv),
  [#50](https://github.com/amandykovxd/anticheat/pull/50)).
- The reference receiver bounds slow clients: `--request-timeout` for each read
  and each request body, `--connection-lifetime`, and `--max-connections`.
  Unauthenticated bodies are drained only up to 64 KiB
  ([GHSA-qxrj-vww3-vq98](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-qxrj-vww3-vq98),
  [#50](https://github.com/amandykovxd/anticheat/pull/50)).
- Rule, decision and feedback routes require a separate operator token. Before,
  the endpoint token held by every shipper could install, promote and roll back
  rules and submit decision feedback
  ([GHSA-7ppw-wprf-vwx7](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-7ppw-wprf-vwx7),
  [#50](https://github.com/amandykovxd/anticheat/pull/50)).
- Collector events stay valid UTF-8 JSON when a module chooses a hostile PE
  section name or a mapping path contains ill-formed UTF-8, so such a module
  can no longer stop the shipper. Integrity reads reject files larger than
  `SIZE_MAX`, which closes a heap overflow on Win32 with a 4 GiB
  `--integrity-max-file` ([#45](https://github.com/amandykovxd/anticheat/pull/45)).
- Manually dispatched lab and signing workflows pass inputs through the
  environment instead of expanding them into PowerShell script text
  ([#30](https://github.com/amandykovxd/anticheat/pull/30)).

### Changed

- **Operators must set `AC_RECEIVER_OPERATOR_TOKEN`** (at least 32 characters,
  different from `AC_RECEIVER_TOKEN`) to use `/v1/rules*`, `/v1/decisions/*`
  and `/v1/sessions/*/decisions`. Without it those routes return
  `403 operator_access_disabled`. The endpoint protocol is unchanged.
- The CLI tests check that the compiled collector version matches
  `project(VERSION)`.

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
- Changelog ([#31](https://github.com/amandykovxd/anticheat/pull/31)).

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
- The Linux collector's `agent_started` event reports the compiled version
  instead of a hard-coded string.

## [0.4.0] - 2026-08-04

First tagged release: the Windows kernel telemetry driver, user-mode
collectors for Windows, macOS and Linux, and the delivery, supervision and
verification tooling around them. See the
[release notes](https://github.com/amandykovxd/anticheat/releases/tag/v0.4.0).

[Unreleased]: https://github.com/amandykovxd/anticheat/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/amandykovxd/anticheat/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/amandykovxd/anticheat/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/amandykovxd/anticheat/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/amandykovxd/anticheat/releases/tag/v0.4.0
