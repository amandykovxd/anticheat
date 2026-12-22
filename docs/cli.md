---
layout: default
title: Collector CLI
---

# Collector CLI

## Examples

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

The macOS and Linux collectors accept a subset of these options; see
[macOS integration](macos-integration.md) and
[Linux integration](linux-integration.md).

## Options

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
| `--require-manifest` | Exit when the trusted manifest is absent or invalid. An attestation challenge is answered first, naming no manifest. |
| `--attestation-challenge <hex>` | Set the 16-byte server challenge identifier. |
| `--attestation-nonce <hex>` | Set the 32-byte server nonce. The response to it also covers the loaded manifest. |
| `--attestation-session <hex>` | Bind the response to the challenge-reserved 16-byte server session. |
| `--require-attestation` | Fail if the nonce-bound collector self-measurement is absent or inconsistent. |
| `--print-attestation-digest` | Print release file and normalized mapped-image digests, then exit. |
| `--log <path>` | Set the JSONL output path. |
| `--max-log-bytes <n>` | Rotate the active log after `n` bytes. `0` disables rotation. The macOS and Linux collectors also accept `--log-max-bytes`. |
| `--log-generations <n>` | Set the number of retained rotated segments. |
| `--quiet` | Disable JSONL mirroring to standard output. |
| `--version` | Print collector, event-schema, and driver-protocol versions, then exit. |
| `--help` | Print the command-line contract, then exit. |

Manifest options are described in [Deployment manifest](manifest.md); log
rotation in [Operations](operations.md#log-rotation-and-verification).

## `--version`

`--version` is a standalone metadata command. It does not select a target,
open the driver device, or create a log. Operational options cannot be combined
with it; a conflicting invocation exits with code `2`.

The output is a stable, line-oriented contract:

```text
collector_version=0.7.0
event_schema_version=5
driver_protocol_version=4
```

Integrators must parse the keys rather than depend on a fixed numeric value.
The collector version follows the project release, while schema and protocol
versions change only with their corresponding compatibility contracts.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Completed successfully. |
| `2` | Invalid command-line arguments. |
| `3` | Log initialization failed. |
| `4` | Target process was not found or identity validation failed. |
| `5` | Required process or driver access was denied. |
| `6` | Internal or required-kernel runtime failure. |
