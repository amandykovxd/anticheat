---
layout: default
title: Operations
---

# Operations

This page covers a production deployment on Windows: the integration
sequence, log rotation and verification, and the operating limits of the
driver and collector. For a first integration into a game, start with the
[indie quickstart](indie-quickstart.md).

## Integration sequence

1. Build, qualify, submit, and verify the Microsoft-signed driver package
   ([Building](building.md#kernel-driver)).
2. Install and start the `AcTelemetry` driver service during product setup.
3. Start the protected application and retain its PID and process handle.
4. Request a receiver challenge and start the collector with `--pid`,
   `--require-kernel`, `--require-secure-kernel`, `--require-manifest`,
   `--manifest`, `--manifest-public-key`, `--manifest-min-sequence`,
   `--attestation-challenge`,
   `--attestation-nonce`, `--attestation-session`, and
   `--require-attestation`. The manifest is described in
   [Deployment manifest](manifest.md); every option in the
   [CLI reference](cli.md). Configure the receiver with the
   [expected manifest](transport-integration.md#expected-manifest), so that a
   collector started without it does not pass.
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
contract is defined in [Transport integration](transport-integration.md).

For launchers that must capture the earliest possible post-launch image loads,
create the application suspended, obtain its PID, start the collector with
`--require-kernel`, wait for `kernel_driver_connected`, then resume the
application. Image mappings performed before target registration are not
replayed by the driver; the user-mode module inventory covers the current
state at the next scan. See also
[Driver integration](driver-integration.md#launcher-integration).

## Log rotation and verification

The Windows, macOS, and Linux collectors bound the log the same way.
`--max-log-bytes <n>` (alias `--log-max-bytes` on macOS and Linux) rotates the
active file once it reaches `n` bytes, default `33554432`, `0` disables
rotation; at most 1 GiB. `--log-generations <n>` keeps `events.jsonl.1`
through `events.jsonl.<n>`, default `5`, `0..64`; `0` truncates the active
file instead. The sequence and hash chain continue across generations, and
each new segment starts with a `log_segment_opened` record whose `reason` is
`size_limit`.

A record whose details do not fit is written as a placeholder with
`"details":{"dropped":true,"reason":"details_too_large"}` so the sequence has
no gap. `agent_stopped` reports `log_write_failures` and `log_truncated_lines`.
When the active file cannot be moved aside, for example because a reader holds
it open on Windows without delete sharing, every collector keeps appending to
it instead of truncating it and retries after another `max_bytes`; the Windows
collector also records `log_rotation_failed` and reports
`log_rotation_failures` in `agent_stopped`.

Verify log segments from oldest to newest:

```powershell
python tools\verify_log.py `
  anticheat-events.jsonl.2 `
  anticheat-events.jsonl.1 `
  anticheat-events.jsonl
```

The record envelope, the integrity chain, and every event are defined in the
[event schema](event-schema.md).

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

The IOCTL interface behind these limits is documented in
[Driver integration](driver-integration.md).
