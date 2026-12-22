# Event Schema

Schema version: `5` (`AC_SCHEMA_VERSION`).

Schema 5 adds explicit kernel evidence-loss, callback-health, sequence-gap,
kernel/user correlation, and user-mode source-trust fields. The reference
transport accepts both schema 4 and schema 5 during migration.

The collector writes UTF-8 JSON Lines. Each line contains one complete JSON
object followed by `LF`. The writer flushes each record before writing the
next record.

## Envelope

```json
{
  "seq": 12,
  "timestamp": "2026-07-28T10:00:00.000Z",
  "severity": "info",
  "event": "kernel_image_loaded",
  "pid": 1234,
  "details": {},
  "chain": "8f14e45fceea167a5a36dedd4bea2543..."
}
```

| Field | Type | Contract |
| --- | --- | --- |
| `seq` | unsigned integer | Collector-local sequence. Starts at 1 for each collector instance. |
| `timestamp` | string | UTC ISO-8601 timestamp with millisecond precision. |
| `severity` | string | `info`, `low`, `medium`, or `high`. |
| `event` | string | Stable event identifier within the schema version. |
| `pid` | unsigned integer | Target PID, or `0` for collector-wide records. |
| `details` | object | Event-specific payload. |
| `chain` | string | Lowercase 64-character SHA-256 integrity value. |

Consumers must order records by `seq`. Wall-clock timestamps may move backward
or forward because of system time changes.

## Integrity chain

For exact record body bytes ending immediately before `,"chain":"..."}`:

```text
chain[i] = SHA256(chain[i-1] || body[i])
```

`log_segment_opened.details.chain_seed` contains the initial chain value for a
collector instance. Rotated segments retain sequence and chain continuity.
Verify segments from oldest to newest:

```powershell
python tools\verify_log.py events.jsonl.2 events.jsonl.1 events.jsonl
```

The chain detects retained-record modification, insertion, removal, and
reordering. It does not prevent complete log replacement by a principal that
controls the endpoint. Remote systems should persist sequence and chain-head
checkpoints during the session.

## Severity contract

| Severity | Technical meaning |
| --- | --- |
| `info` | Lifecycle, configuration, health, accounting, or raw telemetry. |
| `low` | Weak anomaly or operational degradation. |
| `medium` | Anomaly requiring correlation; known legitimate sources exist. |
| `high` | Strong process-integrity anomaly; still not an enforcement decision. |

Detection records include either `"verdict":"signal_only"` or
`"verdict":"telemetry_only"`.

## Collector lifecycle events

### `log_segment_opened`

Severity: `info`.

Fields:

| Field | Type |
| --- | --- |
| `agent` | string |
| `version` | string |
| `schema` | unsigned integer |
| `chain_algorithm` | `"sha256"` |
| `chain_seed` | 64-character hex string |
| `max_bytes` | unsigned integer |
| `generations` | unsigned integer |
| `reason` | optional string; `size_limit` after rotation |

### `log_rotation_failed`

Severity: `low`. Windows collector.

The active log reached `max_bytes` but could not be moved to `<path>.1`, for
example because a reader opened it without `FILE_SHARE_DELETE`. The collector
keeps appending to the same file, so no record is lost and the chain continues
in it, and tries again after another `max_bytes`.

| Field | Type |
| --- | --- |
| `reason` | `"rename_failed"` |
| `win32_error` | unsigned integer |
| `max_bytes` | unsigned integer |
| `generations` | unsigned integer |
| `rotation_failures` | unsigned integer; failures so far in this session |

### `agent_started`

Severity: `info`.

Fields:

| Field | Type | Values |
| --- | --- | --- |
| `agent` | string | `anticheat-collector` |
| `version` | string | collector semantic version |
| `schema` | unsigned integer | `5` |
| `mode` | string | `user_telemetry` or `hybrid_kernel_user_telemetry` |
| `memory_write_access` | boolean | `false` |
| `terminates_target` | boolean | `false` |
| `interval_ms` | unsigned integer | configured scan interval |
| `once` | boolean | one-scan mode |
| `scan_budget_ms` | unsigned integer | performance threshold |
| `repeat_interval_ms` | unsigned integer | de-duplication interval |
| `pointer_bits` | unsigned integer | `32` or `64` |

### `collector_identity_observed`

Severity: `info`.

Fields:

- `path`;
- `file_sha256`;
- `file_size`;
- `reason`: `collector_identity_observed`.

Deployment must compare the digest with the signed release manifest. If the
collector file cannot be identified, `collector_identity_unavailable` is emitted
at `medium`. This is an identity signal, not in-process attestation; a server
nonce remains necessary against collector-process compromise.

### `collector_attestation_observed`

Severity: `info` for a complete matching image, `high` for a mismatch.

Written at startup and again after every scan, each time with a new
measurement but for the same challenge.

A collector that was given no challenge writes
`collector_attestation_unavailable` (`medium`) at startup and never answers. If
an answer fails, `collector_attestation_failed` (`high`) is written in its
place, and the next scan can still bring one. The shipper relies on this when
it [waits for the first answer](transport-integration.md#first-attestation-answer).

Fields:

- `scan_id`;
- `challenge_id`: 32-character server challenge identifier;
- `server_session_id`: challenge-reserved 32-character server session;
- `collector_version` and immutable `collector_build_id`;
- `nonce_sha256`: digest of the nonce; the nonce itself is never logged;
- `file_sha256`;
- `expected_mapped_sha256`;
- `observed_mapped_sha256`;
- `response_sha256`;
- `response_version`: `3`. Collectors up to 0.6.0 do not write this field or
  the `manifest_` fields; their response is version 2;
- `manifest_format`: the deployment manifest the collector had loaded when it
  answered: `none`, `ac-manifest-v1`, or `ac-manifest-v2`. A manifest that was
  rejected counts as `none`;
- `manifest_sequence` and `manifest_build_id`: from the signed manifest;
  `null` unless the format is `ac-manifest-v2`;
- `manifest_sha256`: digest of the manifest file; `null` for `none`;
- `executable_sections` and `executable_bytes`;
- `mapped_matches_disk`;
- `complete`;
- `normalization`: `pe_relocations_iat_unbacked_masked_v1`.

The version 3 response is
`SHA256("ac-collector-attestation-v3" || challenge_id || nonce ||
server_session_id || version_length_u8 || collector_version ||
collector_build_id || file_sha256 || observed_mapped_sha256 ||
manifest_format_u8 || manifest_sequence_u64be || manifest_build_id ||
manifest_sha256)`, where hash and identifier values after the domain are
decoded bytes. `manifest_format_u8` is `0` for `none`, `1` for
`ac-manifest-v1`, and `2` for `ac-manifest-v2`. A field that is `null` in the
event is hashed as zero bytes. The version 2 response has the domain
`ac-collector-attestation-v2` and ends after `observed_mapped_sha256`, so it
says nothing about the manifest. The receiver rejects one whose event has a
`manifest_` field that is not `null`.

The reference receiver compares the version, build, file, and normalized
mapped digests to its configured signed-release identity, optionally compares
the manifest with an expected one
([Transport integration](transport-integration.md#expected-manifest)), and
consumes each challenge for one session. It verifies the repeated answers of
that session in the same way, but they prove nothing about freshness, because
the nonce is the same. This remains software attestation and does not survive
a fully hostile kernel.

### `waiting_for_process`

Severity: `info`.

Fields:

- `process_name`: requested executable name.

### `wait_for_process_timed_out`

Severity: `info`.

Fields:

- `verdict`: `no_target`.

### `multiple_process_matches`

Severity: `low`.

Fields:

- `matches`: number of matching executable names;
- `selected_pid`: selected PID;
- `hint`: integration guidance.

Use `--pid` in production integrations to avoid name ambiguity.

### `target_opened`

Severity: `info`.

Fields:

- `path`;
- `granted_access`: hexadecimal Win32 access mask;
- `least_privilege`;
- `start_time_filetime`;
- `allow_roots`.

### `target_identity_mismatch`

Severity: `medium`.

The image path associated with the opened process does not match the requested
executable name. The collector does not scan the process.

### `allow_root_configured`

Severity: `info`.

Fields:

- `path`: one expected module root.

Directory membership is an operational classification, not cryptographic file
identity.

### `target_exited`

Severity: `info`.

The target process handle entered the signaled state.

### `agent_stopped`

Severity: `info`.

Fields:

- `scans`;
- `kernel_events`;
- `kernel_events_dropped`;
- `kernel_sequence_events_missing`;
- `kernel_module_mismatches`;
- `kernel_telemetry_complete`;
- `terminated_target`: always `false`;
- `log_write_failures`;
- `log_truncated_lines`;
- `log_rotation_failures` (Windows collector);
- `exit_code`.

## Kernel transport events

### `kernel_driver_connected`

Severity: `info`.

Fields:

| Field | Type |
| --- | --- |
| `protocol_version` | unsigned integer |
| `event_size` | unsigned integer |
| `queue_capacity` | unsigned integer |
| `target_pid` | unsigned integer |

This record confirms protocol validation and successful target registration.

### `kernel_driver_open_failed`

Severity: `medium`, or `high` when `--require-kernel` is active.

Fields:

- `win32_error`;
- `reason`: `required_sensor_unavailable`.

In `--kernel` mode the collector continues with user-mode telemetry. In
`--require-kernel` mode it exits.

### `kernel_target_registration_failed`

Severity: `high`.

The driver rejected `IOCTL_AC_SET_TARGET`. The payload contains the Win32
error code returned by `DeviceIoControl` and one of these reasons:

| `reason` | Condition |
| --- | --- |
| `target_exited` | The target process has already exited. The driver returns `STATUS_PROCESS_IS_TERMINATING` (Win32 `5`); the collector confirms the exit through its own process handle. |
| `session_conflict` | Win32 `5` while the target is still running: another session owns the driver. |
| `target_not_found` | Win32 `87`: no process has the target PID. |
| `session_registration_rejected` | Any other error. |

### `kernel_previous_session_abandoned`

Severity: `high`.

The driver set `AC_DRIVER_EVENT_FLAG_PREVIOUS_SESSION_ABANDONED` on the
`TARGET_CHANGED` event that opened this session: the previous session ended
because its collector's device handle was closed without clearing the target,
which happens when that collector crashes or is terminated. The record is
emitted in addition to `kernel_target_changed`.

Fields:

- `driver_sequence`;
- `abandoned_owner_pid`: PID of the process that registered the abandoned
  session;
- `sessions_abandoned`: sessions released this way since the driver loaded;
- `reason`: `owner_handle_closed_without_clear`;
- `previous_session_complete`: `false`;
- `possible_attack`: `collector_termination`.

Kernel telemetry for the previous session's target ended when its collector
stopped; consumers should treat that session's kernel evidence as incomplete.

### Kernel callback event envelope

The following event identifiers use the same detail contract:

- `kernel_target_changed`;
- `kernel_process_created`;
- `kernel_process_exited`;
- `kernel_image_loaded`;
- `kernel_system_image_loaded`;
- `kernel_process_handle_requested`;
- `kernel_thread_created`;
- `kernel_thread_exited`;
- `kernel_event_unknown`.

Fields:

| Field | Type | Contract |
| --- | --- | --- |
| `driver_sequence` | unsigned integer | Monotonic sequence assigned in the driver. |
| `kernel_timestamp_100ns` | unsigned integer | System time in 100-nanosecond intervals. |
| `type` | unsigned integer | `AcDriverEventType`. |
| `flags` | unsigned integer | `AC_DRIVER_EVENT_FLAG_*` bitmask. |
| `parent_pid` | unsigned integer | Available for process creation. |
| `status` | string | NTSTATUS formatted as hexadecimal. |
| `image_base` | string | 64-bit hexadecimal address. |
| `image_size` | unsigned integer | Mapped image size. |
| `path` | string | Bounded image path; may be empty. |
| `source` | string | `kernel_callback`. |
| `verdict` | string | `telemetry_only`. |

Driver event types:

| Value | Identifier |
| --- | --- |
| `1` | `AC_DRIVER_EVENT_TARGET_CHANGED` |
| `2` | `AC_DRIVER_EVENT_PROCESS_CREATED` |
| `3` | `AC_DRIVER_EVENT_PROCESS_EXITED` |
| `4` | `AC_DRIVER_EVENT_IMAGE_LOADED` |
| `5` | `AC_DRIVER_EVENT_PROCESS_HANDLE` |
| `6` | `AC_DRIVER_EVENT_THREAD_CREATED` |
| `7` | `AC_DRIVER_EVENT_THREAD_EXITED` |

`kernel_process_created` may describe a direct child of the registered target.
In that case the envelope `pid` is the child PID and `details.parent_pid` is
the registered target PID.

`kernel_system_image_loaded` describes a system-mode image loaded after the
target session was registered. Its envelope `pid` is `0` and the system-image
flag is set. The callback does not replay earlier driver loads and does not
observe manual mappings that bypass the operating-system image loader.

Driver event flags:

| Bit | Identifier |
| --- | --- |
| `0x00000001` | `AC_DRIVER_EVENT_FLAG_PATH_TRUNCATED` |
| `0x00000002` | `AC_DRIVER_EVENT_FLAG_SYSTEM_IMAGE` |
| `0x00000004` | `AC_DRIVER_EVENT_FLAG_PATH_UNAVAILABLE` |
| `0x00000008` | `AC_DRIVER_EVENT_FLAG_HANDLE_DUPLICATE` |
| `0x00000010` | `AC_DRIVER_EVENT_FLAG_KERNEL_HANDLE` |
| `0x00000020` | `AC_DRIVER_EVENT_FLAG_PREVIOUS_SESSION_ABANDONED` |

### `kernel_process_handle_requested`

Severity: `medium` for read access and `high` when the request contains
termination, remote-thread, VM write/operation, duplicate-handle, or
suspend/resume rights.

Fields:

- `driver_sequence` and `kernel_timestamp_100ns`;
- `requestor_pid` and `target_pid`;
- `operation`: `create` or `duplicate`;
- `original_access` and `observed_access`;
- `kernel_handle`;
- `requestor_path`;
- `source`: `ob_callback`;
- `verdict`: `telemetry_only`.

The callback does not remove access rights or reject the operation.

### Thread lifecycle and correlation

`kernel_thread_created` and `kernel_thread_exited` contain `thread_id`,
`creator_pid`, and the best-effort `start_address`. The collector retains
creation observations until the next module snapshot.

The driver reports only the thread ID. The collector opens the thread when it
drains the queue, which can be one poll interval or more after creation, so it
checks the thread it opened before using its start address: the thread must
belong to the target (`GetProcessIdOfThread`), and its creation time
(`GetThreadTimes`) must be within one second of the driver's
`kernel_timestamp_100ns`. When either check fails, the ID was reused by
another thread, and `kernel_thread_created` reports `start_address` `0x0`.

Each creation observation that does not start inside a loader-visible module
produces one of these events at the next scan:

| Event | Severity | `reason` | Meaning |
| --- | --- | --- | --- |
| `kernel_thread_start_unlinked` | `high` | `thread_start_outside_loader_modules` | The target's thread was resolved, and its start address is outside every loader-visible module. |
| `kernel_thread_start_unavailable` | `info` | `thread_exited_before_query` | `OpenThread` failed with `ERROR_INVALID_PARAMETER`: the thread exited, and its last handle was closed, before the collector looked it up. |
| `kernel_thread_start_unavailable` | `low` | `thread_query_access_denied` | `OpenThread` failed with `ERROR_ACCESS_DENIED`: the thread exists but cannot be queried. |
| `kernel_thread_start_unavailable` | `low` | `thread_query_failed` | Any other failure to open the thread or to read its owner, creation time or start address. |
| `kernel_thread_start_tid_reused` | `info` | `thread_id_reused` | The ID now names a different thread. `reuse_evidence` is `foreign_process` when that thread belongs to `observed_owner_pid`, another process, or `creation_time_mismatch` when it belongs to the target but was created at another time. |

All of them carry `scan_id`, `driver_sequence`, `thread_id`, `creator_pid`,
`start_address`, `reason` and `start_address_available`;
`kernel_thread_start_tid_reused` adds `reuse_evidence` and
`observed_owner_pid`. Only `kernel_thread_start_unlinked` carries a nonzero
`start_address`: the address of a reused ID belongs to another thread and is
never reported.

Before this classification, a thread that exited was reported as `low`
`kernel_thread_start_unavailable` with `reason`
`thread_start_outside_loader_modules`, and a reused ID could produce a false
`kernel_thread_start_unlinked`. A thread that exited, or whose ID was reused,
left nothing for the collector to inspect, so it is a coverage gap rather than
evidence and is recorded at `info`; a live thread that cannot be queried
stays `low`. A thread that runs and exits within one poll interval is also how
injected code avoids this check; until the driver captures the start address
itself, consumers that want to weigh such threads can count
`thread_exited_before_query` per session.

`kernel_thread_scan_correlation` summarizes the scan: `threads_observed`,
`starts_inside_loader_modules`, `starts_suspicious_or_unavailable` (every
class above), `starts_outside_loader_modules`, `threads_exited_before_query`,
`thread_ids_reused` and `observations_omitted`. Any of these classes sets
`telemetry_complete` to `false` for the session.

## System threat sensor events

### `kernel_attack_surface_posture`

Severity: `info` through `high`, based on explicitly configured values.

Fields:

- `configured_vulnerable_driver_blocklist`;
- `configured_hvci`;
- `configured_vbs`;
- `configured_run_as_ppl`;
- `source`: `registry`;
- `source_trust`: `untrusted_user_mode`;
- `verdict`: `telemetry_only`.

Values are `enabled`, `disabled`, or `unknown`. Registry absence is reported
as `unknown`; the collector does not infer active boot state from a missing
value. An explicitly disabled vulnerable-driver blocklist is `high`. Disabled
HVCI or VBS is `medium`. This event is not an enforcement decision.

### `kernel_runtime_trust_posture`

Severity: `info` when the strict runtime policy is satisfied, otherwise
`high`.

Fields:

- `query_complete`;
- `secure_boot`;
- `code_integrity_options`;
- `code_integrity_enabled`;
- `test_signing_allowed`;
- `debug_mode_enabled`;
- `hvci_kernel_enforced`;
- `secure_kernel_policy_satisfied`;
- `source_trust`: `local_kernel_reported`.

`--require-secure-kernel` fails closed unless Secure Boot, kernel Code
Integrity, and kernel HVCI enforcement are active and test-signing and debug
modes are absent. The values are local posture evidence, not remote hardware
attestation.

### `known_threat_indicator_observed`

Severity: `medium` or `high`.

Fields:

- `indicator_set`: versioned source-revision identifier;
- `category`: `process_image`, `dos_device`, or `native_device`;
- `indicator`;
- `observed_name`;
- `observed_pid`;
- `first_seen`;
- `occurrences`;
- `source_trust`: `untrusted_user_mode`;
- `verdict`: `signal_only`.

Indicators identify a known implementation revision. Names and device links
are renameable and must be correlated with behavioral and kernel telemetry.

### `external_overlay_candidate`

Severity: `medium`.

Fields:

- `owner_pid` and `target_pid`;
- `topmost`, `transparent`, `layered`, and `no_activate`;
- `ui_access`;
- `capture_excluded`;
- `overlap_per_mille`;
- `source_trust`: `untrusted_user_mode`;
- `verdict`: `signal_only`.

The classifier requires a topmost transparent window overlapping at least 85
percent of the target, an overlay-compatible extended style, and either a
UIAccess token or capture exclusion. Legitimate accessibility and overlay
software can match; the event is never sufficient for an automatic sanction.

### `threat_sensor_scan_completed`

Severity: `info`.

The record contains inventory counts, observed and suppressed signal counts,
indirect-dispatch candidates, and independent completion flags for process,
DOS-device, native Object Manager device, and window inventories. Any false
completion flag is a coverage gap for that scan.

### `kernel_event_queue_overflow`

Severity: `high`.

Fields:

- `events_dropped`: cumulative overwritten-event count;
- `newly_dropped`: increase since the previous statistics read;
- `queue_depth`;
- `queue_capacity`;
- `telemetry_complete`: `false`;
- `possible_attack`: `event_flooding`;
- `required_action`: `invalidate_session_evidence`.

The driver overwrites the oldest event when the fixed queue is full. The
counter is read through `IOCTL_AC_GET_STATS`, independently of the event queue,
before and after every drain pass. Any increase means the kernel event stream
for that session is incomplete.

### `kernel_event_queue_saturated`

Severity: `medium`.

The queue reached its capacity but the statistics read has not yet observed an
increase in `events_dropped`. This is an early pressure signal, not proof that
evidence was lost.

### `kernel_event_sequence_gap`

Severity: `high`.

Fields:

- `expected_sequence`;
- `observed_sequence`;
- `events_missing`;
- `telemetry_complete`: `false`.

The collector validates the driver's independent session sequence in addition
to the drop counter. Duplicate or decreasing sequences are rejected as
malformed protocol data.

### `kernel_callback_health_degraded`

Severity: `high`.

The driver statistics callback mask differs from `15`, which means at least one
of the process, image-load, thread, or process-handle callbacks is inactive. A
transition back to the expected mask is reported as
`kernel_callback_health_restored`.

### `kernel_user_module_mismatch`

Severity: `medium`.

A kernel image-load callback reported an image base that was absent from the
next Toolhelp module snapshot. Valid short-lived loads can produce this event;
it can also indicate user-mode API interception or module hiding. Consumers
must correlate it with lifetime and policy data before enforcement.

### `kernel_user_scan_correlation`

Severity: `info`.

Summary fields include `kernel_images_observed`,
`visible_in_user_snapshot`, `missing_from_user_snapshot`,
`observations_omitted`, and `user_mode_trust`.

`kernel_correlation_coverage_gap` is high severity when the bounded
observation or mismatch-report capacity is exceeded.

### `kernel_event_read_failed`

Severity: `high`.

The IOCTL read or statistics request failed, or the returned protocol data was
malformed. The collector closes the driver handle after this record.

## User-mode scan events

### `scan_completed`

Severity: `info`.

Fields:

| Field | Type |
| --- | --- |
| `scan_id` | unsigned integer |
| `duration_ms` | unsigned integer |
| `modules` | unsigned integer |
| `module_list_truncated` | boolean |
| `modules_outside_allowed_roots` | unsigned integer |
| `regions_visited` | unsigned integer |
| `executable_regions` | unsigned integer |
| `suspicious_regions` | unsigned integer |
| `query_failures` | unsigned integer |
| `read_failures` | unsigned integer |
| `probe_bytes` | unsigned integer |
| `events_emitted` | unsigned integer |
| `events_suppressed` | unsigned integer |
| `dedup_entries` | unsigned integer |
| `dedup_saturated_events` | unsigned integer |
| `integrity_modules_checked` | unsigned integer |
| `integrity_modules_unavailable` | unsigned integer |
| `integrity_blocks_checked` | unsigned integer |
| `integrity_blocks_modified` | unsigned integer |
| `integrity_unreadable_blocks` | unsigned integer |
| `integrity_iat_slots_checked` | unsigned integer |
| `integrity_iat_hooks` | unsigned integer |
| `integrity_export_slots_checked` | unsigned integer |
| `integrity_export_hooks` | unsigned integer |
| `integrity_modules_partial` | unsigned integer |
| `integrity_modules_skipped` | unsigned integer |
| `integrity_file_changes` | unsigned integer |
| `integrity_hotpatches` | unsigned integer |
| `integrity_guard_slots_checked` | unsigned integer |
| `integrity_guard_hooks` | unsigned integer |
| `region_events_omitted` | unsigned integer |
| `coverage_epoch` | unsigned integer |
| `coverage_epoch_regions_visited` | unsigned integer |
| `coverage_oldest_unvisited_ms` | unsigned integer |
| `regions_deferred` | unsigned integer lower bound |
| `random_source_available` | boolean |
| `region_scan_truncated` | boolean |
| `integrity_bytes` | unsigned integer |
| `integrity_baselines` | unsigned integer |
| `complete` | boolean |
| `source` | `user_mode_win32_api` |
| `source_trust` | `untrusted` |

Consumers should monitor the expected event cadence. Missing
`scan_completed` records indicate a stopped collector, blocked collector, or
lost transport.

A sustained `integrity_modules_checked` of zero while `modules` is nonzero
indicates that module validation is disabled or permanently budget-starved.

### `scan_coverage_gap`

Severity: `medium`.

Emitted whenever a module, region, memory-read, query, or integrity condition
prevents a structurally complete scan. Fields:

- `scan_id`;
- `module_list_truncated`;
- `module_snapshot_empty`;
- `region_scan_truncated`;
- `region_events_omitted`;
- `coverage_epoch`, `coverage_epoch_regions_visited`,
  `coverage_oldest_unvisited_ms`, and `regions_deferred`;
- `query_failures`;
- `read_failures`;
- `integrity_disabled`;
- `integrity_modules_unavailable`;
- `integrity_unreadable_blocks`;
- `integrity_modules_partial`;
- `integrity_modules_skipped`;
- `possible_user_mode_api_interference`;
- `reason`: `scan_coverage_incomplete`.

Region traversal starts at a CSPRNG-selected address and retains a cursor across
bounded scans. It completes the current address-space epoch before selecting a
new random start. Finding emission uses a persistent cyclic window, so a stable
finding omitted by the 64-event cap is visited in a later window instead of
being permanently displaced by lower-address decoys. Cursor and seed values
are intentionally not exposed.

### `scan_random_source_unavailable`

Severity: `high`. The collector could not obtain CSPRNG bytes for coverage
ordering. Scanning continues with bounded deterministic continuation and the
session exposes `random_source_available:false`.

### `scan_schedule_random_source_unavailable`

Severity: `high`. Schedule randomization failed and the collector uses the
configured minimum delay, causing an earlier scan rather than a coverage gap.

### `scan_budget_exceeded`

Severity: `low`.

Fields:

- `scan_id`;
- `duration_ms`;
- `budget_ms`;
- `breaches`: cumulative breach count.

### Operational failure events

Examples:

- `scan_failed`;
- `open_process_failed`;
- `query_process_path_failed`;
- `derive_game_directory_failed`;
- `wait_failed`;
- `context_init_failed`.

Win32 failure records contain:

- `win32_error`;
- `message`.

## Detection events

### `module_outside_allowed_roots`

Severity: `low`.

Fields:

| Field | Type |
| --- | --- |
| `scan_id` | unsigned integer |
| `path` | string |
| `base` | hexadecimal string |
| `size` | unsigned integer |
| `file_sha256` | string or `null` |
| `file_size` | unsigned integer |
| `reason` | `outside_allowed_roots` |
| `verdict` | `signal_only` |
| `first_seen_scan_id` | unsigned integer |
| `occurrences` | unsigned integer |
| `suppressed_since_last_report` | unsigned integer |

### `suspicious_executable_region`

Severity: `low`, `medium`, or `high`.

Fields:

| Field | Type |
| --- | --- |
| `scan_id` | unsigned integer |
| `base` | hexadecimal string |
| `size` | unsigned integer |
| `protect` | unsigned integer |
| `type` | `image`, `mapped`, `private`, or `unknown` |
| `backed_by_loaded_module` | boolean |
| `pe_header` | boolean |
| `pe_machine` | hexadecimal string |
| `content_sha256_4k` | string or `null` |
| `reason` | classification identifier |
| `verdict` | `signal_only` |
| `first_seen_scan_id` | unsigned integer |
| `occurrences` | unsigned integer |
| `suppressed_since_last_report` | unsigned integer |

Classification identifiers:

| Reason | Default severity | Meaning |
| --- | --- | --- |
| `image_not_in_loader_list` | `high` | Executable `MEM_IMAGE` region absent from the loader-visible module index. |
| `mapped_executable_outside_module` | `medium` | Executable mapped region outside known module ranges. |
| `private_executable` | `medium` | Executable private memory. |
| `private_writable_executable` | `medium` | Writable and executable private memory. |
| `writable_executable_inside_module` | `low` | Writable executable region inside a known module. |
| `executable_memory_unknown_type` | `medium` | Executable region with an unclassified memory type. |

An executable region outside a loader-visible module is emitted as `high` when
the bounded content probe finds a valid PE header.

## Module integrity events

The collector reconstructs the bytes the loader is expected to place at each
executable section of a loader-visible module, and at each read-only control
table the loader and runtime consult, normalises the differences the loader
legitimately introduces, and compares 4 KiB blocks by SHA-256.

Compared ranges:

- every executable section (`IMAGE_SCN_MEM_EXECUTE` or `IMAGE_SCN_CNT_CODE`);
- the exception directory (`RUNTIME_FUNCTION` entries);
- from the load configuration: the SafeSEH handler table (x86), the CFG
  function, IAT-entry and long-jump tables, and the EH continuation table;
- the TLS callback array, including its null terminator.

A control table that overlaps an executable section is covered by the
section comparison and not compared twice.

Normalisation applied before comparison:

- base relocations for the observed load delta (`HIGHLOW`, `DIR64`);
- import address tables from the IAT directory and every `FirstThunk` array;
- delay-import address tables and module handle slots;
- slots the loader writes after mapping: the security cookie, the TLS index,
  and the CFG check and dispatch, XFG, guarded `memcpy` and return-flow
  function pointers. The function pointers are validated by target instead
  (`guard_function_pointer_hook`);
- section bytes with no file backing (`SizeOfRawData` below `VirtualSize`);
- relocation forms this build cannot apply, which are excluded rather than
  reported.

Not normalised: dynamic value relocations (the load configuration's DVRT,
used for import call optimisation, retpoline and ARM64X fix-ups) and the
Windows hot-patch table. `module_identity_observed` states whether an image
declares either, so a server can attribute section findings in those images.

Hot-patch contract. Exactly one in-place patch form is recognised, the
classic `/hotpatch` layout: the file has 5 identical padding bytes (`0xCC` or
`0x90`) before a function entry; memory has `E9 rel32` in that padding and
`EB F9` (a 2-byte jump back into it) at the entry; and no other byte in the
window around the entry differs. A patch split across two comparison blocks
is recognised from either block. When the jump target lies inside a
loader-visible module the change is reported as `module_hotpatch_observed`
(`low`) instead of `module_section_modified`; when it lies anywhere else the
block is reported as `module_section_modified` with `pattern`
`hotpatch_outside_loaded_modules`. A padding jump without the entry switch,
a 5-byte jump written over the entry, or any additional difference is an
ordinary section modification.

The disk-derived baseline is computed once per module load base and cached.
Every scan rechecks the file volume, file index, size, and last-write time.
Unloaded-module baselines are pruned and unavailable baselines are retried.

### `module_identity_observed`

Severity: `info`.

Emitted once for every loader-visible module baseline, including modules inside
allowed roots. Fields:

- `path`, `module_base`;
- `file_sha256`, `file_size`, `file_time`;
- `volume_serial`, `file_index`;
- `load_config`, `tls_directory`, `exception_directory`: `absent`, `present`,
  or the parse status (`truncated`, `malformed`) of a directory that could not
  be used;
- `control_tables`: number of control tables found;
- `guard_flags`: the load configuration's `GuardFlags`, hexadecimal;
- `dynamic_value_relocations`, `hotpatch_table`: booleans, true when the image
  declares loader transformations that are not normalised (see above);
- `reason`: `module_identity_observed`.

The server must compare this identity with the control-plane-pinned application
manifest. Directory membership alone is not a trust decision.

### Trusted manifest events

`trusted_manifest_loaded` records the manifest SHA-256, entry count
(`module` and `driver` entries; for `ac-manifest-v2` also
`publisher_entries`),
`manifest_format`, and `trust_source`. For `ac-manifest-v1` the trust source
is `control_plane_hash_pin`. For `ac-manifest-v2` it is `offline_signature` or
`offline_signature_and_hash_pin`, and the record also contains `application`,
`build_id`, `sequence`, `not_before`, `not_after`, the signing `key_id`, and
the `minimum_sequence` enforced by the collector. The server should reject a
session whose `sequence` is lower than the highest sequence it has accepted for
the same application; `tools/reference_receiver.py` implements this as the
manifest ledger described in [transport-integration.md](transport-integration.md).

`trusted_manifest_rejected` is `high`. A signed manifest rejection carries
`reason`, `manifest_format`, `minimum_sequence`, and `trusted_keys`; `reason`
is one of `malformed`, `unknown_key`, `bad_signature`, `not_yet_valid`,
`expired`, `rollback`, `entry_rejected`, `hash_pin_mismatch`, `unreadable`, or
`invalid_trust_configuration`. An unsigned manifest rejection carries the
Win32 error. `trusted_manifest_unavailable` is `medium` because module and
driver identity remains telemetry rather than authorization.

`module_manifest_violation` and `kernel_driver_manifest_violation` are `high`
when an observed file is absent from the pinned manifest or its SHA-256 does
not match. A driver whose file cannot be hashed is `medium`. These remain
signals because the endpoint can tamper with user-mode observations.

Both events carry `path`, `file_sha256` (`null` when the file was not
hashed), `file_size`, `manifest_sha256`, and `reason`. A manifest entry is
found by kind and file name (case-insensitive) and then checked in this
order; the first failed check is the `reason`:

| `reason` | Severity | Meaning |
| --- | --- | --- |
| `module_not_in_manifest`, `driver_not_in_manifest` | `high` | No entry of this kind names the file. |
| `manifest_size_mismatch` | `high` | The entry has `size=` and the file size differs. Decided from file metadata before the file is read: `file_sha256` is `null` and the file is not hashed. Adds `expected_size`. |
| `manifest_hash_mismatch` | `high` | The SHA-256 differs. |
| `manifest_path_mismatch` | `medium` | The bytes match, but the entry has `path=` and the file was loaded from another location. Adds `expected_path` (the `path=` value, `/`-separated, relative to the application directory). |
| `manifest_publisher_mismatch` | `high` | No module entry names the file, a `publisher` pattern matches it, and its signature (embedded, or from a catalog that lists the file) verifies, but no matching `publisher` entry names its signer. |
| `manifest_publisher_unsigned` | `high` | As above, but the file has no embedded Authenticode signature and no system catalog lists it. |
| `manifest_signature_invalid` | `high` | As above, but the signature does not verify or its chain is not trusted (for example a modified file, an untrusted root, or an explicitly distrusted certificate). |
| `manifest_signature_unverified` | `medium` | As above, but the check could not complete, for example because the file could not be opened, changed after it was hashed, or the catalog lookup failed. |
| `driver_hash_unavailable` | `medium` | A driver that could not be hashed. |

The four publisher reasons add `signer_sha256` (SHA-256 of the leaf
signing certificate) and `signer_subject` (its simple display name), both
`null` unless the signature verified; `authenticode_status`, the
`WinVerifyTrust` result as `0x`-prefixed hex (`0x00000000` when it
verified), or the error of the step that stopped the check; and
`signature_source`: `embedded` when the result is about the file's own
signature, `catalog` when it is about the signature of a system catalog
that lists the file's hash (the signer fields then describe the catalog's
signer), or `null` when neither was found or the check stopped before
either could be examined. See
[Publisher entries](manifest.md#publisher-entries).

`manifest_path_mismatch` is `medium` because the file is authentic; it
signals a copy loaded from an unexpected directory, for example a planted
DLL search-order copy. The application directory is the directory of the
target's main executable as the collector observes it; paths compare
case-insensitively, without resolving links, short names, or junctions, so a
legitimate load through such an alias is reported rather than accepted.

For modules, the size check runs when a module's integrity baseline is
built, so a module too large or unreadable for the baseline is still checked
against `size=`. The `module_identity_observed` event of the same module
follows only when the baseline succeeds.

`loaded_kernel_driver_observed` contains image base, normalized path, optional
SHA-256, file size, and source `psapi_startup_snapshot`.
`loaded_kernel_driver_snapshot_completed` reports inventory completeness and
is incomplete when PSAPI does not expose a path for every returned driver.

### Indirect dispatch validation

The following configured-watch events are `high`:

- `dispatch_pointer_outside_loader_modules`;
- `vtable_storage_outside_loader_modules`;
- `vtable_entry_outside_loader_modules`;
- `target_wndproc_outside_loader_modules`.

Fields include module name, configured slot RVA, resolved slot/table address,
entry index, destination, and reason. `dispatch_watch_unavailable` is `low`.
`dispatch_watch_coverage_gap` reports findings omitted by the per-scan event
budget.

### Linux-specific events

The Linux procfs collector emits:

- `linux_suspicious_executable_mapping`;
- `linux_target_traced`;
- `linux_foreign_target_mem_open`;
- `linux_uinput_owner_observed`;
- `linux_kernel_audit_connected`;
- `linux_process_vm_access_observed`;
- `linux_kernel_audit_rotated`;
- `linux_kernel_audit_lost`;
- `linux_kernel_audit_unavailable`.

`linux_process_vm_access_observed` contains `scan_id`, `actor_pid`, operation,
success state, executable, source `linux_audit`, and verdict `signal_only`.
Successful `process_vm_writev` is `high`; reads and failed attempts are
`medium`. `linux_kernel_audit_unavailable` is a capability gap: procfs alone
cannot identify callers of these system calls.

The audit sensor starts at the end of the log and parses only complete,
newline-terminated records. `linux_kernel_audit_rotated` (`medium`) is emitted
when the log is replaced by a file with a different `(st_dev, st_ino)`
(`reason` `rotated`; the old file was read to its end first) or shrinks below
the read offset (`reason` `truncated`, copytruncate). It contains `scan_id`,
`reason`, `previous_device`, `previous_inode`, `previous_offset`,
`partial_record_discarded`, source `linux_audit`, and verdict
`possible_coverage_gap`: records are missed if the log rotates more than once
between two scans. A log path that is missing on two consecutive scans is
reported as `linux_kernel_audit_lost`.

### `module_file_identity_changed`

Severity: `high`.

The file identity changed after its baseline was created. The cached baseline
is discarded and rebuilt; the mapped executable bytes are then compared with
the new file identity.

### `module_section_modified`

Severity: `high`.

Fields:

| Field | Type | Contract |
| --- | --- | --- |
| `path` | string | Module file path. |
| `module_base` | hexadecimal string | Observed load base. |
| `section` | string | Section name, for example `.text`. |
| `block_rva` | hexadecimal string | RVA of the 4 KiB comparison block. |
| `block_size` | unsigned integer | Compared byte count. |
| `modified_rva` | hexadecimal string or `null` | RVA of the first differing byte. `null` when the file changed between baseline and report. |
| `expected_sha256` | string | Block digest derived from the file on disk. |
| `observed_sha256` | string | Block digest read from process memory. |
| `expected_bytes` | string | Up to 16 hexadecimal bytes at `modified_rva`. |
| `observed_bytes` | string | Same window as observed in memory. |
| `pattern` | string | `unclassified`, or `hotpatch_outside_loaded_modules` when the change has the hot-patch shape but jumps outside every loaded module. |
| `hotpatch_target` | hexadecimal string | Present only with `hotpatch_outside_loaded_modules`: the jump target. |
| `reason` | `executable_section_modified` | |

`expected_bytes` and `observed_bytes` are omitted when `modified_rva` is
`null`.

This is the detection for inline hooks, trampolines, and single-instruction
patches that leave the loader module list intact.

Known legitimate producers: packers and DRM that decrypt sections at runtime,
debuggers holding software breakpoints, and Windows dynamic value relocations
applied to some system images (`dynamic_value_relocations:true` in the
module's `module_identity_observed`). Validate against a supported build
before any rule derived from this event influences a user-facing decision.

### `module_hotpatch_observed`

Severity: `low`.

A change matching the hot-patch contract whose jump lands inside a
loader-visible module. It is counted in `integrity_hotpatches`, not
`integrity_blocks_modified`. Fields:

- `path`, `module_base`;
- `section`;
- `entry_rva`: the patched function entry;
- `padding_rva`: start of the 5-byte padding holding the jump;
- `padding_byte`: `0xcc` or `0x90`, the padding in the file;
- `target`: jump target;
- `target_module`: path of the module containing `target`;
- `reason`: `hotpatch_into_loaded_module`.

Operating-system and vendor hot patches land in signed images. A redirect
into a module the application does not ship is visible here and, through
`target_module`, in `module_outside_allowed_roots` and the manifest events.

### `module_control_table_modified`

Severity: `high`.

A control table differs from the file after relocation. Fields:

| Field | Type | Contract |
| --- | --- | --- |
| `path`, `module_base` | | As above. |
| `section` | string | Section containing the start of the table; empty when the table starts in the headers. |
| `table` | string | `exception_directory`, `safeseh_handlers`, `cfg_function_table`, `cfg_iat_entry_table`, `cfg_longjump_table`, `eh_continuation_table`, or `tls_callbacks`. |
| `table_rva` | hexadecimal string | Start of the table. |
| `table_size` | unsigned integer | Compared bytes, including the TLS terminator. |
| `entry_index` | unsigned integer or `null` | Index of the entry holding `modified_rva`; `null` when unknown. |
| `block_rva`, `block_size` | | The 4 KiB comparison block. |
| `modified_rva` | hexadecimal string or `null` | First differing byte. |
| `expected_sha256`, `observed_sha256` | string | Block digests. |
| `expected_bytes`, `observed_bytes` | string | Up to 16 bytes at `modified_rva`; empty when it is `null`. |
| `reason` | `control_table_modified` | |

A rewritten exception directory redirects unwinding and exception handlers;
an added or changed TLS callback runs code on every new thread; edited
SafeSEH, CFG or EH continuation tables widen the set of accepted targets.

### `module_control_table_anomaly`

Severity: `medium`. Emitted once per module baseline. Describes the file on
disk, not process memory. Fields:

- `path`, `module_base`;
- `table`: a table name as above, or `load_config`, `tls_directory`,
  `exception_directory` for a directory that could not be parsed;
- with `reason` `runtime_directory_malformed`: `status`, the parse status;
- with `reason` `control_table_entry_outside_executable_section`: `table_rva`,
  `entries`, `validated_entries` (at most 1,048,576 per table) and
  `invalid_entries`, the entries that do not point into an executable
  section of the image.

Every directory field is bounds-checked against the file and `SizeOfImage`;
a malformed directory contributes no tables or slots and the rest of the
module is still validated.

### `guard_function_pointer_hook`

Severity: `high`.

A loader-written function pointer neither holds its relocated on-disk value
nor points into a loader-visible module. Overwriting
`__guard_check_icall_fptr` with a stub, for example, disables Control Flow
Guard for the module. Fields:

- `path`, `module_base`;
- `slot`: `guard_check_icall`, `guard_dispatch_icall`,
  `guard_xfg_check_icall`, `guard_xfg_dispatch_icall`,
  `guard_xfg_table_dispatch_icall`, `guard_memcpy`,
  `guard_rf_failure_routine`, or `guard_rf_verify_stack_pointer`;
- `slot_rva`;
- `target`: pointer read from the slot;
- `expected`: the relocated on-disk value;
- `reason`: `guard_pointer_outside_loaded_modules`.

At most 16 are reported per module and scan, and the reads count against the
integrity byte budget.

### `import_table_hook`

Severity: `high`.

Fields:

- `path`, `module_base`;
- `slot_rva`: RVA of the import thunk;
- `target`: pointer read from that thunk;
- `delay_load`: boolean;
- `reason`: `iat_entry_outside_loaded_modules`.

Emitted only when a thunk resolves outside every loader-visible module range.
An import redirected into another loaded module is not reported here, because
that module is already classified by `module_outside_allowed_roots`.

### `export_table_hook`

Severity: `high`.

Fields:

- `path`, `module_base`;
- `export_index`: index into the export address table;
- `expected_rva`, `observed_rva`;
- `outside_image`: boolean, true when `observed_rva` exceeds `SizeOfImage`;
- `reason`: `export_entry_modified`.

### `module_integrity_unavailable`

Severity: `low`.

Fields:

- `path`, `module_base`;
- `reason`: one of `file_unreadable_or_too_large`, `truncated`, `not_pe`,
  `unsupported`, `malformed`, `import_table_malformed`, `out_of_memory`, or
  `baseline_budget_exceeded`.

A module that cannot be validated is a coverage gap, not a clean result.
Unavailable entries are retried periodically. Consumers should track the ratio
of unavailable, partial, and skipped modules to checked modules.

## De-duplication

The collector emits a finding on first observation. It suppresses equivalent
findings until `--repeat-interval-ms` expires, then emits the finding with
updated occurrence counters.

Fingerprints:

- modules: case-insensitive path;
- executable regions with a PE header: bounded content hash;
- executable regions without a PE header: reason, protection, and size bucket;
- integrity findings: case-insensitive path and the event-specific payload, so
  a modified block is reported once per block rather than once per scan.

The table contains 4096 entries. When saturated, findings are emitted without
suppression and `dedup_saturated_events` increases.

## Consumer requirements

Consumers must:

1. validate the schema version;
2. parse one line as one record;
3. order records by `seq`;
4. verify the integrity chain before relying on retained local records;
5. retain unknown event identifiers;
6. use `reason` as the stable classifier and `severity` as a configurable
   priority;
7. monitor sequence gaps, kernel dropped-event counters, and scan cadence;
8. correlate kernel and user-mode records by target PID, session, and time;
9. keep account or session enforcement outside the collector.
