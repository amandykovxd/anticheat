# Security Model

## Scope

This repository contains:

- an optional Windows kernel telemetry driver;
- a user-mode process scanner and event collector;
- a local tamper-evident JSONL logger;
- an asynchronous authenticated transport sidecar;
- a Windows service host and collector/shipper watchdog;
- a reference remote anchor receiver;
- an audit-only correlation rules engine;
- a log-chain verification utility.

The system produces telemetry for an explicitly registered target process.
Enforcement, account actions, production identity provisioning, and
production policy are outside the repository.

## Trust boundaries

```text
Kernel boundary
  AcTelemetry.sys
  process/image/thread/handle callbacks
  bounded event queue
  SYSTEM-only device ACL
           |
           | versioned METHOD_BUFFERED IOCTL
           v
User boundary
  anticheat.exe
  target process read handle
  local JSONL output
  session_watchdog.py
  bounded paired restart
           |
           v
Integrator boundary
  file ownership
  telemetry_shipper.py
  authenticated TLS transport
  reference_receiver.py anchors
  correlation and policy
```

The kernel driver is trusted to report callback data and queue-health
counters. The collector is trusted to validate the driver protocol, classify
user-space memory, and serialize events. A local administrator can replace,
stop, or alter both components and must be included in the deployment threat
model.

The watchdog validates configured collector and shipper SHA-256 identities
before each launch, retains PID plus creation-time identity, and reports
terminal state to the receiver. The native service runs as LocalSystem but
launches the supervisor with nonessential privileges disabled and a
kill-on-close job object. This separates accidental or same-user process loss
from target behavior; it does not resist a hostile LocalSystem administrator or
kernel component. The receiver's independently evaluated heartbeat deadline is
authoritative when the local watchdog is unavailable.

## Kernel driver security properties

The current driver:

- registers `PsSetCreateProcessNotifyRoutineEx`;
- registers `PsSetLoadImageNotifyRoutine`;
- registers `PsSetCreateThreadNotifyRoutine`;
- registers `ObRegisterCallbacks` for telemetry-only process-handle access;
- unregisters all callbacks before unload;
- records image events only for one registered PID and process creation for
  that PID's direct children;
- uses a fixed-capacity nonpaged queue;
- exposes only fixed-size, versioned structures;
- uses `METHOD_BUFFERED` for all IOCTLs;
- validates input size, protocol version, reserved fields, session ID, and
  target PID, and rejects a target process that has already exited with
  `STATUS_PROCESS_IS_TERMINATING`;
- holds a reference to the target `EPROCESS` while it is registered and
  identifies the target by that object, so a reused PID cannot inherit the
  registration; the reference is released on target exit, target change,
  session release and unload;
- binds the session to the file object that registered it and releases the
  session when that handle is closed (`IRP_MJ_CLEANUP`), so a crashed or
  terminated collector cannot leave the driver locked to a dead session;
  the next session's `TARGET_CHANGED` event carries
  `PREVIOUS_SESSION_ABANDONED`;
- uses `IoCreateDeviceSecure` with
  `D:P(A;;GA;;;SY)`;
- creates an exclusive device handle;
- reports queue overwrites through `events_dropped`;
- does not return kernel pointers;
- records requested process access but does not modify `DesiredAccess`;

The driver does not:

- hook SSDT entries, interrupt tables, or kernel code;
- patch kernel or user memory;
- read arbitrary kernel or process memory;
- create remote threads;
- hide processes, drivers, handles, files, or registry entries;
- block process creation or image loading;
- block, remove, or downgrade process handles;
- modify `PS_CREATE_NOTIFY_INFO.CreationStatus`;
- terminate or suspend processes;
- implement an IOCTL for arbitrary address access;
- accept `METHOD_NEITHER` user pointers;
- open network connections.

Any change that introduces one of these behaviors requires a separate threat
model, API review, deployment policy, and test plan.

## User-mode collector security properties

The collector opens the target without:

- `PROCESS_VM_WRITE`;
- `PROCESS_VM_OPERATION`;
- `PROCESS_TERMINATE`;
- `PROCESS_CREATE_THREAD`.

It may request:

- `PROCESS_QUERY_LIMITED_INFORMATION`;
- `PROCESS_QUERY_INFORMATION`;
- `PROCESS_VM_READ`;
- `SYNCHRONIZE`.

The collector reads:

- the target image path and process creation time;
- loader-visible module metadata;
- virtual-memory region metadata;
- up to 4 KiB from classified executable regions, subject to a scan budget;
- module files outside configured roots when hashing is enabled;
- kernel event batches from `\\.\AcTelemetry` when enabled.

The collector does not include network transport. Integrators control the log
path, ACL, retention, and forwarding implementation.

The command-line invoker is a trusted configuration authority for the log
path. The collector does not elevate its token and does not expose an IPC
operation that accepts a log path. A launcher or service wrapper running the
collector with elevated privileges must use a fixed deployment-owned log
location and must not forward an untrusted user's path into `--log`.

## Device access

`AcTelemetry.sys` applies this SDDL to the device object:

```text
D:P(A;;GA;;;SY)
```

The descriptor grants full access only to Local System (`SY`).

No access is granted to standard users. The user-mode collector must run under
Local System when `--kernel` or `--require-kernel` is used.

The IOCTL access bits additionally require:

- read access for version, event, and statistics requests;
- write access for target registration.

The client opens the device with `GENERIC_READ | GENERIC_WRITE`.

## Protocol validation

The shared ABI is defined in `include/ac_driver_protocol.h`.

Required client checks:

1. `AcDriverVersion.size == sizeof(AcDriverVersion)`.
2. `protocol_version == AC_DRIVER_PROTOCOL_VERSION`.
3. `event_size == sizeof(AcDriverEvent)`.
4. returned byte counts are exact multiples of `event_size`.
5. every event contains the expected `size` and `protocol_version`.
6. unknown event types are retained as informational telemetry.

Required driver checks:

1. IOCTL input and output buffer lengths meet the structure contract.
2. target requests contain the current protocol version.
3. reserved fields are zero.
4. nonzero target PIDs resolve to a process that has not exited
   (`PsGetProcessExitStatus` returns `STATUS_PENDING`).
5. session IDs are nonzero and cannot replace another active session; only
   the file object that registered a session can change or clear it, and
   closing its last handle releases it.
6. event reads are limited to `AC_DRIVER_MAX_BATCH_EVENTS`.

Protocol changes that alter structure size or semantics require a protocol
version increment.

## Queue and denial-of-service behavior

The kernel queue has a fixed capacity of 512 events. When full, the driver
overwrites the oldest event and increments `events_dropped`. It does not
allocate memory in process or image callbacks.

The collector:

- reads no more than 32 events per IOCTL;
- drains no more than eight batches every 250 milliseconds between scans;
- emits `kernel_event_queue_overflow` when the dropped-event counter increases;
- stops kernel collection on malformed protocol data;
- exits when `--require-kernel` is active and required driver reads fail.

Integrators must alert on:

- any increase in `events_dropped`;
- repeated `kernel_event_read_failed`;
- missing `scan_completed` events;
- a collector restart or sequence reset during an active session.

## Log integrity

Every JSONL record includes a SHA-256 chain value:

```text
chain[i] = SHA256(chain[i-1] || exact_record_body[i])
```

The chain detects local record modification, insertion, deletion, and
reordering within retained segments. It does not prevent:

- deletion of the entire log;
- replacement of the collector;
- generation of a new internally consistent log by a local administrator;
- rollback to an earlier complete segment set.

`tools/telemetry_shipper.py` forwards exact record bytes through authenticated
TLS batches. `tools/reference_receiver.py` independently verifies each chain
transition and persists the accepted chain head under a server-issued session
identifier. Production deployments must protect receiver storage against
operator rollback and monitor missing heartbeat intervals.

The receiver transitions every expired active session to
`heartbeat_timeout` during its server poll cycle. Explicit terminal requests
are authenticated, validate bounded process identity details, and cannot reopen
a terminal session. The watchdog durably retries terminal notifications after
network failure; a restarted collector/shipper pair obtains a fresh attestation
challenge and creates a new remote chain rather than continuing a terminal one.

For registered release identities, the receiver also issues a short-lived
nonce and validates `collector_attestation_observed` before accepting
heartbeat. This detects stale responses, a collector binary different from the
configured release, and mapped executable-section modification at the time of
measurement. It is not hardware attestation: hostile kernel code can falsify
the process view or execute the measurement in a clean surrogate process.

## Driver signing and deployment

Development builds must be test-signed and loaded only on isolated test
systems. Production distribution requires:

- matching Windows SDK and WDK versions;
- a signed `.sys` file and signed package catalog;
- INF validation;
- Driver Verifier testing;
- supported Windows-version matrix;
- clean install, upgrade, rollback, and uninstall tests;
- crash-dump collection and symbol retention;
- applicable Microsoft driver signing or certification.

The `driver-submission` workflow builds an Inf2Cat package and EV-signs a
Partner Center submission CAB on a protected self-hosted runner. Private keys
remain in the runner certificate store. A submission CAB is not production
deployable; only the Microsoft-returned package that passes
`Test-MicrosoftSignedDriver.ps1` is eligible for release. Driver Verifier and
HLK workflows require dedicated self-hosted lab environments and retain result
evidence as CI artifacts.

## Verifying releases

The `release` workflow (`.github/workflows/release.yml`) runs when a `v*` tag
is pushed. It builds every package from the tag with the same jobs as
`build-and-test`, then attaches to the GitHub release:

- the packages (`anticheat-x64.zip`, `anticheat-Win32.zip`,
  `anticheat-macos.zip`, `anticheat-linux-x64.zip`,
  `AcTelemetry-unsigned-x64.zip`);
- the engine integration packages, built by
  `tools/package_engine_integrations.py` from the integration examples and
  the x64 collector of the same build (`anticheat-unreal-plugin.zip`,
  `anticheat-godot-addon.zip`, `anticheat-unity-package.zip`,
  `anticheat-unity-package.tgz`), from the first release after v0.5.0.
  They and `anticheat-x64.zip` / `anticheat-Win32.zip` include
  `attestation-digest.txt`, the collector's `--version` and
  `--print-attestation-digest` output written by CI from the packaged exe,
  for registering the release with `--trusted-collector`;
- `SHA256SUMS` for those packages;
- `<file>.sigstore.json`: a Sigstore bundle per file, signed keylessly with
  the workflow's GitHub OIDC identity;
- `multiple.intoto.jsonl`: SLSA v1 build provenance from
  `slsa-framework/slsa-github-generator`, covering every package and
  `SHA256SUMS`.

Check a downloaded file's signature with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
cosign verify-blob \
  --bundle anticheat-x64.zip.sigstore.json \
  --certificate-identity-regexp '^https://github.com/amandykovxd/anticheat/.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  anticheat-x64.zip
```

For a release built by the release workflow you can pin the identity exactly:
`--certificate-identity https://github.com/amandykovxd/anticheat/.github/workflows/release.yml@refs/tags/vX.Y.Z`.

Check the build provenance with
[slsa-verifier](https://github.com/slsa-framework/slsa-verifier):

```sh
slsa-verifier verify-artifact \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/amandykovxd/anticheat \
  --source-tag vX.Y.Z \
  anticheat-x64.zip
```

Then compare the packages with `sha256sum --check SHA256SUMS`.

`v0.4.0` and `v0.5.0` were published before the release workflow existed.
Their assets were signed afterwards by the `sign-existing-release` workflow,
which downloads the published files and signs them as they are. Those
signatures (identity `.../sign-existing-release.yml@refs/heads/main`) attest
only that the maintainers' workflow signed those exact bytes after
publication; they say nothing about how the files were built, and those
releases have no SLSA provenance.

The kernel driver in `AcTelemetry-unsigned-x64.zip` is not Authenticode
signed; a Sigstore signature does not make it loadable. See
[Driver signing and deployment](#driver-signing-and-deployment).

## Data inventory

Potentially sensitive fields include:

- executable and module paths;
- process identifiers;
- process creation time;
- image base addresses and sizes;
- file and memory-content hashes;
- Windows error messages.

Integrators must define:

- storage location and ACL;
- transport encryption;
- retention duration;
- tenant/session identifiers;
- path minimization or hashing policy;
- access logging;
- deletion procedure.

Do not collect command lines, user input, file contents unrelated to module
hashing, or memory from processes other than the registered target.

## Vulnerability reporting

Report security issues through
[GitHub private vulnerability reporting](https://github.com/amandykovxd/anticheat/security/advisories/new).
Do not create a public issue or discussion before remediation is available.
Include:

- collector version;
- driver protocol version;
- Windows build and architecture;
- driver signing mode;
- relevant `agent_started`, `kernel_driver_connected`, and failure events;
- minimal reproduction steps;
- crash dump and matching symbols for kernel failures.

We acknowledge a report within 7 days and aim to publish a fix and an advisory
within 60 days. We credit reporters in the advisory unless they ask us not to.

Relevant issue classes include:

- kernel memory corruption;
- invalid IRQL usage;
- callback unload races;
- IOCTL validation bypass;
- unauthorized device access;
- queue corruption or counter overflow;
- collector memory corruption;
- privilege expansion;
- integrity-chain verification bypass;
- unbounded CPU, memory, or nonpaged-pool consumption.
