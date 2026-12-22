---
layout: default
title: Authenticated Transport Integration
---

# Authenticated transport integration

## Components

`telemetry_shipper.py` is a process-isolated delivery sidecar. It tails the
collector JSONL stream, verifies every local chain transition, writes immutable
batches to a bounded SQLite spool, and sends them to an authenticated receiver.
Network operations never execute in the collector or kernel callback path.

`reference_receiver.py` supplies the protocol reference implementation. It
assigns server session identifiers, accepts batches idempotently, independently
recomputes the chain, persists remote anchors, and records heartbeat state.
Production integrations may replace the receiver while preserving the protocol
and validation contract below.

## Security configuration

Production endpoints must use HTTPS. The shipper validates the receiver
certificate with the operating-system trust store or `--ca-file`. Optional
mutual TLS is enabled with `--client-cert` and `--client-key`; the receiver
requires client certificates when started with `--client-ca`.

Every request also carries a bearer credential. The receiver uses two
separate credentials:

| Credential | Default variable | Authorizes |
| --- | --- | --- |
| Endpoint | `AC_RECEIVER_TOKEN` | sessions, batches, heartbeats, terminal transitions, attestation challenges, session status |
| Operator | `AC_RECEIVER_OPERATOR_TOKEN` | rule install, promotion and rollback, decision feedback, rule status, session decisions |

The endpoint token is deployed to every shipper, so you must assume that an
endpoint user can read it. It never authorizes an operator route: the receiver
answers `403 operator_credential_required`. The operator token never authorizes
telemetry routes. When no operator token is configured, operator routes answer
`403 operator_access_disabled`. Keep the operator token only on operator
workstations or in the control plane.

Each value must contain at least 32 characters, and the two values must differ.
Supply credentials through the process environment or a service secret manager.
Do not place tokens, private keys, or production certificates in command lines,
repository files, logs, or CI configuration.

## Connection limits

The receiver bounds what any one client can hold:

| Option | Default | Bound |
| --- | --- | --- |
| `--request-timeout` | 15 s | TLS handshake, each socket read, and each request body as a whole |
| `--connection-lifetime` | 120 s | any connection, including keep-alive |
| `--max-connections` | 64 | connections served at once; further connections are closed on accept |

TLS handshakes run in the connection's worker thread, so a client that never
completes its handshake cannot stop the receiver from accepting other clients.
An unauthenticated request body is read only up to 64 KiB, so that the client
can read the `401`; a larger body closes the connection unread. Put a
TLS-terminating load balancer or a connection-rate limit in front of the
reference receiver when it is reachable from the Internet.

Plain HTTP is rejected unless both components are explicitly started with
`--allow-insecure-http`. That option is limited to loopback integration tests.

## Receiver deployment

Create a database directory writable only by the receiver service account and
start the service with its certificate chain and private key:

```text
AC_RECEIVER_TOKEN=<endpoint-secret>
AC_RECEIVER_OPERATOR_TOKEN=<operator-secret>
python tools/reference_receiver.py \
  --listen 0.0.0.0 \
  --port 8443 \
  --database /var/lib/anticheat/anchors.sqlite3 \
  --cert /etc/anticheat/tls/server-chain.pem \
  --key /etc/anticheat/tls/server-key.pem \
  --client-ca /etc/anticheat/tls/client-ca.pem \
  --heartbeat-ms 15000 \
  --trusted-collector launcher-node-017:<collector-file-sha256>:<mapped-image-sha256>:0.6.0:<collector-build-sha256>
```

Obtain the two trusted digests from the exact signed release binary on a clean
Windows build host with `anticheat.exe --print-attestation-digest`. Register
them through protected receiver configuration, not endpoint storage.

### Expected manifest

`--trusted-collector` identifies the collector, not the
[deployment manifest](manifest.md) it checks files against. To require one,
also name the signed manifest that the collector must have loaded:

```text
  --expected-manifest launcher-node-017:<sequence>:<build-id>
```

`manifest_tool.py verify` prints these values. The sequence is the lowest one
accepted and the build ID must be equal. A fourth field,
`:<manifest-sha256>`, accepts only that exact file. The collector ID must have
a `--trusted-collector`, and has one expected manifest. To accept two builds
during a rollout, register the collector under two IDs.

Before launching the collector, request a fresh challenge:

```text
python tools/request_attestation_challenge.py \
  --endpoint https://telemetry.example.internal:8443 \
  --collector-id launcher-node-017 \
  --ca-file /etc/anticheat/receiver-ca.pem
```

Pass the returned `challenge_id`, `nonce`, and reserved `session_id` to
`--attestation-challenge`, `--attestation-nonce`, `--attestation-session`, and
`--require-attestation`. The nonce is not written to the event stream; the
collector logs its digest and a domain-separated response over the challenge,
nonce, reserved server session, semantic version, immutable build digest, file
digest, normalized mapped-image digest, and the identity of the loaded
manifest. The shipper extracts the reserved session from the chained
attestation event and uses it during registration.

The unauthenticated `GET /healthz` endpoint reports process availability. All
session endpoints require the bearer credential. Place the service behind
network rate limits and a production reverse proxy when exposed outside a
private service network. Back up the SQLite database to append-only or
object-locked storage; local database access by itself is not an append-only
security boundary.

## Containerized demo receiver (Docker Compose)

For local evaluation alongside your own game backend services, you can run the
reference receiver in a container using `tools/docker/compose.yml` and
`tools/docker/receiver.Dockerfile`.

1. Generate two distinct 32+ character bearer tokens in `tools/docker/.env`
   (never commit `.env` or hard-code tokens):

```sh
printf "AC_RECEIVER_TOKEN=%s\nAC_RECEIVER_OPERATOR_TOKEN=%s\n" \
  "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > tools/docker/.env
```

2. Build and start the receiver container:

```sh
docker compose -f tools/docker/compose.yml up -d --build
```

3. Verify the receiver is healthy (`GET /healthz` returns `200`):

```sh
curl -fsS http://127.0.0.1:8443/healthz
```

4. Point `tools/telemetry_shipper.py` at the containerized receiver (for example,
   delivering an existing demo log with `--once`):

```sh
set -a; . tools/docker/.env; set +a
python3 tools/telemetry_shipper.py \
  --log events.jsonl \
  --spool transport.sqlite3 \
  --endpoint http://127.0.0.1:8443 \
  --collector-id five-minute-demo \
  --allow-insecure-http \
  --once
```

`tools/docker/compose.yml` binds `127.0.0.1:8443` and passes
`--allow-insecure-http` for loopback evaluation only. For non-loopback or
production deployments, mount your TLS certificate and private key into the
container and override `command` with `--cert` and `--key` instead of
`--allow-insecure-http`.

## Shipper deployment

Start the collector with bounded local rotation, then start one shipper for the
same active JSONL path:

```powershell
$env:AC_RECEIVER_TOKEN = '<service-secret>'

python tools\telemetry_shipper.py `
  --log C:\ProgramData\Anticheat\events.jsonl `
  --spool C:\ProgramData\Anticheat\transport.sqlite3 `
  --endpoint https://telemetry.example.internal:8443 `
  --collector-id launcher-node-017 `
  --ca-file C:\ProgramData\Anticheat\receiver-ca.pem `
  --client-cert C:\ProgramData\Anticheat\client-cert.pem `
  --client-key C:\ProgramData\Anticheat\client-key.pem `
  --max-spool-bytes 67108864 `
  --max-spool-age-seconds 86400
```

`--collector-id` is an integrator-assigned stable deployment identity. It is
not an authentication credential. Bind its permitted value to the bearer or
client-certificate identity in production authorization policy.

Run `--once` to ingest the currently retained records, flush all available
batches, send one heartbeat, and exit. Continuous mode polls for new records
and retries transient transport failures with bounded exponential backoff.

### First attestation answer

The Windows collector logs its first answer to a challenge shortly after the
record that opens the session. A shipper that reads the log in between holds
the session back and reads the log again, for at most 10 seconds. After that it
registers the session without a reservation, which the receiver refuses for a
trusted collector with HTTP 409 `attestation_session_required`. This also
applies to `--once`, which prints one line for each read; the last line is the
result.

The shipper does not wait if the log has `collector_attestation_unavailable`,
which means that the collector was given no challenge. Sessions of the macOS
and Linux collectors are registered at once.

## Protocol

Protocol version 1 uses JSON requests and responses. Batch `records` are JSON
strings containing the exact UTF-8 record bytes without the line terminator.
The receiver must not reconstruct or normalize these records before chain
verification.

| Method and path | Function |
| --- | --- |
| `POST /v1/attestations/challenges` | Issue a short-lived nonce for one session of a registered collector identity. |
| `POST /v1/sessions` | Idempotently register a client session and return a server session ID. |
| `POST /v1/sessions/{id}/batches` | Verify and anchor the next ordered event batch. |
| `POST /v1/sessions/{id}/heartbeat` | Confirm liveness and the latest accepted remote anchor. |
| `POST /v1/sessions/{id}/terminal` | Record an idempotent terminal state from the watchdog. |
| `GET /v1/sessions/{id}` | Return authenticated session state for operations. |
| `GET /healthz` | Return receiver process health. |

For configured trusted collectors, the receiver validates
`collector_attestation_observed` inside the authenticated hash chain, consumes
the challenge for exactly one server session, and rejects heartbeat until the
attestation is anchored. A response containing a different release digest,
mapped image, nonce, or session replay is rejected.

The collector measures itself and answers the same challenge again after every
scan. The receiver verifies each of these answers in full, also after the
challenge has expired, and rejects the batch if one is not valid. It returns
HTTP 409 `manifest_identity_conflict` if one names another manifest than the
first answer did. A valid repeat changes no session state. It proves nothing
about freshness: the nonce is the same, so code on the endpoint can save or
precompute the answer. Only a new session gets a new nonce; recurring
challenges are the open part of
[issue #21](https://github.com/amandykovxd/anticheat/issues/21).

Every answer is checked against the receiver's current configuration. After a
restart with other `--trusted-collector` or `--expected-manifest` values, a
running session that does not match them is rejected at its next scan.

With an [expected manifest](#expected-manifest), an otherwise valid response
is rejected with HTTP 422 and one of these codes:

| Code | The collector attested |
| --- | --- |
| `collector_attestation_manifest_missing` | no manifest, or an unsigned `ac-manifest-v1` |
| `collector_attestation_manifest_rollback` | a signed manifest with a lower sequence |
| `collector_attestation_manifest_mismatch` | a signed manifest with another build ID or, if pinned, another SHA-256 |
| `collector_attestation_downgraded` | a version 2 response, which does not cover the manifest |

Without one, the receiver accepts a valid response for any manifest or none,
and the version 2 responses that collectors up to 0.6.0 send. Upgrade the
receiver before the collectors: an older receiver rejects version 3 responses
as `collector_attestation_invalid`.

`attested_manifest` in `GET /v1/sessions/{id}` holds the `format`, `sequence`,
`build_id`, and `sha256` that the accepted response covers. It is `null` until
then, and for a version 2 response.

When a batch contains a `trusted_manifest_loaded` record for an
`ac-manifest-v2` manifest, the receiver also maintains a per-application
manifest ledger. It records the application, sequence, and build ID on the
session (visible through `GET /v1/sessions/{id}`) and keeps the highest
accepted sequence per application across restarts. A batch is rejected with
HTTP 409 `manifest_rollback` when its sequence is lower than the highest
accepted sequence. It is rejected with `manifest_identity_conflict` when an
already-accepted sequence reappears with a different build ID, or when one
session reports two different manifests or attests another one than it
reports. A malformed signed identity returns
HTTP 422 `manifest_identity_invalid`. This server-side check complements the
collector's `--manifest-min-sequence` floor: an endpoint that replays an older
but still validly signed manifest is detected even if the control-plane floor
is stale. The rejected batch stays in the shipper spool as evidence.

Session registration includes:

- `protocol_version`;
- idempotency key `client_session_id`;
- deployment `collector_id`;
- event `schema_version`;
- `chain_algorithm` set to `sha256`;
- `chain_seed` extracted from `log_segment_opened`.

The receiver returns `session_id`, `next_batch_seq`, `next_event_seq`, the
current `chain_head`, and `heartbeat_interval_ms`. Reusing a
`client_session_id` with changed immutable metadata returns HTTP 409.

Each batch includes:

- monotonically increasing `batch_seq`;
- `first_event_seq` and `last_event_seq`;
- previously acknowledged `previous_chain`;
- claimed final `chain_head`;
- one or more exact `records`.

The receiver accepts only the next batch and event sequence. It recalculates
every transition as:

```text
chain[i] = SHA256(chain[i-1] || exact_record_body[i])
```

Replaying identical content under the same batch sequence is successful and
returns `duplicate: true`. Reusing the sequence with different content,
skipping or reordering a sequence, changing a retained record, or supplying a
wrong anchor returns a permanent 4xx response.

A heartbeat contains its own monotonic sequence plus the last acknowledged
batch sequence, event sequence, and chain head. The receiver rejects a
heartbeat that does not exactly match remotely retained state. The receiver
stores an authoritative deadline and transitions an overdue session to
`heartbeat_timeout`; subsequent batches and heartbeats are rejected. Deploy
`session_watchdog.py` as described in
[watchdog-integration.md](watchdog-integration.md) to report explicit collector,
shipper, target-exit, and planned-shutdown transitions.

## Spool and backpressure policy

The spool tracks source file identity and byte offset and follows retained
collector rotations by file identity. A rotated file that disappears before
ingestion is reported as a permanent source gap.

Unacknowledged batches are never silently evicted. When `--max-spool-bytes` is
reached or the oldest batch exceeds `--max-spool-age-seconds`, ingestion stops
before advancing the source cursor. Delivery continues to be retried and the
collector remains independent. This fail-closed backpressure policy preserves
the evidence already retained and makes coverage loss observable instead of
creating a valid-looking truncated session.

Size limits describe the logical queued payload. Provision additional disk for
SQLite pages, its WAL, collector JSONL generations, and operating-system
overhead. Monitor free space independently.

## Failure handling

The shipper uses these exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Requested delivery cycle completed. |
| `2` | Configuration or credential error. |
| `3` | `--once` encountered a transient transport failure. |
| `4` | Receiver permanently rejected protocol content. |
| `5` | Chain, source continuity, spool, or local state failure. |

HTTP 4xx responses are permanent and require configuration or evidence
investigation. Connection failures, timeouts, and HTTP 5xx responses are
transient. Do not automatically reset the spool or create a replacement
session after a permanent chain or sequence failure.

A rejected batch stays first in the spool. The shipper stops at it again on
every start, and no later session from that endpoint is delivered. If the
server session is still open once the cause is fixed, the batch is delivered.
If it has ended, move the log and the spool aside together, as evidence, and
start with new ones.

The reference receiver answers every request it has read, including failed
ones, with a JSON error body:

| Status | Code | Cause |
| --- | --- | --- |
| `400` | `content_length_invalid` | `Content-Length` is not a non-negative integer. |
| `400` | `json_invalid` | The body is not UTF-8 JSON, is not an object, or contains `NaN`, `Infinity` or `-Infinity`. |
| `400` | `request_invalid` | The request content cannot be processed, for example because it is nested too deeply. |
| `411` | `content_length_required` | `Content-Length` is missing. |
| `413` | `request_too_large` | `Content-Length` exceeds 8 MiB. |
| `415` | `content_type_invalid` | `Content-Type` is not `application/json`. |
| `500` | `internal_error` | An unexpected receiver error; the traceback is written to the receiver's standard error. |
| `503` | `storage_unavailable` | A SQLite error, such as `database is locked` or a full disk. The response carries `Retry-After: 5`. |

Responses to an invalid `Content-Length` or `Content-Type` close the
connection without reading the body. A database error while expiring missed
heartbeats is written to standard error and retried on the next poll; it does
not stop the receiver.

## Verification

Run the transport suite directly:

```text
python -m unittest -v tests/test_transport.py
```

The suite verifies authentication, idempotent registration and batches,
sequence-gap detection, record tamper detection, anchor validation, heartbeat
state, log rotation, collector restart handling, spool limits, and end-to-end
delivery into the reference receiver.
