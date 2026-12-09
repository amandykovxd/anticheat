---
layout: default
title: "Three vulnerabilities in the reference receiver, fixed in v0.5.0"
description: "A stalled TLS handshake that blocked accept(), slow clients that held threads before authentication, and an endpoint token that could use operator routes: root causes, fixes and tests."
date: 2026-12-08
---

# Three vulnerabilities in the reference receiver, fixed in v0.5.0

8 December 2026

Version 0.5.0 fixes three vulnerabilities in `tools/reference_receiver.py`.
This post explains each one: the old code, what an attacker could do, the fix,
and the tests that keep it fixed. It ends with lessons that apply to any
service built on Python's `socketserver` and `ssl` modules, and with the one
configuration change that upgrading requires.

| Advisory | Severity | Summary |
| --- | --- | --- |
| [GHSA-q5wq-8xxv-hqpv](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-q5wq-8xxv-hqpv) | High | An unauthenticated client that stalls the TLS handshake blocks all new connections |
| [GHSA-qxrj-vww3-vq98](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-qxrj-vww3-vq98) | Medium | Slow requests hold an unbounded number of threads and 8 MiB buffers before authentication |
| [GHSA-7ppw-wprf-vwx7](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-7ppw-wprf-vwx7) | High | The endpoint telemetry token also authorizes rule and feedback administration |

Affected: `tools/reference_receiver.py` in v0.4.0 and earlier. Fixed in
[v0.5.0](https://github.com/amandykovxd/anticheat/releases/tag/v0.5.0) by
[pull request #50](https://github.com/amandykovxd/anticheat/pull/50)
(commit `472d8e0`). The advisories cover only the receiver. The endpoint wire
protocol did not change, and shippers need no update.

## Contents

- [The receiver and its threat model](#the-receiver-and-its-threat-model)
- [How the issues were found](#how-the-issues-were-found)
- [1. The TLS handshake ran inside accept()](#1-the-tls-handshake-ran-inside-accept)
- [2. Slow clients held threads and buffers before authentication](#2-slow-clients-held-threads-and-buffers-before-authentication)
- [3. The endpoint token could use operator routes](#3-the-endpoint-token-could-use-operator-routes)
- [Lessons for Python socketserver and ssl services](#lessons-for-python-socketserver-and-ssl-services)
- [Upgrading](#upgrading)

## The receiver and its threat model

The collector writes a hash-chained JSONL log on each endpoint, and
`tools/telemetry_shipper.py` sends that log to a receiver over HTTPS. The
reference receiver is the protocol's reference implementation: it assigns
session identifiers, accepts batches idempotently, recomputes the hash chain,
stores remote anchors, and marks sessions whose heartbeats stop as
`heartbeat_timeout`. It also hosts the audit-only correlation service, whose
operator routes install, promote and roll back rules, record feedback on
decisions, and read decisions. It is one Python file built on
`http.server.ThreadingHTTPServer`, with optional TLS and mutual TLS. See
[authenticated transport](../transport-integration.html) and
[correlation](../correlation-integration.html) for the full contract.

The receiver may be reachable from the Internet, so any network client is
untrusted until it authenticates. Shippers authenticate with a bearer token,
`AC_RECEIVER_TOKEN`. That token is installed on every endpoint, and the
endpoint user is the party the system watches. The receiver must therefore
assume that the user can read the endpoint token, and that the token proves
only "some endpoint", never "an operator". Two properties follow: a client
without credentials must not be able to stop the receiver or exhaust its
resources, and the endpoint token must not authorize anything beyond sending
telemetry. Before v0.5.0 the receiver failed both.

## How the issues were found

All three were reported privately and tracked as GitHub repository security
advisories. The fix was merged as #50 and released in v0.5.0, and the three
advisories were published the same day, 8 December 2026.

The first issue was reproduced before the fix by starting the receiver the
way the old `main()` did, opening one TCP connection that sends nothing, and
then sending an ordinary HTTPS request with a 3-second client timeout. For
this post we ran the same check again on the commits before and after #50,
on Python 3.9:

```text
before #50: handshake timed out after 3.00 s; service_actions() ran 0 times while the idle client was connected
after #50:  200 OK after 0.01 s
```

## 1. The TLS handshake ran inside accept()

[GHSA-q5wq-8xxv-hqpv](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-q5wq-8xxv-hqpv),
High. Affects deployments that use `--cert`/`--key`.

### Root cause

`main()` created the server and then replaced its listening socket with a
TLS-wrapped one ([code before the fix](https://github.com/amandykovxd/anticheat/blob/d81d98e5341f1efca02d9d7e57407fd686f413ec/tools/reference_receiver.py#L1616-L1629)):

```python
server = ReceiverHttpServer((arguments.listen, arguments.port), store, token)
if arguments.cert:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(arguments.cert, arguments.key)
    ...
    server.socket = context.wrap_socket(server.socket, server_side=True)
...
server.serve_forever(poll_interval=0.5)
```

`SSLSocket.accept()` wraps each accepted socket with the listening socket's
`do_handshake_on_connect` setting, which defaults to `True`. Every handshake
therefore ran inside `accept()`. In `socketserver`, `accept()` is called from
`serve_forever()` on the single server thread, before `ThreadingMixIn` hands
the connection to a worker. The listening socket had no timeout, so neither
did the accepted socket, and the handshake waited for a ClientHello for as
long as the client kept the connection open.

`serve_forever()` also calls `service_actions()` after each poll, and the
receiver uses that hook to expire sessions that missed their heartbeat
deadline:

```python
def service_actions(self) -> None:
    """Expire missed heartbeat deadlines on every server poll cycle."""
    self.store.expire_sessions()
```

### Impact

A client without credentials that opens one TCP connection and sends nothing
stops the receiver from accepting any other connection for as long as it
stays connected. During that time `service_actions()` does not run either, so
sessions whose heartbeats stopped are not marked `heartbeat_timeout`. A
missing heartbeat is one of the signals the receiver exists to record. A
deployment that terminates TLS in a reverse proxy or load balancer in front of
the receiver was not affected.

### Fix

The listening socket stays plain. `main()` passes the `SSLContext` to the
server, and the server wraps each accepted socket in `finish_request()`, which
`ThreadingMixIn` runs in the connection's worker thread. The socket timeout is
set before the handshake, so the handshake is bounded by `--request-timeout`
(default 15 s):

```python
def finish_request(self, request: Any, client_address: Any) -> None:
    request.settimeout(self.request_timeout)
    holder: list[socket.socket] = [request]
    timer = threading.Timer(self.connection_lifetime, _abort_socket, (holder,))
    timer.daemon = True
    timer.start()
    connection = request
    try:
        if self.ssl_context is not None:
            try:
                connection = self.ssl_context.wrap_socket(
                    request, server_side=True
                )
            except (ssl.SSLError, OSError) as error:
                self._count("handshake_failures")
                ...
                return
            holder[0] = connection
        self.RequestHandlerClass(connection, client_address, self)
    finally:
        timer.cancel()
        if connection is not request:
            connection.close()
```

A stalled handshake now costs one worker thread until the timeout, and it
counts against `--max-connections` (see the next section). The accept loop and
heartbeat expiry keep running.

### Regression tests

`ReceiverTlsHandshakeTests` in `tests/test_transport.py` issues a throwaway
certificate with `openssl` and starts the server with an `ssl_context`:

- `test_stalled_handshake_does_not_block_other_clients` opens a raw TCP
  connection that never sends a ClientHello, then creates a session over
  HTTPS with a 3-second client timeout and asserts that it succeeds in under
  3 seconds.
- `test_stalled_handshake_times_out_and_is_counted` sets
  `request_timeout=0.3` and asserts that the server closes the stalled
  connection and increments `handshake_failures`.

## 2. Slow clients held threads and buffers before authentication

[GHSA-qxrj-vww3-vq98](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-qxrj-vww3-vq98),
Medium. Affects every deployment.

### Root cause

`ThreadingHTTPServer` starts one thread per connection and has no limit on
how many. The receiver set no socket timeout, so every read could block
forever. The handler uses HTTP/1.1, so a connection stays open between
requests. Request bodies of up to 8 MiB (`MAX_REQUEST_BYTES`) were read with
one blocking `read()`. When authentication failed, the receiver read the body
anyway, up to the same 8 MiB, so that the client could read the 401
([code before the fix](https://github.com/amandykovxd/anticheat/blob/d81d98e5341f1efca02d9d7e57407fd686f413ec/tools/reference_receiver.py#L1362-L1377)):

```python
def _require_authentication(self) -> bool:
    if self._authenticated():
        return True
    try:
        length = int(self.headers.get("Content-Length", "0"))
    except ValueError:
        length = -1
    if 0 < length <= MAX_REQUEST_BYTES:
        self.rfile.read(length)
    elif length != 0:
        self.close_connection = True
    self._write_json(
        HTTPStatus.UNAUTHORIZED,
        {"error": {"code": "authentication_required", "message": "invalid token"}},
    )
    return False
```

and, for authenticated requests, in `_read_request()`:

```python
value = json.loads(self.rfile.read(length).decode("utf-8"))
```

### Impact

A client without credentials can open many connections, declare a body of up
to 8 MiB on each, and send it one byte at a time, or send headers slowly and
never finish them. Each connection holds a thread, and a buffer that grows as
the body arrives, for as long as the client wants. Enough connections exhaust
the receiver's threads or memory. In our check against the pre-fix code, 200
unauthenticated connections that each declared an 8 MiB body and sent one
byte per second still held 200 worker threads after 20 seconds (Python 3.9
on macOS). After #50 the same connections were answered with 401 and
closed at once, because their bodies exceed 64 KiB.

### Fix

Each connection is now bounded in four ways:

| Bound | Default | Limits |
| --- | --- | --- |
| `--request-timeout` | 15 s | the TLS handshake, each socket read, and each request body as a whole |
| `--connection-lifetime` | 120 s | any connection, including a keep-alive connection or one whose headers arrive slowly |
| `--max-connections` | 64 | connections served at once; further connections are closed on the accept thread |
| unauthenticated drain | 64 KiB | the most the receiver reads from a request that failed authentication |

The connection limit is a `BoundedSemaphore`, acquired without blocking on
the accept thread and released when the worker finishes:

```python
def process_request(self, request: Any, client_address: Any) -> None:
    # Runs on the accept thread: it must never block on a client.
    if not self._connection_slots.acquire(blocking=False):
        self._count("rejected_connections")
        self.shutdown_request(request)
        return
    try:
        super().process_request(request, client_address)
    except BaseException:
        self._connection_slots.release()
        raise
```

The socket timeout bounds each read, but a client could still send one byte
just inside every timeout. Bodies are therefore read in chunks against one
deadline for the whole body:

```python
def _read_body(self, length: int) -> bytes:
    deadline = time.monotonic() + self.server.request_timeout
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        if time.monotonic() > deadline:
            raise _ClientTooSlow()
        try:
            chunk = self.rfile.read1(min(remaining, 64 * 1024))
        except TimeoutError as error:
            raise _ClientTooSlow() from error
        if not chunk:
            raise ConnectionError("client closed the connection mid-body")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)
```

The deadline is checked before each read and each read has its own timeout,
so a body can take at most about twice `--request-timeout`. A body that misses
the deadline gets `408 request_timeout`, and the connection is closed. Headers
are read by `BaseHTTPRequestHandler`, outside `_read_body`, so a client that
sends header bytes slowly is stopped by `--connection-lifetime`: a
`threading.Timer` calls `shutdown(SHUT_RDWR)` on the socket, which unblocks
the worker. A request that fails authentication is always answered and then
closed. Its body is read only if it is at most 64 KiB, under the same
deadline. A larger body is not read.

These bounds limit what a client can hold. They do not stop a client from
using all `--max-connections` slots: a client that keeps opening idle
connections can still deny service to others. For a receiver reachable from
the Internet, put a TLS-terminating load balancer or a connection-rate limit in
front of it, as the
[transport documentation](../transport-integration.html#connection-limits)
recommends.

### Regression tests

`ReceiverConnectionLimitTests` in `tests/test_transport.py` drives the server
with raw sockets:

- `test_body_that_stalls_gets_request_timeout`: an authenticated request
  declares 100 bytes and sends one. The response must be 408.
- `test_trickled_body_is_bounded_by_one_deadline`: with
  `request_timeout=0.5`, a client sends one byte every 100 ms of a declared
  1000. The response must be 408, in under 3 seconds.
- `test_unauthenticated_large_body_is_not_read`: an unauthenticated request
  declares 8,000,000 bytes and sends none. The 401 must arrive in under
  2 seconds.
- `test_connections_over_the_limit_are_closed_without_blocking`: with
  `max_connections=2` and two idle connections, a third is closed at once and
  counted in `rejected_connections`. After the idle connections close, a
  normal request succeeds.
- `test_connection_lifetime_closes_a_slow_header`: with
  `connection_lifetime=0.3`, a request line without the end of the headers
  must be closed within 3 seconds.
- `test_invalid_limits_are_rejected`: `max_connections=0` raises `ValueError`.

## 3. The endpoint token could use operator routes

[GHSA-7ppw-wprf-vwx7](https://github.com/amandykovxd/anticheat/security/advisories/GHSA-7ppw-wprf-vwx7),
High. Affects every deployment.

### Root cause

The receiver had one credential. `do_GET()` and `do_POST()` both began with
the same check, before routing, against the one token
([code before the fix](https://github.com/amandykovxd/anticheat/blob/d81d98e5341f1efca02d9d7e57407fd686f413ec/tools/reference_receiver.py#L1357-L1360)):

```python
def _authenticated(self) -> bool:
    expected = f"Bearer {self.server.bearer_token}"
    supplied = self.headers.get("Authorization", "")
    return hmac.compare_digest(supplied.encode(), expected.encode())

def do_POST(self) -> None:
    if not self._require_authentication():
        return
    ...
```

The comparison used `hmac.compare_digest` and was not the problem. The
problem was the scope: the same token authorized telemetry routes and operator routes.

### Impact

Anyone with the endpoint token, which includes every endpoint user, could:

- install, promote and roll back correlation rules (`POST /v1/rules`,
  `POST /v1/rules/{id}/promote`, `POST /v1/rules/{id}/rollback`), and read
  rule status (`GET /v1/rules/{id}`);
- submit `false_positive` feedback on decisions
  (`POST /v1/decisions/{id}/feedback`), for example to block promotion of a
  rule that detects them;
- read the correlation decisions for sessions
  (`GET /v1/sessions/{id}/decisions`).

### Fix

Operator routes require a second credential, `AC_RECEIVER_OPERATOR_TOKEN`.
Each handler decides whether the path is an operator route before it checks
the token:

```python
def do_POST(self) -> None:
    operator = (
        self.path == "/v1/rules"
        or RULE_PROMOTE_PATH.fullmatch(self.path) is not None
        or RULE_ROLLBACK_PATH.fullmatch(self.path) is not None
        or DECISION_FEEDBACK_PATH.fullmatch(self.path) is not None
    )
    if not self._require_authentication(operator=operator):
        return
```

`_require_authentication` accepts only the token for that class of route:

```python
required = self.server.operator_token if operator else self.server.bearer_token
if self._supplied_token_matches(required):
    return True
if operator and self.server.operator_token is None:
    status, code = HTTPStatus.FORBIDDEN, "operator_access_disabled"
elif operator and self._supplied_token_matches(self.server.bearer_token):
    status, code = HTTPStatus.FORBIDDEN, "operator_credential_required"
else:
    status, code = HTTPStatus.UNAUTHORIZED, "authentication_required"
```

(Condensed from the source, which also sets a message for each case and then
drains the body and writes the error.)

| Request | Endpoint token | Operator token |
| --- | --- | --- |
| Sessions, session status, batches, heartbeats, terminal transitions, attestation challenges | allowed | `401 authentication_required` |
| Rule install, promote, rollback and status; decision feedback; session decisions | `403 operator_credential_required` | allowed |
| Operator routes when no operator token is configured | `403 operator_access_disabled` | (not configured) |

The two tokens must differ. `ReceiverHttpServer` raises `ValueError` if they
are equal, and `main()` exits with status 2 if they are equal or if the
operator token is shorter than 32 characters.

### Regression tests

`ReceiverOperatorCredentialTests` in `tests/test_transport.py`:

- `test_endpoint_token_cannot_use_operator_routes`: all six operator routes
  (two `GET`, four `POST`) return `403 operator_credential_required` for the
  endpoint token.
- `test_operator_token_reaches_operator_routes_only`: the operator token gets
  past authentication on `GET /v1/rules/{id}` (404 for an absent rule), and
  gets 401 on `POST /v1/sessions`.
- `test_operator_routes_are_disabled_without_an_operator_token`:
  `403 operator_access_disabled`.
- `test_operator_token_must_differ_from_endpoint_token`: equal tokens raise
  `ValueError`.

The PR reports that the transport suite, 62 tests including the 12 above,
passed on Python 3.9.6 and 3.14.6, three runs each, with `ResourceWarning`
treated as an error.

## Lessons for Python socketserver and ssl services

**Do not wrap the listening socket.** `context.wrap_socket(server.socket,
server_side=True)` appears in many examples, and it works in testing because
test clients complete their handshakes. It moves the handshake into
`accept()`. `socketserver` calls `accept()` on the one thread that runs
`serve_forever()`, and the docstring of `_handle_request_noblock()` states the
assumption this breaks: that after `select()` "there should be no risk of
blocking in get_request()". Accept plain sockets, and wrap each one in the
worker, for example in `finish_request()`, after `settimeout()`. If you must keep
a wrapped listening socket, create it with `do_handshake_on_connect=False`,
so that `accept()` returns without a handshake, and call `do_handshake()` in
the worker after `settimeout()`. The
same applies to anything else you do in `get_request()`, `verify_request()` or
`process_request()`: they run on the accept thread, so they must not wait on a
client.

**A socket timeout bounds one read, not a request.** `settimeout()`, and the
`timeout` attribute of `StreamRequestHandler`, limit how long a single
`recv()` may wait. A client that sends one byte just inside every timeout
never triggers it. Bound each phase you read yourself, such as the body,
with a deadline that covers the whole phase. Bound phases you do not control,
such as header parsing inside `BaseHTTPRequestHandler`, with a total
connection lifetime that is enforced from outside the blocked thread.
Shutting down the socket from a timer does that. Then cap concurrency without
blocking the accept thread. `ThreadingMixIn` has no limit of its own.

**Do as little as possible for unauthenticated clients.** Reading a body to
answer 401 cleanly is polite, but it means that someone without credentials
decides how much the server reads. Cap that amount far below the
authenticated limit, and close the connection when a request exceeds it.

**Separate credentials by role, and decide the role before authenticating.**
A credential distributed to every client proves only that the request comes
from some client. Give administrative routes their own credential, classify
each route as endpoint or operator before the token comparison, and reject a
valid credential of the wrong role with a distinct status (403 here), so that
misconfiguration is visible rather than silently accepted. Refuse to start
when two role credentials are the same. Make the privileged routes default to
disabled when their credential is not configured.

## Upgrading

1. Update to [v0.5.0](https://github.com/amandykovxd/anticheat/releases/tag/v0.5.0)
   or later.
2. If you use rule, decision or feedback routes, generate an operator token of
   at least 32 characters that differs from the endpoint token, and set it as
   `AC_RECEIVER_OPERATOR_TOKEN` for the receiver (or name another variable
   with `--operator-token-env`). Give it to whatever installs rules or submits
   feedback, and keep it off endpoints. Without an operator token those
   routes answer `403 operator_access_disabled`. With one, a request that
   still uses the endpoint token on them gets
   `403 operator_credential_required`.
3. Optionally tune `--request-timeout` (0.5 to 300 s), `--connection-lifetime`
   (from `--request-timeout` to 86400 s) and `--max-connections` (1 to 4096).

```sh
export AC_RECEIVER_TOKEN="$(openssl rand -hex 32)"           # endpoints
export AC_RECEIVER_OPERATOR_TOKEN="$(openssl rand -hex 32)"  # operators only
python tools/reference_receiver.py --cert server-chain.pem --key server-key.pem \
  --request-timeout 15 --connection-lifetime 120 --max-connections 64
```

Supply tokens through the service environment or a secret manager, not on the
command line. Shippers and the endpoint protocol are unchanged.

If you embed `ReceiverHttpServer` in your own program, pass the TLS context as
`ssl_context=` instead of replacing `server.socket` with a wrapped socket. If
you keep the old pattern, the handshake still runs in `accept()` and the first
issue remains. The new options are keyword-only, so existing positional calls
still work.

If you cannot upgrade yet, terminate TLS in a reverse proxy that enforces
handshake and request timeouts and per-client connection limits, and expose
`/v1/rules`, `/v1/decisions/` and `/v1/sessions/*/decisions` only on an
operator-only listener.

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/amandykovxd/anticheat/security/advisories/new).
