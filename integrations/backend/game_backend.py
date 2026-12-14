#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reference game-backend snippet for anticheat telemetry sessions.

EXAMPLE, NOT A PRODUCTION SDK. Python 3.9+, standard library only.

Your game backend, not the game client, owns the telemetry session:

1. A player who is already authenticated by your backend asks to join a match.
2. The backend asks the receiver for a one-time attestation challenge
    (POST /v1/attestations/challenges, endpoint credential). The receiver
    returns challenge_id, nonce and a reserved server session_id.
3. The backend records session_id against the player and match, and hands
    the three values to the client as a "launch ticket".
4. The client starts anticheat.exe with --attestation-challenge,
    --attestation-nonce, --attestation-session and --require-attestation. The
    shipper registers the session under the reserved session_id.
5. The backend reads GET /v1/sessions/{session_id} (endpoint credential) and,
    for audit-only correlation decisions, GET /v1/sessions/{session_id}/decisions
    (operator credential), and decides server-side what to do.

The receiver issues challenges only for collector IDs registered with
--trusted-collector (release digests from anticheat.exe
--print-attestation-digest). Without attestation the shipper picks its own
session ID and the backend has nothing to bind to the player.

Credentials come from the environment, never from the command line:
AC_RECEIVER_TOKEN (endpoint) and, optionally, AC_RECEIVER_OPERATOR_TOKEN
(operator). Keep the operator token on the server; it must never reach a
client. Assume every player can read the endpoint token, since every shipper
holds it.

Usage:
    python3 game_backend.py --receiver https://telemetry.example:8443 \
        issue --collector-id mygame-win64-1.4.0
    python3 game_backend.py --receiver ... status --session-id <32 hex>
    python3 game_backend.py --receiver ... decisions --session-id <32 hex>
    python3 game_backend.py --receiver ... serve --collector-id ... --port 8080
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

# Every receiver route this snippet calls: name -> (method, path, credential).
# tests/test_integrations.py checks these against tools/reference_receiver.py,
# including which credential each route accepts.
ROUTES: Dict[str, Tuple[str, str, str]] = {
    "issue_challenge": ("POST", "/v1/attestations/challenges", "endpoint"),
    "session_status": ("GET", "/v1/sessions/{session_id}", "endpoint"),
    "session_decisions": ("GET", "/v1/sessions/{session_id}/decisions", "operator"),
}

SESSION_ID_RE = re.compile(r"[0-9a-f]{32}")
MIN_TOKEN_LENGTH = 32  # the receiver rejects shorter credentials


class ReceiverApiError(RuntimeError):
    """The receiver answered with an HTTP error; code is its error code."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code


class TelemetryBackend:
    """Minimal client for the receiver routes a game backend needs."""

    def __init__(
        self,
        receiver_url: str,
        endpoint_token: str,
        operator_token: Optional[str] = None,
        ca_file: Optional[str] = None,
        allow_insecure_http: bool = False,
        timeout: float = 10.0,
    ) -> None:
        parsed = urllib.parse.urlsplit(receiver_url)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError("receiver URL must be https://host[:port]")
        if parsed.scheme == "http" and not allow_insecure_http:
            # Same rule as the shipper and receiver: plaintext is for loopback
            # development only and must be requested explicitly.
            raise ValueError(
                "plain HTTP requires --allow-insecure-http (allow_insecure_http=True)"
            )
        if len(endpoint_token) < MIN_TOKEN_LENGTH:
            raise ValueError("endpoint token must contain at least 32 characters")
        if operator_token is not None and len(operator_token) < MIN_TOKEN_LENGTH:
            raise ValueError("operator token must contain at least 32 characters")
        self._base = receiver_url.rstrip("/")
        self._tokens = {"endpoint": endpoint_token, "operator": operator_token}
        self._timeout = timeout
        self._context = (
            ssl.create_default_context(cafile=ca_file)
            if parsed.scheme == "https"
            else None
        )

    def _call(
        self, route: str, body: Optional[Dict[str, Any]] = None, **params: str
    ) -> Any:
        method, template, credential = ROUTES[route]
        token = self._tokens[credential]
        if token is None:
            raise ValueError(f"route {route!r} needs the {credential} token")
        for value in params.values():
            if SESSION_ID_RE.fullmatch(value) is None:
                raise ValueError("session_id must be 32 lowercase hex characters")
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self._base + template.format(**params), data=data, method=method
        )
        request.add_header("Authorization", f"Bearer {token}")
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(
                request, timeout=self._timeout, context=self._context
            ) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                try:
                    detail = json.load(error).get("error", {})
                except (ValueError, AttributeError):
                    detail = {}
            raise ReceiverApiError(
                error.code,
                str(detail.get("code", "http_error")),
                str(detail.get("message", error.reason)),
            ) from None

    def issue_launch_ticket(self, collector_id: str) -> Dict[str, Any]:
        """Reserve a server session and return what the client needs.

        The ticket is single-use and expires (expires_at_ms, default five
        minutes): issue it right before the client starts the collector.
        """
        challenge = self._call("issue_challenge", {"collector_id": collector_id})
        return {
            "collector_id": collector_id,
            "challenge_id": challenge["challenge_id"],
            "nonce": challenge["nonce"],
            "session_id": challenge["session_id"],
            "expires_at_ms": challenge["expires_at_ms"],
        }

    def session_status(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Return the receiver's session state, or None if not registered yet."""
        try:
            return self._call("session_status", session_id=session_id)
        except ReceiverApiError as error:
            if error.status == HTTPStatus.NOT_FOUND:
                return None
            raise

    def session_decisions(self, session_id: str) -> list:
        """Audit-only correlation decisions; requires the operator token."""
        return self._call("session_decisions", session_id=session_id)["decisions"]

    def verdict(self, session_id: str) -> str:
        """Summarize telemetry health for one session, for your own policy.

        This only reports what the receiver knows. What to do about it (for
        example: keep a match unranked until "verified", or queue a review
        when "missing") is your server's decision, never the client's.
        """
        status = self.session_status(session_id)
        if status is None:
            return "missing"  # the client never registered the reserved session
        if status["state"] == "active":
            return "verified" if status["attestation_verified"] else "unverified"
        return str(status["state"])  # awaiting_attestation or a terminal state


def make_handoff_server(
    backend: TelemetryBackend,
    collector_id: str,
    address: Tuple[str, int],
    announce: bool = False,
) -> ThreadingHTTPServer:
    """A toy HTTP endpoint that hands launch tickets to game clients.

    With announce, each issued session ID is printed, so that during
    development you can ask for its verdict.

    POST /anticheat/ticket {"player_id": "..."} -> launch ticket JSON.
    A real backend authenticates the player first (your session cookie or
    platform token), binds session_id to that player and match in its own
    database, and rate-limits ticket issuance. None of that is shown here.
    """
    issued: Dict[str, str] = {}  # session_id -> player_id
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *arguments: Any) -> None:
            return

        def _reply(self, status: int, document: Dict[str, Any]) -> None:
            body = json.dumps(document).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
            if self.path != "/anticheat/ticket":
                self._reply(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                request = json.loads(self.rfile.read(min(length, 4096)) or b"{}")
                player_id = str(request["player_id"])
            except (ValueError, KeyError, TypeError):
                self._reply(HTTPStatus.BAD_REQUEST, {"error": "player_id required"})
                return
            try:
                ticket = backend.issue_launch_ticket(collector_id)
            except (ReceiverApiError, OSError) as error:
                self._reply(HTTPStatus.BAD_GATEWAY, {"error": str(error)})
                return
            with lock:
                issued[ticket["session_id"]] = player_id
            if announce:
                print(
                    f"issued session {ticket['session_id']} to player {player_id!r}",
                    flush=True,
                )
            self._reply(HTTPStatus.OK, ticket)

    server = ThreadingHTTPServer(address, Handler)
    server.issued = issued  # type: ignore[attr-defined]  # for tests and demos
    return server


def _parse_arguments(argv: Optional[list] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Example game backend for anticheat telemetry"
    )
    parser.add_argument("--receiver", required=True, help="receiver base URL")
    parser.add_argument("--token-env", default="AC_RECEIVER_TOKEN")
    parser.add_argument("--operator-token-env", default="AC_RECEIVER_OPERATOR_TOKEN")
    parser.add_argument("--ca-file", help="PEM CA bundle that signed the receiver")
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="development only: talk to a plaintext loopback receiver",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue", help="print a launch ticket")
    issue.add_argument("--collector-id", required=True)
    for name in ("status", "decisions", "verdict"):
        command = commands.add_parser(name)
        command.add_argument("--session-id", required=True)
    serve = commands.add_parser("serve", help="run the toy ticket endpoint")
    serve.add_argument("--collector-id", required=True)
    serve.add_argument("--listen", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    return parser.parse_args(argv)


def main(argv: Optional[list] = None) -> int:
    arguments = _parse_arguments(argv)
    try:
        backend = TelemetryBackend(
            arguments.receiver,
            os.environ.get(arguments.token_env, ""),
            os.environ.get(arguments.operator_token_env) or None,
            ca_file=arguments.ca_file,
            allow_insecure_http=arguments.allow_insecure_http,
        )
        if arguments.command == "issue":
            result: Any = backend.issue_launch_ticket(arguments.collector_id)
        elif arguments.command == "status":
            result = backend.session_status(arguments.session_id)
        elif arguments.command == "decisions":
            result = backend.session_decisions(arguments.session_id)
        elif arguments.command == "verdict":
            result = {"verdict": backend.verdict(arguments.session_id)}
        else:
            server = make_handoff_server(
                backend,
                arguments.collector_id,
                (arguments.listen, arguments.port),
                announce=True,
            )
            print(
                f"ticket endpoint on http://{arguments.listen}:{server.server_port}"
                "/anticheat/ticket",
                flush=True,
            )
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
            return 0
    except (ValueError, ReceiverApiError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
