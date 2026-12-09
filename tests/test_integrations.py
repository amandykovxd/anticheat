#!/usr/bin/env python3
"""Keep the engine integration examples in integrations/ honest.

The Unity, Godot and Unreal examples cannot be compiled on CI runners, so this
suite checks what can drift silently instead:

- every collector flag they pass is parsed by src/main.c and listed in its
  --help text, with the same value/boolean shape the examples assume;
- every shipper, receiver and backend flag in their code and docs exists;
- every receiver route the docs mention is served by
  tools/reference_receiver.py, with the credential the docs claim;
- integrations/backend/game_backend.py works against a real receiver process.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
INTEGRATIONS = ROOT / "integrations"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(INTEGRATIONS / "backend"))

import game_backend  # noqa: E402
from transport_common import PROTOCOL_VERSION  # noqa: E402

ENGINE_SOURCES = {
    "unity": sorted((INTEGRATIONS / "unity" / "Runtime").glob("*.cs")),
    "godot": sorted((INTEGRATIONS / "godot" / "addons" / "anticheat_telemetry").glob("*.gd")),
    "unreal": sorted((INTEGRATIONS / "unreal").rglob("*.cpp"))
    + sorted((INTEGRATIONS / "unreal").rglob("*.h")),
}
# What every engine example passes to anticheat.exe and to the shipper.
COLLECTOR_FLAGS_USED = {
    "--pid", "--log", "--quiet", "--interval-ms", "--kernel", "--require-kernel",
    "--attestation-challenge", "--attestation-nonce", "--attestation-session",
    "--require-attestation",
}
COLLECTOR_VALUE_FLAGS = {
    "--pid", "--log", "--interval-ms",
    "--attestation-challenge", "--attestation-nonce", "--attestation-session",
}
SHIPPER_FLAGS_USED = {"--log", "--spool", "--endpoint", "--collector-id", "--ca-file"}

FLAG_RE = re.compile(r"(?<![\w-])--[a-z][a-z0-9-]*")
ROUTE_RE = re.compile(r"\b(GET|POST) (/v1/[A-Za-z0-9_{}/.-]*[A-Za-z0-9_}])")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def collector_flags() -> Tuple[Set[str], Set[str], Set[str]]:
    """Flags src/main.c parses, flags its usage text lists, and value flags."""
    source = _read(ROOT / "src" / "main.c")
    parsed = set(
        re.findall(
            r'wcscmp\(\s*(?:argument|argv\[1\])\s*,\s*L"(--[a-z0-9-]+)"\s*\)', source
        )
    )
    usage = set(re.findall(r'L"  (--[a-z0-9-]+)', source))
    values = set(
        re.findall(
            r'wcscmp\(\s*argument\s*,\s*L"(--[a-z0-9-]+)"\s*\)\s*==\s*0\s*&&\s*has_value',
            source,
        )
    )
    return parsed, usage, values


def argparse_flags(path: Path) -> Set[str]:
    return set(re.findall(r'add_argument\(\s*"(--[a-z0-9-]+)"', _read(path)))


SHIPPER_FLAGS = argparse_flags(ROOT / "tools" / "telemetry_shipper.py")
RECEIVER_FLAGS = argparse_flags(ROOT / "tools" / "reference_receiver.py")
BACKEND_FLAGS = argparse_flags(INTEGRATIONS / "backend" / "game_backend.py")


class CollectorFlagTests(unittest.TestCase):
    def test_main_c_parser_and_help_agree(self) -> None:
        parsed, usage, values = collector_flags()
        self.assertGreater(len(parsed), 20, "the main.c flag parser was not found")
        self.assertEqual(parsed, usage)
        self.assertTrue(values <= parsed)

    def test_flags_the_examples_rely_on_have_the_expected_shape(self) -> None:
        parsed, _, values = collector_flags()
        self.assertTrue(COLLECTOR_FLAGS_USED <= parsed, COLLECTOR_FLAGS_USED - parsed)
        self.assertEqual(COLLECTOR_FLAGS_USED & values, COLLECTOR_VALUE_FLAGS)
        self.assertTrue(SHIPPER_FLAGS_USED <= SHIPPER_FLAGS, SHIPPER_FLAGS_USED - SHIPPER_FLAGS)

    def test_ticket_lengths_match_the_collector(self) -> None:
        # The examples validate 32/64/32 hex before starting the collector.
        header = _read(ROOT / "src" / "ac.h")
        main = _read(ROOT / "src" / "main.c")
        self.assertRegex(header, r"#define AC_ATTESTATION_CHALLENGE_BYTES 16u")
        self.assertIn("AC_SHA256_HEX_SIZE - 1u", main)
        self.assertIn("ac_wide_hex_length(options->attestation_session, 32u)", main)

    def test_each_engine_passes_the_documented_flags(self) -> None:
        parsed, _, _ = collector_flags()
        for engine, files in ENGINE_SOURCES.items():
            with self.subTest(engine=engine):
                self.assertTrue(files, f"no {engine} sources found")
                text = "\n".join(_read(path) for path in files)
                literals = set(re.findall(r'"(--[a-z0-9-]+)"', text))
                unknown = literals - parsed - SHIPPER_FLAGS
                self.assertFalse(unknown, f"{engine} uses flags no tool parses: {unknown}")
                self.assertTrue(COLLECTOR_FLAGS_USED <= literals, COLLECTOR_FLAGS_USED - literals)
                self.assertTrue(SHIPPER_FLAGS_USED <= literals, SHIPPER_FLAGS_USED - literals)
                # The three attestation values always travel together
                # (main.c rejects a partial set) and are always required.
                self.assertIn("--require-attestation", literals)

    def test_every_flag_in_integrations_exists(self) -> None:
        parsed, _, _ = collector_flags()
        known = parsed | SHIPPER_FLAGS | RECEIVER_FLAGS | BACKEND_FLAGS
        for path in sorted(INTEGRATIONS.rglob("*")):
            if path.suffix not in {".md", ".cs", ".gd", ".cpp", ".h", ".py"}:
                continue
            with self.subTest(path=str(path.relative_to(ROOT))):
                unknown = set(FLAG_RE.findall(_read(path))) - known
                self.assertFalse(unknown, f"unknown flags: {sorted(unknown)}")


class LiveReceiver:
    """tools/reference_receiver.py on loopback with fresh credentials."""

    COLLECTOR_ID = "integration-example-win64"

    def __init__(self) -> None:
        self.endpoint_token = secrets.token_hex(32)
        self.operator_token = secrets.token_hex(32)
        self._directory = tempfile.TemporaryDirectory()
        environment = dict(os.environ)
        environment["AC_IT_ENDPOINT_TOKEN"] = self.endpoint_token
        environment["AC_IT_OPERATOR_TOKEN"] = self.operator_token
        self.environment = environment
        self.process = subprocess.Popen(
            [
                sys.executable, str(ROOT / "tools" / "reference_receiver.py"),
                "--database", str(Path(self._directory.name) / "receiver.sqlite3"),
                "--listen", "127.0.0.1",
                "--port", "0",
                "--token-env", "AC_IT_ENDPOINT_TOKEN",
                "--operator-token-env", "AC_IT_OPERATOR_TOKEN",
                "--trusted-collector",
                f"{self.COLLECTOR_ID}:{'a' * 64}:{'b' * 64}",
                "--allow-insecure-http",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=environment,
        )
        assert self.process.stdout is not None
        line = self.process.stdout.readline()
        match = re.search(r"listening on (http://127\.0\.0\.1:\d+)", line)
        if match is None:
            self.close()
            raise RuntimeError(f"receiver did not start: {line!r}")
        self.url = match.group(1)

    def request(
        self, method: str, path: str, token: str, body: Optional[dict] = None
    ) -> Tuple[int, Dict]:
        data = None if body is None and method == "GET" else json.dumps(body or {}).encode()
        request = urllib.request.Request(self.url + path, data=data, method=method)
        request.add_header("Authorization", f"Bearer {token}")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def close(self) -> None:
        self.process.terminate()
        try:
            self.process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.communicate()
        self._directory.cleanup()


class BackendAgainstReceiverTests(unittest.TestCase):
    receiver: LiveReceiver

    @classmethod
    def setUpClass(cls) -> None:
        cls.receiver = LiveReceiver()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.receiver.close()

    def backend(self, **overrides: object) -> game_backend.TelemetryBackend:
        arguments: Dict[str, object] = {
            "receiver_url": self.receiver.url,
            "endpoint_token": self.receiver.endpoint_token,
            "operator_token": self.receiver.operator_token,
            "allow_insecure_http": True,
        }
        arguments.update(overrides)
        return game_backend.TelemetryBackend(**arguments)  # type: ignore[arg-type]

    def register_like_the_shipper(self, session_id: str) -> Tuple[int, Dict]:
        """What telemetry_shipper.py sends after reading the attestation event."""
        return self.receiver.request(
            "POST",
            "/v1/sessions",
            self.receiver.endpoint_token,
            {
                "protocol_version": PROTOCOL_VERSION,
                "schema_version": 5,
                "client_session_id": secrets.token_hex(16),
                "collector_id": LiveReceiver.COLLECTOR_ID,
                "chain_algorithm": "sha256",
                "chain_seed": secrets.token_hex(32),
                "requested_session_id": session_id,
            },
        )

    def test_cli_issues_a_ticket_the_engines_accept(self) -> None:
        result = subprocess.run(
            [
                sys.executable, str(INTEGRATIONS / "backend" / "game_backend.py"),
                "--receiver", self.receiver.url,
                "--token-env", "AC_IT_ENDPOINT_TOKEN",
                "--operator-token-env", "AC_IT_OPERATOR_TOKEN",
                "--allow-insecure-http",
                "issue", "--collector-id", LiveReceiver.COLLECTOR_ID,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=self.receiver.environment,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        ticket = json.loads(result.stdout)
        # The exact keys LaunchTicket (Unity), the Godot dictionary and
        # FAnticheatLaunchTicket::FromJson read.
        self.assertEqual(
            set(ticket),
            {"collector_id", "challenge_id", "nonce", "session_id", "expires_at_ms"},
        )
        self.assertRegex(ticket["challenge_id"], r"^[0-9a-f]{32}$")
        self.assertRegex(ticket["nonce"], r"^[0-9a-f]{64}$")
        self.assertRegex(ticket["session_id"], r"^[0-9a-f]{32}$")
        for files in ENGINE_SOURCES.values():
            text = "\n".join(_read(path) for path in files)
            for key in ("collector_id", "challenge_id", "nonce", "session_id"):
                self.assertIn(key, text)

    def test_session_lifecycle_seen_by_the_backend(self) -> None:
        backend = self.backend()
        ticket = backend.issue_launch_ticket(LiveReceiver.COLLECTOR_ID)
        session_id = ticket["session_id"]
        self.assertIsNone(backend.session_status(session_id))
        self.assertEqual(backend.verdict(session_id), "missing")

        status, response = self.register_like_the_shipper(session_id)
        self.assertEqual(status, 201, response)
        self.assertEqual(response["session_id"], session_id)

        state = backend.session_status(session_id)
        assert state is not None
        self.assertEqual(state["state"], "awaiting_attestation")
        self.assertTrue(state["attestation_required"])
        self.assertEqual(backend.verdict(session_id), "awaiting_attestation")
        self.assertEqual(backend.session_decisions(session_id), [])

        # The reservation is single-use: a second client cannot claim it.
        # (Before attestation is anchored the receiver currently refuses this
        # with 503 storage_unavailable rather than a 409; either way it fails.)
        status, response = self.register_like_the_shipper(session_id)
        self.assertGreaterEqual(status, 400, response)

    def test_credentials_are_not_interchangeable(self) -> None:
        ticket = self.backend().issue_launch_ticket(LiveReceiver.COLLECTOR_ID)
        endpoint_as_operator = self.backend(operator_token=self.receiver.endpoint_token)
        with self.assertRaises(game_backend.ReceiverApiError) as raised:
            endpoint_as_operator.session_decisions(ticket["session_id"])
        self.assertEqual(raised.exception.code, "operator_credential_required")

        operator_as_endpoint = self.backend(endpoint_token=self.receiver.operator_token)
        with self.assertRaises(game_backend.ReceiverApiError) as raised:
            operator_as_endpoint.issue_launch_ticket(LiveReceiver.COLLECTOR_ID)
        self.assertEqual(raised.exception.status, 401)

        with self.assertRaises(ValueError):
            self.backend(operator_token=None).session_decisions(ticket["session_id"])

    def test_untrusted_collector_gets_no_ticket(self) -> None:
        with self.assertRaises(game_backend.ReceiverApiError) as raised:
            self.backend().issue_launch_ticket("not-registered")
        self.assertEqual(raised.exception.code, "collector_not_trusted")

    def test_plain_http_needs_an_explicit_opt_in(self) -> None:
        with self.assertRaises(ValueError):
            self.backend(allow_insecure_http=False)

    def test_handoff_endpoint(self) -> None:
        server = game_backend.make_handoff_server(
            self.backend(), LiveReceiver.COLLECTOR_ID, ("127.0.0.1", 0)
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            request = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}/anticheat/ticket",
                data=json.dumps({"player_id": "player-1"}).encode(),
                method="POST",
            )
            request.add_header("Content-Type", "application/json")
            with urllib.request.urlopen(request, timeout=10) as response:
                ticket = json.load(response)
            self.assertEqual(server.issued[ticket["session_id"]], "player-1")  # type: ignore[attr-defined]
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_backend_route_table_matches_receiver_credentials(self) -> None:
        session_id = self.backend().issue_launch_ticket(LiveReceiver.COLLECTOR_ID)["session_id"]
        status, _ = self.register_like_the_shipper(session_id)
        self.assertEqual(status, 201)
        tokens = {
            "endpoint": self.receiver.endpoint_token,
            "operator": self.receiver.operator_token,
        }
        for name, (method, template, credential) in game_backend.ROUTES.items():
            path = template.format(session_id=session_id)
            body = {"collector_id": LiveReceiver.COLLECTOR_ID} if method == "POST" else None
            with self.subTest(route=name):
                status, response = self.receiver.request(method, path, tokens[credential], body)
                self.assertLess(status, 300, response)
                other = "operator" if credential == "endpoint" else "endpoint"
                status, response = self.receiver.request(method, path, tokens[other], body)
                self.assertIn(status, (401, 403), response)

        # The table in integrations/backend/README.md states the same thing.
        readme = _read(INTEGRATIONS / "backend" / "README.md")
        rows = set(
            re.findall(r"\| `(GET|POST) (/v1/[^`]+)` \| (endpoint|operator) ", readme)
        )
        self.assertEqual(rows, set(game_backend.ROUTES.values()))

    def test_every_route_in_integrations_is_served(self) -> None:
        mentioned: Set[Tuple[str, str]] = set()
        for path in sorted(INTEGRATIONS.rglob("*")):
            if path.suffix in {".md", ".cs", ".gd", ".cpp", ".h", ".py"}:
                mentioned.update(ROUTE_RE.findall(_read(path)))
        self.assertIn(("POST", "/v1/attestations/challenges"), mentioned)
        for method, route in sorted(mentioned):
            path = re.sub(r"\{[a-z_]+\}", "0" * 32, route)
            with self.subTest(route=f"{method} {route}"):
                for token in (self.receiver.endpoint_token, self.receiver.operator_token):
                    body = None if method == "GET" else {}
                    status, response = self.receiver.request(method, path, token, body)
                    code = response.get("error", {}).get("code")
                    self.assertNotEqual(code, "route_not_found", f"{method} {path}")


if __name__ == "__main__":
    unittest.main()
