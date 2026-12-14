#!/usr/bin/env python3
"""Keep the engine integration examples in integrations/ honest.

The Unity, Godot and Unreal examples cannot be compiled on CI runners, so this
suite checks what can drift silently instead:

- every collector flag they pass is parsed by src/main.c and listed in its
--help text, with the same value/boolean shape the examples assume;
- every shipper, receiver and backend flag in their code and docs exists;
- every receiver route the docs mention is served by
tools/reference_receiver.py, with the credential the docs claim;
- integrations/backend/game_backend.py works against a real receiver process;
- docs/indie-quickstart.md uses only flags, routes and release assets that
exist;
- tools/package_engine_integrations.py puts the collector where each engine's
code looks for it, and the Unity package is valid for a git URL or tarball
install.
"""

from __future__ import annotations

import hashlib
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
import package_engine_integrations as packaging  # noqa: E402
from transport_common import PROTOCOL_VERSION  # noqa: E402

QUICKSTART = ROOT / "docs" / "indie-quickstart.md"
# Flags of third-party tools the quickstart shows.
COSIGN_FLAGS = {"--bundle", "--certificate-identity", "--certificate-oidc-issuer"}
GIT_CLONE_FLAGS = {"--depth", "--branch"}
EXTERNAL_TOOL_FLAGS = COSIGN_FLAGS | GIT_CLONE_FLAGS

ENGINE_SOURCES = {
    "unity": sorted((INTEGRATIONS / "unity" / "Runtime").glob("*.cs")),
    "godot": sorted(
        (INTEGRATIONS / "godot" / "addons" / "anticheat_telemetry").glob("*.gd")
    ),
    "unreal": sorted((INTEGRATIONS / "unreal").rglob("*.cpp"))
    + sorted((INTEGRATIONS / "unreal").rglob("*.h")),
}
# What every engine example passes to anticheat.exe and to the shipper.
COLLECTOR_FLAGS_USED = {
    "--pid",
    "--log",
    "--quiet",
    "--interval-ms",
    "--kernel",
    "--require-kernel",
    "--attestation-challenge",
    "--attestation-nonce",
    "--attestation-session",
    "--require-attestation",
}
COLLECTOR_VALUE_FLAGS = {
    "--pid",
    "--log",
    "--interval-ms",
    "--attestation-challenge",
    "--attestation-nonce",
    "--attestation-session",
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
        self.assertTrue(
            SHIPPER_FLAGS_USED <= SHIPPER_FLAGS, SHIPPER_FLAGS_USED - SHIPPER_FLAGS
        )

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
                self.assertFalse(
                    unknown, f"{engine} uses flags no tool parses: {unknown}"
                )
                self.assertTrue(
                    COLLECTOR_FLAGS_USED <= literals, COLLECTOR_FLAGS_USED - literals
                )
                self.assertTrue(
                    SHIPPER_FLAGS_USED <= literals, SHIPPER_FLAGS_USED - literals
                )
                # The three attestation values always travel together
                # (main.c rejects a partial set) and are always required.
                self.assertIn("--require-attestation", literals)

    def test_every_flag_in_integrations_exists(self) -> None:
        parsed, _, _ = collector_flags()
        known = parsed | SHIPPER_FLAGS | RECEIVER_FLAGS | BACKEND_FLAGS
        for path in sorted(INTEGRATIONS.rglob("*")) + [QUICKSTART]:
            if path.suffix not in {".md", ".cs", ".gd", ".cpp", ".h", ".py"}:
                continue
            allowed = known | EXTERNAL_TOOL_FLAGS if path == QUICKSTART else known
            with self.subTest(path=str(path.relative_to(ROOT))):
                unknown = set(FLAG_RE.findall(_read(path))) - allowed
                self.assertFalse(unknown, f"unknown flags: {sorted(unknown)}")

    def test_quickstart_commands_use_flags_of_the_right_tool(self) -> None:
        """Each tool invocation in the quickstart passes only its own flags."""
        parsed, _, _ = collector_flags()
        tools = {
            "reference_receiver.py": RECEIVER_FLAGS,
            "game_backend.py": BACKEND_FLAGS,
            "telemetry_shipper.py": SHIPPER_FLAGS,
            "anticheat.exe": parsed,
            "cosign": COSIGN_FLAGS,
            "git clone": GIT_CLONE_FLAGS,
        }
        seen = set()
        for line in _read(QUICKSTART).splitlines():
            for tool, flags in tools.items():
                if re.search(rf"(?:^|[\s\\\"/`]){re.escape(tool)}[\"]?\s", line):
                    seen.add(tool)
                    with self.subTest(tool=tool, line=line.strip()[:80]):
                        unknown = set(FLAG_RE.findall(line)) - flags
                        self.assertFalse(
                            unknown, f"{tool} does not accept {sorted(unknown)}"
                        )
        self.assertEqual(seen, set(tools))
        text = _read(QUICKSTART)
        # The flags the walkthrough depends on are really there.
        for flag in (
            "--trusted-collector",
            "--allow-insecure-http",
            "--collector-id",
            "--session-id",
            "--print-attestation-digest",
            "--endpoint",
        ):
            self.assertIn(flag, text)

    def test_quickstart_names_real_release_assets(self) -> None:
        workflow = _read(ROOT / ".github" / "workflows" / "release.yml")
        built = set(
            re.findall(
                r"^\s+(Ac[A-Za-z-]+|anticheat-[A-Za-z0-9-]+) \\$", workflow, re.M
            )
        )
        assets = {f"{name}.zip" for name in built} | set(packaging.ASSETS)
        mentioned = set(
            re.findall(
                r"\b((?:anticheat|AcTelemetry)-[a-z0-9-]+\.(?:zip|tgz))\b",
                _read(QUICKSTART),
            )
        )
        self.assertTrue(mentioned)
        self.assertTrue(mentioned <= assets, mentioned - assets)
        self.assertIn("tools/package_engine_integrations.py", workflow)
        for pattern in ("*.zip *.tgz SHA256SUMS", "sha256sum -- *.zip *.tgz"):
            self.assertIn(pattern, workflow)

    def test_quickstart_links_and_git_url(self) -> None:
        text = _read(QUICKSTART)
        for target in re.findall(r"\]\(([^)#]+\.md)(?:#[^)]*)?\)", text):
            if "://" in target:
                continue
            with self.subTest(link=target):
                self.assertTrue(
                    (QUICKSTART.parent / target).resolve().is_file(), target
                )
        match = re.search(
            r"https://github\.com/amandykovxd/anticheat\.git\?path=(/[^#\s`]+)#v", text
        )
        self.assertIsNotNone(match)
        assert match is not None
        self.assertTrue((ROOT / match.group(1).lstrip("/") / "package.json").is_file())
        self.assertIn("docs/indie-quickstart.md", _read(ROOT / "README.md"))
        self.assertIn("indie-quickstart", _read(ROOT / "docs" / "index.md"))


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
                sys.executable,
                str(ROOT / "tools" / "reference_receiver.py"),
                "--database",
                str(Path(self._directory.name) / "receiver.sqlite3"),
                "--listen",
                "127.0.0.1",
                "--port",
                "0",
                "--token-env",
                "AC_IT_ENDPOINT_TOKEN",
                "--operator-token-env",
                "AC_IT_OPERATOR_TOKEN",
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
        data = (
            None
            if body is None and method == "GET"
            else json.dumps(body or {}).encode()
        )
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
                sys.executable,
                str(INTEGRATIONS / "backend" / "game_backend.py"),
                "--receiver",
                self.receiver.url,
                "--token-env",
                "AC_IT_ENDPOINT_TOKEN",
                "--operator-token-env",
                "AC_IT_OPERATOR_TOKEN",
                "--allow-insecure-http",
                "issue",
                "--collector-id",
                LiveReceiver.COLLECTOR_ID,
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

        # The reservation is single-use: a second client cannot claim it,
        # even before attestation is anchored.
        status, response = self.register_like_the_shipper(session_id)
        self.assertEqual(status, 409, response)
        self.assertEqual(response["error"]["code"], "session_reservation_invalid")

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
        session_id = self.backend().issue_launch_ticket(LiveReceiver.COLLECTOR_ID)[
            "session_id"
        ]
        status, _ = self.register_like_the_shipper(session_id)
        self.assertEqual(status, 201)
        tokens = {
            "endpoint": self.receiver.endpoint_token,
            "operator": self.receiver.operator_token,
        }
        for name, (method, template, credential) in game_backend.ROUTES.items():
            path = template.format(session_id=session_id)
            body = (
                {"collector_id": LiveReceiver.COLLECTOR_ID}
                if method == "POST"
                else None
            )
            with self.subTest(route=name):
                status, response = self.receiver.request(
                    method, path, tokens[credential], body
                )
                self.assertLess(status, 300, response)
                other = "operator" if credential == "endpoint" else "endpoint"
                status, response = self.receiver.request(
                    method, path, tokens[other], body
                )
                self.assertIn(status, (401, 403), response)

        # The table in integrations/backend/README.md states the same thing.
        readme = _read(INTEGRATIONS / "backend" / "README.md")
        rows = set(
            re.findall(r"\| `(GET|POST) (/v1/[^`]+)` \| (endpoint|operator) ", readme)
        )
        self.assertEqual(rows, set(game_backend.ROUTES.values()))

    def test_every_route_in_integrations_is_served(self) -> None:
        mentioned: Set[Tuple[str, str]] = set()
        for path in sorted(INTEGRATIONS.rglob("*")) + [QUICKSTART]:
            if path.suffix in {".md", ".cs", ".gd", ".cpp", ".h", ".py"}:
                mentioned.update(ROUTE_RE.findall(_read(path)))
        self.assertIn(("POST", "/v1/attestations/challenges"), mentioned)
        quickstart = set(ROUTE_RE.findall(_read(QUICKSTART)))
        self.assertIn(("GET", "/v1/sessions/{session_id}"), quickstart)
        # Every route the quickstart shows is one the example backend calls.
        self.assertTrue(
            set(quickstart) <= {route[:2] for route in game_backend.ROUTES.values()}
        )
        for method, route in sorted(mentioned):
            path = re.sub(r"\{[a-z_]+\}", "0" * 32, route)
            with self.subTest(route=f"{method} {route}"):
                for token in (
                    self.receiver.endpoint_token,
                    self.receiver.operator_token,
                ):
                    body = None if method == "GET" else {}
                    status, response = self.receiver.request(method, path, token, body)
                    code = response.get("error", {}).get("code")
                    self.assertNotEqual(code, "route_not_found", f"{method} {path}")


class EnginePackageTests(unittest.TestCase):
    """tools/package_engine_integrations.py against a stand-in x64 build."""

    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        base = Path(self._directory.name)
        self.collector_dir = base / "anticheat-x64"
        (self.collector_dir / "bin").mkdir(parents=True)
        (self.collector_dir / "tools").mkdir()
        self.exe = b"MZ stand-in collector " + secrets.token_bytes(16)
        (self.collector_dir / "bin" / "anticheat.exe").write_bytes(self.exe)
        for name in ("telemetry_shipper.py", "transport_common.py"):
            (self.collector_dir / "tools" / name).write_bytes(
                (ROOT / "tools" / name).read_bytes()
            )
        self.write_identity(hashlib.sha256(self.exe).hexdigest())
        self.output = base / "dist"

    def write_identity(self, file_digest: str) -> None:
        (self.collector_dir / "attestation-digest.txt").write_text(
            "collector_version=0.5.0\nevent_schema_version=5\n"
            f"collector_file_sha256={file_digest}\n"
            f"collector_expected_mapped_sha256={'b' * 64}\n"
            f"collector_observed_mapped_sha256={'b' * 64}\n"
            "collector_mapped_matches_disk=true\n",
            encoding="ascii",
        )

    def build(self, output: Optional[Path] = None) -> Dict[str, Dict[str, bytes]]:
        paths = packaging.build(self.collector_dir, "v1.2.3", output or self.output)
        return {path.name: packaging.read_archive(path) for path in paths}

    def test_layouts(self) -> None:
        archives = self.build()
        self.assertEqual(set(archives), set(packaging.ASSETS))
        bundles = {
            "anticheat-unreal-plugin.zip": "AnticheatTelemetry/Source/ThirdParty/AnticheatTelemetry/Win64",
            "anticheat-godot-addon.zip": "addons/anticheat_telemetry/bin/windows",
            "anticheat-unity-package.zip": f"{packaging.UNITY_PACKAGE_NAME}/Collector~/windows-x64",
            "anticheat-unity-package.tgz": "package/Collector~/windows-x64",
        }
        for asset, bundle in bundles.items():
            with self.subTest(asset=asset):
                entries = archives[asset]
                self.assertEqual(entries[f"{bundle}/anticheat.exe"], self.exe)
                for name in (
                    "attestation-digest.txt",
                    "tools/telemetry_shipper.py",
                    "tools/transport_common.py",
                ):
                    self.assertIn(f"{bundle}/{name}", entries)
        unreal = archives["anticheat-unreal-plugin.zip"]
        self.assertEqual(
            json.loads(unreal["AnticheatTelemetry/AnticheatTelemetry.uplugin"])[
                "VersionName"
            ],
            "1.2.3",
        )
        godot = archives["anticheat-godot-addon.zip"]
        self.assertIn(
            b'version="1.2.3"', godot["addons/anticheat_telemetry/plugin.cfg"]
        )
        self.assertIn("addons/anticheat_telemetry/export_plugin.gd", godot)
        self.assertIn("addons/anticheat_telemetry/bin/.gdignore", godot)
        tarball = archives["anticheat-unity-package.tgz"]
        self.assertEqual(
            json.loads(tarball["package/package.json"])["version"], "1.2.3"
        )
        self.assertTrue(all(name.startswith("package/") for name in tarball))

    def test_archives_are_reproducible(self) -> None:
        first = self.build()
        second_output = Path(self._directory.name) / "again"
        self.build(second_output)
        for asset in packaging.ASSETS:
            with self.subTest(asset=asset):
                self.assertEqual(
                    (self.output / asset).read_bytes(),
                    (second_output / asset).read_bytes(),
                )
        self.assertTrue(first)

    def test_identity_must_describe_the_bundled_exe(self) -> None:
        self.write_identity("c" * 64)
        with self.assertRaises(packaging.PackagingError):
            self.build()

    def test_missing_collector_fails(self) -> None:
        (self.collector_dir / "bin" / "anticheat.exe").unlink()
        with self.assertRaises(packaging.PackagingError):
            self.build()

    def test_bad_version_fails(self) -> None:
        with self.assertRaises(packaging.PackagingError):
            packaging.build(self.collector_dir, "latest", self.output)

    def test_cli_smoke(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "package_engine_integrations.py"),
                "--collector-dir",
                str(self.collector_dir),
                "--version",
                "0.0.0-ci",
                "--output",
                str(self.output),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("anticheat-unity-package.tgz: ", result.stdout)


class EngineCodeMatchesPackageTests(unittest.TestCase):
    """The engine code looks for the collector where the packager puts it."""

    def test_unreal(self) -> None:
        plugin = INTEGRATIONS / "unreal" / "AnticheatTelemetry"
        build_cs = _read(
            plugin / "Source" / "AnticheatTelemetry" / "AnticheatTelemetry.Build.cs"
        )
        source = _read(
            plugin
            / "Source"
            / "AnticheatTelemetry"
            / "Private"
            / "AnticheatTelemetrySubsystem.cpp"
        )
        header = _read(
            plugin
            / "Source"
            / "AnticheatTelemetry"
            / "Public"
            / "AnticheatTelemetrySubsystem.h"
        )
        literal = f'"{packaging.UNREAL_BUNDLE}"'
        self.assertIn(literal, build_cs)
        self.assertIn(f"TEXT({literal})", source)
        self.assertIn('FindPlugin(TEXT("AnticheatTelemetry"))', source)
        self.assertIn("GetBaseDir()", source)
        self.assertIn('"Projects"', build_cs)
        self.assertIn('RuntimeDependencies.Add("$(PluginDir)/"', build_cs)
        self.assertIn("StagedFileType.NonUFS", build_cs)
        for staged in (
            "anticheat.exe",
            "tools/telemetry_shipper.py",
            "tools/transport_common.py",
        ):
            self.assertIn(f'"{staged}"', build_cs)
        self.assertIn('TEXT("tools/telemetry_shipper.py")', source)
        # Empty CollectorPath and ShipperScript mean "bundled".
        self.assertRegex(header, r"FString CollectorPath;")
        self.assertRegex(header, r"FString ShipperScript;")
        self.assertEqual(
            json.loads(_read(plugin / "AnticheatTelemetry.uplugin"))["Modules"][0][
                "Name"
            ],
            "AnticheatTelemetry",
        )

    def test_godot(self) -> None:
        addon = INTEGRATIONS / "godot" / "addons" / "anticheat_telemetry"
        runtime = _read(addon / "anticheat_telemetry.gd")
        exporter = _read(addon / "export_plugin.gd")
        bundle = f"addons/anticheat_telemetry/{packaging.GODOT_BUNDLE}"
        self.assertIn(f'const BUNDLED_DIR := "res://{bundle}"', runtime)
        self.assertIn('var collector_path := BUNDLED_DIR + "/anticheat.exe"', runtime)
        self.assertIn('BUNDLED_DIR + "/tools/telemetry_shipper.py"', runtime)
        self.assertIn("ProjectSettings.globalize_path", runtime)
        self.assertIn("OS.get_executable_path().get_base_dir()", runtime)
        self.assertIn(f'const BUNDLED_DIR := "{bundle}"', exporter)
        self.assertIn("extends EditorExportPlugin", exporter)
        self.assertIn("add_export_plugin", _read(addon / "plugin.gd"))
        self.assertTrue((addon / "bin" / ".gdignore").is_file())

    def test_unity(self) -> None:
        editor = _read(INTEGRATIONS / "unity" / "Editor" / "CopyCollectorIntoPlayer.cs")
        client = _read(
            INTEGRATIONS / "unity" / "Runtime" / "AnticheatTelemetryClient.cs"
        )
        manifest = json.loads(_read(INTEGRATIONS / "unity" / "package.json"))
        self.assertIn(f'BundledFolder = "{packaging.UNITY_BUNDLE}"', editor)
        self.assertIn(f'PackageName = "{manifest["name"]}"', editor)
        self.assertIn('StreamingAssetsFolder = "AnticheatTelemetry"', editor)
        self.assertIn('"StreamingAssets"', editor)
        self.assertIn('collectorPath = "AnticheatTelemetry/anticheat.exe"', client)
        self.assertIn('"AnticheatTelemetry/tools/telemetry_shipper.py"', client)
        self.assertIn("Application.streamingAssetsPath", client)
        self.assertEqual(manifest["name"], packaging.UNITY_PACKAGE_NAME)


class UnityPackageManifestTests(unittest.TestCase):
    """integrations/unity installs by git URL (?path=/integrations/unity#vX.Y.Z)."""

    UNITY = INTEGRATIONS / "unity"

    def test_package_json(self) -> None:
        manifest = json.loads(_read(self.UNITY / "package.json"))
        # Unity's rules: lowercase reverse-domain name, SemVer version,
        # "unity" as MAJOR.MINOR.
        self.assertRegex(manifest["name"], r"^[a-z0-9-]+(\.[a-z0-9-]+){2,}$")
        self.assertLessEqual(len(manifest["name"]), 214)
        self.assertRegex(manifest["version"], packaging.SEMVER_RE.pattern)
        self.assertRegex(manifest["unity"], r"^\d{4}\.\d+$")
        self.assertTrue(manifest["displayName"])

    def test_every_asset_has_a_meta_with_a_unique_guid(self) -> None:
        guids: Dict[str, Path] = {}
        for path in sorted(self.UNITY.rglob("*")):
            relative = path.relative_to(self.UNITY)
            if any(part.endswith("~") for part in relative.parts):
                continue
            if path.suffix == ".meta":
                target = path.with_suffix("")
                self.assertTrue(target.exists(), f"orphan {relative}")
                match = re.search(r"^guid: ([0-9a-f]{32})$", _read(path), re.M)
                self.assertIsNotNone(match, f"{relative} has no guid")
                assert match is not None
                self.assertNotIn(match.group(1), guids, f"{relative} reuses a guid")
                guids[match.group(1)] = path
                if target.is_dir():
                    self.assertIn("folderAsset: yes", _read(path))
                continue
            with self.subTest(asset=str(relative)):
                self.assertTrue(
                    Path(f"{path}.meta").is_file(), f"{relative} has no .meta"
                )

    def test_editor_assembly_is_editor_only(self) -> None:
        assembly = json.loads(
            _read(self.UNITY / "Editor" / "AnticheatTelemetry.Editor.asmdef")
        )
        self.assertEqual(assembly["includePlatforms"], ["Editor"])
        runtime = json.loads(
            _read(self.UNITY / "Runtime" / "AnticheatTelemetry.Runtime.asmdef")
        )
        self.assertNotEqual(assembly["name"], runtime["name"])

    def test_git_url_is_documented(self) -> None:
        url = "https://github.com/amandykovxd/anticheat.git?path=/integrations/unity#v"
        self.assertIn(url, _read(self.UNITY / "README.md"))
        self.assertIn(url, _read(QUICKSTART))


if __name__ == "__main__":
    unittest.main()
